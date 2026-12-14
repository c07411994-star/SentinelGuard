using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace SentinelGuard.Core.Engines.L0;

public sealed record SignatureCheckResult(bool IsSigned, bool IsValid, string SignerName, string StatusMessage);

/// <summary>
/// Native Windows Authenticode verification using WinVerifyTrust (wintrust.dll):
/// - Checks embedded PE/script signatures via WTD_CHOICE_FILE
/// - Falls back to Windows Catalog verification (CryptCATAdmin* + WTD_CHOICE_CATALOG) for OS binaries
/// - Extracts X509 publisher name with proper handle/certificate disposal
/// </summary>
public static class AuthenticodeVerifier
{
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;

    private static readonly HashSet<string> SignableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".ocx", ".msi", ".msp", ".cab", ".ps1", ".psm1", ".cat", ".scr", ".cpl"
    };

    public static bool IsSignableExtension(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return false;
        var ext = Path.GetExtension(filePath);
        return !string.IsNullOrEmpty(ext) && SignableExtensions.Contains(ext);
    }

    public static SignatureCheckResult Verify(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !IsSignableExtension(filePath) || !File.Exists(filePath))
        {
            return new SignatureCheckResult(false, false, string.Empty, "不適用數位簽章");
        }

        string signerName = TryExtractSignerName(filePath, out bool hasCert);

        int trustResult = VerifyWithWinTrust(filePath);
        if (trustResult == 0)
        {
            if (string.IsNullOrWhiteSpace(signerName))
            {
                signerName = "受信任發行者";
            }
            return new SignatureCheckResult(true, true, signerName, "簽章驗證通過");
        }

        // Fallback to Windows Catalog verification (e.g., OS binaries in System32 like notepad.exe)
        if (!hasCert && TryVerifyWithCatalog(filePath, out string catalogSigner))
        {
            return new SignatureCheckResult(
                true,
                true,
                string.IsNullOrWhiteSpace(catalogSigner) ? "Microsoft Windows (Catalog)" : catalogSigner,
                "系統目錄簽章驗證通過");
        }

        if (hasCert)
        {
            return new SignatureCheckResult(true, false, signerName, $"簽章無效或未受信任 (0x{trustResult:X8})");
        }

        return new SignatureCheckResult(false, false, string.Empty, "未簽署");
    }

    private static string TryExtractSignerName(string filePath, out bool hasCert)
    {
        hasCert = false;
        try
        {
#pragma warning disable SYSLIB0057
            using var baseCert = X509Certificate.CreateFromSignedFile(filePath);
            using var cert = new X509Certificate2(baseCert);
#pragma warning restore SYSLIB0057
            hasCert = true;
            var simpleName = cert.GetNameInfo(X509NameType.SimpleName, false);
            return string.IsNullOrWhiteSpace(simpleName) ? cert.Subject : simpleName;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static bool TryVerifyWithCatalog(string filePath, out string signerName)
    {
        signerName = string.Empty;
        foreach (var hashAlg in new[] { "SHA256", "SHA1" })
        {
            if (TryVerifyWithCatalogAlgorithm(filePath, hashAlg, out signerName))
            {
                return true;
            }
        }
        return false;
    }

    private static bool TryVerifyWithCatalogAlgorithm(string filePath, string hashAlgorithm, out string signerName)
    {
        signerName = string.Empty;
        IntPtr catAdmin = IntPtr.Zero;
        IntPtr catInfoHandle = IntPtr.Zero;
        IntPtr catFilePathPtr = IntPtr.Zero;
        IntPtr memberTagPtr = IntPtr.Zero;
        IntPtr memberFilePathPtr = IntPtr.Zero;
        IntPtr hashPtr = IntPtr.Zero;
        IntPtr catTrustInfoPtr = IntPtr.Zero;

        try
        {
            if (!CryptCATAdminAcquireContext2(out catAdmin, IntPtr.Zero, hashAlgorithm, IntPtr.Zero, 0) || catAdmin == IntPtr.Zero)
            {
                return false;
            }

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var safeHandle = fs.SafeFileHandle;

            uint hashLen = 0;
            CryptCATAdminCalcHashFromFileHandle2(catAdmin, safeHandle, ref hashLen, null, 0);
            if (hashLen == 0 || hashLen > 128)
            {
                return false;
            }

            var hashBytes = new byte[hashLen];
            if (!CryptCATAdminCalcHashFromFileHandle2(catAdmin, safeHandle, ref hashLen, hashBytes, 0))
            {
                return false;
            }

            catInfoHandle = CryptCATAdminEnumCatalogFromHash(catAdmin, hashBytes, hashLen, 0, IntPtr.Zero);
            if (catInfoHandle == IntPtr.Zero)
            {
                return false;
            }

            var catInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
            if (!CryptCATCatalogInfoFromContext(catInfoHandle, ref catInfo, 0) || string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
            {
                return false;
            }

            string memberTag = Convert.ToHexString(hashBytes, 0, (int)hashLen);
            catFilePathPtr = Marshal.StringToCoTaskMemUni(catInfo.wszCatalogFile);
            memberTagPtr = Marshal.StringToCoTaskMemUni(memberTag);
            memberFilePathPtr = Marshal.StringToCoTaskMemUni(filePath);
            hashPtr = Marshal.AllocCoTaskMem((int)hashLen);
            Marshal.Copy(hashBytes, 0, hashPtr, (int)hashLen);

            var trustCatInfo = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                dwCatalogVersion = 0,
                pcwszCatalogFilePath = catFilePathPtr,
                pcwszMemberTag = memberTagPtr,
                pcwszMemberFilePath = memberFilePathPtr,
                hMemberFile = safeHandle.DangerousGetHandle(),
                pbCalculatedFileHash = hashPtr,
                cbCalculatedFileHash = hashLen,
                pcCatalogContext = IntPtr.Zero,
                hCatAdmin = catAdmin
            };

            catTrustInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            Marshal.StructureToPtr(trustCatInfo, catTrustInfoPtr, false);

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_CATALOG,
                pFile = catTrustInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };

            var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            int status;
            try
            {
                status = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            }
            finally
            {
                try
                {
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                }
                catch { }
            }

            if (status == 0)
            {
                signerName = TryExtractSignerName(catInfo.wszCatalogFile, out _);
                return true;
            }

            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (catTrustInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(catTrustInfoPtr);
            if (hashPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(hashPtr);
            if (memberFilePathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(memberFilePathPtr);
            if (memberTagPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(memberTagPtr);
            if (catFilePathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(catFilePathPtr);
            if (catInfoHandle != IntPtr.Zero && catAdmin != IntPtr.Zero)
            {
                try { CryptCATAdminReleaseCatalogContext(catAdmin, catInfoHandle, 0); } catch { }
            }
            if (catAdmin != IntPtr.Zero)
            {
                try { CryptCATAdminReleaseContext(catAdmin, 0); } catch { }
            }
        }
    }

    private static int VerifyWithWinTrust(string filePath)
    {
        IntPtr filePathPtr = IntPtr.Zero;
        IntPtr fileInfoPtr = IntPtr.Zero;
        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        var data = default(WINTRUST_DATA);
        bool verifyInvoked = false;

        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePathPtr,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };

            verifyInvoked = true;
            return WinVerifyTrust(IntPtr.Zero, ref action, ref data);
        }
        catch
        {
            return -1;
        }
        finally
        {
            // Always close WinVerifyTrust state handle
            if (verifyInvoked)
            {
                try
                {
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                }
                catch { }
            }
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
            if (filePathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hWnd, ref Guid pgActionID, ref WINTRUST_DATA pWinTrustData);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin, IntPtr pgSubsystem, string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin, SafeFileHandle hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
}
