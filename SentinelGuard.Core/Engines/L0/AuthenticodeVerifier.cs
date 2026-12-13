using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace SentinelGuard.Core.Engines.L0;

public sealed record SignatureCheckResult(bool IsSigned, bool IsValid, string SignerName, string StatusMessage);

/// <summary>
/// Native Windows Authenticode verification using WinVerifyTrust (wintrust.dll)
/// plus X509 publisher extraction.
/// </summary>
public static class AuthenticodeVerifier
{
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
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
        var ext = Path.GetExtension(filePath);
        return !string.IsNullOrEmpty(ext) && SignableExtensions.Contains(ext);
    }

    public static SignatureCheckResult Verify(string filePath)
    {
        if (!IsSignableExtension(filePath) || !File.Exists(filePath))
        {
            return new SignatureCheckResult(false, false, string.Empty, "不適用數位簽章");
        }

        string signerName = string.Empty;
        bool hasCert = false;

        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
#pragma warning restore SYSLIB0057
            hasCert = true;
            signerName = cert.GetNameInfo(X509NameType.SimpleName, false) ?? cert.Subject;
        }
        catch
        {
            // No embedded signature (could still be catalog-signed for OS binaries)
        }

        int trustResult = VerifyWithWinTrust(filePath);
        if (trustResult == 0)
        {
            if (string.IsNullOrWhiteSpace(signerName))
            {
                signerName = "受信任發行者";
            }
            return new SignatureCheckResult(true, true, signerName, "簽章驗證通過");
        }

        if (hasCert)
        {
            return new SignatureCheckResult(true, false, signerName, $"簽章無效或未受信任 (0x{trustResult:X8})");
        }

        return new SignatureCheckResult(false, false, string.Empty, "未簽署");
    }

    private static int VerifyWithWinTrust(string filePath)
    {
        IntPtr filePathPtr = IntPtr.Zero;
        IntPtr fileInfoPtr = IntPtr.Zero;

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

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };

            var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            int status = WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            // Always close WinVerifyTrust state handle
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            return status;
        }
        catch
        {
            return -1;
        }
        finally
        {
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
            if (filePathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hWnd, ref Guid pgActionID, ref WINTRUST_DATA pWinTrustData);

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
