using System.Buffers;
using System.Text;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L1;

/// <summary>
/// L1 Native Static & Heuristic Engine:
/// - EICAR standard AV test detection (constructed dynamically so source never trips AV)
/// - Double-extension masquerading detection (e.g. invoice.pdf.exe)
/// - Shannon entropy analysis (overall & per-PE section) for packer/crypter detection
/// - PE header inspection (RWX sections, suspicious packer section names, high-risk Win32 API chains)
/// - Suspicious script analysis (.ps1, .bat, .cmd, .vbs, .js, .hta)
/// </summary>
public sealed class PeHeuristicAnalyzer
{
    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".cpl", ".pif", ".sys"
    };

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf"
    };

    private static readonly string[] MasqueradeDocExtensions =
    [
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt", ".mp4", ".zip"
    ];

    private static readonly string[] SuspiciousSectionNames =
    [
        "UPX0", "UPX1", ".upx", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida", ".petite", ".mpress", ".enigma"
    ];

    // Dynamically assembled EICAR prefix/suffix to avoid literal match in our own binary
    private static string BuildEicarSignature()
    {
        var part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
        var part2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        return part1 + part2;
    }

    public (double Entropy, List<EvidenceItem> Evidences) Analyze(string filePath, bool isValidlySigned)
    {
        var evidences = new List<EvidenceItem>();
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return (0.0, evidences);
        }

        var fileInfo = new FileInfo(filePath);
        if (!fileInfo.Exists || fileInfo.Length == 0)
        {
            return (0.0, evidences);
        }

        // 1. Check double-extension & Unicode RTLO masquerading (e.g., report.pdf.exe)
        CheckDoubleExtension(fileInfo.Name, evidences);

        // Rent bounded buffer (up to 4 MB) from ArrayPool to prevent .NET Large Object Heap (LOH) bloat
        int maxRead = (int)Math.Min(fileInfo.Length, 4 * 1024 * 1024);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(maxRead);
        try
        {
            int bytesRead = 0;
            using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                while (bytesRead < maxRead)
                {
                    int n = fs.Read(buffer, bytesRead, maxRead - bytesRead);
                    if (n <= 0) break;
                    bytesRead += n;
                }
            }

            if (bytesRead == 0)
            {
                return (0.0, evidences);
            }

            var span = buffer.AsSpan(0, bytesRead);

            // 2. Check EICAR test file (small text files <= 128 bytes or containing exact signature)
            if (bytesRead <= 4096)
            {
                var ascii = Encoding.ASCII.GetString(span);
                if (ascii.Contains(BuildEicarSignature(), StringComparison.Ordinal))
                {
                    evidences.Add(new EvidenceItem
                    {
                        Layer = "L1-Static",
                        Engine = "SentinelCore",
                        RuleName = "EICAR-Test-File",
                        Description = "偵測到標準 EICAR 防毒測試字串（無害測試樣本）",
                        ScoreDelta = 100,
                        Details = "符合歐洲電腦防毒協會 (EICAR) 標準測試特徵"
                    });
                    return (CalculateEntropy(span), evidences);
                }
            }

            double entropy = CalculateEntropy(span);
            var ext = fileInfo.Extension;
            bool isPeMagic = bytesRead >= 64 && span[0] == 0x4D && span[1] == 0x5A; // "MZ"

            // 3. PE binary inspection
            if (isPeMagic)
            {
                AnalyzePeStructure(span, entropy, isValidlySigned, evidences);
            }

            // 4. Script heuristic inspection
            // Oversized scripts are inspected up to the limit rather than skipped, so padding is not a bypass
            if (ScriptExtensions.Contains(ext))
            {
                var text = DecodeScript(span[..Math.Min(bytesRead, 2 * 1024 * 1024)]);
                AnalyzeScriptContent(text, ext, evidences);
            }

            return (entropy, evidences);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// Decodes script text honouring UTF-16, which PowerShell and WSH run natively. Read as UTF-8, every keyword
    /// would be interleaved with NULs and match nothing.
    /// </summary>
    private static string DecodeScript(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 2)
        {
            if (data[0] == 0xFF && data[1] == 0xFE) return Encoding.Unicode.GetString(data[2..]);
            if (data[0] == 0xFE && data[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(data[2..]);
        }
        return Encoding.UTF8.GetString(data);
    }

    private static void CheckDoubleExtension(string fileName, List<EvidenceItem> evidences)
    {
        // Detect Unicode Right-To-Left Override (RTLO) spoofing (e.g. invoice_\u202Efdp.exe)
        if (fileName.Contains('\u202E') || fileName.Contains('\u202D') || fileName.Contains('\u2067'))
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-Heuristic",
                Engine = "SentinelPE",
                RuleName = "Unicode_RTLO_Masquerading",
                Description = "檔名包含 Unicode 反向覆寫字元 (RTLO)，疑似刻意偽裝副檔名",
                ScoreDelta = 70,
                Details = "MITRE ATT&CK T1036.002 — Right-to-Left Override 檔名偽裝手法"
            });
        }

        var ext = Path.GetExtension(fileName);
        if (!ExecutableExtensions.Contains(ext) && !ScriptExtensions.Contains(ext))
        {
            return;
        }

        var withoutLastExt = Path.GetFileNameWithoutExtension(fileName).TrimEnd(' ', '.');
        foreach (var docExt in MasqueradeDocExtensions)
        {
            if (withoutLastExt.EndsWith(docExt, StringComparison.OrdinalIgnoreCase))
            {
                evidences.Add(new EvidenceItem
                {
                    Layer = "L1-Heuristic",
                    Engine = "SentinelPE",
                    RuleName = "Double_Extension_Masquerading",
                    Description = $"雙重副檔名偽裝：檔名看似文件 ({docExt}) 但實際為可執行檔 ({ext})",
                    ScoreDelta = 55,
                    Details = $"檔名: {fileName}"
                });
                break;
            }
        }
    }

    private static void AnalyzePeStructure(ReadOnlySpan<byte> data, double overallEntropy, bool isValidlySigned, List<EvidenceItem> evidences)
    {
        // High overall entropy on unsigned PE suggests packing/encryption
        if (!isValidlySigned && overallEntropy >= 7.35)
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-PE",
                Engine = "SentinelPE",
                RuleName = "High_Entropy_Packed_PE",
                Description = $"未簽署 PE 執行檔熵值極高 ({overallEntropy:F2} / 8.0)，疑似經加殼或加密混淆",
                ScoreDelta = 25,
                Details = "常見商業加殼或惡意載體 (Crypter/Packer) 熵值通常高於 7.2"
            });
        }

        // Parse PE header offset from e_lfanew (0x3C) using 64-bit bounds checks to prevent integer overflow
        if (data.Length < 0x40) return;
        long peOffsetL = BitConverter.ToInt32(data.Slice(0x3C, 4));
        if (peOffsetL <= 0 || peOffsetL + 24L > data.Length) return;
        int peOffset = (int)peOffsetL;

        // Verify "PE\0\0"
        if (data[peOffset] != 0x50 || data[peOffset + 1] != 0x45 || data[peOffset + 2] != 0 || data[peOffset + 3] != 0)
            return;

        ushort numSections = BitConverter.ToUInt16(data.Slice(peOffset + 6, 2));
        ushort sizeOfOptionalHeader = BitConverter.ToUInt16(data.Slice(peOffset + 20, 2));
        long sectionTableOffset = peOffsetL + 24L + sizeOfOptionalHeader;
        if (sectionTableOffset < 0 || sectionTableOffset >= data.Length) return;

        int rwxCount = 0;
        var matchedPackerSections = new List<string>();
        var highEntropySections = new List<string>();

        for (int i = 0; i < numSections && i < 64; i++)
        {
            long secOffsetL = sectionTableOffset + (long)i * 40L;
            if (secOffsetL < 0 || secOffsetL + 40L > data.Length) break;
            int secOffset = (int)secOffsetL;

            var nameBytes = data.Slice(secOffset, 8);
            string secName = Encoding.ASCII.GetString(nameBytes).TrimEnd('\0');
            uint rawSize = BitConverter.ToUInt32(data.Slice(secOffset + 16, 4));
            uint rawPtr = BitConverter.ToUInt32(data.Slice(secOffset + 20, 4));
            uint characteristics = BitConverter.ToUInt32(data.Slice(secOffset + 36, 4));

            // IMAGE_SCN_MEM_EXECUTE (0x20000000) | IMAGE_SCN_MEM_WRITE (0x80000000)
            bool isExec = (characteristics & 0x20000000) != 0;
            bool isWrite = (characteristics & 0x80000000) != 0;
            if (isExec && isWrite)
            {
                rwxCount++;
            }

            if (SuspiciousSectionNames.Any(s => secName.Equals(s, StringComparison.OrdinalIgnoreCase)))
            {
                matchedPackerSections.Add(secName);
            }

            if (!isValidlySigned && rawSize > 4096 && rawPtr < (uint)data.Length && (long)rawPtr + rawSize <= data.Length)
            {
                double secEntropy = CalculateEntropy(data.Slice((int)rawPtr, (int)Math.Min(rawSize, 512 * 1024)));
                if (secEntropy >= 7.5)
                {
                    highEntropySections.Add($"{secName}({secEntropy:F2})");
                }
            }
        }

        if (matchedPackerSections.Count > 0 && !isValidlySigned)
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-PE",
                Engine = "SentinelPE",
                RuleName = "Packer_Section_Detected",
                Description = $"偵測到已知加殼器區段名稱: {string.Join(", ", matchedPackerSections)}",
                ScoreDelta = 20,
                Details = "未簽署執行檔若經過加殼，需搭配深度掃描確認內部載荷"
            });
        }

        if (rwxCount > 0 && !isValidlySigned)
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-PE",
                Engine = "SentinelPE",
                RuleName = "RWX_Section_Anomaly",
                Description = $"PE 結構包含 {rwxCount} 個「可寫且可執行 (RWX)」區段",
                ScoreDelta = 20,
                Details = "正常編譯器極少產生同時具備寫入與執行權限的區段，常見於自解密惡意軟體"
            });
        }

        if (highEntropySections.Count > 0 && overallEntropy < 7.35)
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-PE",
                Engine = "SentinelPE",
                RuleName = "Encrypted_Payload_Section",
                Description = $"發現高熵值可疑加密區段: {string.Join(", ", highEntropySections)}",
                ScoreDelta = 15,
                Details = "單一區段熵值超過 7.5，可能隱藏加密載荷"
            });
        }

        // Zero-allocation SIMD byte scan for suspicious API combinations (only flag unsigned binaries)
        if (!isValidlySigned)
        {
            bool hasInjectionChain =
                data.IndexOf("VirtualAllocEx"u8) >= 0 &&
                data.IndexOf("WriteProcessMemory"u8) >= 0 &&
                (data.IndexOf("CreateRemoteThread"u8) >= 0 ||
                 data.IndexOf("NtUnmapViewOfSection"u8) >= 0 ||
                 data.IndexOf("QueueUserAPC"u8) >= 0);

            if (hasInjectionChain)
            {
                evidences.Add(new EvidenceItem
                {
                    Layer = "L1-PE",
                    Engine = "SentinelPE",
                    RuleName = "Process_Injection_API_Chain",
                    Description = "未簽署執行檔同時匯入遠端行程注入 API 組合 (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)",
                    ScoreDelta = 40,
                    Details = "MITRE ATT&CK T1055 典型行程注入特徵"
                });
            }

            bool hasKeyloggerChain =
                data.IndexOf("SetWindowsHookEx"u8) >= 0 &&
                data.IndexOf("GetAsyncKeyState"u8) >= 0 &&
                data.IndexOf("GetForegroundWindow"u8) >= 0;

            if (hasKeyloggerChain)
            {
                evidences.Add(new EvidenceItem
                {
                    Layer = "L1-PE",
                    Engine = "SentinelPE",
                    RuleName = "Keylogger_API_Pattern",
                    Description = "未簽署執行檔包含鍵盤側錄常見 API 組合 (SetWindowsHookEx + GetAsyncKeyState + GetForegroundWindow)",
                    ScoreDelta = 30,
                    Details = "MITRE ATT&CK T1056.001 鍵盤紀錄行為特徵"
                });
            }
        }
    }

    private static void AnalyzeScriptContent(string content, string ext, List<EvidenceItem> evidences)
    {
        bool hasIex = content.Contains("Invoke-Expression", StringComparison.OrdinalIgnoreCase) ||
                      content.Contains("IEX(", StringComparison.OrdinalIgnoreCase) ||
                      content.Contains("IEX (", StringComparison.OrdinalIgnoreCase);

        bool hasWebDownload = content.Contains("DownloadString", StringComparison.OrdinalIgnoreCase) ||
                              content.Contains("DownloadFile", StringComparison.OrdinalIgnoreCase) ||
                              content.Contains("Net.WebClient", StringComparison.OrdinalIgnoreCase) ||
                              content.Contains("Invoke-WebRequest", StringComparison.OrdinalIgnoreCase);

        bool hasEncoding = content.Contains("-EncodedCommand", StringComparison.OrdinalIgnoreCase) ||
                           content.Contains(" -enc ", StringComparison.OrdinalIgnoreCase) ||
                           content.Contains("FromBase64String", StringComparison.OrdinalIgnoreCase);

        if (hasIex && hasWebDownload)
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-Script",
                Engine = "SentinelScript",
                RuleName = "PowerShell_Download_And_Execute",
                Description = $"腳本 ({ext}) 具備「遠端下載並直接在記憶體執行 (Download Cradle)」特徵",
                ScoreDelta = 65,
                Details = "MITRE ATT&CK T1059.001 — 同時出現下載函式與 Invoke-Expression"
            });
        }
        else if (hasEncoding && (hasIex || hasWebDownload))
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-Script",
                Engine = "SentinelScript",
                RuleName = "Obfuscated_Script_Execution",
                Description = $"腳本 ({ext}) 包含 Base64 編碼混淆與動態執行語法",
                ScoreDelta = 50,
                Details = "MITRE ATT&CK T1027 混淆指令執行"
            });
        }

        if (content.Contains("amsiInitFailed", StringComparison.OrdinalIgnoreCase) ||
            (content.Contains("Add-MpPreference", StringComparison.OrdinalIgnoreCase) &&
             content.Contains("ExclusionPath", StringComparison.OrdinalIgnoreCase)) ||
            content.Contains("DisableRealtimeMonitoring", StringComparison.OrdinalIgnoreCase))
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-Script",
                Engine = "SentinelScript",
                RuleName = "Defense_Evasion_Defender_Tamper",
                Description = "腳本嘗試繞過 AMSI 或修改 Windows Defender 防護設定",
                ScoreDelta = 75,
                Details = "MITRE ATT&CK T1562.001 防禦規避特徵"
            });
        }

        if ((content.Contains("vssadmin", StringComparison.OrdinalIgnoreCase) &&
             content.Contains("delete shadows", StringComparison.OrdinalIgnoreCase)) ||
            content.Contains("shadowcopy delete", StringComparison.OrdinalIgnoreCase))
        {
            evidences.Add(new EvidenceItem
            {
                Layer = "L1-Script",
                Engine = "SentinelScript",
                RuleName = "Ransomware_ShadowCopy_Deletion",
                Description = "腳本包含刪除系統陰影複製 (Shadow Copies) 指令，高度疑似勒索軟體",
                ScoreDelta = 85,
                Details = "MITRE ATT&CK T1490 破壞系統復原機制"
            });
        }
    }

    public static double CalculateEntropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0.0;

        Span<int> counts = stackalloc int[256];
        for (int i = 0; i < data.Length; i++)
        {
            counts[data[i]]++;
        }

        double entropy = 0.0;
        double len = data.Length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / len;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
