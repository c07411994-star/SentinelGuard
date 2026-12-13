using SentinelGuard.Core.Models;
using SentinelGuard.Core.Services;

Console.OutputEncoding = System.Text.Encoding.UTF8;
Console.WriteLine("=== SentinelGuard End-to-End Verification ===");

var tempRoot = Path.Combine(Path.GetTempPath(), $"SG_Verify_{Guid.NewGuid():N}");
var appDataDir = Path.Combine(tempRoot, "appdata");
var samplesDir = Path.Combine(tempRoot, "samples");
Directory.CreateDirectory(samplesDir);

var rulesDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "rules"));
int failures = 0;

void AssertCheck(bool condition, string label, string detail = "")
{
    if (condition)
    {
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

    // 1. Engine Discovery
    var health = await orch.GetHealthStatusAsync();
    AssertCheck(health.YaraXAvailable, "L1 YARA-X 自動偵測", $"{health.YaraXVersion} @ {health.YaraXPath}");
    AssertCheck(health.YaraRuleFileCount >= 1, "L1 YARA 規則載入", $"{health.YaraRuleFileCount} 份規則檔");
    AssertCheck(health.ClamAvAvailable, "L2 ClamAV 自動偵測", $"{health.ClamAvVersion} @ {health.ClamAvDirectory}");
    AssertCheck(health.SigmaRuleCount >= 5, "L3 Sigma 行為規則載入", $"{health.SigmaRuleCount} 條規則");

    // 2. L0 Authenticode & SQLite Cache on signed Windows notepad.exe
    var notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
    if (File.Exists(notepadPath))
    {
        var r1 = await orch.ScanFileAsync(notepadPath);
        AssertCheck(r1.ThreatLevel == ThreatLevel.Clean, "L0 系統檔案掃描 (notepad.exe)", $"分數={r1.RiskScore}, 簽章有效={r1.IsSignatureValid}, 發行者={r1.SignerName}");

        var r2 = await orch.ScanFileAsync(notepadPath);
        AssertCheck(r2.FromCache, "L0 SQLite 雜湊快取命中", $"第二次掃描耗時 {r2.ScanDurationMs}ms");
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

    // 7. Real-time Folder Monitor detection
    var rtDetected = new TaskCompletionSource<FileScanReport>();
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
    orch.RealtimeMonitor.Stop();
    // 8. Real-world Quick Scan benchmark on host PC (running processes + Startup + high-risk Desktop/Downloads)
    var qsw = System.Diagnostics.Stopwatch.StartNew();
    var quickReports1 = await orch.RunQuickScanAsync();
    qsw.Stop();
    var firstMs = qsw.ElapsedMilliseconds;

    qsw.Restart();
    var quickReports2 = await orch.RunQuickScanAsync();
    qsw.Stop();
    var secondMs = qsw.ElapsedMilliseconds;
    AssertCheck(quickReports1.Count > 0 && firstMs < 30_000 && secondMs < 5_000,
        "商業級快速掃描實機速度基準 (含執行中行程 + 啟動項 + 86GB下載目錄精準過濾)",
        $"目標 {quickReports1.Count} 檔 | 首次 {firstMs}ms ({firstMs / 1000.0:F2}s) | 第二次快取 {secondMs}ms ({secondMs / 1000.0:F2}s)");
    // 9. L3 Real-Time Outbound Network Monitor + Offline C2 & LOLBin Detection + Firewall Guardrail
    var netSnap = orch.NetworkMonitor.CaptureOutboundSnapshot();
    var c2Eval = orch.NetworkMonitor.EvaluateConnectionRisk("unknown_app", "203.0.113.66", 443);
    var lolbinEval = orch.NetworkMonitor.EvaluateConnectionRisk("powershell", "1.1.1.1", 443);
    var portEval = orch.NetworkMonitor.EvaluateConnectionRisk("my_rat", "8.8.8.8", 4444);
    var svchostGuard = orch.NetworkMonitor.BlockProgramOutbound(Path.Combine(Environment.SystemDirectory, "svchost.exe"));
    AssertCheck(
        orch.NetworkMonitor.MaliciousIpCount >= 5 &&
        c2Eval.Level == ThreatLevel.Critical &&
        lolbinEval.Level == ThreatLevel.High &&
        portEval.Level == ThreatLevel.Medium &&
        !svchostGuard.Success,
        "L3 即時對外連線監控 + 防火牆系統核心防誤鎖護欄",
        $"對外連線 {netSnap.Count} 條 | 惡意名單 {orch.NetworkMonitor.MaliciousIpCount} 筆 | svchost 護欄攔截=OK");

    // 10. New Personal Threat YARA-X Ruleset (Infostealer & Python Webhook Stealer)
    var pyStealerProbe = Path.Combine(samplesDir, "benign_stealer_probe.py");
    File.WriteAllText(pyStealerProbe, "# harmless test\n# import os\n# data = os.environ\n# url = 'https://discord.com/api/webhooks/000/test'\n");
    var pyReport = await orch.ScanFileAsync(pyStealerProbe, forceDeepScan: true);
    AssertCheck(
        health.YaraRuleFileCount >= 2 && pyReport.Evidences.Any(e => e.RuleName == "Suspicious_Python_Stealer_Or_Obfuscated_Exec"),
        "個人高危 YARA-X 規則庫 (22 條規則 — 模擬 Python 竊密腳本命中)",
        $"規則檔 {health.YaraRuleFileCount} 份 | 分數={pyReport.RiskScore} | 命中={pyReport.Summary}");
}
finally
{
    try { Directory.Delete(tempRoot, recursive: true); } catch { }
}

Console.WriteLine();
Console.WriteLine(failures == 0
    ? "=== ALL CHECKS PASSED (0 failures) ==="
    : $"=== VERIFICATION FAILED ({failures} failures) ===");
Environment.Exit(failures == 0 ? 0 : 1);
