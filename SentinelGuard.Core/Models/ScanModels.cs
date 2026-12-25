namespace SentinelGuard.Core.Models;

public enum ThreatLevel
{
    Clean = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public sealed class EvidenceItem
{
    public string Layer { get; set; } = string.Empty;       // L0, L1-PE, L1-Script, L1-YARA, L2-ClamAV, L2-Cloud
    public string Engine { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public int ScoreDelta { get; set; }
    public string Details { get; set; } = string.Empty;
}

public sealed class FileScanReport
{
    public string FilePath { get; set; } = string.Empty;
    public string FileName => Path.GetFileName(FilePath);
    public long FileSize { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public bool IsSigned { get; set; }
    public bool IsSignatureValid { get; set; }
    public string SignerName { get; set; } = string.Empty;
    public double Entropy { get; set; }
    public int RiskScore { get; set; }
    public ThreatLevel ThreatLevel { get; set; } = ThreatLevel.Clean;
    public List<EvidenceItem> Evidences { get; set; } = [];
    public long ScanDurationMs { get; set; }
    public bool FromCache { get; set; }
    public bool Quarantined { get; set; }
    public DateTime ScannedAtUtc { get; set; } = DateTime.UtcNow;
    public string ErrorMessage { get; set; } = string.Empty;

    /// <summary>Why the content was not inspected (e.g. over the size limit). Empty when it was scanned.</summary>
    public string SkipReason { get; set; } = string.Empty;

    /// <summary>True when an enabled engine failed or timed out, so a clean verdict is not conclusive.</summary>
    public bool IsIncomplete { get; set; }

    /// <summary>True when the file was not actually inspected and must not be presented as safe.</summary>
    public bool NotScanned => Evidences.Count == 0 && (SkipReason.Length > 0 || ErrorMessage.Length > 0);

    /// <summary>True when nothing was found, but something kept the scan from being complete.</summary>
    public bool Inconclusive => ThreatLevel == ThreatLevel.Clean && !NotScanned && (IsIncomplete || ErrorMessage.Length > 0);

    /// <summary>Colour of the result badge: a file that was not fully scanned must not look as safe as one that was.</summary>
    public ThreatLevel BadgeLevel => ThreatLevel == ThreatLevel.Clean && (NotScanned || Inconclusive) ? ThreatLevel.Medium : ThreatLevel;

    public string Summary
    {
        get
        {
            if (Evidences.Count > 0) return string.Join(" | ", Evidences.Select(e => $"{e.Engine}: {e.RuleName}"));
            if (ErrorMessage.Length > 0) return $"無法掃描：{ErrorMessage}";
            if (SkipReason.Length > 0) return $"未掃描：{SkipReason}";
            var text = IsSignatureValid ? $"已驗證數位簽章 ({SignerName})" : "未偵測到已知威脅或異常特徵";
            return IsIncomplete ? $"{text}（部分引擎未完成，下次會重新掃描）" : text;
        }
    }

    public string ThreatLevelDisplay => ThreatLevel switch
    {
        ThreatLevel.Critical => "嚴重威脅",
        ThreatLevel.High => "高風險",
        ThreatLevel.Medium => "中度可疑",
        ThreatLevel.Low => "低度提醒",
        _ => NotScanned ? "未掃描" : Inconclusive ? "未完成" : "安全"
    };

    /// <summary>The closing line of a scan. It must never sound safer than its reports are.</summary>
    public static string DescribeTotals(IReadOnlyCollection<FileScanReport> reports)
    {
        int threats = reports.Count(r => r.ThreatLevel >= ThreatLevel.Medium);
        int notScanned = reports.Count(r => r.NotScanned);
        int unfinished = reports.Count(r => r.ThreatLevel < ThreatLevel.Medium && !r.NotScanned && (r.IsIncomplete || r.ErrorMessage.Length > 0));
        string rest = (unfinished > 0 ? $"另有 {unfinished} 個檔案未能完整檢查，無法確認是否安全。" : "") +
            (notScanned > 0 ? $"另有 {notScanned} 個檔案過大或無法讀取，未掃描。" : "");
        if (threats > 0) return $"掃描完成：發現 {threats} 個可疑項目，點選列表檢視詳細證據。{rest}";

        int completed = reports.Count - notScanned - unfinished;
        return completed == 0 && rest.Length > 0
            ? $"掃描結束，沒有檔案完成檢查。{rest}"
            : $"掃描完成：共檢查 {completed} 個檔案，未發現威脅。{rest}";
    }
}

public sealed class ScanProgressInfo
{
    public int TotalFiles { get; set; }
    public int ScannedFiles { get; set; }
    public int ThreatsFound { get; set; }
    public int CacheHits { get; set; }
    public string CurrentFile { get; set; } = string.Empty;
    public double Percent => TotalFiles <= 0 ? 0 : Math.Min(100.0, ScannedFiles * 100.0 / TotalFiles);
}

public sealed class QuarantineRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string OriginalPath { get; set; } = string.Empty;
    public string OriginalFileName { get; set; } = string.Empty;
    public string VaultFilePath { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public long OriginalSize { get; set; }
    public int RiskScore { get; set; }
    public ThreatLevel ThreatLevel { get; set; }
    public string DetectionSummary { get; set; } = string.Empty;
    public List<EvidenceItem> Evidences { get; set; } = [];
    public DateTime QuarantinedAtUtc { get; set; } = DateTime.UtcNow;
    public string KeyBase64 { get; set; } = string.Empty;
    public string IvBase64 { get; set; } = string.Empty;
}

public sealed class SigmaBehaviorRule
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string MitreTechnique { get; set; } = string.Empty;
    public ThreatLevel Severity { get; set; } = ThreatLevel.High;
    public string Description { get; set; } = string.Empty;
    public List<int> EventIds { get; set; } = [1];
    public List<string> ParentImageContainsAny { get; set; } = [];
    public List<string> ImageContainsAny { get; set; } = [];
    public List<string> CommandLineContainsAny { get; set; } = [];
    public List<string> CommandLineContainsAll { get; set; } = [];
    public List<string> TargetObjectContainsAny { get; set; } = [];
}

public sealed class BehaviorEventData
{
    public int EventId { get; set; }
    public string Source { get; set; } = string.Empty; // Sysmon or UserModeProcessMonitor
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public int ProcessId { get; set; }
    public string Image { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public int ParentProcessId { get; set; }
    public string ParentImage { get; set; } = string.Empty;
    public string TargetObject { get; set; } = string.Empty;
    public string DestinationIp { get; set; } = string.Empty;
    public int DestinationPort { get; set; }
}

public sealed class BehaviorAlert
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string Source { get; set; } = string.Empty;
    public int EventId { get; set; }
    public string RuleId { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string MitreTechnique { get; set; } = string.Empty;
    public ThreatLevel Severity { get; set; } = ThreatLevel.High;
    public string Description { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ImagePath { get; set; } = string.Empty;
    public string ParentProcessName { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public string TargetObject { get; set; } = string.Empty;
    public string Status { get; set; } = "待處理";

    public string SeverityDisplay => Severity switch
    {
        ThreatLevel.Critical => "嚴重",
        ThreatLevel.High => "高風險",
        ThreatLevel.Medium => "中風險",
        _ => "低風險"
    };
}

public sealed class EngineHealthStatus
{
    public bool CacheReady { get; set; }
    public long CacheEntryCount { get; set; }
    public bool YaraXAvailable { get; set; }
    public string YaraXPath { get; set; } = string.Empty;
    public string YaraXVersion { get; set; } = string.Empty;
    public int YaraRuleFileCount { get; set; }
    public bool ClamAvAvailable { get; set; }
    public string ClamAvDirectory { get; set; } = string.Empty;
    public bool ClamdRunning { get; set; }
    public string ClamAvVersion { get; set; } = string.Empty;
    public bool ClamDatabasePresent { get; set; }
    public bool SysmonInstalled { get; set; }
    public bool SysmonRunning { get; set; }
    public int SigmaRuleCount { get; set; }
    public int QuarantineCount { get; set; }
    public bool RealtimeMonitorActive { get; set; }
    public bool BehaviorMonitorActive { get; set; }
    public bool NetworkMonitorActive { get; set; }
    public int ActiveOutboundConnections { get; set; }
    public int MaliciousIpCount { get; set; }
}

public sealed class OutboundConnectionInfo
{
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public string LocalAddress { get; set; } = string.Empty;
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string State { get; set; } = string.Empty;
    public ThreatLevel ThreatLevel { get; set; } = ThreatLevel.Clean;
    public string RiskReason { get; set; } = "正常對外連線";
    public DateTime ObservedAtUtc { get; set; } = DateTime.UtcNow;

    public string RemoteEndpoint => $"{RemoteAddress}:{RemotePort}";
    public string ThreatLevelDisplay => ThreatLevel switch
    {
        ThreatLevel.Critical => "惡意 C2",
        ThreatLevel.High => "高風險外連",
        ThreatLevel.Medium => "可疑連線",
        ThreatLevel.Low => "留意",
        _ => "正常"
    };
}

public sealed class FirewallRuleRecord
{
    public string RuleName { get; set; } = string.Empty;
    public string RuleType { get; set; } = string.Empty; // "封鎖程式聯網" or "封鎖遠端 IP"
    public string Target { get; set; } = string.Empty;   // exe full path or remote IP
    public string DisplayName { get; set; } = string.Empty;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class AppSettings
{
    public bool RealtimeProtectionEnabled { get; set; } = true;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool AutoUpdateClamDbEnabled { get; set; } = true;
    public int AutoUpdateIntervalHours { get; set; } = 12;
    public bool AutoStartClamdAfterUpdate { get; set; } = false;
    public int ClamdIdleSleepMinutes { get; set; } = 5;
    public DateTime? LastClamDbUpdateUtc { get; set; }
    public string GitHubUpdateRepo { get; set; } = "c07411994-star/SentinelGuard";
    public bool AutoCheckAppUpdatesOnStartup { get; set; } = true;
    public bool SilentAutoUpdateApp { get; set; } = true;
    public bool AutoQuarantineEnabled { get; set; } = false;
    public int AutoQuarantineThreshold { get; set; } = 75;
    public bool EnableHashCache { get; set; } = true;
    public bool TrustValidSignedBinaries { get; set; } = true;
    public bool LowCpuModeEnabled { get; set; } = true;
    public bool SkipMediaFilesInQuickScan { get; set; } = true;
    public bool EnablePeHeuristics { get; set; } = true;
    public bool EnableYaraX { get; set; } = true;
    public bool EnableClamAv { get; set; } = true;
    public bool UseClamScanFallback { get; set; } = false;
    public bool EnableCloudHashLookup { get; set; } = false;
    public string VirusTotalApiKey { get; set; } = string.Empty;
    public string AbuseChAuthKey { get; set; } = string.Empty;
    public string ClamdHost { get; set; } = "127.0.0.1";
    public int ClamdPort { get; set; } = 3310;
    public string CustomClamAvDir { get; set; } = string.Empty;
    public string CustomYaraXPath { get; set; } = string.Empty;
    public int MaxScanFileSizeMb { get; set; } = 100;
    public List<string> MonitoredFolders { get; set; } = [];
    public List<string> ExcludedPaths { get; set; } = [];

    public static AppSettings CreateDefault()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var downloads = Path.Combine(userProfile, "Downloads");
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);

        var folders = new List<string>();
        foreach (var path in new[] { downloads, desktop, startup })
        {
            if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path) && !folders.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                folders.Add(path);
            }
        }

        return new AppSettings
        {
            MonitoredFolders = folders,
            ExcludedPaths =
            [
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelGuard")
            ]
        };
    }
}
