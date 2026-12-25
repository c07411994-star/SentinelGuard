using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using SentinelGuard.Core.Engines.L0;
using SentinelGuard.Core.Engines.L1;
using SentinelGuard.Core.Engines.L2;
using SentinelGuard.Core.Engines.L3;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Services;

/// <summary>
/// Unified 4-Layer Funnel Scan Orchestrator (Commercial-Grade Quick Scan + Deep Scan):
///   - Quick Scan: Targets active running process binaries + Startup items + Desktop/Downloads (depth <= 2)
///     high-risk executables & scripts, pruning massive AI/dev venvs and skipping unnecessary SHA-256 I/O.
///   - Folder/Deep Scan: Scans full directory trees thoroughly with pre-compiled batched YARA-X and ClamAV.
/// </summary>
public sealed class ScanOrchestrator : IDisposable
{
    private static readonly HashSet<string> PureMediaExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm", ".m4v", ".flv",
        ".mp3", ".wav", ".flac", ".m4a", ".ogg", ".aac", ".wma",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".ico", ".tiff", ".psd",
        ".ttf", ".otf", ".woff", ".woff2"
    };

    private static readonly HashSet<string> QuickScanRiskExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".msi", ".msp", ".com", ".pif", ".cpl", ".sys",
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf",
        ".lnk", ".jar", ".docm", ".xlsm", ".pptm", ".reg"
    };

    private static readonly HashSet<string> PrunedDevDirectoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
        "site-packages", "__pycache__", ".conda", "conda", "miniconda3", "anaconda3",
        "include", "torch", "cuda", "cudnn", "models", "checkpoints", "loras",
        "embeddings", "vae", "safetensors", "wheels", "cache", ".cache"
    };

    public bool IsPortableMode { get; }
    public string AppDataDirectory { get; }
    public SettingsService Settings { get; }
    public ScanCacheService Cache { get; }
    public PeHeuristicAnalyzer PeAnalyzer { get; }
    public YaraXEngine YaraX { get; }
    public ClamAvEngine ClamAv { get; }
    public CloudReputationService Cloud { get; }
    public QuarantineService Quarantine { get; }
    public SigmaRuleEngine Sigma { get; }
    public SysmonMonitorService BehaviorMonitor { get; }
    public NetworkMonitorService NetworkMonitor { get; }
    public RealtimeMonitorService RealtimeMonitor { get; }
    public AutoUpdateService AutoUpdater { get; }
    public AppUpdateService AppUpdater { get; }

    public ScanOrchestrator(string? rulesBaseDir = null, string? appDataOverride = null)
    {
        IsPortableMode = appDataOverride is null && DetectPortableMode();
        AppDataDirectory = appDataOverride ?? (IsPortableMode
            ? Path.Combine(AppContext.BaseDirectory, "data")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelGuard"));
        Directory.CreateDirectory(AppDataDirectory);

        var rulesRoot = ResolveRulesDirectory(rulesBaseDir, AppDataDirectory);
        var yaraDir = Path.Combine(rulesRoot, "yara");
        var sigmaFile = Path.Combine(rulesRoot, "sigma", "windows_behavior_rules.json");
        var netSeedFile = Path.Combine(rulesRoot, "network", "malicious_ips.txt");

        Settings = new SettingsService(AppDataDirectory);
        Cache = new ScanCacheService(AppDataDirectory);
        PeAnalyzer = new PeHeuristicAnalyzer();
        YaraX = new YaraXEngine(yaraDir, AppDataDirectory, Settings.Current.CustomYaraXPath);
        ClamAv = new ClamAvEngine(AppDataDirectory, Settings.Current.CustomClamAvDir);
        Cloud = new CloudReputationService();
        Quarantine = new QuarantineService(AppDataDirectory);
        Sigma = new SigmaRuleEngine(sigmaFile);
        BehaviorMonitor = new SysmonMonitorService(Sigma);
        NetworkMonitor = new NetworkMonitorService(netSeedFile, AppDataDirectory);
        RealtimeMonitor = new RealtimeMonitorService(this);
        AutoUpdater = new AutoUpdateService(this);
        AppUpdater = new AppUpdateService();
    }

    private static string OversizeReason(int limitMb) => $"檔案超過 {limitMb} MB 掃描上限";

    private sealed record StampSnapshot(string Rules, string ClamDb, long ExpiresAtTick);
    private StampSnapshot? _stampSnapshot;

    // Listing rule and database files for every scanned file would be wasteful, so remember the result briefly.
    private StampSnapshot GetStampSnapshot()
    {
        var snapshot = Volatile.Read(ref _stampSnapshot);
        if (snapshot is null || Environment.TickCount64 >= snapshot.ExpiresAtTick)
        {
            snapshot = new StampSnapshot(YaraX.GetRuleSetStamp(), ClamAv.GetDatabaseStamp(), Environment.TickCount64 + 2000);
            Volatile.Write(ref _stampSnapshot, snapshot);
        }
        return snapshot;
    }

    private string GetClamDbStamp() => GetStampSnapshot().ClamDb;

    /// <summary>
    /// Identifies everything that can change a clean verdict: this build's heuristics, the YARA rules and the
    /// engine switches. Cached results from any other combination are rescanned.
    /// </summary>
    private string GetEngineStamp()
    {
        var s = Settings.Current;
        static char Flag(bool on) => on ? '1' : '0';
        return string.Concat(
            typeof(ScanOrchestrator).Module.ModuleVersionId.ToString("N"), "|",
            s.EnableYaraX && YaraX.IsAvailable ? GetStampSnapshot().Rules : "no-yara", "|",
            new string([Flag(s.EnablePeHeuristics), Flag(s.TrustValidSignedBinaries), Flag(s.SkipMediaFilesInQuickScan), Flag(s.EnableCloudHashLookup)]));
    }

    private string? GetRequiredClamDbStamp(bool clamdUp) =>
        clamdUp && Settings.Current.EnableClamAv && ClamAv.IsInstalled ? GetClamDbStamp() : null;

    public async Task<EngineHealthStatus> GetHealthStatusAsync(CancellationToken cancellationToken = default)
    {
        bool clamdUp = ClamAv.IsInstalled && await ClamAv.PingClamdAsync(
            Settings.Current.ClamdHost, Settings.Current.ClamdPort, cancellationToken);
        var (sysmonInstalled, sysmonRunning) = SysmonMonitorService.CheckSysmonStatus();

        return new EngineHealthStatus
        {
            CacheReady = true,
            CacheEntryCount = Cache.GetEntryCount(),
            YaraXAvailable = YaraX.IsAvailable,
            YaraXPath = YaraX.ExecutablePath ?? string.Empty,
            YaraXVersion = YaraX.Version,
            YaraRuleFileCount = YaraX.GetRuleFiles().Length,
            ClamAvAvailable = ClamAv.IsInstalled,
            ClamAvDirectory = ClamAv.ClamAvDirectory ?? string.Empty,
            ClamdRunning = clamdUp,
            ClamAvVersion = ClamAv.Version,
            ClamDatabasePresent = ClamAv.HasVirusDatabase(),
            SysmonInstalled = sysmonInstalled,
            SysmonRunning = sysmonRunning,
            SigmaRuleCount = Sigma.Rules.Count,
            QuarantineCount = CountQuarantined(),
            RealtimeMonitorActive = RealtimeMonitor.IsRunning,
            BehaviorMonitorActive = BehaviorMonitor.IsRunning,
            NetworkMonitorActive = NetworkMonitor.IsRunning,
            ActiveOutboundConnections = NetworkMonitor.LatestConnections.Count,
            MaliciousIpCount = NetworkMonitor.MaliciousIpCount
        };
    }

    // A locked index must not hide the state of every other engine
    private int CountQuarantined()
    {
        try { return Quarantine.GetAllRecords().Count; }
        catch { return 0; }
    }

    public bool IsExcluded(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;

        string normalizedPath;
        try
        {
            normalizedPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch
        {
            normalizedPath = Path.TrimEndingDirectorySeparator(path.Trim());
        }

        if (IsPortableMode && IsSameOrSubPath(normalizedPath, AppContext.BaseDirectory))
        {
            return true;
        }

        var exclusions = Settings.Current.ExcludedPaths;
        if (exclusions is null) return false;

        foreach (var ex in exclusions)
        {
            if (string.IsNullOrWhiteSpace(ex)) continue;
            if (IsSameOrSubPath(normalizedPath, ex))
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsSameOrSubPath(string normalizedTargetPath, string basePath)
    {
        string normalizedBase;
        try
        {
            normalizedBase = Path.TrimEndingDirectorySeparator(Path.GetFullPath(basePath));
        }
        catch
        {
            normalizedBase = Path.TrimEndingDirectorySeparator(basePath.Trim());
        }

        if (string.IsNullOrEmpty(normalizedBase)) return false;
        if (normalizedTargetPath.Equals(normalizedBase, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Enforce directory boundary so "C:\App" never excludes "C:\AppEvil\malware.exe"
        return normalizedTargetPath.Length > normalizedBase.Length &&
               normalizedTargetPath.StartsWith(normalizedBase, StringComparison.OrdinalIgnoreCase) &&
               (normalizedTargetPath[normalizedBase.Length] == Path.DirectorySeparatorChar ||
                normalizedTargetPath[normalizedBase.Length] == Path.AltDirectorySeparatorChar);
    }

    public bool ShouldFastSkipMedia(string filePath, bool forceDeepScan)
    {
        if (forceDeepScan || !Settings.Current.SkipMediaFilesInQuickScan) return false;
        var ext = Path.GetExtension(filePath);
        return !string.IsNullOrEmpty(ext) && PureMediaExtensions.Contains(ext);
    }

    public async Task<FileScanReport> ScanFileAsync(
        string filePath,
        bool forceDeepScan = false,
        bool? clamdAvailableHint = null,
        List<EvidenceItem>? precomputedYaraHits = null,
        bool skipIndividualYara = false,
        bool quickScanMode = false,
        bool yaraBatchIncomplete = false,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        var report = new FileScanReport { FilePath = filePath, IsIncomplete = yaraBatchIncomplete };
        // Batch hits not yet in the report. They must survive a file that has been removed or locked since.
        var pendingYaraHits = precomputedYaraHits;

        try
        {
            if (!File.Exists(filePath))
            {
                report.ErrorMessage = "檔案不存在";
                return report;
            }

            if (IsExcluded(filePath) && !forceDeepScan)
            {
                pendingYaraHits = null;
                report.ScanDurationMs = sw.ElapsedMilliseconds;
                return report;
            }

            var fi = new FileInfo(filePath);
            report.FileSize = fi.Length;
            int sizeLimitMb = quickScanMode ? Math.Min(25, Math.Max(5, Settings.Current.MaxScanFileSizeMb)) : Math.Max(1, Settings.Current.MaxScanFileSizeMb);
            long maxBytes = sizeLimitMb * 1024L * 1024L;
            if (fi.Length == 0 || fi.Length > maxBytes)
            {
                if (fi.Length > 0) report.SkipReason = OversizeReason(sizeLimitMb);
                report.ScanDurationMs = sw.ElapsedMilliseconds;
                return report;
            }

            // === L0: Persistent Clean Cache ===
            long mtimeTicks = fi.LastWriteTimeUtc.Ticks;
            string engineStamp = GetEngineStamp();
            string clamDbStamp = string.Empty; // set only once ClamAV has actually given a verdict
            if (!forceDeepScan && Settings.Current.EnableHashCache && pendingYaraHits is not { Count: > 0 } &&
                Cache.TryGetCachedCleanReport(filePath, fi.Length, mtimeTicks, out var cached, engineStamp,
                    GetRequiredClamDbStamp(clamdAvailableHint ?? ClamAv.IsManagedClamdRunning)) &&
                cached is not null)
            {
                cached.ScanDurationMs = sw.ElapsedMilliseconds;
                return cached;
            }

            // === L0: Fast-skip pure media files during Quick/Normal Scan ===
            if (ShouldFastSkipMedia(filePath, forceDeepScan))
            {
                report.ThreatLevel = ThreatLevel.Clean;
                if (Settings.Current.EnableHashCache)
                {
                    Cache.UpsertCleanReport(report, mtimeTicks, engineStamp, ScanCacheService.ClamNotApplicable);
                }
                return report;
            }

            // === L0: Windows Authenticode Signature Check ===
            if (AuthenticodeVerifier.IsSignableExtension(filePath))
            {
                var sig = AuthenticodeVerifier.Verify(filePath);
                report.IsSigned = sig.IsSigned;
                report.IsSignatureValid = sig.IsValid;
                report.SignerName = sig.SignerName;

                if (sig.IsSigned && !sig.IsValid)
                {
                    report.Evidences.Add(new EvidenceItem
                    {
                        Layer = "L0-Trust",
                        Engine = "Authenticode",
                        RuleName = "Invalid_Digital_Signature",
                        Description = $"檔案含數位簽章但驗證失敗 ({sig.StatusMessage})",
                        ScoreDelta = 30,
                        Details = $"簽署者宣告: {sig.SignerName}"
                    });
                }
            }

            bool fastTrustedSkip = !forceDeepScan && Settings.Current.TrustValidSignedBinaries && report.IsSignatureValid;
            if (fastTrustedSkip) pendingYaraHits = null;

            // === L1: Native PE / Script Heuristic & EICAR ===
            if (Settings.Current.EnablePeHeuristics)
            {
                var (entropy, l1Evidences) = PeAnalyzer.Analyze(filePath, report.IsSignatureValid);
                report.Entropy = entropy;
                report.Evidences.AddRange(l1Evidences);
            }

            // === L1: VirusTotal YARA-X (uses batch results when available) ===
            if (!fastTrustedSkip && Settings.Current.EnableYaraX && YaraX.IsAvailable)
            {
                if (precomputedYaraHits is not null)
                {
                    report.Evidences.AddRange(precomputedYaraHits);
                    pendingYaraHits = null;
                }
                else if (!skipIndividualYara)
                {
                    var (yaraHits, completed) = await YaraX.ScanFileWithStatusAsync(filePath, Settings.Current.LowCpuModeEnabled, cancellationToken, maxBytes);
                    report.Evidences.AddRange(yaraHits);
                    report.IsIncomplete |= !completed;
                }
            }

            // === L2: ClamAV (clamd RAM daemon or fallback clamscan) ===
            if (fastTrustedSkip)
            {
                clamDbStamp = ScanCacheService.ClamNotApplicable;
            }
            else if (Settings.Current.EnableClamAv && ClamAv.IsInstalled)
            {
                string dbStampBeforeScan = GetClamDbStamp();
                bool clamdUp = clamdAvailableHint ?? await ClamAv.PingClamdAsync(
                    Settings.Current.ClamdHost, Settings.Current.ClamdPort, cancellationToken);

                if (clamdUp && (!quickScanMode || fi.Length <= 25L * 1024 * 1024))
                {
                    var (clamHit, completed) = await ClamAv.ScanFileViaClamdAsync(
                        filePath, Settings.Current.ClamdHost, Settings.Current.ClamdPort, cancellationToken);
                    if (clamHit is not null)
                    {
                        report.Evidences.Add(clamHit);
                    }
                    report.IsIncomplete |= !completed;
                    if (completed) clamDbStamp = dbStampBeforeScan;
                }
                else if ((forceDeepScan || Settings.Current.UseClamScanFallback) && ClamAv.HasVirusDatabase())
                {
                    var (fallbackHit, completed) = await ClamAv.ScanFileViaClamScanFallbackAsync(filePath, cancellationToken);
                    if (fallbackHit is not null)
                    {
                        report.Evidences.Add(fallbackHit);
                    }
                    report.IsIncomplete |= !completed;
                    if (completed) clamDbStamp = dbStampBeforeScan;
                }
            }

            // Lazy SHA-256: only pay full-file disk hashing cost when needed
            // (deep scan, cloud lookup, or suspicious/threat file for quarantine/evidence)
            bool needSha256 = forceDeepScan || Settings.Current.EnableCloudHashLookup || report.Evidences.Count > 0;
            if (needSha256)
            {
                report.Sha256 = await ComputeSha256Async(filePath, cancellationToken);
            }

            // === L2: Privacy-First Cloud Reputation (Hash-Only) ===
            if (Settings.Current.EnableCloudHashLookup && (!fastTrustedSkip || report.Evidences.Count > 0))
            {
                var cloudHit = await Cloud.LookupHashAsync(
                    report.Sha256, Settings.Current.VirusTotalApiKey, Settings.Current.AbuseChAuthKey, cancellationToken);
                if (cloudHit is not null)
                {
                    report.Evidences.Add(cloudHit);
                }
            }

            ApplyRiskScore(report);
            if (report.ThreatLevel == ThreatLevel.Clean && Settings.Current.EnableHashCache)
            {
                Cache.UpsertCleanReport(report, mtimeTicks, engineStamp, clamDbStamp);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            report.ErrorMessage = ex.Message;
            report.IsIncomplete = true;
        }
        finally
        {
            // Also after an error or an early return: evidence without a score would read as safe
            if (pendingYaraHits is not null) report.Evidences.AddRange(pendingYaraHits);
            ApplyRiskScore(report);
            sw.Stop();
            report.ScanDurationMs = sw.ElapsedMilliseconds;
            report.ScannedAtUtc = DateTime.UtcNow;
        }

        return report;
    }

    /// <summary>
    /// Fast, commercial-grade Quick Scan:
    /// 1. All active running user-space process executables (catches live threats anywhere on disk!)
    /// 2. Startup & CommonStartup folders (full depth)
    /// 3. Desktop & Downloads (depth <= 2, high-risk executable/script extensions, pruning AI/dev venvs)
    /// </summary>
    public async Task<List<FileScanReport>> RunQuickScanAsync(
        Action<ScanProgressInfo>? onProgress = null,
        Action<FileScanReport>? onThreatFound = null,
        CancellationToken cancellationToken = default)
    {
        onProgress?.Invoke(new ScanProgressInfo { TotalFiles = 0, ScannedFiles = 0, CurrentFile = "正在鎖定執行中程式、啟動項與高風險下載檔..." });

        var filesToScan = await Task.Run(() =>
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Running user-space processes
            foreach (var procPath in GetRunningUserProcessPaths())
            {
                if (!IsExcluded(procPath) && File.Exists(procPath))
                {
                    set.Add(procPath);
                }
            }

            // 2. Startup folders (all depths, all files, never prune dev names)
            foreach (var startupDir in new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
            })
            {
                if (!string.IsNullOrWhiteSpace(startupDir) && Directory.Exists(startupDir))
                {
                    EnumerateFilesSafely(startupDir, set, maxDepth: 4, highRiskExtensionsOnly: false, pruneDevDirs: false, cancellationToken);
                }
            }

            // 3. Desktop & Downloads (bounded depth <= 2 + high-risk extensions + pruned dev/AI venvs)
            var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            foreach (var dir in new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Path.Combine(userProfile, "Downloads")
            })
            {
                if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
                {
                    EnumerateFilesSafely(dir, set, maxDepth: 2, highRiskExtensionsOnly: true, pruneDevDirs: true, cancellationToken);
                }
            }

            return set.ToList();
        }, cancellationToken);

        return await ScanFileListInternalAsync(
            filesToScan,
            forceDeepScan: false,
            quickScanMode: true,
            onProgress,
            onThreatFound,
            cancellationToken);
    }

    public async Task<List<FileScanReport>> ScanFoldersAsync(
        IEnumerable<string> targetPaths,
        bool forceDeepScan = false,
        Action<ScanProgressInfo>? onProgress = null,
        Action<FileScanReport>? onThreatFound = null,
        CancellationToken cancellationToken = default)
    {
        onProgress?.Invoke(new ScanProgressInfo { TotalFiles = 0, ScannedFiles = 0, CurrentFile = "正在探索目標資料夾檔案..." });

        var filesToScan = await Task.Run(() =>
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var target in targetPaths.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (File.Exists(target))
                {
                    set.Add(target);
                }
                else if (Directory.Exists(target))
                {
                    EnumerateFilesSafely(target, set, maxDepth: 32, highRiskExtensionsOnly: false, pruneDevDirs: false, cancellationToken);
                }
            }
            return set.ToList();
        }, cancellationToken);

        return await ScanFileListInternalAsync(
            filesToScan,
            forceDeepScan,
            quickScanMode: false,
            onProgress,
            onThreatFound,
            cancellationToken);
    }

    private async Task<List<FileScanReport>> ScanFileListInternalAsync(
        List<string> filesToScan,
        bool forceDeepScan,
        bool quickScanMode,
        Action<ScanProgressInfo>? onProgress,
        Action<FileScanReport>? onThreatFound,
        CancellationToken cancellationToken)
    {
        bool lowCpu = Settings.Current.LowCpuModeEnabled;
        int total = filesToScan.Count;
        var reports = new ConcurrentBag<FileScanReport>();
        int scanned = 0;
        int threats = 0;
        int cacheHits = 0;

        onProgress?.Invoke(new ScanProgressInfo { TotalFiles = total, ScannedFiles = 0, CurrentFile = $"L0 快取預篩選中（共 {total} 個目標檔）..." });

        bool clamdUp = Settings.Current.EnableClamAv && ClamAv.IsInstalled &&
                       await ClamAv.PingClamdAsync(Settings.Current.ClamdHost, Settings.Current.ClamdPort, cancellationToken);
        string engineStamp = GetEngineStamp();
        string? requiredClamStamp = GetRequiredClamDbStamp(clamdUp);

        // === Phase 1: Instant L0 Cache Pre-Filter ===
        var uncachedFiles = new List<string>();
        var yaraCandidates = new List<string>();
        var listedVersions = new Dictionary<string, (long Length, DateTime Written)>(StringComparer.OrdinalIgnoreCase);
        int sizeLimitMb = quickScanMode ? Math.Min(25, Math.Max(5, Settings.Current.MaxScanFileSizeMb)) : Math.Max(1, Settings.Current.MaxScanFileSizeMb);
        long maxBytes = sizeLimitMb * 1024L * 1024L;

        foreach (var file in filesToScan)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var fi = new FileInfo(file);
                if (!fi.Exists || fi.Length == 0 || fi.Length > maxBytes)
                {
                    if (fi.Exists && fi.Length > maxBytes)
                    {
                        reports.Add(new FileScanReport { FilePath = file, FileSize = fi.Length, SkipReason = OversizeReason(sizeLimitMb) });
                    }
                    Interlocked.Increment(ref scanned);
                    continue;
                }

                if (!forceDeepScan && Settings.Current.EnableHashCache &&
                    Cache.TryGetCachedCleanReport(file, fi.Length, fi.LastWriteTimeUtc.Ticks, out var cached, engineStamp, requiredClamStamp) &&
                    cached is not null)
                {
                    reports.Add(cached);
                    Interlocked.Increment(ref scanned);
                    Interlocked.Increment(ref cacheHits);
                    continue;
                }

                uncachedFiles.Add(file);
                listedVersions[file] = (fi.Length, fi.LastWriteTimeUtc);
                if (!ShouldFastSkipMedia(file, forceDeepScan))
                {
                    yaraCandidates.Add(file);
                }
            }
            catch (Exception ex)
            {
                reports.Add(new FileScanReport { FilePath = file, ErrorMessage = ex.Message });
                Interlocked.Increment(ref scanned);
            }
        }

        onProgress?.Invoke(new ScanProgressInfo
        {
            TotalFiles = total,
            ScannedFiles = Volatile.Read(ref scanned),
            CacheHits = Volatile.Read(ref cacheHits),
            CurrentFile = yaraCandidates.Count > 0
                ? $"L1 YARA-X 批次預掃描中（共 {yaraCandidates.Count} 檔）..."
                : "完成快取比對..."
        });

        // === Phase 2: Batched YARA-X Scan (--compiled-rules + --scan-list) ===
        var batchYaraMap = new Dictionary<string, List<EvidenceItem>>(StringComparer.OrdinalIgnoreCase);
        var yaraIncompleteFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool usedBatchYara = false;

        if (Settings.Current.EnableYaraX && YaraX.IsAvailable && yaraCandidates.Count > 0)
        {
            usedBatchYara = true;
            (batchYaraMap, yaraIncompleteFiles) = await YaraX.ScanBatchWithStatusAsync(yaraCandidates, lowCpu, cancellationToken, maxBytes);
        }

        // === Phase 3: L0 Authenticode + L1 PE/Script + L2 ClamAV/Cloud ===
        var parallelOpts = new ParallelOptions
        {
            MaxDegreeOfParallelism = lowCpu ? Math.Clamp(Environment.ProcessorCount / 3, 2, 4) : Math.Clamp(Environment.ProcessorCount / 2, 2, 6),
            CancellationToken = cancellationToken
        };

        await Parallel.ForEachAsync(uncachedFiles, parallelOpts, async (file, ct) =>
        {
            batchYaraMap.TryGetValue(file, out var yaraHits);
            // The batch scan of a large folder takes a while: what it says about a file changed since then is outdated
            bool batchIsCurrent = usedBatchYara && IsUnchanged(file, listedVersions[file]);
            var r = await ScanFileAsync(
                file,
                forceDeepScan,
                clamdUp,
                precomputedYaraHits: yaraHits,
                skipIndividualYara: batchIsCurrent,
                quickScanMode: quickScanMode,
                yaraBatchIncomplete: yaraIncompleteFiles.Contains(file),
                cancellationToken: ct);
            reports.Add(r);

            int curScanned = Interlocked.Increment(ref scanned);
            if (r.ThreatLevel >= ThreatLevel.Medium)
            {
                Interlocked.Increment(ref threats);
                onThreatFound?.Invoke(r);
            }

            if (curScanned % 4 == 0 || curScanned == total || r.ThreatLevel >= ThreatLevel.Medium)
            {
                onProgress?.Invoke(new ScanProgressInfo
                {
                    TotalFiles = total,
                    ScannedFiles = curScanned,
                    ThreatsFound = Volatile.Read(ref threats),
                    CacheHits = Volatile.Read(ref cacheHits),
                    CurrentFile = file
                });
            }
        });

        onProgress?.Invoke(new ScanProgressInfo
        {
            TotalFiles = total,
            ScannedFiles = total,
            ThreatsFound = Volatile.Read(ref threats),
            CacheHits = Volatile.Read(ref cacheHits),
            CurrentFile = "掃描完成"
        });

        Cache.FlushIfDirty();

        return reports
            .OrderByDescending(r => r.RiskScore)
            .ThenBy(r => r.FilePath, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public List<string> GetQuickScanTargets()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var targets = new[]
        {
            Path.Combine(userProfile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
        };

        return targets
            .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private void EnumerateFilesSafely(
        string rootDir,
        HashSet<string> output,
        int maxDepth,
        bool highRiskExtensionsOnly,
        bool pruneDevDirs,
        CancellationToken ct)
    {
        var stack = new Stack<(string Dir, int Depth)>();
        stack.Push((rootDir, 0));

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (dir, depth) = stack.Pop();
            if (IsExcluded(dir)) continue;

            try
            {
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    if (IsExcluded(file)) continue;

                    if (highRiskExtensionsOnly)
                    {
                        var ext = Path.GetExtension(file);
                        bool isEicarLike = Path.GetFileName(file).Contains("eicar", StringComparison.OrdinalIgnoreCase);
                        if (!isEicarLike && (string.IsNullOrEmpty(ext) || !QuickScanRiskExtensions.Contains(ext)))
                        {
                            continue;
                        }
                    }

                    output.Add(file);
                }
            }
            catch { }

            if (depth >= maxDepth) continue;

            try
            {
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    // Skip NTFS symlinks & directory junctions to avoid cycles or escaping into OS directories
                    try
                    {
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }
                    }
                    catch
                    {
                        continue;
                    }

                    if (pruneDevDirs)
                    {
                        var name = Path.GetFileName(sub);
                        if (PrunedDevDirectoryNames.Contains(name)) continue;
                    }

                    stack.Push((sub, depth + 1));
                }
            }
            catch { }
        }
    }

    private static List<string> GetRunningUserProcessPaths()
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                string? path = proc.Id <= 4 ? null : NativeProcess.TryGetImagePath(proc.Id);
                if (!string.IsNullOrWhiteSpace(path))
                {
                    var normalizedProcPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
                    if (!IsSameOrSubPath(normalizedProcPath, windowsDir))
                    {
                        paths.Add(path);
                    }
                }
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
        }

        return paths.ToList();
    }

    /// <summary>Aggregates the evidence into a transparent risk score (0–100).</summary>
    private static void ApplyRiskScore(FileScanReport report)
    {
        report.RiskScore = Math.Clamp(report.Evidences.Sum(e => e.ScoreDelta), 0, 100);
        report.ThreatLevel = ClassifyScore(report.RiskScore);
    }

    private static ThreatLevel ClassifyScore(int score) => score switch
    {
        >= 80 => ThreatLevel.Critical,
        >= 55 => ThreatLevel.High,
        >= 30 => ThreatLevel.Medium,
        >= 15 => ThreatLevel.Low,
        _ => ThreatLevel.Clean
    };

    private static bool IsUnchanged(string file, (long Length, DateTime Written) version)
    {
        try
        {
            var fi = new FileInfo(file);
            return fi.Exists && fi.Length == version.Length && fi.LastWriteTimeUtc == version.Written;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<string> ComputeSha256Async(string filePath, CancellationToken ct)
    {
        await using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536, true);
        var hash = await SHA256.HashDataAsync(fs, ct);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool DetectPortableMode()
    {
        var baseDir = AppContext.BaseDirectory;
        return File.Exists(Path.Combine(baseDir, "portable.flag")) ||
               Directory.Exists(Path.Combine(baseDir, "tools"));
    }

    private static string ResolveRulesDirectory(string? explicitDir, string appDataDirectory)
    {
        if (!string.IsNullOrWhiteSpace(explicitDir) && Directory.Exists(explicitDir))
        {
            return explicitDir;
        }

        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "rules"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "rules"))
        };

        var found = candidates.FirstOrDefault(dir =>
            Directory.Exists(Path.Combine(dir, "yara")) &&
            Directory.Exists(Path.Combine(dir, "sigma")));

        if (found is not null) return found;

        var userRulesRoot = Path.Combine(appDataDirectory, "rules");
        var yaraDir = Path.Combine(userRulesRoot, "yara");
        var sigmaDir = Path.Combine(userRulesRoot, "sigma");
        var netDir = Path.Combine(userRulesRoot, "network");
        Directory.CreateDirectory(yaraDir);
        Directory.CreateDirectory(sigmaDir);
        Directory.CreateDirectory(netDir);

        ExtractEmbeddedResourceIfMissing(
            "SentinelGuard.Core.DefaultRules.sentinel_core.yar",
            Path.Combine(yaraDir, "sentinel_core.yar"));
        ExtractEmbeddedResourceIfMissing(
            "SentinelGuard.Core.DefaultRules.sentinel_personal_threats.yar",
            Path.Combine(yaraDir, "sentinel_personal_threats.yar"));
        ExtractEmbeddedResourceIfMissing(
            "SentinelGuard.Core.DefaultRules.windows_behavior_rules.json",
            Path.Combine(sigmaDir, "windows_behavior_rules.json"));
        ExtractEmbeddedResourceIfMissing(
            "SentinelGuard.Core.DefaultRules.malicious_ips.txt",
            Path.Combine(netDir, "malicious_ips.txt"));

        return userRulesRoot;
    }

    private static void ExtractEmbeddedResourceIfMissing(string resourceName, string destinationPath)
    {
        if (File.Exists(destinationPath)) return;
        try
        {
            using var stream = typeof(ScanOrchestrator).Assembly.GetManifestResourceStream(resourceName);
            if (stream is null) return;
            using var fs = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None);
            stream.CopyTo(fs);
        }
        catch { }
    }

    public void Dispose()
    {
        AutoUpdater.Dispose();
        NetworkMonitor.Dispose();
        RealtimeMonitor.Dispose();
        BehaviorMonitor.Dispose();
        ClamAv.StopManagedClamd();
        Cache.Dispose();
    }
}
