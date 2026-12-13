using System.Collections.Concurrent;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Services;

/// <summary>
/// Real-Time Folder Protection Service.
/// Monitors high-risk landing directories (Downloads, Desktop, Startup, etc.) with
/// browser-partial-download debouncing and automatic L0->L1->L2 inspection.
/// </summary>
public sealed class RealtimeMonitorService : IDisposable
{
    private static readonly HashSet<string> TempDownloadExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".crdownload", ".part", ".tmp", ".download", ".opdownload"
    };

    private readonly ScanOrchestrator _orchestrator;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, DateTime> _recentQueue = new(StringComparer.OrdinalIgnoreCase);

    public bool IsRunning { get; private set; }
    public event Action<FileScanReport>? FileScanned;
    public event Action<string>? LogMessage;

    public RealtimeMonitorService(ScanOrchestrator orchestrator)
    {
        _orchestrator = orchestrator;
    }

    public void Start()
    {
        Stop();

        var folders = _orchestrator.Settings.Current.MonitoredFolders;
        int started = 0;

        foreach (var folder in folders)
        {
            if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) continue;

            try
            {
                var watcher = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    EnableRaisingEvents = true
                };

                watcher.Created += OnFileEvent;
                watcher.Changed += OnFileEvent;
                watcher.Renamed += OnRenamedEvent;
                _watchers.Add(watcher);
                started++;
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"無法監控資料夾 {folder}: {ex.Message}");
            }
        }

        IsRunning = started > 0;
        LogMessage?.Invoke(IsRunning
            ? $"即時檔案防護已啟動，正在監控 {started} 個資料夾。"
            : "即時檔案防護未啟動（無有效監控資料夾）。");
    }

    public void Stop()
    {
        foreach (var w in _watchers)
        {
            try
            {
                w.EnableRaisingEvents = false;
                w.Created -= OnFileEvent;
                w.Changed -= OnFileEvent;
                w.Renamed -= OnRenamedEvent;
                w.Dispose();
            }
            catch { }
        }
        _watchers.Clear();
        IsRunning = false;
    }

    private void OnFileEvent(object sender, FileSystemEventArgs e) => EnqueueScan(e.FullPath);
    private void OnRenamedEvent(object sender, RenamedEventArgs e) => EnqueueScan(e.FullPath);

    private void EnqueueScan(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return;
        if (_orchestrator.IsExcluded(filePath)) return;

        var ext = Path.GetExtension(filePath);
        if (TempDownloadExtensions.Contains(ext)) return;

        // Debounce duplicate FileSystemWatcher bursts within 2 seconds
        var now = DateTime.UtcNow;
        if (_recentQueue.TryGetValue(filePath, out var last) && (now - last).TotalSeconds < 2.0)
        {
            return;
        }
        _recentQueue[filePath] = now;

        _ = Task.Run(async () =>
        {
            try
            {
                // Brief settle delay so writer finishes flushing file handle
                await Task.Delay(600);
                if (!File.Exists(filePath)) return;

                var report = await _orchestrator.ScanFileAsync(filePath, forceDeepScan: false);

                if (report.ThreatLevel >= ThreatLevel.High &&
                    _orchestrator.Settings.Current.AutoQuarantineEnabled &&
                    report.RiskScore >= _orchestrator.Settings.Current.AutoQuarantineThreshold)
                {
                    var (ok, msg, _) = _orchestrator.Quarantine.QuarantineFile(report);
                    LogMessage?.Invoke(ok ? $"[自動隔離] {msg}" : $"[自動隔離失敗] {msg}");
                }

                FileScanned?.Invoke(report);
            }
            catch { }
        });
    }

    public void Dispose()
    {
        Stop();
    }
}
