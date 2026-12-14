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
    private readonly object _stateLock = new();
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, DateTime> _recentQueue = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _cts;

    public bool IsRunning { get; private set; }
    public event Action<FileScanReport>? FileScanned;
    public event Action<string>? LogMessage;

    public RealtimeMonitorService(ScanOrchestrator orchestrator)
    {
        _orchestrator = orchestrator;
    }

    public void Start()
    {
        int started = 0;
        lock (_stateLock)
        {
            StopUnsafe();
            _cts = new CancellationTokenSource();

            var folders = _orchestrator.Settings.Current.MonitoredFolders;
            foreach (var folder in folders)
            {
                if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) continue;

                try
                {
                    var watcher = new FileSystemWatcher(folder)
                    {
                        IncludeSubdirectories = true,
                        InternalBufferSize = 64 * 1024,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                    };

                    watcher.Created += OnFileEvent;
                    watcher.Changed += OnFileEvent;
                    watcher.Renamed += OnRenamedEvent;
                    watcher.Error += OnWatcherError;
                    watcher.EnableRaisingEvents = true;
                    _watchers.Add(watcher);
                    started++;
                }
                catch (Exception ex)
                {
                    LogMessage?.Invoke($"無法監控資料夾 {folder}: {ex.Message}");
                }
            }

            IsRunning = started > 0;
        }

        LogMessage?.Invoke(IsRunning
            ? $"即時檔案防護已啟動，正在監控 {started} 個資料夾。"
            : "即時檔案防護未啟動（無有效監控資料夾）。");
    }

    public void Stop()
    {
        lock (_stateLock)
        {
            StopUnsafe();
        }
    }

    private void StopUnsafe()
    {
        foreach (var w in _watchers)
        {
            try
            {
                w.EnableRaisingEvents = false;
                w.Created -= OnFileEvent;
                w.Changed -= OnFileEvent;
                w.Renamed -= OnRenamedEvent;
                w.Error -= OnWatcherError;
                w.Dispose();
            }
            catch { }
        }
        _watchers.Clear();
        IsRunning = false;

        if (_cts is not null)
        {
            try { _cts.Cancel(); } catch { }
            try { _cts.Dispose(); } catch { }
            _cts = null;
        }
        _recentQueue.Clear();
    }

    private void OnFileEvent(object sender, FileSystemEventArgs e) => EnqueueScan(e.FullPath);
    private void OnRenamedEvent(object sender, RenamedEventArgs e) => EnqueueScan(e.FullPath);
    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        LogMessage?.Invoke($"即時監控事件緩衝區異常：{e.GetException().Message}");
    }

    private void EnqueueScan(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return;
        if (_orchestrator.IsExcluded(filePath)) return;

        var ext = Path.GetExtension(filePath);
        if (TempDownloadExtensions.Contains(ext)) return;

        CancellationToken ct;
        lock (_stateLock)
        {
            if (!IsRunning || _cts is null || _cts.IsCancellationRequested) return;
            ct = _cts.Token;
        }

        // Debounce duplicate FileSystemWatcher bursts within 2 seconds
        var now = DateTime.UtcNow;
        if (_recentQueue.TryGetValue(filePath, out var last) && (now - last).TotalSeconds < 2.0)
        {
            return;
        }
        _recentQueue[filePath] = now;

        // Bound debounce cache size so long-running idle memory stays flat
        if (_recentQueue.Count > 500)
        {
            foreach (var kv in _recentQueue)
            {
                if ((now - kv.Value).TotalSeconds > 30.0)
                {
                    _recentQueue.TryRemove(kv.Key, out _);
                }
            }
        }

        _ = Task.Run(async () =>
        {
            try
            {
                // Brief settle delay so writer finishes flushing file handle
                await Task.Delay(600, ct);
                if (ct.IsCancellationRequested || !File.Exists(filePath)) return;

                var report = await _orchestrator.ScanFileAsync(filePath, forceDeepScan: false, cancellationToken: ct);

                // Retry once gently if file was still briefly locked by browser/extractor
                if (!string.IsNullOrEmpty(report.ErrorMessage) && !ct.IsCancellationRequested && File.Exists(filePath))
                {
                    await Task.Delay(1200, ct);
                    if (ct.IsCancellationRequested || !File.Exists(filePath)) return;
                    report = await _orchestrator.ScanFileAsync(filePath, forceDeepScan: false, cancellationToken: ct);
                }

                if (ct.IsCancellationRequested) return;

                if (report.ThreatLevel >= ThreatLevel.High &&
                    _orchestrator.Settings.Current.AutoQuarantineEnabled &&
                    report.RiskScore >= _orchestrator.Settings.Current.AutoQuarantineThreshold)
                {
                    var (ok, msg, _) = _orchestrator.Quarantine.QuarantineFile(report);
                    LogMessage?.Invoke(ok ? $"[自動隔離] {msg}" : $"[自動隔離失敗] {msg}");
                }

                if (!ct.IsCancellationRequested)
                {
                    FileScanned?.Invoke(report);
                }
            }
            catch (OperationCanceledException)
            {
                // Clean shutdown
            }
            catch { }
        }, ct);
    }

    public void Dispose()
    {
        Stop();
    }
}
