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

    // Path -> tick of its latest event. An entry exists only while a worker is waiting for that file to go quiet.
    private readonly ConcurrentDictionary<string, long> _pending = new(StringComparer.OrdinalIgnoreCase);

    // Extracting an archive raises thousands of events; without a cap each would start its own yr.exe at once
    private readonly SemaphoreSlim _scanSlots = new(Math.Clamp(Environment.ProcessorCount / 4, 1, 3));

    private const int QuietPeriodMs = 800;
    private const int MaxSettleMs = 30_000;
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
        _pending.Clear();
    }

    private void OnFileEvent(object sender, FileSystemEventArgs e) => EnqueueScan(e.FullPath);
    private void OnRenamedEvent(object sender, RenamedEventArgs e) => EnqueueScan(e.FullPath);
    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        var ex = e.GetException();
        LogMessage?.Invoke($"即時監控事件緩衝區異常：{ex.Message}");

        // After an overflow the watcher keeps running. After any other error (drive removed, network share dropped)
        // it is dead, and protection would stay silently off while the UI still shows it as active.
        if (ex is InternalBufferOverflowException || sender is not FileSystemWatcher dead) return;
        CancellationToken ct;
        lock (_stateLock)
        {
            if (!IsRunning || _cts is null) return;
            ct = _cts.Token;
        }
        _ = RestartWatcherAsync(dead, ct);
    }

    private async Task RestartWatcherAsync(FileSystemWatcher watcher, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                lock (_stateLock)
                {
                    if (ct.IsCancellationRequested || !_watchers.Contains(watcher)) return;
                    if (!Directory.Exists(watcher.Path)) continue;
                    try
                    {
                        watcher.EnableRaisingEvents = false;
                        watcher.EnableRaisingEvents = true;
                    }
                    catch
                    {
                        continue;
                    }
                }
                LogMessage?.Invoke($"已恢復監控資料夾：{watcher.Path}");
                return;
            }
        }
        catch (OperationCanceledException) { }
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

        // The first event starts a worker; later events only push its deadline back. Dropping them instead would
        // leave the final content of a slowly written file unscanned.
        bool isNew = false;
        _pending.AddOrUpdate(filePath, _ => { isNew = true; return Environment.TickCount64; }, (_, _) => { isNew = false; return Environment.TickCount64; });
        if (!isNew) return;

        _ = Task.Run(async () =>
        {
            bool slotTaken = false;
            try
            {
                long startedAt = Environment.TickCount64;
                while (_pending.TryGetValue(filePath, out long lastEvent))
                {
                    long now = Environment.TickCount64;
                    long wait = QuietPeriodMs - (now - lastEvent);
                    if (wait <= 0 || now - startedAt >= MaxSettleMs) break;
                    await Task.Delay((int)wait, ct);
                }

                await _scanSlots.WaitAsync(ct);
                slotTaken = true;

                // From here on, a new event starts a new worker and therefore a rescan
                _pending.TryRemove(filePath, out _);
                if (!File.Exists(filePath)) return;

                var report = await _orchestrator.ScanFileAsync(filePath, forceDeepScan: false, cancellationToken: ct);

                // Retry once gently if file was still briefly locked by browser/extractor
                if (!string.IsNullOrEmpty(report.ErrorMessage) && !ct.IsCancellationRequested && File.Exists(filePath))
                {
                    await Task.Delay(1200, ct);
                    if (ct.IsCancellationRequested || (report.Evidences.Count == 0 && !File.Exists(filePath))) return;
                    var retry = await _orchestrator.ScanFileAsync(filePath, forceDeepScan: false, cancellationToken: ct);
                    // Never trade a detection for a file that is gone or still locked
                    if (retry.Evidences.Count > 0 || report.Evidences.Count == 0) report = retry;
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
                // Clean shutdown. A leftover entry would suppress scans of this file after a restart.
                _pending.TryRemove(filePath, out _);
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"即時掃描失敗：{Path.GetFileName(filePath)}（{ex.Message}）");
            }
            finally
            {
                if (slotTaken) _scanSlots.Release();
            }
        }, CancellationToken.None);
    }

    public void Dispose()
    {
        Stop();
    }
}
