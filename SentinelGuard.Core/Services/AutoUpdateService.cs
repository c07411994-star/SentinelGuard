namespace SentinelGuard.Core.Services;

/// <summary>
/// Background Scheduled Virus Database Auto-Updater.
/// Runs freshclam silently at BelowNormal priority when the ClamAV DB is missing or older than
/// AutoUpdateIntervalHours, then live-reloads (zRELOAD) or starts clamd automatically.
/// </summary>
public sealed class AutoUpdateService : IDisposable
{
    private readonly ScanOrchestrator _orchestrator;
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private readonly object _stateLock = new();
    private CancellationTokenSource? _cts;
    private int _disposed;

    public bool IsRunning { get; private set; }
    public bool IsUpdatingNow => Volatile.Read(ref _disposed) == 0 && _updateLock.CurrentCount == 0;

    public event Action<string>? OutputLine;
    public event Action<bool, string>? UpdateCompleted;

    public AutoUpdateService(ScanOrchestrator orchestrator)
    {
        _orchestrator = orchestrator;
    }

    public void Start()
    {
        CancellationToken ct;
        lock (_stateLock)
        {
            if (IsRunning || Volatile.Read(ref _disposed) != 0) return;
            IsRunning = true;
            _cts = new CancellationTokenSource();
            ct = _cts.Token;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                // Initial gentle delay so UI startup stays snappy
                await Task.Delay(TimeSpan.FromSeconds(12), ct);

                var lastUpdateCheckUtc = DateTime.MinValue;
                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        // 1. Check hourly for ClamAV DB updates
                        if ((DateTime.UtcNow - lastUpdateCheckUtc).TotalMinutes >= 60)
                        {
                            lastUpdateCheckUtc = DateTime.UtcNow;
                            if (_orchestrator.Settings.Current.AutoUpdateClamDbEnabled &&
                                _orchestrator.ClamAv.IsInstalled &&
                                IsUpdateDue())
                            {
                                await RunUpdateNowAsync(silentMode: true, ct);
                            }
                            else if (_orchestrator.Settings.Current.AutoStartClamdAfterUpdate &&
                                     _orchestrator.ClamAv.IsInstalled &&
                                     _orchestrator.ClamAv.HasVirusDatabase())
                            {
                                var host = _orchestrator.Settings.Current.ClamdHost;
                                var port = _orchestrator.Settings.Current.ClamdPort;
                                if (!await _orchestrator.ClamAv.PingClamdAsync(host, port, ct))
                                {
                                    OutputLine?.Invoke("[常駐模式] 偵測到 ClamAV 病毒庫，自動啟動 clamd 常駐引擎...");
                                    var (startOk, startMsg) = await _orchestrator.ClamAv.StartClamdAsync(port, line => OutputLine?.Invoke(line), ct);
                                    UpdateCompleted?.Invoke(startOk, startMsg);
                                }
                            }
                        }

                        // 2. Idle Auto-Sleep: if user is in Low-RAM mode (AutoStartClamdAfterUpdate == false),
                        // automatically stop managed clamd after ClamdIdleSleepMinutes of inactivity to free ~1 GB RAM,
                        // NEVER interrupting an in-progress scan!
                        int sleepMins = _orchestrator.Settings.Current.ClamdIdleSleepMinutes;
                        if (!_orchestrator.Settings.Current.AutoStartClamdAfterUpdate &&
                            sleepMins > 0 &&
                            _orchestrator.ClamAv.IsManagedClamdRunning &&
                            !_orchestrator.ClamAv.IsClamdBusy &&
                            (DateTime.UtcNow - _orchestrator.ClamAv.LastClamdActivityUtc).TotalMinutes >= sleepMins)
                        {
                            _orchestrator.ClamAv.StopManagedClamd();
                            OutputLine?.Invoke($"[省記憶體休眠] clamd 已閒置超過 {sleepMins} 分鐘，自動停止並釋放約 1 GB 記憶體（下次需要時隨時喚醒）。");
                            UpdateCompleted?.Invoke(true, "clamd 已自動休眠以釋放記憶體。");
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        // One failed round (e.g. a locked file) must not end virus database updates for good
                        OutputLine?.Invoke($"[自動更新] 本輪檢查發生錯誤，稍後重試：{ex.Message}");
                    }

                    await Task.Delay(TimeSpan.FromSeconds(60), ct);
                }
            }
            catch (OperationCanceledException)
            {
                // Normal shutdown
            }
            catch { }
        }, ct);
    }

    public void Stop()
    {
        CancellationTokenSource? cts;
        lock (_stateLock)
        {
            IsRunning = false;
            cts = _cts;
            _cts = null;
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            try { cts.Dispose(); } catch { }
        }
    }

    public bool IsUpdateDue()
    {
        if (!_orchestrator.ClamAv.HasVirusDatabase())
        {
            return true;
        }

        int hours = Math.Clamp(_orchestrator.Settings.Current.AutoUpdateIntervalHours, 4, 168);
        var last = _orchestrator.Settings.Current.LastClamDbUpdateUtc;

        // If running portable on a new PC before settings.json recorded a timestamp,
        // inspect the bundled .cvd/.cld file timestamp on disk.
        if (last is null)
        {
            try
            {
                var dbDir = _orchestrator.ClamAv.DatabaseDirectory;
                if (Directory.Exists(dbDir))
                {
                    var newestDbTime = Directory.GetFiles(dbDir, "*.cvd")
                        .Concat(Directory.GetFiles(dbDir, "*.cld"))
                        .Select(File.GetLastWriteTimeUtc)
                        .DefaultIfEmpty(DateTime.MinValue)
                        .Max();
                    if (newestDbTime != DateTime.MinValue)
                    {
                        last = newestDbTime;
                    }
                }
            }
            catch { }
        }

        if (last is null) return true;
        return (DateTime.UtcNow - last.Value).TotalHours >= hours;
    }

    public async Task<(bool Success, string Message)> RunUpdateNowAsync(bool silentMode = false, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return (false, "更新服務已關閉。");
        }

        bool lockAcquired = false;
        try
        {
            lockAcquired = await _updateLock.WaitAsync(0, cancellationToken);
        }
        catch (ObjectDisposedException)
        {
            return (false, "更新服務已關閉。");
        }

        if (!lockAcquired)
        {
            return (false, "病毒庫更新已在背景執行中，請稍候。");
        }

        try
        {
            if (!_orchestrator.ClamAv.IsInstalled)
            {
                return (false, "未偵測到 ClamAV，略過病毒庫自動更新。");
            }

            OutputLine?.Invoke(silentMode
                ? "[自動更新] 開始背景更新 Cisco ClamAV 官方病毒庫..."
                : "[手動更新] 開始下載／更新 Cisco ClamAV 官方病毒庫...");

            var (ok, msg) = await _orchestrator.ClamAv.UpdateSignaturesAsync(
                line => OutputLine?.Invoke(line),
                cancellationToken);

            var host = _orchestrator.Settings.Current.ClamdHost;
            var port = _orchestrator.Settings.Current.ClamdPort;

            if (ok)
            {
                _orchestrator.Settings.Current.LastClamDbUpdateUtc = DateTime.UtcNow;
                _orchestrator.Settings.Save();

                bool clamdUp = await _orchestrator.ClamAv.PingClamdAsync(host, port, cancellationToken);
                if (clamdUp)
                {
                    bool reloaded = await _orchestrator.ClamAv.ReloadClamdAsync(host, port, cancellationToken);
                    OutputLine?.Invoke(reloaded
                        ? "[自動更新] 已通知 clamd 熱重載最新病毒庫！"
                        : "[自動更新] 病毒庫已更新（clamd 將於下次重載生效）。");
                }
                else if (_orchestrator.Settings.Current.AutoStartClamdAfterUpdate)
                {
                    OutputLine?.Invoke("[自動更新] 病毒庫就緒，正在自動啟動 clamd 記憶體常駐引擎...");
                    var (_, startMsg) = await _orchestrator.ClamAv.StartClamdAsync(
                        port,
                        line => OutputLine?.Invoke(line),
                        cancellationToken);
                    OutputLine?.Invoke($"[自動更新] {startMsg}");
                }
            }
            else if (_orchestrator.ClamAv.HasVirusDatabase())
            {
                // Offline graceful fallback: keep bundled offline DB active and start clamd anyway!
                msg = "目前無網路或無法連線更新伺服器，已自動切換為隨附離線病毒庫繼續防護。";
                OutputLine?.Invoke($"[離線模式] {msg}");

                bool clamdUp = await _orchestrator.ClamAv.PingClamdAsync(host, port, cancellationToken);
                if (!clamdUp && _orchestrator.Settings.Current.AutoStartClamdAfterUpdate)
                {
                    OutputLine?.Invoke("[離線模式] 正在使用離線病毒庫啟動 clamd 記憶體常駐引擎...");
                    var (_, startMsg) = await _orchestrator.ClamAv.StartClamdAsync(
                        port,
                        line => OutputLine?.Invoke(line),
                        cancellationToken);
                    OutputLine?.Invoke($"[離線模式] {startMsg}");
                }
            }

            UpdateCompleted?.Invoke(ok, msg);
            return (ok, msg);
        }
        catch (OperationCanceledException)
        {
            return (false, "病毒庫更新已取消。");
        }
        catch (Exception ex)
        {
            var err = $"病毒庫更新發生錯誤：{ex.Message}";
            UpdateCompleted?.Invoke(false, err);
            return (false, err);
        }
        finally
        {
            try { _updateLock.Release(); } catch (ObjectDisposedException) { }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Stop();
        try { _updateLock.Dispose(); } catch { }
    }
}
