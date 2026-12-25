using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L2;

/// <summary>
/// L2 ClamAV Engine Integration:
/// - Fast RAM-resident scanning via clamd TCP zINSTREAM protocol (no DB reload overhead)
/// - Portable user-space config generation (%LocalAppData%\SentinelGuard\clamav) so no Admin needed
/// - Automated freshclam virus signature updates with live streaming output
/// - Optional fallback to clamscan.exe for single-file deep scans
/// </summary>
public sealed class ClamAvEngine
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly string _workDir;
    private readonly string _databaseDir;
    private readonly object _procLock = new();
    private readonly object _configLock = new();
    private readonly SemaphoreSlim _startStopLock = new(1, 1);
    private Process? _managedClamdProcess;
    private long _lastClamdActivityUtcTicks = DateTime.UtcNow.Ticks;
    private int _activeClamdScans;
    private int _configuredPort = 3310;

    public bool IsManagedClamdRunning
    {
        get
        {
            lock (_procLock)
            {
                try
                {
                    return _managedClamdProcess is not null && !_managedClamdProcess.HasExited;
                }
                catch
                {
                    return false;
                }
            }
        }
    }

    public bool IsClamdBusy => Volatile.Read(ref _activeClamdScans) > 0;
    public DateTime LastClamdActivityUtc => new(Interlocked.Read(ref _lastClamdActivityUtcTicks), DateTimeKind.Utc);
    public void TouchClamdActivity() => Interlocked.Exchange(ref _lastClamdActivityUtcTicks, DateTime.UtcNow.Ticks);

    public string? ClamAvDirectory { get; private set; }
    public string? ClamdPath => ClamAvDirectory is null ? null : Path.Combine(ClamAvDirectory, "clamd.exe");
    public string? ClamScanPath => ClamAvDirectory is null ? null : Path.Combine(ClamAvDirectory, "clamscan.exe");
    public string? FreshClamPath => ClamAvDirectory is null ? null : Path.Combine(ClamAvDirectory, "freshclam.exe");
    public string DatabaseDirectory => _databaseDir;
    public string ClamdConfigPath => Path.Combine(_workDir, "clamd.conf");
    public string FreshClamConfigPath => Path.Combine(_workDir, "freshclam.conf");

    public bool IsInstalled => !string.IsNullOrEmpty(ClamAvDirectory) && File.Exists(ClamdPath);
    public string Version { get; private set; } = string.Empty;

    public ClamAvEngine(string appDataDirectory, string? customClamAvDir = null)
    {
        _workDir = Path.Combine(appDataDirectory, "clamav");
        _databaseDir = Path.Combine(_workDir, "db");
        Directory.CreateDirectory(_workDir);
        Directory.CreateDirectory(_databaseDir);

        // Version probing spawns clamscan.exe; keep it off the UI thread that runs this constructor.
        ClamAvDirectory = LocateClamAvDirectory(customClamAvDir);
        _ = Task.Run(ProbeVersion);
        EnsurePortableConfigs();
    }

    public void RefreshDiscovery(string? customClamAvDir = null)
    {
        ClamAvDirectory = LocateClamAvDirectory(customClamAvDir);
        ProbeVersion();
    }

    private void ProbeVersion()
    {
        Version = string.Empty;

        if (!IsInstalled || string.IsNullOrEmpty(ClamScanPath) || !File.Exists(ClamScanPath)) return;

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = ClamScanPath,
                    Arguments = "--version",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.Start();
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(4000))
            {
                TryKillProcess(proc);
                Version = "ClamAV";
            }
            else
            {
                var output = stdoutTask.GetAwaiter().GetResult().Trim();
                _ = stderrTask.GetAwaiter().GetResult();
                Version = string.IsNullOrWhiteSpace(output) ? "ClamAV" : output;
            }
        }
        catch
        {
            Version = "ClamAV";
        }
    }

    public bool HasVirusDatabase()
    {
        if (!Directory.Exists(_databaseDir)) return false;
        return Directory.GetFiles(_databaseDir, "*.cvd").Length > 0 ||
               Directory.GetFiles(_databaseDir, "*.cld").Length > 0;
    }

    /// <summary>Changes whenever freshclam installs a new signature database.</summary>
    public string GetDatabaseStamp()
    {
        try
        {
            return string.Join(';', new DirectoryInfo(_databaseDir).EnumerateFiles("*.c?d")
                .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase)
                .Select(f => $"{f.Name}|{f.Length}|{f.LastWriteTimeUtc.Ticks}"));
        }
        catch
        {
            return string.Empty;
        }
    }

    public void EnsurePortableConfigs(int port = 3310)
    {
        int safePort = port is >= 1 and <= 65535 ? port : 3310;
        _configuredPort = safePort;

        // Always write clean user-writable configs in %LocalAppData%\SentinelGuard\clamav (UTF-8 without BOM for Unicode paths)
        var dbEscaped = _databaseDir.Replace("\\", "/");
        var logFile = Path.Combine(_workDir, "clamd.log").Replace("\\", "/");
        var updateLog = Path.Combine(_workDir, "freshclam.log").Replace("\\", "/");

        var freshClamConf = $"""
            DatabaseDirectory "{dbEscaped}"
            UpdateLogFile "{updateLog}"
            DatabaseMirror database.clamav.net
            Checks 24
            """;

        var clamdConf = $"""
            DatabaseDirectory "{dbEscaped}"
            LogFile "{logFile}"
            LogTime yes
            TCPSocket {safePort}
            TCPAddr 127.0.0.1
            MaxThreads 8
            StreamMaxLength 100M
            """;

        lock (_configLock)
        {
            Directory.CreateDirectory(_workDir);
            WriteFileAtomically(FreshClamConfigPath, freshClamConf);
            WriteFileAtomically(ClamdConfigPath, clamdConf);
        }
    }

    private static void WriteFileAtomically(string path, string content)
    {
        var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tmp, content, Utf8NoBom);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }

    public async Task<bool> PingClamdAsync(string host = "127.0.0.1", int port = 3310, CancellationToken cancellationToken = default)
    {
        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(1200);
            await client.ConnectAsync(host, port, timeoutCts.Token);

            await using var stream = client.GetStream();
            var cmd = Encoding.ASCII.GetBytes("zPING\0");
            await stream.WriteAsync(cmd, timeoutCts.Token);

            var buf = new byte[64];
            int read = await stream.ReadAsync(buf, timeoutCts.Token);
            var reply = Encoding.ASCII.GetString(buf, 0, read).TrimEnd('\0', '\r', '\n');
            return reply.Equals("PONG", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public async Task<(bool Success, string Message)> UpdateSignaturesAsync(Action<string>? onOutput = null, CancellationToken cancellationToken = default)
    {
        if (!IsInstalled || string.IsNullOrEmpty(FreshClamPath) || !File.Exists(FreshClamPath))
        {
            return (false, "找不到 freshclam.exe，請先安裝 ClamAV。");
        }

        EnsurePortableConfigs(_configuredPort);

        Process? proc = null;
        try
        {
            proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = FreshClamPath,
                    WorkingDirectory = _workDir,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.StartInfo.ArgumentList.Add("--config-file");
            proc.StartInfo.ArgumentList.Add(FreshClamConfigPath);

            var sbLock = new object();
            var sb = new StringBuilder();
            proc.OutputDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    lock (sbLock) { sb.AppendLine(e.Data); }
                    onOutput?.Invoke(e.Data);
                }
            };
            proc.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    lock (sbLock) { sb.AppendLine(e.Data); }
                    onOutput?.Invoke(e.Data);
                }
            };

            proc.Start();
            try { proc.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { }
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            await proc.WaitForExitAsync(cancellationToken);

            // ExitCode 0 = updated or already up-to-date. Do NOT mask errors just because an old DB exists!
            bool ok = proc.ExitCode == 0;
            string details;
            lock (sbLock) { details = sb.ToString(); }
            return (ok, ok ? "ClamAV 病毒碼更新完成！" : $"freshclam 結束碼 {proc.ExitCode}: {details}");
        }
        catch (OperationCanceledException)
        {
            if (proc is not null) TryKillProcess(proc);
            throw;
        }
        catch (Exception ex)
        {
            return (false, $"更新失敗: {ex.Message}");
        }
        finally
        {
            proc?.Dispose();
        }
    }

    public async Task<bool> ReloadClamdAsync(string host = "127.0.0.1", int port = 3310, CancellationToken cancellationToken = default)
    {
        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(5000);
            await client.ConnectAsync(host, port, timeoutCts.Token);

            await using var stream = client.GetStream();
            var cmd = Encoding.ASCII.GetBytes("zRELOAD\0");
            await stream.WriteAsync(cmd, timeoutCts.Token);

            var buf = new byte[64];
            int read = await stream.ReadAsync(buf, timeoutCts.Token);
            var reply = Encoding.ASCII.GetString(buf, 0, read).TrimEnd('\0', '\r', '\n');
            return reply.Contains("RELOADING", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public async Task<(bool Success, string Message)> StartClamdAsync(int port = 3310, Action<string>? onOutput = null, CancellationToken cancellationToken = default)
    {
        await _startStopLock.WaitAsync(cancellationToken);
        try
        {
            if (await PingClamdAsync("127.0.0.1", port, cancellationToken))
            {
                TouchClamdActivity();
                return (true, "clamd 常駐引擎已在執行中。");
            }

            if (!IsInstalled || string.IsNullOrEmpty(ClamdPath))
            {
                return (false, "找不到 clamd.exe，請先安裝 ClamAV。");
            }

            if (!HasVirusDatabase())
            {
                return (false, "尚未下載病毒碼資料庫，請先點擊「更新 ClamAV 病毒庫 (freshclam)」。");
            }

            // Clean up any stale exited handle before spawning a new daemon
            StopManagedClamdInternal();
            EnsurePortableConfigs(port);

            Process? proc = null;
            try
            {
                proc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = ClamdPath,
                        WorkingDirectory = _workDir,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };
                proc.StartInfo.ArgumentList.Add("--config-file");
                proc.StartInfo.ArgumentList.Add(ClamdConfigPath);

                proc.OutputDataReceived += (_, e) => { if (e.Data is not null) onOutput?.Invoke(e.Data); };
                proc.ErrorDataReceived += (_, e) => { if (e.Data is not null) onOutput?.Invoke(e.Data); };

                proc.Start();
                try { proc.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { }
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();

                lock (_procLock)
                {
                    _managedClamdProcess = proc;
                }
                TouchClamdActivity();

                onOutput?.Invoke("正在啟動 clamd 並載入病毒碼至記憶體（首次約需 10–25 秒）...");

                // Poll until PONG or process exit (up to 45s)
                for (int i = 0; i < 45; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (proc.HasExited)
                    {
                        int exitCode = proc.ExitCode;
                        StopManagedClamdInternal();
                        return (false, $"clamd 意外結束（ExitCode={exitCode}），請檢查 {_workDir}\\clamd.log");
                    }
                    if (await PingClamdAsync("127.0.0.1", port, cancellationToken))
                    {
                        TouchClamdActivity();
                        onOutput?.Invoke("clamd 常駐引擎啟動成功，已就緒！");
                        return (true, "clamd 常駐引擎已啟動（記憶體常駐高速模式）。");
                    }
                    await Task.Delay(1000, cancellationToken);
                }

                return (false, "等待 clamd 啟動逾時，可能仍在載入病毒碼中。");
            }
            catch (OperationCanceledException)
            {
                StopManagedClamdInternal();
                throw;
            }
            catch (Exception ex)
            {
                StopManagedClamdInternal();
                return (false, $"啟動 clamd 失敗: {ex.Message}");
            }
        }
        finally
        {
            _startStopLock.Release();
        }
    }

    public void StopManagedClamd()
    {
        StopManagedClamdInternal();
    }

    private void StopManagedClamdInternal()
    {
        Process? proc;
        lock (_procLock)
        {
            proc = _managedClamdProcess;
            _managedClamdProcess = null;
        }

        if (proc is null) return;
        try
        {
            TryKillProcess(proc);
        }
        finally
        {
            try { proc.Dispose(); } catch { }
        }
    }

    private static void TryKillProcess(Process proc)
    {
        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
            }
        }
        catch { }
    }

    /// <returns>Completed is false when clamd gave no verdict (unreachable, timed out, size limit exceeded).</returns>
    public async Task<(EvidenceItem? Hit, bool Completed)> ScanFileViaClamdAsync(
        string filePath,
        string host = "127.0.0.1",
        int port = 3310,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return (null, false);

        Interlocked.Increment(ref _activeClamdScans);
        TouchClamdActivity();
        byte[] chunkBuf = ArrayPool<byte>.Shared.Rent(64 * 1024);

        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(30_000);
            await client.ConnectAsync(host, port, timeoutCts.Token);

            await using var netStream = client.GetStream();
            var header = Encoding.ASCII.GetBytes("zINSTREAM\0");
            await netStream.WriteAsync(header, timeoutCts.Token);

            byte[] lenPrefix = new byte[4];

            await using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, true))
            {
                int bytesRead;
                while ((bytesRead = await fs.ReadAsync(chunkBuf.AsMemory(0, 64 * 1024), timeoutCts.Token)) > 0)
                {
                    BinaryPrimitives.WriteUInt32BigEndian(lenPrefix, (uint)bytesRead);
                    await netStream.WriteAsync(lenPrefix, timeoutCts.Token);
                    await netStream.WriteAsync(chunkBuf.AsMemory(0, bytesRead), timeoutCts.Token);
                }
            }

            // Send 0-length terminator chunk
            Array.Clear(lenPrefix);
            await netStream.WriteAsync(lenPrefix, timeoutCts.Token);
            await netStream.FlushAsync(timeoutCts.Token);

            // Read full null-terminated response (handling TCP fragmentation)
            var respBuf = new byte[1024];
            int totalRead = 0;
            while (totalRead < respBuf.Length)
            {
                int n = await netStream.ReadAsync(respBuf.AsMemory(totalRead, respBuf.Length - totalRead), timeoutCts.Token);
                if (n <= 0) break;
                int prevLen = totalRead;
                totalRead += n;
                if (Array.IndexOf(respBuf, (byte)0, prevLen, n) >= 0) break;
            }

            var response = Encoding.ASCII.GetString(respBuf, 0, totalRead).TrimEnd('\0', '\r', '\n').Trim();

            // Format: "stream: OK" or "stream: <SignatureName> FOUND"
            if (response.EndsWith("FOUND", StringComparison.OrdinalIgnoreCase))
            {
                var sig = response;
                if (sig.StartsWith("stream:", StringComparison.OrdinalIgnoreCase))
                {
                    sig = sig["stream:".Length..].Trim();
                }
                if (sig.EndsWith("FOUND", StringComparison.OrdinalIgnoreCase))
                {
                    sig = sig[..^"FOUND".Length].Trim();
                }
                if (string.IsNullOrWhiteSpace(sig)) sig = "ClamAV.Signature";

                return (new EvidenceItem
                {
                    Layer = "L2-ClamAV",
                    Engine = "ClamAV (clamd)",
                    RuleName = sig,
                    Description = $"ClamAV 官方病毒庫特徵命中: {sig}",
                    ScoreDelta = 95,
                    Details = $"透過 clamd 記憶體常駐引擎 ({host}:{port}) 串流掃描命中"
                }, true);
            }

            return (null, response.EndsWith("OK", StringComparison.OrdinalIgnoreCase));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // clamd unreachable or stream error
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunkBuf);
            TouchClamdActivity();
            Interlocked.Decrement(ref _activeClamdScans);
        }

        return (null, false);
    }

    /// <returns>Completed is false when clamscan gave no verdict.</returns>
    public async Task<(EvidenceItem? Hit, bool Completed)> ScanFileViaClamScanFallbackAsync(string filePath, CancellationToken cancellationToken = default)
    {
        if (!IsInstalled || !HasVirusDatabase() || string.IsNullOrEmpty(ClamScanPath) || string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return (null, false);
        }

        Process? proc = null;
        try
        {
            proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = ClamScanPath,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.StartInfo.ArgumentList.Add("--no-summary");
            proc.StartInfo.ArgumentList.Add("--infected");
            proc.StartInfo.ArgumentList.Add("--database");
            proc.StartInfo.ArgumentList.Add(_databaseDir);
            proc.StartInfo.ArgumentList.Add(filePath);

            proc.Start();
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);
            await proc.WaitForExitAsync(cancellationToken);
            string stdout = await stdoutTask;
            _ = await stderrTask;

            if (proc.ExitCode == 1 && stdout.Contains("FOUND", StringComparison.OrdinalIgnoreCase))
            {
                var line = stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                    .FirstOrDefault(l => l.Contains("FOUND", StringComparison.OrdinalIgnoreCase)) ?? stdout;
                var colonIdx = line.LastIndexOf(':');
                var sig = colonIdx >= 0
                    ? line[(colonIdx + 1)..].Trim()
                    : "ClamAV.Signature";
                if (sig.EndsWith("FOUND", StringComparison.OrdinalIgnoreCase))
                {
                    sig = sig[..^"FOUND".Length].Trim();
                }

                return (new EvidenceItem
                {
                    Layer = "L2-ClamAV",
                    Engine = "ClamAV (clamscan)",
                    RuleName = sig,
                    Description = $"ClamAV 離線深度掃描命中: {sig}",
                    ScoreDelta = 95,
                    Details = "透過 clamscan 獨立執行模式比對官方病毒庫命中"
                }, true);
            }

            return (null, proc.ExitCode == 0);
        }
        catch (OperationCanceledException)
        {
            if (proc is not null) TryKillProcess(proc);
            throw;
        }
        catch { }
        finally
        {
            proc?.Dispose();
        }

        return (null, false);
    }

    private static string? LocateClamAvDirectory(string? customDir)
    {
        if (!string.IsNullOrWhiteSpace(customDir) && File.Exists(Path.Combine(customDir, "clamd.exe")))
        {
            return customDir;
        }

        var candidates = new List<string>
        {
            // Portable bundled ClamAV ALWAYS takes highest priority
            Path.Combine(AppContext.BaseDirectory, "tools", "clamav"),
            @"C:\Program Files\ClamAV",
            @"C:\Program Files (x86)\ClamAV"
        };

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var dir in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            candidates.Add(dir.Trim());
        }

        return candidates.FirstOrDefault(dir => Directory.Exists(dir) && File.Exists(Path.Combine(dir, "clamd.exe")));
    }
}
