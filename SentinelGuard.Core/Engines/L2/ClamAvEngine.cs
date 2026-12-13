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
    private readonly string _workDir;
    private readonly string _databaseDir;
    private Process? _managedClamdProcess;
    private DateTime _lastClamdActivityUtc = DateTime.UtcNow;

    public bool IsManagedClamdRunning => _managedClamdProcess is not null && !_managedClamdProcess.HasExited;
    public DateTime LastClamdActivityUtc => _lastClamdActivityUtc;
    public void TouchClamdActivity() => _lastClamdActivityUtc = DateTime.UtcNow;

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

        RefreshDiscovery(customClamAvDir);
        EnsurePortableConfigs();
    }

    public void RefreshDiscovery(string? customClamAvDir = null)
    {
        ClamAvDirectory = LocateClamAvDirectory(customClamAvDir);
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
            var output = proc.StandardOutput.ReadToEnd().Trim();
            proc.WaitForExit(4000);
            Version = string.IsNullOrWhiteSpace(output) ? "ClamAV" : output;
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

    public void EnsurePortableConfigs(int port = 3310)
    {
        // Always write clean user-writable configs in %LocalAppData%\SentinelGuard\clamav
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
            TCPSocket {port}
            TCPAddr 127.0.0.1
            MaxThreads 8
            StreamMaxLength 100M
            """;

        File.WriteAllText(FreshClamConfigPath, freshClamConf, Encoding.ASCII);
        File.WriteAllText(ClamdConfigPath, clamdConf, Encoding.ASCII);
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

        EnsurePortableConfigs();

        try
        {
            using var proc = new Process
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

            var sb = new StringBuilder();
            proc.OutputDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    sb.AppendLine(e.Data);
                    onOutput?.Invoke(e.Data);
                }
            };
            proc.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is not null)
                {
                    sb.AppendLine(e.Data);
                    onOutput?.Invoke(e.Data);
                }
            };

            proc.Start();
            try { proc.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { }
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            await proc.WaitForExitAsync(cancellationToken);

            bool ok = proc.ExitCode == 0 || HasVirusDatabase();
            return (ok, ok ? "ClamAV 病毒碼更新完成！" : $"freshclam 結束碼 {proc.ExitCode}: {sb}");
        }
        catch (Exception ex)
        {
            return (false, $"更新失敗: {ex.Message}");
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
        if (await PingClamdAsync("127.0.0.1", port, cancellationToken))
        {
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

        EnsurePortableConfigs(port);

        try
        {
            var proc = new Process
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
            _managedClamdProcess = proc;
            _lastClamdActivityUtc = DateTime.UtcNow;

            onOutput?.Invoke("正在啟動 clamd 並載入病毒碼至記憶體（首次約需 10–25 秒）...");

            // Poll until PONG or process exit (up to 45s)
            for (int i = 0; i < 45; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (proc.HasExited)
                {
                    return (false, $"clamd 意外結束（ExitCode={proc.ExitCode}），請檢查 {_workDir}\\clamd.log");
                }
                if (await PingClamdAsync("127.0.0.1", port, cancellationToken))
                {
                    onOutput?.Invoke("clamd 常駐引擎啟動成功，已就緒！");
                    return (true, "clamd 常駐引擎已啟動（記憶體常駐高速模式）。");
                }
                await Task.Delay(1000, cancellationToken);
            }

            return (false, "等待 clamd 啟動逾時，可能仍在載入病毒碼中。");
        }
        catch (Exception ex)
        {
            return (false, $"啟動 clamd 失敗: {ex.Message}");
        }
    }

    public void StopManagedClamd()
    {
        try
        {
            if (_managedClamdProcess is not null && !_managedClamdProcess.HasExited)
            {
                _managedClamdProcess.Kill(entireProcessTree: true);
                _managedClamdProcess.Dispose();
                _managedClamdProcess = null;
            }
        }
        catch { }
    }

    public async Task<EvidenceItem?> ScanFileViaClamdAsync(
        string filePath,
        string host = "127.0.0.1",
        int port = 3310,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(filePath)) return null;
        _lastClamdActivityUtc = DateTime.UtcNow;

        try
        {
            using var client = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(30_000);
            await client.ConnectAsync(host, port, timeoutCts.Token);

            await using var netStream = client.GetStream();
            var header = Encoding.ASCII.GetBytes("zINSTREAM\0");
            await netStream.WriteAsync(header, timeoutCts.Token);

            byte[] chunkBuf = new byte[64 * 1024];
            byte[] lenPrefix = new byte[4];

            await using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, true))
            {
                int bytesRead;
                while ((bytesRead = await fs.ReadAsync(chunkBuf, timeoutCts.Token)) > 0)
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

            var respBuf = new byte[1024];
            int respLen = await netStream.ReadAsync(respBuf, timeoutCts.Token);
            var response = Encoding.ASCII.GetString(respBuf, 0, respLen).TrimEnd('\0', '\r', '\n');

            // Format: "stream: OK" or "stream: <SignatureName> FOUND"
            if (response.EndsWith("FOUND", StringComparison.OrdinalIgnoreCase))
            {
                var sig = response
                    .Replace("stream:", "", StringComparison.OrdinalIgnoreCase)
                    .Replace("FOUND", "", StringComparison.OrdinalIgnoreCase)
                    .Trim();

                return new EvidenceItem
                {
                    Layer = "L2-ClamAV",
                    Engine = "ClamAV (clamd)",
                    RuleName = sig,
                    Description = $"ClamAV 官方病毒庫特徵命中: {sig}",
                    ScoreDelta = 95,
                    Details = $"透過 clamd 記憶體常駐引擎 ({host}:{port}) 串流掃描命中"
                };
            }
        }
        catch
        {
            // clamd unreachable or stream error
        }

        return null;
    }

    public async Task<EvidenceItem?> ScanFileViaClamScanFallbackAsync(string filePath, CancellationToken cancellationToken = default)
    {
        if (!IsInstalled || !HasVirusDatabase() || string.IsNullOrEmpty(ClamScanPath) || !File.Exists(filePath))
        {
            return null;
        }

        try
        {
            using var proc = new Process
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
            string stdout = await proc.StandardOutput.ReadToEndAsync(cancellationToken);
            await proc.WaitForExitAsync(cancellationToken);

            if (proc.ExitCode == 1 && stdout.Contains("FOUND", StringComparison.OrdinalIgnoreCase))
            {
                var colonIdx = stdout.LastIndexOf(':');
                var sig = colonIdx >= 0
                    ? stdout[(colonIdx + 1)..].Replace("FOUND", "", StringComparison.OrdinalIgnoreCase).Trim()
                    : "ClamAV.Signature";

                return new EvidenceItem
                {
                    Layer = "L2-ClamAV",
                    Engine = "ClamAV (clamscan)",
                    RuleName = sig,
                    Description = $"ClamAV 離線深度掃描命中: {sig}",
                    ScoreDelta = 95,
                    Details = "透過 clamscan 獨立執行模式比對官方病毒庫命中"
                };
            }
        }
        catch { }

        return null;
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
