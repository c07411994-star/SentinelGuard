using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L3;

/// <summary>
/// L3 Real-Time Outbound Network Connection Monitor & Threat Intel Engine (Zero-NuGet Win32 iphlpapi.dll):
/// - Enumerates active IPv4 outbound TCP connections with owning PID and executable path
/// - Checks remote IPs against bundled + auto-updated open-source malicious C2 feeds (abuse.ch Feodo Tracker & Emerging Threats)
/// - Flags suspicious LOLBin outbound connections (T1105) and classic C2/backdoor ports (T1571) even completely offline
/// - Provides one-click Windows Firewall outbound IP block action (with clean UAC prompt if needed)
/// </summary>
public sealed class NetworkMonitorService : IDisposable
{
    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(12) };

    private static readonly HashSet<string> HighRiskLolbinProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta",
        "certutil", "regsvr32", "rundll32", "bitsadmin", "msiexec"
    };

    private static readonly HashSet<int> SuspiciousC2Ports =
    [
        4444, 5555, 6666, 6667, 1337, 31337, 9001, 9050, 12345, 54321
    ];

    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "arc"
    };

    private static readonly HashSet<string> ProtectedSystemExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "lsaiso.exe", "csrss.exe", "services.exe", "wininit.exe",
        "winlogon.exe", "smss.exe", "dwm.exe", "explorer.exe", "msmpeng.exe", "nissrv.exe",
        "securityhealthservice.exe", "sentinelguard.exe", "sentinelguard.ui.exe",
        "clamd.exe", "freshclam.exe", "yr.exe"
    };

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    // Absolute path: a bare "netsh.exe" is also looked up next to our own executable, and this one runs elevated
    private static readonly string NetshPath = Path.Combine(Environment.SystemDirectory, "netsh.exe");

    private readonly string _seedBlocklistFile;
    private readonly string _cachedBlocklistFile;
    private readonly string _firewallRulesFile;
    private readonly object _fwLock = new();
    private readonly object _stateLock = new();
    private volatile ConcurrentDictionary<string, string> _maliciousIps = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _alertedKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, (string Name, string Path, DateTime CachedAt)> _procCache = new();

    private CancellationTokenSource? _cts;
    private List<OutboundConnectionInfo> _latestConnections = [];

    public bool IsRunning { get; private set; }
    public int MaliciousIpCount => _maliciousIps.Count;
    public IReadOnlyList<OutboundConnectionInfo> LatestConnections => _latestConnections;
    public DateTime? LastFeedUpdateUtc { get; private set; }

    public event Action<IReadOnlyList<OutboundConnectionInfo>>? ConnectionsUpdated;
    public event Action<BehaviorAlert>? NetworkAlertRaised;
    public event Action<string>? LogMessage;

    public NetworkMonitorService(string seedBlocklistFile, string appDataDirectory)
    {
        Directory.CreateDirectory(appDataDirectory);
        _seedBlocklistFile = seedBlocklistFile;
        _cachedBlocklistFile = Path.Combine(appDataDirectory, "network_blocklist.txt");
        _firewallRulesFile = Path.Combine(appDataDirectory, "firewall_rules.json");
        LoadBlocklistsFromDisk();
    }

    public void Start()
    {
        CancellationToken ct;
        lock (_stateLock)
        {
            if (IsRunning) return;
            IsRunning = true;
            _cts = new CancellationTokenSource();
            ct = _cts.Token;
        }

        _ = Task.Run(async () =>
        {
            // Initial immediate snapshot
            RefreshSnapshotSafe();

            // Refresh the online threat feed ~20s after startup, then keep it current: a tray app can run for weeks
            _ = Task.Run(async () =>
            {
                var delay = TimeSpan.FromSeconds(20);
                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(delay, ct);
                        delay = TimeSpan.FromHours(1);
                        bool needFeedUpdate = !File.Exists(_cachedBlocklistFile) ||
                            (DateTime.UtcNow - File.GetLastWriteTimeUtc(_cachedBlocklistFile)).TotalHours >= 24;
                        if (needFeedUpdate)
                        {
                            await UpdateThreatFeedAsync(ct);
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch { }
                }
            }, ct);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(2500, ct);
                    RefreshSnapshotSafe();
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch { }
            }
        }, ct);

        LogMessage?.Invoke($"即時對外連線監控已啟動（已載入 {_maliciousIps.Count:N0} 筆惡意 C2 IP 情報）。");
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

    public List<OutboundConnectionInfo> CaptureOutboundSnapshot()
    {
        PruneTransientCaches();
        var raw = GetActiveTcpConnections();
        var list = new List<OutboundConnectionInfo>(raw.Count);

        foreach (var row in raw)
        {
            if (IsLocalOrPrivateIp(row.RemoteAddress)) continue;
            if (row.State is "LISTEN" or "TIME_WAIT" or "CLOSED") continue;

            var (procName, procPath) = ResolveProcessInfo(row.ProcessId);
            var (level, reason, mitre) = EvaluateConnectionRisk(procName, row.RemoteAddress, row.RemotePort);

            var info = new OutboundConnectionInfo
            {
                ProcessId = row.ProcessId,
                ProcessName = procName,
                ProcessPath = procPath,
                LocalAddress = row.LocalAddress,
                LocalPort = row.LocalPort,
                RemoteAddress = row.RemoteAddress,
                RemotePort = row.RemotePort,
                State = row.State,
                ThreatLevel = level,
                RiskReason = reason,
                ObservedAtUtc = DateTime.UtcNow
            };
            list.Add(info);

            if (level >= ThreatLevel.High)
            {
                RaiseDeduplicatedAlert(info, mitre);
            }
        }

        return list
            .OrderByDescending(c => c.ThreatLevel)
            .ThenBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(c => c.RemoteAddress, StringComparer.Ordinal)
            .ToList();
    }

    public BehaviorAlert TriggerSimulatedC2Alert()
    {
        var fakeConn = new OutboundConnectionInfo
        {
            ProcessId = Environment.ProcessId,
            ProcessName = "powershell",
            ProcessPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            LocalAddress = "192.168.1.10",
            LocalPort = 51420,
            RemoteAddress = "203.0.113.66",
            RemotePort = 4444,
            State = "ESTABLISHED",
            ThreatLevel = ThreatLevel.Critical,
            RiskReason = "模擬測試：命中惡意 C2 黑名單 (203.0.113.66) ＋ 後門埠 4444",
            ObservedAtUtc = DateTime.UtcNow
        };

        var alert = new BehaviorAlert
        {
            TimestampUtc = DateTime.UtcNow,
            Source = "模擬網路威脅測試 (Simulated C2 Test)",
            EventId = 3,
            RuleId = "SG-NET-001",
            RuleName = "偵測到對外連線至已知惡意 C2 主機",
            MitreTechnique = "T1071 / T1571",
            Severity = ThreatLevel.Critical,
            Description = fakeConn.RiskReason,
            ProcessId = fakeConn.ProcessId,
            ProcessName = "powershell.exe",
            ImagePath = fakeConn.ProcessPath,
            ParentProcessName = "SimulatedTest",
            CommandLine = $"TCP Outbound -> {fakeConn.RemoteEndpoint}",
            TargetObject = fakeConn.RemoteEndpoint,
            Status = "模擬驗證成功"
        };

        // Prepend simulated row temporarily to visible snapshot so user sees how threats render
        var updated = new List<OutboundConnectionInfo> { fakeConn };
        updated.AddRange(_latestConnections.Where(c => c.RemoteAddress != "203.0.113.66"));
        _latestConnections = updated;
        ConnectionsUpdated?.Invoke(_latestConnections);
        NetworkAlertRaised?.Invoke(alert);
        return alert;
    }

    public async Task<(bool Success, string Message)> UpdateThreatFeedAsync(CancellationToken cancellationToken = default)
    {
        var sources = new (string Name, string Url)[]
        {
            ("abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"),
            ("Emerging Threats Compromised IPs", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt")
        };

        var downloaded = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var failedFeeds = new HashSet<string>(sources.Select(s => s.Name), StringComparer.Ordinal);

        foreach (var (name, url) in sources)
        {
            try
            {
                using var resp = await Http.GetAsync(url, cancellationToken);
                if (!resp.IsSuccessStatusCode) continue;

                var text = await resp.Content.ReadAsStringAsync(cancellationToken);
                using var reader = new StringReader(text);
                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    line = line.Trim();
                    if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
                    var ipToken = line.Split([' ', '\t', ','], StringSplitOptions.RemoveEmptyEntries)[0];
                    if (IPAddress.TryParse(ipToken, out var parsed) &&
                        parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                        !IsLocalOrPrivateIp(ipToken))
                    {
                        downloaded[ipToken] = name;
                    }
                }
                failedFeeds.Remove(name);
            }
            catch
            {
                // Offline or feed unreachable — try next source gracefully
            }
        }

        if (downloaded.Count == 0)
        {
            return (false, $"無法連線至外部惡意 IP 情報源，目前繼續使用離線名單（共 {_maliciousIps.Count:N0} 筆）。");
        }

        // One feed being down must not drop the entries it supplied last time
        foreach (var kv in _maliciousIps)
        {
            if (failedFeeds.Contains(kv.Value)) downloaded.TryAdd(kv.Key, kv.Value);
        }

        string? tmpFile = null;
        try
        {
            // Rebuild instead of merging: addresses the feeds delisted get reassigned to innocent hosts
            var refreshed = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            LoadFileIntoMap(_seedBlocklistFile, refreshed);

            var sb = new StringBuilder();
            sb.AppendLine($"# Updated UTC: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}");
            foreach (var kv in downloaded)
            {
                sb.AppendLine($"{kv.Key} # {kv.Value}");
                refreshed[kv.Key] = kv.Value;
            }
            _maliciousIps = refreshed;

            var dir = Path.GetDirectoryName(_cachedBlocklistFile);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            tmpFile = $"{_cachedBlocklistFile}.{Guid.NewGuid():N}.tmp";
            await File.WriteAllTextAsync(tmpFile, sb.ToString(), Encoding.UTF8, cancellationToken);
            File.Move(tmpFile, _cachedBlocklistFile, overwrite: true);
            tmpFile = null;
            LastFeedUpdateUtc = DateTime.UtcNow;

            var msg = $"惡意 IP 情報更新完成（成功同步 {sources.Length - failedFeeds.Count} 個公開情報源，現有 {_maliciousIps.Count:N0} 筆惡意 C2 IP）。";
            LogMessage?.Invoke(msg);
            return (true, msg);
        }
        catch (Exception ex)
        {
            return (false, $"寫入惡意 IP 名單快取失敗: {ex.Message}");
        }
        finally
        {
            if (tmpFile is not null)
            {
                try { File.Delete(tmpFile); } catch { }
            }
        }
    }

    public List<FirewallRuleRecord> GetManagedFirewallRules()
    {
        lock (_fwLock)
        {
            return LoadFirewallRulesUnsafe();
        }
    }

    public (bool Success, string Message) BlockRemoteIp(string remoteIp)
    {
        if (!TryParseStrictIPv4(remoteIp, out var normalizedIp) || IsLocalOrPrivateIp(normalizedIp))
        {
            return (false, "無效或不允許封鎖的內網／本機 IP 位址。");
        }

        var ruleName = $"SentinelGuard Block IP {normalizedIp}";
        if (HasFirewallRuleRecord(ruleName))
        {
            return (false, $"遠端 IP {normalizedIp} 已在防火牆封鎖清單中，無需重複建立。");
        }

        var args = $"advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block remoteip={normalizedIp} enable=yes";
        var (ok, msg) = RunNetshElevated(args, $"已透過 Windows 防火牆封鎖遠端 IP：{normalizedIp}");
        if (ok)
        {
            UpsertFirewallRuleRecord(new FirewallRuleRecord
            {
                RuleName = ruleName,
                RuleType = "封鎖遠端 IP",
                Target = normalizedIp,
                DisplayName = normalizedIp,
                CreatedAtUtc = DateTime.UtcNow
            });
            LogMessage?.Invoke(msg);
        }
        return (ok, msg);
    }

    public (bool Success, string Message) BlockProgramOutbound(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return (false, "找不到指定的執行檔路徑，無法建立程式聯網封鎖規則。");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(executablePath);
        }
        catch
        {
            return (false, "無效的執行檔路徑格式。");
        }

        if (ContainsUnsafeNetshChars(fullPath))
        {
            return (false, "執行檔路徑包含不安全的控制字元或引號，已中止建立防火牆規則。");
        }

        var fileName = Path.GetFileName(fullPath);
        var selfPath = Environment.ProcessPath;
        bool isProtected = ProtectedSystemExecutables.Contains(fileName) &&
            !NativeProcess.IsImpostor(Path.GetFileNameWithoutExtension(fileName), fullPath);
        if (isProtected ||
            (!string.IsNullOrEmpty(selfPath) && fullPath.Equals(Path.GetFullPath(selfPath), StringComparison.OrdinalIgnoreCase)))
        {
            return (false, $"安全護欄攔截：禁止封鎖系統關鍵核心或防毒主程式 ({fileName})，避免造成系統斷網。");
        }

        var shortHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(fullPath.ToLowerInvariant())))[..6];
        var ruleName = $"SentinelGuard Block App {fileName} [{shortHash}]";
        if (HasFirewallRuleRecord(ruleName))
        {
            return (false, $"程式 {fileName} 已在防火牆封鎖清單中，無需重複建立。");
        }

        var args = $"advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block program=\"{fullPath}\" enable=yes";
        var (ok, msg) = RunNetshElevated(args, $"已禁止程式對外聯網：{fileName}");
        if (ok)
        {
            UpsertFirewallRuleRecord(new FirewallRuleRecord
            {
                RuleName = ruleName,
                RuleType = "封鎖程式聯網",
                Target = fullPath,
                DisplayName = fileName,
                CreatedAtUtc = DateTime.UtcNow
            });
            LogMessage?.Invoke(msg);
        }
        return (ok, msg);
    }

    public (bool Success, string Message) UnblockFirewallRule(string ruleName)
    {
        if (!IsValidManagedRuleName(ruleName))
        {
            return (false, "僅允許解除由 SentinelGuard 建立的合法防火牆封鎖規則。");
        }

        // Check without UAC whether the OS firewall rule still exists; if deleted externally, clean stale local record
        if (CheckFirewallRuleExistsNonElevated(ruleName) == false)
        {
            RemoveFirewallRuleRecord(ruleName);
            var cleanMsg = $"該規則已不存在於 Windows 防火牆，已同步移除紀錄：{ruleName}";
            LogMessage?.Invoke(cleanMsg);
            return (true, cleanMsg);
        }

        var args = $"advfirewall firewall delete rule name=\"{ruleName}\"";
        var (ok, msg) = RunNetshElevated(args, $"已解除防火牆封鎖規則：{ruleName}");
        if (ok)
        {
            RemoveFirewallRuleRecord(ruleName);
            LogMessage?.Invoke(msg);
        }
        return (ok, msg);
    }

    private static bool TryParseStrictIPv4(string? input, out string normalizedIp)
    {
        normalizedIp = string.Empty;
        if (string.IsNullOrWhiteSpace(input)) return false;

        string trimmed = input.Trim();
        // Reject integer-encoded IPv4 (e.g., "134744072") or shorthand ("1.2.3") — require 4 dotted decimal octets
        var parts = trimmed.Split('.');
        if (parts.Length != 4) return false;
        foreach (var part in parts)
        {
            if (part.Length == 0 || part.Length > 3) return false;
            if (!byte.TryParse(part, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
            {
                return false;
            }
            if (part.Length > 1 && part[0] == '0') return false; // Reject octal-like leading zeros
        }

        if (!IPAddress.TryParse(trimmed, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        normalizedIp = ip.ToString();
        return true;
    }

    private static bool ContainsUnsafeNetshChars(string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c) || c is '"' or '&' or '|' or ';' or '<' or '>' or '^')
            {
                return true;
            }
        }
        return false;
    }

    private static bool IsValidManagedRuleName(string? ruleName)
    {
        if (string.IsNullOrWhiteSpace(ruleName) || ruleName.Length > 200) return false;
        if (!ruleName.StartsWith("SentinelGuard Block ", StringComparison.Ordinal)) return false;
        if (ruleName.Length == "SentinelGuard Block ".Length) return false;
        return !ContainsUnsafeNetshChars(ruleName);
    }

    private static bool? CheckFirewallRuleExistsNonElevated(string ruleName)
    {
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = NetshPath,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.StartInfo.ArgumentList.Add("advfirewall");
            proc.StartInfo.ArgumentList.Add("firewall");
            proc.StartInfo.ArgumentList.Add("show");
            proc.StartInfo.ArgumentList.Add("rule");
            proc.StartInfo.ArgumentList.Add($"name={ruleName}");

            proc.Start();
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            _ = stdoutTask.GetAwaiter().GetResult();
            _ = stderrTask.GetAwaiter().GetResult();
            return proc.ExitCode == 0;
        }
        catch
        {
            return null;
        }
    }

    private bool HasFirewallRuleRecord(string ruleName)
    {
        lock (_fwLock)
        {
            var list = LoadFirewallRulesUnsafe();
            return list.Any(r => r.RuleName.Equals(ruleName, StringComparison.OrdinalIgnoreCase));
        }
    }

    private static (bool Success, string Message) RunNetshElevated(string arguments, string successMessage)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = NetshPath,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            });

            if (proc is null)
            {
                return (false, "無法啟動 Windows 防火牆設定程式。");
            }

            if (!proc.WaitForExit(15_000))
            {
                return (false, "Windows 防火牆規則操作逾時，請稍後再試。");
            }

            return proc.ExitCode == 0
                ? (true, successMessage)
                : (false, $"Windows 防火牆規則操作未完成（ExitCode={proc.ExitCode}）。");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return (false, "已取消系統管理員權限確認。");
        }
        catch (Exception ex)
        {
            return (false, $"執行防火牆設定失敗：{ex.Message}");
        }
    }

    private void UpsertFirewallRuleRecord(FirewallRuleRecord record)
    {
        lock (_fwLock)
        {
            var list = LoadFirewallRulesUnsafe();
            list.RemoveAll(r => r.RuleName.Equals(record.RuleName, StringComparison.OrdinalIgnoreCase));
            list.Insert(0, record);
            SaveFirewallRulesUnsafe(list);
        }
    }

    private void RemoveFirewallRuleRecord(string ruleName)
    {
        lock (_fwLock)
        {
            var list = LoadFirewallRulesUnsafe();
            list.RemoveAll(r => r.RuleName.Equals(ruleName, StringComparison.OrdinalIgnoreCase));
            SaveFirewallRulesUnsafe(list);
        }
    }

    private List<FirewallRuleRecord> LoadFirewallRulesUnsafe()
    {
        if (!File.Exists(_firewallRulesFile)) return [];
        try
        {
            var json = File.ReadAllText(_firewallRulesFile);
            return JsonSerializer.Deserialize<List<FirewallRuleRecord>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private void SaveFirewallRulesUnsafe(List<FirewallRuleRecord> list)
    {
        string? tmp = null;
        try
        {
            var dir = Path.GetDirectoryName(_firewallRulesFile);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            tmp = $"{_firewallRulesFile}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(list, JsonOpts));
            File.Move(tmp, _firewallRulesFile, overwrite: true);
            tmp = null;
        }
        catch { }
        finally
        {
            if (tmp is not null)
            {
                try { File.Delete(tmp); } catch { }
            }
        }
    }

    private void PruneTransientCaches()
    {
        var now = DateTime.UtcNow;
        if (_procCache.Count > 128)
        {
            foreach (var kv in _procCache)
            {
                if ((now - kv.Value.CachedAt).TotalSeconds > 60)
                {
                    _procCache.TryRemove(kv.Key, out _);
                }
            }
        }

        if (_alertedKeys.Count > 128)
        {
            foreach (var kv in _alertedKeys)
            {
                if ((now - kv.Value).TotalMinutes > 10)
                {
                    _alertedKeys.TryRemove(kv.Key, out _);
                }
            }
        }
    }

    private void RefreshSnapshotSafe()
    {
        try
        {
            var snap = CaptureOutboundSnapshot();
            _latestConnections = snap;
            ConnectionsUpdated?.Invoke(snap);
        }
        catch { }
    }

    private void LoadBlocklistsFromDisk()
    {
        LoadFileIntoMap(_seedBlocklistFile, _maliciousIps);
        if (File.Exists(_cachedBlocklistFile))
        {
            LoadFileIntoMap(_cachedBlocklistFile, _maliciousIps);
            LastFeedUpdateUtc = File.GetLastWriteTimeUtc(_cachedBlocklistFile);
        }
    }

    private static void LoadFileIntoMap(string path, ConcurrentDictionary<string, string> map)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return;
        try
        {
            foreach (var rawLine in File.ReadLines(path))
            {
                var line = rawLine.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;

                string ipPart = line;
                string reason = "Known Malicious IP";
                int hashIdx = line.IndexOf('#');
                if (hashIdx > 0)
                {
                    ipPart = line[..hashIdx].Trim();
                    reason = line[(hashIdx + 1)..].Trim();
                }

                if (IPAddress.TryParse(ipPart, out var parsed) &&
                    parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    map[ipPart] = string.IsNullOrEmpty(reason) ? "Malicious C2 IP" : reason;
                }
            }
        }
        catch { }
    }

    public (ThreatLevel Level, string Reason, string Mitre) EvaluateConnectionRisk(string processName, string remoteIp, int remotePort)
    {
        if (_maliciousIps.TryGetValue(remoteIp, out var feedSource))
        {
            return (ThreatLevel.Critical, $"命中惡意 C2 IP 黑名單 ({feedSource})", "T1071");
        }

        if (HighRiskLolbinProcesses.Contains(processName))
        {
            return (ThreatLevel.High, $"系統腳本／殼層工具 ({processName}.exe) 主動建立對外網路連線", "T1105");
        }

        if (SuspiciousC2Ports.Contains(remotePort) && !BrowserProcessNames.Contains(processName))
        {
            return (ThreatLevel.Medium, $"非瀏覽器程式連線至常見後門／C2 埠號 ({remotePort})", "T1571");
        }

        return (ThreatLevel.Clean, "正常對外連線", string.Empty);
    }

    private void RaiseDeduplicatedAlert(OutboundConnectionInfo conn, string mitre)
    {
        var key = $"{conn.ProcessId}:{conn.RemoteAddress}:{conn.RemotePort}";
        var now = DateTime.UtcNow;
        if (_alertedKeys.TryGetValue(key, out var last) && (now - last).TotalMinutes < 5)
        {
            return;
        }
        _alertedKeys[key] = now;

        NetworkAlertRaised?.Invoke(new BehaviorAlert
        {
            TimestampUtc = now,
            Source = "NetworkMonitor",
            EventId = 3,
            RuleId = conn.ThreatLevel == ThreatLevel.Critical ? "SG-NET-001" : "SG-NET-002",
            RuleName = conn.ThreatLevel == ThreatLevel.Critical
                ? $"惡意 C2 對外連線 ({conn.RemoteAddress})"
                : $"高風險系統殼層主動對外連線 ({conn.ProcessName})",
            MitreTechnique = string.IsNullOrEmpty(mitre) ? "T1071" : mitre,
            Severity = conn.ThreatLevel,
            Description = conn.RiskReason,
            ProcessId = conn.ProcessId,
            ProcessName = conn.ProcessName + ".exe",
            ImagePath = conn.ProcessPath,
            CommandLine = $"TCP Outbound -> {conn.RemoteEndpoint}",
            TargetObject = conn.RemoteEndpoint
        });
    }

    private (string Name, string Path) ResolveProcessInfo(int pid)
    {
        if (pid <= 4) return ("System", string.Empty);

        var now = DateTime.UtcNow;
        if (_procCache.TryGetValue(pid, out var cached) && (now - cached.CachedAt).TotalSeconds < 30)
        {
            return (cached.Name, cached.Path);
        }

        string name = $"PID-{pid}";
        string path = string.Empty;
        try
        {
            using var proc = Process.GetProcessById(pid);
            name = proc.ProcessName;
            path = NativeProcess.TryGetImagePath(pid) ?? string.Empty;
        }
        catch { }

        _procCache[pid] = (name, path, now);
        return (name, path);
    }

    private static bool IsLocalOrPrivateIp(string ipStr)
    {
        if (!IPAddress.TryParse(ipStr, out var ip)) return true;
        var b = ip.GetAddressBytes();
        if (b.Length != 4) return true;
        if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;
        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true; // RFC 6598 CGNAT
        if (b[0] == 169 && b[1] == 254) return true;
        if (b[0] == 192 && b[1] == 168) return true;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
        if (b[0] >= 224) return true; // Multicast / broadcast
        return false;
    }

    private sealed record RawTcpRow(int ProcessId, string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort, string State);

    private static List<RawTcpRow> GetActiveTcpConnections()
    {
        const uint ERROR_INSUFFICIENT_BUFFER = 122;
        var results = new List<RawTcpRow>();
        int bufferSize = 0;

        // First call determines required buffer size
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (bufferSize <= 0) return results;

        int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
        for (int attempt = 0; attempt < 3; attempt++)
        {
            int allocSize = bufferSize + 2048; // Safety headroom for newly opened sockets
            int querySize = allocSize;
            IntPtr tcpTablePtr = Marshal.AllocHGlobal(allocSize);
            try
            {
                uint ret = GetExtendedTcpTable(tcpTablePtr, ref querySize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
                if (ret == ERROR_INSUFFICIENT_BUFFER)
                {
                    bufferSize = Math.Max(querySize, allocSize);
                    continue;
                }
                if (ret != 0) return results;

                int numEntries = Marshal.ReadInt32(tcpTablePtr);
                if (numEntries <= 0 || 4L + (long)numEntries * rowSize > allocSize)
                {
                    return results;
                }

                IntPtr rowPtr = IntPtr.Add(tcpTablePtr, 4);
                for (int i = 0; i < numEntries; i++)
                {
                    var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    var localIp = new IPAddress(row.localAddr).ToString();
                    var remoteIp = new IPAddress(row.remoteAddr).ToString();
                    int localPort = ((row.localPort & 0xFF) << 8) | ((row.localPort >> 8) & 0xFF);
                    int remotePort = ((row.remotePort & 0xFF) << 8) | ((row.remotePort >> 8) & 0xFF);
                    string state = MapTcpState(row.state);

                    results.Add(new RawTcpRow((int)row.owningPid, localIp, localPort, remoteIp, remotePort, state));
                }

                return results;
            }
            finally
            {
                Marshal.FreeHGlobal(tcpTablePtr);
            }
        }

        return results;
    }

    private static string MapTcpState(uint state) => state switch
    {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => state.ToString()
    };

    public void Dispose() => Stop();

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public int localPort;
        public uint remoteAddr;
        public int remotePort;
        public uint owningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);
}
