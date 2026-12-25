using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L1;

/// <summary>
/// L1 VirusTotal YARA-X (yr.exe) engine integration (Optimized for Low-CPU & High Throughput):
/// - Pre-compiles *.yar/*.yara rules into a single binary .yarc cache (zero redundant recompilation)
/// - Batch folder scans run in ONE yr.exe invocation using --scan-list + --compiled-rules
/// - Native CPU throttling (--cpu-limit 25 --threads 2) + BelowNormal process priority
/// </summary>
public sealed class YaraXEngine
{
    private readonly string _compiledRulePath;
    private readonly string _compiledRuleSigPath;
    private readonly object _compileLock = new();

    public string RulesDirectory { get; }
    public string? ExecutablePath { get; private set; }
    public string Version { get; private set; } = string.Empty;
    /// <summary>Fixed time budget of every yr.exe run instead of the one computed from its files.</summary>
    public TimeSpan? RunTimeout { get; set; }

    /// <summary>How long a run may outlive its budget before it is killed.</summary>
    public TimeSpan KillGrace { get; set; } = TimeSpan.FromSeconds(30);

    public bool IsAvailable => !string.IsNullOrEmpty(ExecutablePath) && File.Exists(ExecutablePath);

    public YaraXEngine(string rulesDirectory, string appDataDirectory, string? customExecutablePath = null)
    {
        RulesDirectory = rulesDirectory;
        Directory.CreateDirectory(rulesDirectory);
        Directory.CreateDirectory(appDataDirectory);
        _compiledRulePath = Path.Combine(appDataDirectory, "compiled_rules.yarc");
        _compiledRuleSigPath = _compiledRulePath + ".sig";

        // Only locate the binary here: probing its version and compiling rules can take seconds, and this
        // constructor runs on the UI thread. Scans compile on demand if they get there first.
        ExecutablePath = LocateExecutable(customExecutablePath);
        _ = Task.Run(ProbeVersionAndCompile);
    }

    public void RefreshDiscovery(string? customExecutablePath = null)
    {
        ExecutablePath = LocateExecutable(customExecutablePath);
        ProbeVersionAndCompile();
    }

    private void ProbeVersionAndCompile()
    {
        Version = string.Empty;

        if (!IsAvailable) return;

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = ExecutablePath!,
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
            if (!proc.WaitForExit(3000))
            {
                TryKillProcess(proc);
                Version = "YARA-X";
            }
            else
            {
                var output = stdoutTask.GetAwaiter().GetResult().Trim();
                _ = stderrTask.GetAwaiter().GetResult();
                Version = string.IsNullOrWhiteSpace(output) ? "YARA-X" : output;
            }

            // Pre-compile rules right away if needed
            EnsureCompiledRules();
        }
        catch
        {
            Version = "YARA-X";
        }
    }

    public string[] GetRuleFiles()
    {
        if (!Directory.Exists(RulesDirectory)) return [];
        return Directory.GetFiles(RulesDirectory, "*.yar", SearchOption.AllDirectories)
            .Concat(Directory.GetFiles(RulesDirectory, "*.yara", SearchOption.AllDirectories))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// Compiles all .yar/.yara files into a cached binary .yarc file when missing or stale
    /// (detecting added, modified, OR deleted rule files via a manifest fingerprint).
    /// </summary>
    public string? EnsureCompiledRules(bool forceRecompile = false)
    {
        if (!IsAvailable) return null;
        var ruleFiles = GetRuleFiles();
        if (ruleFiles.Length == 0) return null;

        lock (_compileLock)
        {
            string currentSig = ComputeRuleSetFingerprint(ruleFiles);
            if (!forceRecompile && File.Exists(_compiledRulePath) && File.Exists(_compiledRuleSigPath))
            {
                try
                {
                    var savedSig = File.ReadAllText(_compiledRuleSigPath).Trim();
                    if (string.Equals(savedSig, currentSig, StringComparison.Ordinal))
                    {
                        return _compiledRulePath;
                    }
                }
                catch { }
            }

            string tmpCompiledPath = $"{_compiledRulePath}.{Guid.NewGuid():N}.tmp";
            try
            {
                using var proc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = ExecutablePath!,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    }
                };

                proc.StartInfo.ArgumentList.Add("compile");
                proc.StartInfo.ArgumentList.Add("--disable-warnings");
                proc.StartInfo.ArgumentList.Add("--ignore-invalid-rules");
                proc.StartInfo.ArgumentList.Add("--output");
                proc.StartInfo.ArgumentList.Add(tmpCompiledPath);

                foreach (var rf in ruleFiles)
                {
                    proc.StartInfo.ArgumentList.Add(rf);
                }

                proc.Start();
                // Drain both pipes asynchronously to prevent OS pipe buffer deadlock
                var stdoutTask = proc.StandardOutput.ReadToEndAsync();
                var stderrTask = proc.StandardError.ReadToEndAsync();

                if (!proc.WaitForExit(15_000))
                {
                    TryKillProcess(proc);
                    return null;
                }

                _ = stdoutTask.GetAwaiter().GetResult();
                _ = stderrTask.GetAwaiter().GetResult();

                if (proc.ExitCode == 0 && File.Exists(tmpCompiledPath))
                {
                    File.Move(tmpCompiledPath, _compiledRulePath, overwrite: true);
                    tmpCompiledPath = string.Empty;
                    try { File.WriteAllText(_compiledRuleSigPath, currentSig); } catch { }
                    return _compiledRulePath;
                }
            }
            catch { }
            finally
            {
                if (!string.IsNullOrEmpty(tmpCompiledPath))
                {
                    try { File.Delete(tmpCompiledPath); } catch { }
                }
            }

            return null;
        }
    }

    private static string ComputeRuleSetFingerprint(string[] ruleFiles)
    {
        var sb = new StringBuilder();
        foreach (var file in ruleFiles.OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var fi = new FileInfo(file);
                sb.Append(fi.FullName.ToLowerInvariant())
                  .Append('|')
                  .Append(fi.Length)
                  .Append('|')
                  .Append(fi.LastWriteTimeUtc.Ticks)
                  .Append('\n');
            }
            catch { }
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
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

    /// <summary>
    /// Scans a single file using pre-compiled rules (fast, low CPU).
    /// </summary>
    public async Task<List<EvidenceItem>> ScanFileAsync(
        string filePath,
        bool lowCpuMode = true,
        CancellationToken cancellationToken = default)
    {
        var (hits, _) = await ScanFileWithStatusAsync(filePath, lowCpuMode, cancellationToken);
        return hits;
    }

    /// <summary>As <see cref="ScanFileAsync"/>, but also says whether the engine actually finished.</summary>
    public async Task<(List<EvidenceItem> Hits, bool Completed)> ScanFileWithStatusAsync(
        string filePath,
        bool lowCpuMode = true,
        CancellationToken cancellationToken = default)
    {
        var (batch, incomplete) = await ScanBatchWithStatusAsync([filePath], lowCpuMode, cancellationToken);
        return (batch.TryGetValue(filePath, out var hits) ? hits : [], incomplete.Count == 0);
    }

    /// <summary>
    /// Scans hundreds or thousands of files in ONE single YARA-X process using --scan-list
    /// and --compiled-rules, eliminating per-file process startup and rule recompilation overhead.
    /// </summary>
    public async Task<Dictionary<string, List<EvidenceItem>>> ScanBatchAsync(
        IReadOnlyList<string> filePaths,
        bool lowCpuMode = true,
        CancellationToken cancellationToken = default)
    {
        var (hits, _) = await ScanBatchWithStatusAsync(filePaths, lowCpuMode, cancellationToken);
        return hits;
    }

    /// <summary>
    /// As <see cref="ScanBatchAsync"/>, but also names the files that were not completely scanned: for those,
    /// "no hits" means "unknown", and callers must not cache them as clean.
    /// </summary>
    public async Task<(Dictionary<string, List<EvidenceItem>> Hits, HashSet<string> Incomplete)> ScanBatchWithStatusAsync(
        IReadOnlyList<string> filePaths,
        bool lowCpuMode = true,
        CancellationToken cancellationToken = default)
    {
        var resultsByPath = new Dictionary<string, List<EvidenceItem>>(StringComparer.OrdinalIgnoreCase);
        var allFiles = new HashSet<string>(filePaths, StringComparer.OrdinalIgnoreCase);
        if (filePaths.Count == 0) return (resultsByPath, []);
        if (!IsAvailable) return (resultsByPath, allFiles);

        var compiledPath = EnsureCompiledRules();
        var ruleFiles = compiledPath is null ? GetRuleFiles() : [];
        if (compiledPath is null && ruleFiles.Length == 0) return (resultsByPath, []); // no rules installed

        var validPaths = new List<string>(filePaths.Count);
        foreach (var fp in filePaths)
        {
            if (!string.IsNullOrWhiteSpace(fp) && File.Exists(fp))
            {
                validPaths.Add(fp);
            }
        }
        if (validPaths.Count == 0) return (resultsByPath, []);

        bool completed = false;

        string? tempListFile = null;
        Process? proc = null;
        try
        {
            proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = ExecutablePath!,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8
                }
            };

            proc.StartInfo.ArgumentList.Add("scan");
            proc.StartInfo.ArgumentList.Add("--output-format");
            proc.StartInfo.ArgumentList.Add("ndjson");
            proc.StartInfo.ArgumentList.Add("--print-meta");
            proc.StartInfo.ArgumentList.Add("--disable-warnings");
            proc.StartInfo.ArgumentList.Add("--skip-larger");
            proc.StartInfo.ArgumentList.Add("31457280");
            proc.StartInfo.ArgumentList.Add("--timeout");
            proc.StartInfo.ArgumentList.Add(RunTimeout is { } t ? ((int)t.TotalSeconds).ToString() : validPaths.Count == 1 ? "10" : "15");
            proc.StartInfo.ArgumentList.Add("--threads");
            proc.StartInfo.ArgumentList.Add(lowCpuMode ? "2" : Math.Clamp(Environment.ProcessorCount / 2, 2, 4).ToString());

            if (lowCpuMode)
            {
                proc.StartInfo.ArgumentList.Add("--cpu-limit");
                proc.StartInfo.ArgumentList.Add("25");
            }

            if (compiledPath is not null)
            {
                proc.StartInfo.ArgumentList.Add("--compiled-rules");
            }

            if (validPaths.Count > 1)
            {
                tempListFile = Path.Combine(Path.GetTempPath(), $"sg_yara_list_{Guid.NewGuid():N}.txt");
                await File.WriteAllLinesAsync(tempListFile, validPaths, new UTF8Encoding(false), cancellationToken);
                proc.StartInfo.ArgumentList.Add("--scan-list");
            }

            // Positional arguments MUST follow all options: <RULES_PATH>... <TARGET_PATH>
            if (compiledPath is not null)
            {
                proc.StartInfo.ArgumentList.Add(compiledPath);
            }
            else
            {
                foreach (var ruleFile in ruleFiles)
                {
                    proc.StartInfo.ArgumentList.Add(ruleFile);
                }
            }

            proc.StartInfo.ArgumentList.Add(tempListFile ?? validPaths[0]);

            proc.Start();
            try
            {
                proc.PriorityClass = lowCpuMode ? ProcessPriorityClass.BelowNormal : ProcessPriorityClass.Normal;
            }
            catch { }

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);
            await proc.WaitForExitAsync(cancellationToken);
            string stdout = await stdoutTask;
            _ = await stderrTask;
            completed = proc.ExitCode == 0;

            if (!string.IsNullOrWhiteSpace(stdout))
            {
                ParseBatchNdjsonOutput(stdout, validPaths.Count == 1 ? validPaths[0] : null, resultsByPath);
            }
        }
        catch (OperationCanceledException)
        {
            if (proc is not null) TryKillProcess(proc);
            throw;
        }
        catch
        {
            // Keep resilient: reported to the caller as not completed
        }
        finally
        {
            proc?.Dispose();
            if (tempListFile is not null)
            {
                try { File.Delete(tempListFile); } catch { }
            }
        }

        return (resultsByPath, completed ? [] : allFiles);
    }

    /// <summary>Changes whenever a rule file is added, edited or removed.</summary>
    public string GetRuleSetStamp()
    {
        try { return ComputeRuleSetFingerprint(GetRuleFiles()); }
        catch { return string.Empty; }
    }

    private static void ParseBatchNdjsonOutput(
        string stdout,
        string? singleTargetFallback,
        Dictionary<string, List<EvidenceItem>> resultsByPath)
    {
        using var reader = new StringReader(stdout);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            line = line.Trim();
            if (string.IsNullOrEmpty(line)) continue;

            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;

                string targetPath = root.TryGetProperty("path", out var pathProp) && pathProp.ValueKind == JsonValueKind.String
                    ? pathProp.GetString() ?? singleTargetFallback ?? string.Empty
                    : singleTargetFallback ?? string.Empty;

                if (string.IsNullOrEmpty(targetPath)) continue;

                if (!resultsByPath.TryGetValue(targetPath, out var list))
                {
                    list = [];
                    resultsByPath[targetPath] = list;
                }

                if (root.TryGetProperty("rules", out var rulesProp) && rulesProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var ruleEl in rulesProp.EnumerateArray())
                    {
                        AddEvidenceFromRuleElement(ruleEl, list);
                    }
                }
                else if (root.TryGetProperty("identifier", out _))
                {
                    AddEvidenceFromRuleElement(root, list);
                }
            }
            catch
            {
                // Ignore malformed lines
            }
        }
    }

    private static void AddEvidenceFromRuleElement(JsonElement ruleEl, List<EvidenceItem> results)
    {
        string ruleName = ruleEl.TryGetProperty("identifier", out var idProp)
            ? idProp.GetString() ?? "UnknownRule"
            : "UnknownRule";

        string description = $"命中 YARA-X 特徵規則: {ruleName}";
        int score = 65;
        string mitre = string.Empty;

        if (ruleEl.TryGetProperty("meta", out var metaProp) || ruleEl.TryGetProperty("metadata", out metaProp))
        {
            if (metaProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in metaProp.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Array && item.GetArrayLength() >= 2)
                    {
                        var key = item[0].GetString() ?? "";
                        var val = item[1];
                        ApplyMeta(key, val, ref description, ref score, ref mitre);
                    }
                    else if (item.ValueKind == JsonValueKind.Object)
                    {
                        if (item.TryGetProperty("identifier", out var k) && item.TryGetProperty("value", out var v))
                        {
                            ApplyMeta(k.GetString() ?? "", v, ref description, ref score, ref mitre);
                        }
                    }
                }
            }
            else if (metaProp.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in metaProp.EnumerateObject())
                {
                    ApplyMeta(prop.Name, prop.Value, ref description, ref score, ref mitre);
                }
            }
        }

        results.Add(new EvidenceItem
        {
            Layer = "L1-YARA",
            Engine = "YARA-X",
            RuleName = ruleName,
            Description = description,
            ScoreDelta = score,
            Details = string.IsNullOrEmpty(mitre) ? "YARA-X 預編譯高速規則引擎比對命中" : $"MITRE ATT&CK: {mitre}"
        });
    }

    private static void ApplyMeta(string key, JsonElement val, ref string description, ref int score, ref string mitre)
    {
        if (key.Equals("description", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.String)
        {
            description = val.GetString() ?? description;
        }
        else if (key.Equals("score", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out int parsed))
        {
            score = Math.Clamp(parsed, 10, 100);
        }
        else if (key.Equals("mitre", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.String)
        {
            mitre = val.GetString() ?? string.Empty;
        }
    }

    private static string? LocateExecutable(string? customPath)
    {
        if (!string.IsNullOrWhiteSpace(customPath) && File.Exists(customPath))
        {
            return customPath;
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var candidates = new List<string>
        {
            // Portable bundled tool ALWAYS takes highest priority
            Path.Combine(AppContext.BaseDirectory, "tools", "yr.exe"),
            Path.Combine(localAppData, "Microsoft", "WinGet", "Links", "yr.exe"),
            @"C:\Program Files\YARA-X\yr.exe"
        };

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var dir in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            candidates.Add(Path.Combine(dir.Trim(), "yr.exe"));
        }

        var wingetPackages = Path.Combine(localAppData, "Microsoft", "WinGet", "Packages");
        if (Directory.Exists(wingetPackages))
        {
            try
            {
                foreach (var dir in Directory.GetDirectories(wingetPackages, "VirusTotal.YARA-X*"))
                {
                    candidates.Add(Path.Combine(dir, "yr.exe"));
                }
            }
            catch { }
        }

        return candidates.FirstOrDefault(File.Exists);
    }
}
