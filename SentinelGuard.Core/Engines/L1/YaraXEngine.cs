using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L1;

/// <summary>
/// L1 VirusTotal YARA-X (yr.exe) engine integration (Optimized for Low-CPU & High Throughput):
/// - Pre-compiles *.yar/*.yara rules into a single binary .yarc cache (zero redundant recompilation)
/// - Folder scans run many files per yr.exe invocation using --scan-list + --compiled-rules
/// - Native CPU throttling (--cpu-limit 25 --threads 2) + BelowNormal process priority
/// </summary>
public sealed class YaraXEngine
{
    // yr.exe queues at most 128 paths: when it times out with more than that still unread, it never exits
    private const int MaxBatchFiles = 100;
    private const long MaxBatchBytes = 128L * 1024 * 1024;

    // After every file, yr.exe sleeps until its CPU use is down to this share, so a run takes up to 4 times as long
    private const int CpuLimitPercent = 25;
    private const int CpuLimitSlowdown = 100 / CpuLimitPercent;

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
        CancellationToken cancellationToken = default,
        long maxFileBytes = long.MaxValue)
    {
        var (batch, incomplete) = await ScanBatchWithStatusAsync([filePath], lowCpuMode, cancellationToken, maxFileBytes);
        return (batch.TryGetValue(filePath, out var hits) ? hits : [], incomplete.Count == 0);
    }

    /// <summary>
    /// Scans any number of files with one YARA-X process per batch, using --scan-list and --compiled-rules,
    /// which avoids per-file process startup and rule recompilation overhead.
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
    /// "no hits" means "unknown", and callers must not cache them as clean. Files over
    /// <paramref name="maxFileBytes"/> are not scanned and count as incomplete.
    /// </summary>
    public async Task<(Dictionary<string, List<EvidenceItem>> Hits, HashSet<string> Incomplete)> ScanBatchWithStatusAsync(
        IReadOnlyList<string> filePaths,
        bool lowCpuMode = true,
        CancellationToken cancellationToken = default,
        long maxFileBytes = long.MaxValue)
    {
        var hits = new Dictionary<string, List<EvidenceItem>>(StringComparer.OrdinalIgnoreCase);
        var incomplete = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (filePaths.Count == 0) return (hits, incomplete);

        var distinctPaths = filePaths.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (!IsAvailable)
        {
            incomplete.UnionWith(distinctPaths);
            return (hits, incomplete);
        }

        var compiledPath = EnsureCompiledRules();
        string[] rulePaths = compiledPath is null ? GetRuleFiles() : [compiledPath];
        if (rulePaths.Length == 0) return (hits, incomplete); // no rules installed

        var files = new List<ScanTarget>(distinctPaths.Count);
        foreach (var path in distinctPaths)
        {
            if (TryGetLength(path) is { } length && length <= maxFileBytes && IsValidUnicode(path)) files.Add(new ScanTarget(path, length));
            else incomplete.Add(path);
        }

        var batches = SplitIntoBatches(files);
        var options = new RunOptions(rulePaths, compiledPath is not null, lowCpuMode, CpuLimit: false, maxFileBytes);

        // An unfinished batch is retried in ever smaller parts until only the files to blame are left. Without a
        // limit, a folder full of such files would keep the scan busy for days.
        var retryLimit = TimeSpan.FromMinutes(5) + 2 * batches.Aggregate(TimeSpan.Zero, (sum, b) => sum + GetRunTimeout(b, lowCpuMode));
        var retryClock = new Stopwatch();
        bool engineChecked = false;
        bool engineBroken = false;

        foreach (var batch in batches)
        {
            var parts = new Stack<List<ScanTarget>>([batch]);
            bool retrying = false;
            while (parts.TryPop(out var part))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (engineBroken || (retrying && retryClock.Elapsed > retryLimit))
                {
                    incomplete.UnionWith(part.Select(f => f.Path));
                    continue;
                }

                if (retrying) retryClock.Start();
                // Retries run at low priority but without --cpu-limit: after a timeout yr.exe would first sleep for three
                // times as long as it has worked
                var outcome = await RunScanAsync(part, options with { CpuLimit = lowCpuMode && !retrying }, hits, incomplete, cancellationToken);
                if (outcome == RunOutcome.Failed && !engineChecked && files.Count > 1)
                {
                    // Is it these files, or can yr.exe not run at all? An empty scan tells, and saves pointless retries.
                    engineChecked = true;
                    engineBroken = await RunScanAsync([], options, hits, incomplete, cancellationToken) != RunOutcome.Finished;
                }
                retryClock.Stop();
                if (outcome == RunOutcome.Finished) continue;

                if (part.Count == 1 || engineBroken)
                {
                    incomplete.UnionWith(part.Select(f => f.Path));
                    continue;
                }
                foreach (var smaller in part.Chunk((part.Count + 3) / 4).Reverse()) parts.Push([.. smaller]);
                retrying = true;
            }
        }

        return (hits, incomplete);
    }

    private readonly record struct ScanTarget(string Path, long Length);

    private sealed record RunOptions(string[] RulePaths, bool Compiled, bool LowCpuMode, bool CpuLimit, long MaxFileBytes);

    private enum RunOutcome
    {
        /// <summary>Every file was scanned, except those added to the incomplete set.</summary>
        Finished,
        /// <summary>yr.exe ran out of time and left an unknown part of the files unscanned.</summary>
        TimedOut,
        /// <summary>yr.exe crashed, could not start, was killed or reported something unexpected.</summary>
        Failed
    }

    private static List<List<ScanTarget>> SplitIntoBatches(List<ScanTarget> files)
    {
        var batches = new List<List<ScanTarget>>();
        long bytes = 0;
        foreach (var file in files)
        {
            if (batches.Count == 0 || batches[^1].Count >= MaxBatchFiles || bytes + file.Length > MaxBatchBytes)
            {
                batches.Add([]);
                bytes = 0;
            }
            batches[^1].Add(file);
            bytes += file.Length;
        }
        return batches;
    }

    /// <summary>--timeout covers the whole run, so it has to grow with the work: 10 MB/s and 50 ms per file is a slow disk.</summary>
    private TimeSpan GetRunTimeout(List<ScanTarget> files, bool cpuLimit)
    {
        if (RunTimeout is { } fixedTimeout) return fixedTimeout;
        double work = files.Count * 0.05 + files.Sum(f => f.Length) / (10.0 * 1024 * 1024);
        // The sleep that --cpu-limit adds comes after each file, so it only delays the files that follow
        return TimeSpan.FromSeconds(Math.Ceiling(10 + work * (cpuLimit && files.Count > 1 ? CpuLimitSlowdown : 1)));
    }

    /// <summary>
    /// Runs yr.exe once. Hits are added even when the run does not finish. Its exit code alone proves nothing:
    /// it is 0 after a timeout and after unreadable files, which are only reported on stderr.
    /// </summary>
    private async Task<RunOutcome> RunScanAsync(
        List<ScanTarget> files,
        RunOptions options,
        Dictionary<string, List<EvidenceItem>> hits,
        HashSet<string> incomplete,
        CancellationToken cancellationToken)
    {
        // A list even for one file: yr.exe expands wildcards in its arguments, so "[ab].exe" could scan a.exe instead
        string listFile = Path.Combine(Path.GetTempPath(), $"sg_yara_list_{Guid.NewGuid():N}.txt");
        var timeout = GetRunTimeout(files, options.CpuLimit);
        Process? proc = null;
        Task<string>? stdoutTask = null;
        Task<string>? stderrTask = null;
        try
        {
            await File.WriteAllLinesAsync(listFile, files.Select(f => f.Path), new UTF8Encoding(false), cancellationToken);

            proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = ExecutablePath!,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                }
            };

            var args = proc.StartInfo.ArgumentList;
            args.Add("scan");
            args.Add("--output-format");
            args.Add("ndjson");
            args.Add("--print-meta");
            args.Add("--disable-warnings");
            if (options.MaxFileBytes != long.MaxValue)
            {
                args.Add("--skip-larger");
                args.Add(options.MaxFileBytes.ToString(CultureInfo.InvariantCulture));
            }
            args.Add("--timeout");
            args.Add(((long)Math.Max(1, timeout.TotalSeconds)).ToString(CultureInfo.InvariantCulture));
            args.Add("--threads");
            args.Add(options.LowCpuMode ? "2" : Math.Clamp(Environment.ProcessorCount / 2, 2, 4).ToString(CultureInfo.InvariantCulture));
            if (options.CpuLimit)
            {
                args.Add("--cpu-limit");
                args.Add(CpuLimitPercent.ToString(CultureInfo.InvariantCulture));
            }
            if (options.Compiled) args.Add("--compiled-rules");
            args.Add("--scan-list");

            // Positional arguments MUST follow all options: <RULES_PATH>... <TARGET_PATH>
            foreach (var rulePath in options.RulePaths) args.Add(rulePath);
            args.Add(listFile);

            proc.Start();
            try
            {
                proc.PriorityClass = options.LowCpuMode ? ProcessPriorityClass.BelowNormal : ProcessPriorityClass.Normal;
            }
            catch { }

            stdoutTask = proc.StandardOutput.ReadToEndAsync(CancellationToken.None);
            stderrTask = proc.StandardError.ReadToEndAsync(CancellationToken.None);

            // yr.exe stops at its own timeout, but only after the sleep that --cpu-limit adds to the last file
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(timeout * (options.CpuLimit ? CpuLimitSlowdown : 1) + KillGrace);
            bool exited = true;
            try
            {
                await proc.WaitForExitAsync(deadline.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                TryKillProcess(proc);
                exited = false;
            }

            // Both pipes close with the process; the limit is for a child that survived and still holds them
            await Task.WhenAll(stdoutTask, stderrTask).WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
            bool outputOk = ParseBatchNdjsonOutput(await stdoutTask, hits);
            var (errors, unreadable) = ParseErrors(await stderrTask, files);

            if (errors != RunOutcome.Finished) return errors;
            if (!exited || !outputOk || proc.ExitCode != 0) return RunOutcome.Failed;

            incomplete.UnionWith(unreadable);
            // yr.exe silently skips a file that has grown over the limit since it was listed
            incomplete.UnionWith(files.Select(f => f.Path).Where(path => TryGetLength(path) > options.MaxFileBytes));
            return RunOutcome.Finished;
        }
        catch (Exception ex)
        {
            if (proc is not null) TryKillProcess(proc);
            // Closing the pipes under a pending read must not surface later as an unobserved exception
            foreach (var read in new[] { stdoutTask, stderrTask })
            {
                _ = read?.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            }
            if (ex is OperationCanceledException) throw;
            return RunOutcome.Failed;
        }
        finally
        {
            proc?.Dispose();
            try { File.Delete(listFile); } catch { }
        }
    }

    /// <summary>
    /// Sorts what yr.exe wrote to stderr into problems of single files and problems of the whole run. A timeout also
    /// names a file, but it ends the run; anything not understood counts against the whole run as well.
    /// </summary>
    private static (RunOutcome Outcome, List<string> Unreadable) ParseErrors(string stderr, List<ScanTarget> files)
    {
        var outcome = RunOutcome.Finished;
        var unreadable = new List<string>();
        foreach (var line in stderr.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (!line.StartsWith("error", StringComparison.Ordinal)) continue;
            // "error: timeout" before a file is opened, 'error: scanning "...": timeout' while it is being scanned
            if (line.EndsWith(": timeout", StringComparison.Ordinal))
            {
                outcome = RunOutcome.TimedOut;
                continue;
            }
            // "error: can't open `<path>`: ..." or 'error: scanning "...": can not open `<path>`: ...'
            int named = files.FindIndex(f => line.Contains($"`{f.Path}`: ", StringComparison.Ordinal));
            if (named >= 0) unreadable.Add(files[named].Path);
            else if (outcome == RunOutcome.Finished) outcome = RunOutcome.Failed;
        }
        return (outcome, unreadable);
    }

    private static long? TryGetLength(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? info.Length : null;
        }
        catch
        {
            return null;
        }
    }

    // NTFS allows names that are not valid Unicode. The UTF-8 file list cannot express them and would name another file.
    private static bool IsValidUnicode(string path)
    {
        for (int i = 0; i < path.Length; i++)
        {
            if (!char.IsSurrogate(path[i])) continue;
            if (!char.IsSurrogatePair(path, i)) return false;
            i++;
        }
        return true;
    }

    /// <summary>Changes whenever a rule file is added, edited or removed.</summary>
    public string GetRuleSetStamp()
    {
        try { return ComputeRuleSetFingerprint(GetRuleFiles()); }
        catch { return string.Empty; }
    }

    /// <summary>False when a result could not be read, which may have been a detection.</summary>
    private static bool ParseBatchNdjsonOutput(
        string stdout,
        Dictionary<string, List<EvidenceItem>> resultsByPath)
    {
        bool ok = true;
        using var reader = new StringReader(stdout);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            line = line.Trim();
            if (!line.StartsWith('{')) continue;

            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;

                string targetPath = root.GetProperty("path").GetString()!;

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
                ok = false;
            }
        }
        return ok;
    }

    private static void AddEvidenceFromRuleElement(JsonElement ruleEl, List<EvidenceItem> results)
    {
        string ruleName = ruleEl.TryGetProperty("identifier", out var idProp)
            ? idProp.GetString() ?? "UnknownRule"
            : "UnknownRule";
        if (results.Any(e => e.RuleName == ruleName)) return; // found again by a retry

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
