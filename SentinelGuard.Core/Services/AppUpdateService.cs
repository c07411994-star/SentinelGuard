using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SentinelGuard.Core.Services;

public sealed class AppUpdateCheckResult
{
    public bool Success { get; set; }
    public bool IsUpdateAvailable { get; set; }
    public string CurrentVersion { get; set; } = "1.0.0";
    public string LatestVersion { get; set; } = string.Empty;
    public string ReleaseTag { get; set; } = string.Empty;
    public string ReleaseNotes { get; set; } = string.Empty;
    public string ReleasePageUrl { get; set; } = string.Empty;
    public string DownloadUrl { get; set; } = string.Empty;
    public string DownloadAssetName { get; set; } = string.Empty;
    public string Sha256AssetUrl { get; set; } = string.Empty;
    public long AssetSizeBytes { get; set; }
    public string StatusMessage { get; set; } = string.Empty;
}

public sealed class StagedAppUpdate
{
    public string Version { get; init; } = string.Empty;
    public string ReleaseTag { get; init; } = string.Empty;
    public string StageDirectory { get; init; } = string.Empty;
    public string PayloadDirectory { get; init; } = string.Empty;
    public string TargetExecutablePath { get; init; } = string.Empty;
    public string TargetDirectory { get; init; } = string.Empty;
    public string VerifiedSha256 { get; init; } = string.Empty;
}

/// <summary>
/// GitHub Releases Online Self-Updater:
/// Supports both clean multi-file SentinelGuard-app.zip (preferred) and single-file SentinelGuard.exe,
/// with mandatory SHA-256 verification, two-phase silent background staging, and atomic relaunch
/// preserving runtime/tools/rules/data.
/// </summary>
public sealed class AppUpdateService
{
    private static readonly HttpClient ApiHttp = CreateHttpClient(TimeSpan.FromSeconds(25));
    private static readonly HttpClient DownloadHttp = CreateHttpClient(TimeSpan.FromMinutes(10));

    private static HttpClient CreateHttpClient(TimeSpan timeout)
    {
        var client = new HttpClient { Timeout = timeout };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SentinelGuard-Updater", "1.0"));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return client;
    }

    public static string GetCurrentVersionString()
    {
        var asm = Assembly.GetEntryAssembly() ?? Assembly.GetExecutingAssembly();
        var v = asm.GetName().Version;
        return v is null ? "1.0.0" : $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";
    }

    public static bool IsValidGitHubRepo(string? githubRepo)
    {
        if (string.IsNullOrWhiteSpace(githubRepo)) return false;
        var trimmed = githubRepo.Trim().Trim('/');
        var parts = trimmed.Split('/');
        if (parts.Length != 2) return false;
        return IsValidRepoSegment(parts[0]) && IsValidRepoSegment(parts[1]);
    }

    private static bool IsValidRepoSegment(string segment)
    {
        if (string.IsNullOrEmpty(segment) || segment.Length > 100 || segment is "." or ".." || segment.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }
        foreach (char c in segment)
        {
            if (!(char.IsLetterOrDigit(c) || c is '-' or '_' or '.'))
            {
                return false;
            }
        }
        return true;
    }

    public static bool IsTrustedGitHubDownloadUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
        if (!uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;

        var host = uri.Host;
        return host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
               host.Equals("api.github.com", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".github.com", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsNewerVersion(string currentVersion, string latestTagOrVersion)
    {
        if (!TryParseNormalizedVersion(currentVersion, out var curVer, out bool curPre) ||
            !TryParseNormalizedVersion(latestTagOrVersion, out var latVer, out bool latPre))
        {
            return false;
        }

        int cmp = latVer.CompareTo(curVer);
        if (cmp != 0) return cmp > 0;
        // Stable release (e.g. 1.2.0) is newer than prerelease (e.g. 1.2.0-beta)
        return curPre && !latPre;
    }

    private static bool TryParseNormalizedVersion(string? raw, out Version normalized, out bool isPrerelease)
    {
        normalized = new Version(0, 0, 0, 0);
        isPrerelease = false;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        var s = raw.Trim().TrimStart('v', 'V');
        int dashIdx = s.IndexOf('-');
        if (dashIdx >= 0)
        {
            isPrerelease = dashIdx + 1 < s.Length;
            s = s[..dashIdx];
        }
        int plusIdx = s.IndexOf('+');
        if (plusIdx >= 0)
        {
            s = s[..plusIdx];
        }

        if (string.IsNullOrWhiteSpace(s)) return false;

        // Support single-component tags like "v2" -> "2.0"
        if (!s.Contains('.'))
        {
            s += ".0";
        }

        if (!Version.TryParse(s, out var parsed))
        {
            return false;
        }

        normalized = new Version(
            Math.Max(0, parsed.Major),
            Math.Max(0, parsed.Minor),
            Math.Max(0, parsed.Build),
            Math.Max(0, parsed.Revision));
        return true;
    }

    public async Task<AppUpdateCheckResult> CheckForUpdatesAsync(string githubRepo, CancellationToken cancellationToken = default)
    {
        var currentStr = GetCurrentVersionString();
        var result = new AppUpdateCheckResult { CurrentVersion = currentStr };

        if (!IsValidGitHubRepo(githubRepo))
        {
            result.StatusMessage = "GitHub 儲存庫格式不正確（請使用 owner/repo）。";
            return result;
        }

        var repoClean = githubRepo.Trim().Trim('/');
        var apiUrl = $"https://api.github.com/repos/{repoClean}/releases/latest";

        try
        {
            using var resp = await ApiHttp.GetAsync(apiUrl, cancellationToken);
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                result.Success = true;
                result.StatusMessage = $"目前尚未發布任何 GitHub Release（目前 v{currentStr}）。";
                return result;
            }

            if (!resp.IsSuccessStatusCode)
            {
                result.StatusMessage = $"連線 GitHub 更新伺服器失敗（HTTP {(int)resp.StatusCode}）。";
                return result;
            }

            var json = await resp.Content.ReadAsStringAsync(cancellationToken);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string tag = root.TryGetProperty("tag_name", out var tagProp) ? tagProp.GetString() ?? "" : "";
            string htmlUrl = root.TryGetProperty("html_url", out var urlProp) ? urlProp.GetString() ?? "" : "";
            string body = root.TryGetProperty("body", out var bodyProp) ? bodyProp.GetString() ?? "" : "";

            string latestClean = tag.TrimStart('v', 'V').Split('-')[0];
            result.ReleaseTag = tag;
            result.LatestVersion = string.IsNullOrWhiteSpace(latestClean) ? tag : latestClean;
            result.ReleasePageUrl = htmlUrl;
            result.ReleaseNotes = body;

            if (root.TryGetProperty("assets", out var assetsProp) && assetsProp.ValueKind == JsonValueKind.Array)
            {
                string zipUrl = "", zipSha = "", exeUrl = "", exeSha = "";
                long zipSize = 0, exeSize = 0;

                foreach (var asset in assetsProp.EnumerateArray())
                {
                    var name = asset.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                    var dl = asset.TryGetProperty("browser_download_url", out var d) ? d.GetString() ?? "" : "";
                    long size = asset.TryGetProperty("size", out var s) && s.TryGetInt64(out var parsedSize) ? parsedSize : 0;

                    if (name.Equals("SentinelGuard-app.zip", StringComparison.OrdinalIgnoreCase)) { zipUrl = dl; zipSize = size; }
                    else if (name.Equals("SentinelGuard-app.zip.sha256", StringComparison.OrdinalIgnoreCase)) { zipSha = dl; }
                    else if (name.Equals("SentinelGuard.exe", StringComparison.OrdinalIgnoreCase)) { exeUrl = dl; exeSize = size; }
                    else if (name.Equals("SentinelGuard.exe.sha256", StringComparison.OrdinalIgnoreCase)) { exeSha = dl; }
                }

                if (!string.IsNullOrEmpty(zipUrl))
                {
                    result.DownloadUrl = zipUrl;
                    result.DownloadAssetName = "SentinelGuard-app.zip";
                    result.Sha256AssetUrl = zipSha;
                    result.AssetSizeBytes = zipSize;
                }
                else if (!string.IsNullOrEmpty(exeUrl))
                {
                    result.DownloadUrl = exeUrl;
                    result.DownloadAssetName = "SentinelGuard.exe";
                    result.Sha256AssetUrl = exeSha;
                    result.AssetSizeBytes = exeSize;
                }
            }

            bool isNewer = IsNewerVersion(currentStr, tag);

            result.Success = true;
            result.IsUpdateAvailable = isNewer;
            result.StatusMessage = isNewer
                ? $"發現新版本 v{result.LatestVersion}（目前 v{currentStr}）"
                : $"已是最新版本（v{currentStr}）";
            return result;
        }
        catch (Exception ex)
        {
            result.StatusMessage = $"無法連線檢查更新：{ex.Message}";
            return result;
        }
    }

    public static string BuildRelaunchArguments(bool relaunchMinimized, string? notifyUpdatedVersion = null, string? failedVersion = null)
    {
        var parts = new List<string>(2);
        if (relaunchMinimized)
        {
            parts.Add("--minimized");
        }

        var updated = SanitizeVersion(notifyUpdatedVersion);
        if (updated.Length > 0) parts.Add($"--updated-to {updated}");

        var failed = SanitizeVersion(failedVersion);
        if (failed.Length > 0) parts.Add($"--update-failed {failed}");

        return string.Join(" ", parts);
    }

    /// <summary>Reduces a version to characters that are inert on a command line.</summary>
    public static string SanitizeVersion(string? version) => new((version ?? string.Empty)
        .Trim()
        .TrimStart('v', 'V')
        .Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-')
        .Take(24)
        .ToArray());

    /// <summary>
    /// Without this check an install under Program Files would download, exit, fail to copy and relaunch forever.
    /// </summary>
    private static bool CanWriteTo(string directory)
    {
        try
        {
            using var probe = new FileStream(
                Path.Combine(directory, $".sg_write_probe_{Guid.NewGuid():N}"),
                FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Phase 1: Downloads, verifies mandatory SHA-256, and safely extracts the release payload
    /// into a temporary staging folder without interrupting the running app.
    /// </summary>
    public async Task<(bool Success, StagedAppUpdate? Staged, string Message)> StageUpdateAsync(
        AppUpdateCheckResult release,
        Action<double>? onProgressPercent = null,
        CancellationToken cancellationToken = default)
    {
        if (release is null || !release.IsUpdateAvailable || string.IsNullOrWhiteSpace(release.DownloadUrl))
        {
            return (false, null, "此版本沒有可自動下載的更新檔，請開啟 GitHub 頁面手動下載。");
        }

        if (!IsTrustedGitHubDownloadUrl(release.DownloadUrl))
        {
            return (false, null, "安全驗證失敗：更新檔下載網址非受信任的 GitHub HTTPS 來源。");
        }

        if (string.IsNullOrWhiteSpace(release.Sha256AssetUrl) || !IsTrustedGitHubDownloadUrl(release.Sha256AssetUrl))
        {
            return (false, null, "安全驗證失敗：此版本缺少受信任的 SHA-256 校驗檔，已中止自動更新。");
        }

        var currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !File.Exists(currentExe))
        {
            return (false, null, "無法定位目前執行檔路徑。");
        }

        var exeDir = Path.GetDirectoryName(currentExe)!;
        if (!CanWriteTo(exeDir))
        {
            return (false, null, $"沒有安裝資料夾的寫入權限（{exeDir}），無法自動更新。請以系統管理員身分執行，或手動下載新版。");
        }

        var stageDir = Path.Combine(Path.GetTempPath(), $"sg_update_stage_{Guid.NewGuid():N}");
        Directory.CreateDirectory(stageDir);
        bool isZip = release.DownloadAssetName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
        var downloadPath = Path.Combine(stageDir, isZip ? "SentinelGuard-app.zip" : "SentinelGuard.exe");

        try
        {
            // Fetch & validate SHA-256 manifest first so malformed manifests fail fast
            var shaText = (await ApiHttp.GetStringAsync(release.Sha256AssetUrl, cancellationToken)).Trim();
            var expectedHash = shaText.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (!IsHexSha256(expectedHash))
            {
                TryDeleteDirectory(stageDir);
                return (false, null, "安全驗證失敗：遠端 SHA-256 校驗檔格式不正確，已中止更新。");
            }

            using (var resp = await DownloadHttp.GetAsync(release.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken))
            {
                resp.EnsureSuccessStatusCode();
                long totalBytes = resp.Content.Headers.ContentLength ?? release.AssetSizeBytes;
                await using var netStream = await resp.Content.ReadAsStreamAsync(cancellationToken);
                await using var fs = new FileStream(downloadPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536, true);

                var buf = new byte[65536];
                long downloaded = 0;
                int read;
                while ((read = await netStream.ReadAsync(buf, cancellationToken)) > 0)
                {
                    await fs.WriteAsync(buf.AsMemory(0, read), cancellationToken);
                    downloaded += read;
                    if (totalBytes > 0) onProgressPercent?.Invoke(Math.Min(92.0, downloaded * 92.0 / totalBytes));
                }
            }

            string actualHash;
            await using (var verifyStream = File.OpenRead(downloadPath))
            {
                actualHash = Convert.ToHexString(await SHA256.HashDataAsync(verifyStream, cancellationToken)).ToLowerInvariant();
                if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    TryDeleteDirectory(stageDir);
                    return (false, null, "安全驗證失敗：下載檔案 SHA-256 雜湊不符，已自動中止更新！");
                }
            }

            var payloadDir = Path.Combine(stageDir, "files");
            Directory.CreateDirectory(payloadDir);
            if (isZip)
            {
                ExtractZipSafely(downloadPath, payloadDir);
            }
            else
            {
                File.Copy(downloadPath, Path.Combine(payloadDir, "SentinelGuard.exe"), overwrite: true);
            }

            onProgressPercent?.Invoke(100.0);

            var staged = new StagedAppUpdate
            {
                Version = release.LatestVersion,
                ReleaseTag = release.ReleaseTag,
                StageDirectory = stageDir,
                PayloadDirectory = payloadDir,
                TargetExecutablePath = currentExe,
                TargetDirectory = exeDir,
                VerifiedSha256 = actualHash
            };

            return (true, staged, $"已通過 SHA-256 驗證並備妥 v{release.LatestVersion} 更新檔。");
        }
        catch (Exception ex)
        {
            TryDeleteDirectory(stageDir);
            return (false, null, $"下載或驗證更新失敗：{ex.Message}");
        }
    }

    /// <summary>
    /// Phase 2: Launches a hidden swapper script that waits for the current process to exit,
    /// replaces the app binaries (rolling back on failure), cleans up the staging directory, and relaunches.
    /// </summary>
    public (bool Success, string Message) LaunchStagedUpdate(
        StagedAppUpdate staged,
        bool relaunchMinimized = false,
        bool notifyUpdatedVersion = false)
    {
        if (staged is null ||
            string.IsNullOrWhiteSpace(staged.PayloadDirectory) ||
            !Directory.Exists(staged.PayloadDirectory) ||
            string.IsNullOrWhiteSpace(staged.TargetExecutablePath) ||
            string.IsNullOrWhiteSpace(staged.TargetDirectory))
        {
            return (false, "找不到已驗證的暫存更新檔，請重新檢查更新。");
        }

        try
        {
            var swapScriptPath = Path.Combine(Path.GetTempPath(), $"sg_apply_update_{Guid.NewGuid():N}.bat");
            var backupDir = Path.Combine(staged.StageDirectory, "backup");
            BackupFilesToBeReplaced(staged.PayloadDirectory, staged.TargetDirectory, backupDir);
            var script = BuildSwapScript(staged, backupDir, relaunchMinimized, notifyUpdatedVersion);

            File.WriteAllText(swapScriptPath, script, new UTF8Encoding(false));

            Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                // Doubled quotes: cmd strips the outer pair, so a user name containing & or () stays quoted
                Arguments = $"/c \"\"{swapScriptPath}\"\"",
                UseShellExecute = true,
                WindowStyle = ProcessWindowStyle.Hidden
            });

            return (true, $"已通過 SHA-256 驗證（v{staged.Version}），正在自動重啟套用更新...");
        }
        catch (Exception ex)
        {
            return (false, $"套用更新失敗：{ex.Message}");
        }
    }

    private static void BackupFilesToBeReplaced(string payloadDir, string targetDir, string backupDir)
    {
        Directory.CreateDirectory(backupDir);
        foreach (var file in Directory.EnumerateFiles(payloadDir, "*", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(payloadDir, file);
            var existing = Path.Combine(targetDir, relative);
            if (!File.Exists(existing)) continue;
            var backup = Path.Combine(backupDir, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(backup)!);
            File.Copy(existing, backup, overwrite: true);
        }
    }

    /// <summary>
    /// Builds the batch script that swaps the binaries once this process has exited. If the copy keeps failing it
    /// removes the files only the new version has, puts the previous files back, and relaunches with --update-failed
    /// instead of claiming success. Call it before the copy: the new files are those not yet in the target.
    /// The removal and restore repeat while a new file is still there, at most maxAttempts times.
    /// </summary>
    public static string BuildSwapScript(
        StagedAppUpdate staged,
        string backupDirectory,
        bool relaunchMinimized,
        bool notifyUpdatedVersion,
        int maxAttempts = 20)
    {
        static string Esc(string p) => p.Replace("%", "%%");

        const string xcopy = "\"%SystemRoot%\\System32\\xcopy.exe\" /e /y /r /q /i";
        const string sleep = "\"%SystemRoot%\\System32\\ping.exe\" -n 2 127.0.0.1 >nul";
        var target = Esc(Path.TrimEndingDirectorySeparator(staged.TargetDirectory));
        var runtimeDir = Path.Combine(staged.TargetDirectory, "runtime");

        // A leftover new file (e.g. hostfxr.dll) can stop the restored version from starting
        // A path that is a folder in the target is skipped: del on a folder deletes the files in it
        var addedFiles = Directory.EnumerateFiles(staged.PayloadDirectory, "*", SearchOption.AllDirectories)
            .Select(file => Path.Combine(staged.TargetDirectory, Path.GetRelativePath(staged.PayloadDirectory, file)))
            .Where(destination => !File.Exists(destination) && !Directory.Exists(destination))
            .Select(Esc)
            .ToList();

        List<string> lines =
        [
            "@echo off",
            "chcp 65001 >nul",
            "set /a attempts=0",
            sleep,
            ":retry",
            $"{xcopy} \"{Esc(staged.PayloadDirectory)}\\*\" \"{target}\\\" >nul 2>&1",
            "if not errorlevel 1 goto success",
            "set /a attempts+=1",
            $"if %attempts% GEQ {maxAttempts} goto failed",
            sleep,
            "goto retry",
            ":failed",
            "set /a attempts=0",
            ":rollback",
            .. addedFiles.Select(file => $"del /f /q \"{file}\" >nul 2>&1"),
            // /c: one file that is still locked must not leave the ones after it at the new version
            $"{xcopy} /c \"{Esc(backupDirectory)}\\*\" \"{target}\\\" >nul 2>&1",
            "set \"leftover=\"",
            .. addedFiles.Select(file => $"if exist \"{file}\" set \"leftover=1\""),
            "if not defined leftover goto report",
            "set /a attempts+=1",
            $"if %attempts% GEQ {maxAttempts} goto report",
            sleep,
            "goto rollback",
            ":report",
            $"set \"RELAUNCH_ARGS={BuildRelaunchArguments(relaunchMinimized, failedVersion: staged.Version)}\"",
            "goto relaunch",
            ":success",
            $"set \"RELAUNCH_ARGS={BuildRelaunchArguments(relaunchMinimized, notifyUpdatedVersion ? staged.Version : null)}\"",
            ":relaunch",
            $"rmdir /s /q \"{Esc(staged.StageDirectory)}\" >nul 2>&1"
        ];

        if (Directory.Exists(runtimeDir))
        {
            lines.Add($"set \"DOTNET_ROOT={Esc(runtimeDir)}\"");
            lines.Add("set \"DOTNET_MULTILEVEL_LOOKUP=0\"");
        }

        lines.Add($"start \"\" \"{Esc(staged.TargetExecutablePath)}\" %RELAUNCH_ARGS%");
        lines.Add("del \"%~f0\"");
        return string.Join("\r\n", lines) + "\r\n";
    }

    public static void CleanupStagedUpdate(StagedAppUpdate? staged)
    {
        if (staged is not null && !string.IsNullOrWhiteSpace(staged.StageDirectory))
        {
            TryDeleteDirectory(staged.StageDirectory);
        }
    }

    public async Task<(bool Success, string Message)> DownloadAndStageUpdateAsync(
        AppUpdateCheckResult release,
        Action<double>? onProgressPercent = null,
        CancellationToken cancellationToken = default)
    {
        var (ok, staged, msg) = await StageUpdateAsync(release, onProgressPercent, cancellationToken);
        if (!ok || staged is null)
        {
            return (false, msg);
        }

        var (launched, launchMsg) = LaunchStagedUpdate(staged, relaunchMinimized: false, notifyUpdatedVersion: false);
        if (!launched)
        {
            CleanupStagedUpdate(staged);
            return (false, launchMsg);
        }

        return (true, launchMsg);
    }

    private static bool IsHexSha256(string s)
    {
        if (s.Length != 64) return false;
        foreach (char c in s)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            {
                return false;
            }
        }
        return true;
    }

    private static void ExtractZipSafely(string zipPath, string destinationDir)
    {
        string destFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(destinationDir)) + Path.DirectorySeparatorChar;
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.FullName)) continue;
            string outPath = Path.GetFullPath(Path.Combine(destFull, entry.FullName));
            if (!outPath.StartsWith(destFull, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"安全攔截：更新壓縮檔包含非法路徑穿越項目 ({entry.FullName})。");
            }

            if (entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\'))
            {
                Directory.CreateDirectory(outPath);
                continue;
            }

            var parent = Path.GetDirectoryName(outPath);
            if (!string.IsNullOrEmpty(parent))
            {
                Directory.CreateDirectory(parent);
            }
            entry.ExtractToFile(outPath, overwrite: true);
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
        }
        catch { }
    }
}
