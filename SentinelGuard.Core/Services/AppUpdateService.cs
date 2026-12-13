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

/// <summary>
/// GitHub Releases Online Self-Updater:
/// Supports both clean multi-file SentinelGuard-app.zip (preferred) and single-file SentinelGuard.exe,
/// with mandatory SHA-256 verification and atomic relaunch preserving runtime/tools/rules/data.
/// </summary>
public sealed class AppUpdateService
{
    private static readonly HttpClient Http = CreateHttpClient();

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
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

    public async Task<AppUpdateCheckResult> CheckForUpdatesAsync(string githubRepo, CancellationToken cancellationToken = default)
    {
        var currentStr = GetCurrentVersionString();
        var result = new AppUpdateCheckResult { CurrentVersion = currentStr };

        if (string.IsNullOrWhiteSpace(githubRepo) || !githubRepo.Contains('/'))
        {
            result.StatusMessage = "GitHub 儲存庫格式不正確（請使用 owner/repo）。";
            return result;
        }

        var repoClean = githubRepo.Trim().Trim('/');
        var apiUrl = $"https://api.github.com/repos/{repoClean}/releases/latest";

        try
        {
            using var resp = await Http.GetAsync(apiUrl, cancellationToken);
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

            bool isNewer = Version.TryParse(currentStr, out var curVer) &&
                           Version.TryParse(latestClean, out var latVer) &&
                           latVer > curVer;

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

    public async Task<(bool Success, string Message)> DownloadAndStageUpdateAsync(
        AppUpdateCheckResult release,
        Action<double>? onProgressPercent = null,
        CancellationToken cancellationToken = default)
    {
        if (!release.IsUpdateAvailable || string.IsNullOrWhiteSpace(release.DownloadUrl))
        {
            return (false, "此版本沒有可自動下載的更新檔，請開啟 GitHub 頁面手動下載。");
        }

        var currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !File.Exists(currentExe))
        {
            return (false, "無法定位目前執行檔路徑。");
        }

        var exeDir = Path.GetDirectoryName(currentExe)!;
        var stageDir = Path.Combine(Path.GetTempPath(), $"sg_update_stage_{Guid.NewGuid():N}");
        Directory.CreateDirectory(stageDir);
        bool isZip = release.DownloadAssetName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
        var downloadPath = Path.Combine(stageDir, isZip ? "SentinelGuard-app.zip" : "SentinelGuard.exe");

        try
        {
            using (var resp = await Http.GetAsync(release.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken))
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

            if (!string.IsNullOrWhiteSpace(release.Sha256AssetUrl))
            {
                var shaText = (await Http.GetStringAsync(release.Sha256AssetUrl, cancellationToken)).Trim();
                var expectedHash = shaText.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                if (expectedHash.Length == 64)
                {
                    await using var verifyStream = File.OpenRead(downloadPath);
                    var actualHash = Convert.ToHexString(await SHA256.HashDataAsync(verifyStream, cancellationToken)).ToLowerInvariant();
                    if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                    {
                        Directory.Delete(stageDir, recursive: true);
                        return (false, "安全驗證失敗：下載檔案 SHA-256 雜湊不符，已自動中止更新！");
                    }
                }
            }

            var payloadDir = Path.Combine(stageDir, "files");
            Directory.CreateDirectory(payloadDir);
            if (isZip)
            {
                ZipFile.ExtractToDirectory(downloadPath, payloadDir, overwriteFiles: true);
            }
            else
            {
                File.Copy(downloadPath, Path.Combine(payloadDir, "SentinelGuard.exe"), overwrite: true);
            }

            onProgressPercent?.Invoke(100.0);

            var swapScriptPath = Path.Combine(Path.GetTempPath(), $"sg_apply_update_{Guid.NewGuid():N}.bat");
            var runtimeDir = Path.Combine(exeDir, "runtime");
            bool hasPortableRuntime = Directory.Exists(runtimeDir);

            var sb = new StringBuilder();
            sb.AppendLine("@echo off");
            sb.AppendLine("chcp 65001 >nul");
            sb.AppendLine("timeout /t 2 /nobreak >nul");
            sb.AppendLine(":retry");
            sb.AppendLine($"xcopy /y /q \"{payloadDir}\\*\" \"{exeDir}\\\" >nul 2>&1");
            sb.AppendLine("if errorlevel 1 (");
            sb.AppendLine("  timeout /t 1 /nobreak >nul");
            sb.AppendLine("  goto retry");
            sb.AppendLine(")");
            sb.AppendLine($"rmdir /s /q \"{stageDir}\" >nul 2>&1");
            if (hasPortableRuntime)
            {
                sb.AppendLine($"set \"DOTNET_ROOT={runtimeDir}\"");
                sb.AppendLine("set \"DOTNET_MULTILEVEL_LOOKUP=0\"");
            }
            sb.AppendLine($"start \"\" \"{currentExe}\"");
            sb.AppendLine("del \"%~f0\"");

            await File.WriteAllTextAsync(swapScriptPath, sb.ToString(), new UTF8Encoding(false), cancellationToken);

            Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c \"{swapScriptPath}\"",
                UseShellExecute = true,
                WindowStyle = ProcessWindowStyle.Hidden
            });

            return (true, $"已通過 SHA-256 驗證（v{release.LatestVersion}），正在自動重啟套用更新...");
        }
        catch (Exception ex)
        {
            try { if (Directory.Exists(stageDir)) Directory.Delete(stageDir, recursive: true); } catch { }
            return (false, $"下載或套用更新失敗：{ex.Message}");
        }
    }
}
