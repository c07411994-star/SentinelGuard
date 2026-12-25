using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Services;

public sealed class SettingsService
{
    private readonly string _settingsFile;
    private readonly object _lock = new();
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public AppSettings Current { get; private set; }

    public SettingsService(string appDataDirectory)
    {
        Directory.CreateDirectory(appDataDirectory);
        _settingsFile = Path.Combine(appDataDirectory, "settings.json");
        Current = Load();
    }

    private AppSettings Load()
    {
        lock (_lock)
        {
            if (!File.Exists(_settingsFile))
            {
                var defaults = Sanitize(AppSettings.CreateDefault());
                SaveUnsafe(defaults);
                return defaults;
            }

            try
            {
                var json = File.ReadAllText(_settingsFile);
                var parsed = JsonSerializer.Deserialize<AppSettings>(json);
                return Sanitize(parsed ?? AppSettings.CreateDefault());
            }
            catch
            {
                // Preserve corrupted file for diagnostics and recover cleanly with defaults
                try
                {
                    File.Copy(_settingsFile, _settingsFile + ".corrupt", overwrite: true);
                }
                catch { }

                var defaults = Sanitize(AppSettings.CreateDefault());
                try { SaveUnsafe(defaults); } catch { }
                return defaults;
            }
        }
    }

    public void Save(AppSettings? settings = null)
    {
        lock (_lock)
        {
            if (settings is not null)
            {
                Current = Sanitize(settings);
            }
            else
            {
                Current = Sanitize(Current);
            }

            SaveUnsafe(Current);
        }
    }

    private void SaveUnsafe(AppSettings settings)
    {
        var dir = Path.GetDirectoryName(_settingsFile);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(settings, JsonOpts);
        var tmpPath = $"{_settingsFile}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tmpPath, json);
            File.Move(tmpPath, _settingsFile, overwrite: true);
            tmpPath = string.Empty;
        }
        finally
        {
            if (!string.IsNullOrEmpty(tmpPath))
            {
                try { File.Delete(tmpPath); } catch { }
            }
        }
    }

    private static AppSettings Sanitize(AppSettings s)
    {
        s.MonitoredFolders = (s.MonitoredFolders ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        s.ExcludedPaths = (s.ExcludedPaths ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        s.GitHubUpdateRepo = string.IsNullOrWhiteSpace(s.GitHubUpdateRepo)
            ? "c07411994-star/SentinelGuard"
            : s.GitHubUpdateRepo.Trim();
        s.ClamdHost = string.IsNullOrWhiteSpace(s.ClamdHost) ? "127.0.0.1" : s.ClamdHost.Trim();
        s.ClamdPort = s.ClamdPort is >= 1 and <= 65535 ? s.ClamdPort : 3310;
        s.MaxScanFileSizeMb = Math.Clamp(s.MaxScanFileSizeMb <= 0 ? 100 : s.MaxScanFileSizeMb, 1, 2048);
        s.AutoQuarantineThreshold = Math.Clamp(s.AutoQuarantineThreshold, 15, 100);
        s.AutoUpdateIntervalHours = Math.Clamp(s.AutoUpdateIntervalHours <= 0 ? 12 : s.AutoUpdateIntervalHours, 4, 168);
        s.ClamdIdleSleepMinutes = Math.Clamp(s.ClamdIdleSleepMinutes, 0, 1440);
        s.VirusTotalApiKey ??= string.Empty;
        s.AbuseChAuthKey ??= string.Empty;
        s.CustomClamAvDir ??= string.Empty;
        s.CustomYaraXPath ??= string.Empty;
        return s;
    }
}
