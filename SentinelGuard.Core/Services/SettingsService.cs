using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Services;

public sealed class SettingsService
{
    private readonly string _settingsFile;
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
        if (!File.Exists(_settingsFile))
        {
            var defaults = AppSettings.CreateDefault();
            Save(defaults);
            return defaults;
        }

        try
        {
            var json = File.ReadAllText(_settingsFile);
            return JsonSerializer.Deserialize<AppSettings>(json) ?? AppSettings.CreateDefault();
        }
        catch
        {
            return AppSettings.CreateDefault();
        }
    }

    public void Save(AppSettings? settings = null)
    {
        if (settings is not null)
        {
            Current = settings;
        }

        var json = JsonSerializer.Serialize(Current, JsonOpts);
        File.WriteAllText(_settingsFile, json);
    }
}
