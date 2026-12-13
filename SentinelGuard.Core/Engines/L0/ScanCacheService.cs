using System.Collections.Concurrent;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L0;

/// <summary>
/// L0 Fast Filter: Zero-dependency persistent in-memory + atomic disk hash cache.
/// Maps (file path + size + last write time) to prior clean scan outcomes for sub-millisecond lookups.
/// </summary>
public sealed class ScanCacheService : IDisposable
{
    private sealed class CacheEntry
    {
        public long FileSize { get; set; }
        public long LastWriteUtcTicks { get; set; }
        public string Sha256 { get; set; } = string.Empty;
        public bool IsSigned { get; set; }
        public bool IsSignatureValid { get; set; }
        public string SignerName { get; set; } = string.Empty;
        public double Entropy { get; set; }
        public int RiskScore { get; set; }
        public int ThreatLevel { get; set; }
        public long CachedAtUtcTicks { get; set; }
    }

    private readonly ConcurrentDictionary<string, CacheEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _saveLock = new();
    private volatile bool _dirty;
    private readonly Timer _flushTimer;

    public string DatabasePath { get; }

    public ScanCacheService(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        DatabasePath = Path.Combine(dataDirectory, "scan_cache.json");
        LoadFromDisk();
        _flushTimer = new Timer(_ => FlushIfDirty(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
    }

    public bool TryGetCachedCleanReport(string filePath, long fileSize, long lastWriteUtcTicks, out FileScanReport? report)
    {
        report = null;
        if (!_entries.TryGetValue(filePath, out var entry))
        {
            return false;
        }

        if (entry.FileSize != fileSize || entry.LastWriteUtcTicks != lastWriteUtcTicks || entry.ThreatLevel != 0)
        {
            return false;
        }

        var cachedAt = new DateTime(entry.CachedAtUtcTicks, DateTimeKind.Utc);
        if ((DateTime.UtcNow - cachedAt).TotalDays > 7)
        {
            return false;
        }

        report = new FileScanReport
        {
            FilePath = filePath,
            FileSize = fileSize,
            Sha256 = entry.Sha256,
            IsSigned = entry.IsSigned,
            IsSignatureValid = entry.IsSignatureValid,
            SignerName = entry.SignerName,
            Entropy = entry.Entropy,
            RiskScore = entry.RiskScore,
            ThreatLevel = (ThreatLevel)entry.ThreatLevel,
            FromCache = true,
            ScannedAtUtc = DateTime.UtcNow
        };
        return true;
    }

    public void UpsertCleanReport(FileScanReport report, long lastWriteUtcTicks)
    {
        if (report.ThreatLevel != ThreatLevel.Clean || !string.IsNullOrEmpty(report.ErrorMessage))
        {
            return;
        }

        _entries[report.FilePath] = new CacheEntry
        {
            FileSize = report.FileSize,
            LastWriteUtcTicks = lastWriteUtcTicks,
            Sha256 = report.Sha256,
            IsSigned = report.IsSigned,
            IsSignatureValid = report.IsSignatureValid,
            SignerName = report.SignerName ?? string.Empty,
            Entropy = report.Entropy,
            RiskScore = report.RiskScore,
            ThreatLevel = (int)report.ThreatLevel,
            CachedAtUtcTicks = DateTime.UtcNow.Ticks
        };
        _dirty = true;
    }

    public long GetEntryCount() => _entries.Count;

    public void Clear()
    {
        _entries.Clear();
        _dirty = true;
        FlushIfDirty();
    }

    private void LoadFromDisk()
    {
        if (!File.Exists(DatabasePath)) return;
        try
        {
            var json = File.ReadAllText(DatabasePath);
            var map = JsonSerializer.Deserialize<Dictionary<string, CacheEntry>>(json);
            if (map is null) return;
            foreach (var kv in map)
            {
                _entries[kv.Key] = kv.Value;
            }
        }
        catch
        {
            // Ignore corrupted cache file and rebuild cleanly
        }
    }

    public void FlushIfDirty()
    {
        if (!_dirty) return;
        lock (_saveLock)
        {
            if (!_dirty) return;
            try
            {
                var snapshot = new Dictionary<string, CacheEntry>(_entries, StringComparer.OrdinalIgnoreCase);
                var tmpPath = DatabasePath + ".tmp";
                var json = JsonSerializer.Serialize(snapshot);
                File.WriteAllText(tmpPath, json);
                File.Move(tmpPath, DatabasePath, overwrite: true);
                _dirty = false;
            }
            catch
            {
                // Non-fatal
            }
        }
    }

    public void Dispose()
    {
        _flushTimer.Dispose();
        FlushIfDirty();
    }
}
