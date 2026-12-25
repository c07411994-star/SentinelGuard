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
        public string EngineStamp { get; set; } = string.Empty;
        public string ClamDbStamp { get; set; } = string.Empty;
    }

    /// <summary>Stored for verdicts where ClamAV is deliberately not consulted (trusted signature, media).</summary>
    public const string ClamNotApplicable = "n/a";

    private const int MaxEntries = 50_000;
    private static readonly TimeSpan EntryTtl = TimeSpan.FromDays(7);

    private readonly ConcurrentDictionary<string, CacheEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _saveLock = new();
    private long _writeVersion;
    private long _flushedVersion;
    private int _disposed;
    private readonly Timer _flushTimer;

    public string DatabasePath { get; }

    public ScanCacheService(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        DatabasePath = Path.Combine(dataDirectory, "scan_cache.json");
        LoadFromDisk();
        _flushTimer = new Timer(_ =>
        {
            if (Volatile.Read(ref _disposed) == 0)
            {
                FlushIfDirty();
            }
        }, null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30));
    }

    /// <param name="engineStamp">Identifies the current rules and engine settings; a verdict from any other set is stale.</param>
    /// <param name="requiredClamDbStamp">
    /// When ClamAV can scan right now, the current database stamp: verdicts reached without ClamAV or with an older
    /// database are then rejected. Null accepts them.
    /// </param>
    public bool TryGetCachedCleanReport(
        string filePath,
        long fileSize,
        long lastWriteUtcTicks,
        out FileScanReport? report,
        string engineStamp = "",
        string? requiredClamDbStamp = null)
    {
        report = null;
        if (string.IsNullOrWhiteSpace(filePath) || fileSize < 0)
        {
            return false;
        }

        if (!_entries.TryGetValue(filePath, out var entry) || entry is null)
        {
            return false;
        }

        if (entry.FileSize != fileSize || entry.LastWriteUtcTicks != lastWriteUtcTicks || entry.ThreatLevel != 0)
        {
            return false;
        }

        if (!string.Equals(entry.EngineStamp ?? string.Empty, engineStamp, StringComparison.Ordinal) ||
            (requiredClamDbStamp is not null &&
             entry.ClamDbStamp != ClamNotApplicable &&
             !string.Equals(entry.ClamDbStamp, requiredClamDbStamp, StringComparison.Ordinal)))
        {
            return false;
        }

        if (!IsValidAndFresh(entry.CachedAtUtcTicks, DateTime.UtcNow))
        {
            _entries.TryRemove(filePath, out _);
            Interlocked.Increment(ref _writeVersion);
            return false;
        }

        report = new FileScanReport
        {
            FilePath = filePath,
            FileSize = fileSize,
            Sha256 = entry.Sha256 ?? string.Empty,
            IsSigned = entry.IsSigned,
            IsSignatureValid = entry.IsSignatureValid,
            SignerName = entry.SignerName ?? string.Empty,
            Entropy = entry.Entropy,
            RiskScore = entry.RiskScore,
            ThreatLevel = (ThreatLevel)entry.ThreatLevel,
            FromCache = true,
            ScannedAtUtc = DateTime.UtcNow
        };
        return true;
    }

    public void UpsertCleanReport(FileScanReport report, long lastWriteUtcTicks, string engineStamp = "", string clamDbStamp = "")
    {
        if (report is null ||
            string.IsNullOrWhiteSpace(report.FilePath) ||
            report.ThreatLevel != ThreatLevel.Clean ||
            report.IsIncomplete ||
            report.NotScanned)
        {
            return;
        }

        _entries[report.FilePath] = new CacheEntry
        {
            FileSize = report.FileSize,
            LastWriteUtcTicks = lastWriteUtcTicks,
            Sha256 = report.Sha256 ?? string.Empty,
            IsSigned = report.IsSigned,
            IsSignatureValid = report.IsSignatureValid,
            SignerName = report.SignerName ?? string.Empty,
            Entropy = report.Entropy,
            RiskScore = report.RiskScore,
            ThreatLevel = (int)report.ThreatLevel,
            CachedAtUtcTicks = DateTime.UtcNow.Ticks,
            EngineStamp = engineStamp,
            ClamDbStamp = clamDbStamp
        };
        Interlocked.Increment(ref _writeVersion);
    }

    public long GetEntryCount() => _entries.Count;

    public void Clear()
    {
        _entries.Clear();
        Interlocked.Increment(ref _writeVersion);
        FlushIfDirty();
    }

    private void LoadFromDisk()
    {
        if (!File.Exists(DatabasePath)) return;
        try
        {
            var json = File.ReadAllText(DatabasePath);
            var map = JsonSerializer.Deserialize<Dictionary<string, CacheEntry?>>(json);
            if (map is null) return;

            var nowUtc = DateTime.UtcNow;
            bool pruned = false;
            foreach (var kv in map)
            {
                if (string.IsNullOrWhiteSpace(kv.Key) || kv.Value is null || kv.Value.ThreatLevel != 0)
                {
                    pruned = true;
                    continue;
                }
                if (!IsValidAndFresh(kv.Value.CachedAtUtcTicks, nowUtc))
                {
                    pruned = true;
                    continue;
                }
                _entries[kv.Key] = kv.Value;
            }

            if (pruned)
            {
                Interlocked.Increment(ref _writeVersion);
            }
        }
        catch
        {
            // Ignore corrupted cache file and rebuild cleanly
            _entries.Clear();
        }
    }

    public void FlushIfDirty()
    {
        if (Interlocked.Read(ref _writeVersion) == Interlocked.Read(ref _flushedVersion))
        {
            return;
        }

        lock (_saveLock)
        {
            long targetVersion = Interlocked.Read(ref _writeVersion);
            if (targetVersion == Interlocked.Read(ref _flushedVersion))
            {
                return;
            }

            string? tmpPath = null;
            try
            {
                PruneExpiredAndBounded();

                var snapshot = new Dictionary<string, CacheEntry>(_entries, StringComparer.OrdinalIgnoreCase);
                var dir = Path.GetDirectoryName(DatabasePath);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                tmpPath = $"{DatabasePath}.{Guid.NewGuid():N}.tmp";
                var json = JsonSerializer.Serialize(snapshot);
                File.WriteAllText(tmpPath, json);
                File.Move(tmpPath, DatabasePath, overwrite: true);
                tmpPath = null;

                Interlocked.Exchange(ref _flushedVersion, targetVersion);
            }
            catch
            {
                // Non-fatal
            }
            finally
            {
                if (tmpPath is not null)
                {
                    try { File.Delete(tmpPath); } catch { }
                }
            }
        }
    }

    private void PruneExpiredAndBounded()
    {
        var nowUtc = DateTime.UtcNow;
        foreach (var kv in _entries)
        {
            if (kv.Value is null || !IsValidAndFresh(kv.Value.CachedAtUtcTicks, nowUtc))
            {
                _entries.TryRemove(kv.Key, out _);
            }
        }

        int overflow = _entries.Count - MaxEntries;
        if (overflow > 0)
        {
            var oldestKeys = _entries
                .OrderBy(kv => kv.Value.CachedAtUtcTicks)
                .Take(overflow)
                .Select(kv => kv.Key)
                .ToList();
            foreach (var key in oldestKeys)
            {
                _entries.TryRemove(key, out _);
            }
        }
    }

    private static bool IsValidAndFresh(long ticks, DateTime nowUtc)
    {
        if (ticks < DateTime.MinValue.Ticks || ticks > DateTime.MaxValue.Ticks)
        {
            return false;
        }

        var cachedAt = new DateTime(ticks, DateTimeKind.Utc);
        var age = nowUtc - cachedAt;
        return age <= EntryTtl && age >= TimeSpan.FromHours(-1);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _flushTimer.Dispose();
        FlushIfDirty();
    }
}
