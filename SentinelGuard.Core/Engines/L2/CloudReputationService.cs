using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L2;

/// <summary>
/// Privacy-First (Hash-Only) Cloud Threat Reputation Service.
/// NEVER uploads user files — only queries SHA-256 hash against:
/// 1. abuse.ch MalwareBazaar (optional, requires a free abuse.ch Auth-Key: anonymous queries are rejected)
/// 2. VirusTotal v3 (optional, requires user-provided API key)
/// </summary>
public sealed class CloudReputationService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(8)
    };

    private const int MaxCacheEntries = 10_000;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<string, (EvidenceItem? Result, DateTime CachedAtUtc)> _memoryCache = new(StringComparer.OrdinalIgnoreCase);

    public async Task<EvidenceItem?> LookupHashAsync(string sha256, string? virusTotalApiKey = null, string? abuseChAuthKey = null, CancellationToken cancellationToken = default)
    {
        if (!IsValidSha256(sha256)) return null;

        string normalizedHash = sha256.Trim().ToLowerInvariant();
        bool hasVtKey = !string.IsNullOrWhiteSpace(virusTotalApiKey);
        bool hasMbKey = !string.IsNullOrWhiteSpace(abuseChAuthKey);
        if (!hasVtKey && !hasMbKey) return null;
        string cacheKey = $"{normalizedHash}|{(hasMbKey ? "mb" : "")}{(hasVtKey ? "vt" : "")}";

        var now = DateTime.UtcNow;
        if (_memoryCache.TryGetValue(cacheKey, out var cached) && (now - cached.CachedAtUtc) < CacheTtl)
        {
            return cached.Result;
        }

        // Only a configured source can make the outcome inconclusive. Otherwise a VirusTotal "not found" would
        // never be cached and every rescan would burn the user's small daily quota.
        EvidenceItem? result = null;
        bool definitive = true;
        if (hasMbKey)
        {
            (result, definitive) = await QueryMalwareBazaarAsync(normalizedHash, abuseChAuthKey!.Trim(), cancellationToken);
        }

        if (result is null && hasVtKey)
        {
            var (vtResult, vtDefinitive) = await QueryVirusTotalAsync(normalizedHash, virusTotalApiKey!.Trim(), cancellationToken);
            result = vtResult;
            definitive = definitive && vtDefinitive;
        }

        // Only cache positive hits or definitive negative responses (never poison cache on offline/transient errors)
        if (result is not null || definitive)
        {
            if (_memoryCache.Count >= MaxCacheEntries)
            {
                PruneCache(now);
            }
            _memoryCache[cacheKey] = (result, now);
        }

        return result;
    }

    private void PruneCache(DateTime nowUtc)
    {
        foreach (var kv in _memoryCache)
        {
            if ((nowUtc - kv.Value.CachedAtUtc) >= CacheTtl)
            {
                _memoryCache.TryRemove(kv.Key, out _);
            }
        }

        if (_memoryCache.Count >= MaxCacheEntries)
        {
            _memoryCache.Clear();
        }
    }

    private static bool IsValidSha256(string? hash)
    {
        if (string.IsNullOrWhiteSpace(hash)) return false;
        var span = hash.AsSpan().Trim();
        if (span.Length != 64) return false;
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex) return false;
        }
        return true;
    }

    private static async Task<(EvidenceItem? Hit, bool Definitive)> QueryMalwareBazaarAsync(string sha256, string authKey, CancellationToken cancellationToken)
    {
        try
        {
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["query"] = "get_info",
                ["hash"] = sha256
            });

            using var req = new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/") { Content = content };
            req.Headers.Add("Auth-Key", authKey);

            using var resp = await Http.SendAsync(req, cancellationToken);
            if (!resp.IsSuccessStatusCode) return (null, false);

            var json = await resp.Content.ReadAsStringAsync(cancellationToken);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string queryStatus = root.TryGetProperty("query_status", out var status) ? status.GetString() ?? "" : "";
            if (string.Equals(queryStatus, "ok", StringComparison.OrdinalIgnoreCase) &&
                root.TryGetProperty("data", out var data) &&
                data.ValueKind == JsonValueKind.Array &&
                data.GetArrayLength() > 0)
            {
                var first = data[0];
                string signature = first.TryGetProperty("signature", out var sigProp) && sigProp.ValueKind == JsonValueKind.String
                    ? sigProp.GetString() ?? "KnownMalware"
                    : "KnownMalware";

                return (new EvidenceItem
                {
                    Layer = "L2-Cloud",
                    Engine = "MalwareBazaar (Hash-Only)",
                    RuleName = signature,
                    Description = $"雲端威脅情報 (MalwareBazaar) 確認此雜湊為已知惡意樣本: {signature}",
                    ScoreDelta = 95,
                    Details = $"僅查詢 SHA-256 ({sha256[..16]}...)，未上傳原始檔案"
                }, true);
            }

            bool isHashNotFound = string.Equals(queryStatus, "hash_not_found", StringComparison.OrdinalIgnoreCase);
            return (null, isHashNotFound);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Network offline or API rate limit — fail gracefully without poisoning cache
            return (null, false);
        }
    }

    private static async Task<(EvidenceItem? Hit, bool Definitive)> QueryVirusTotalAsync(string sha256, string apiKey, CancellationToken cancellationToken)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256}");
            req.Headers.Add("x-apikey", apiKey);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await Http.SendAsync(req, cancellationToken);
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return (null, true);
            if (!resp.IsSuccessStatusCode) return (null, false);

            var json = await resp.Content.ReadAsStringAsync(cancellationToken);
            using var doc = JsonDocument.Parse(json);

            if (doc.RootElement.TryGetProperty("data", out var data) &&
                data.TryGetProperty("attributes", out var attrs) &&
                attrs.TryGetProperty("last_analysis_stats", out var stats))
            {
                int malicious = stats.TryGetProperty("malicious", out var m) && m.TryGetInt32(out var mv) ? mv : 0;
                int suspicious = stats.TryGetProperty("suspicious", out var s) && s.TryGetInt32(out var sv) ? sv : 0;

                if (malicious >= 3)
                {
                    return (new EvidenceItem
                    {
                        Layer = "L2-Cloud",
                        Engine = "VirusTotal (Hash-Only)",
                        RuleName = $"VT_Malicious_{malicious}_Engines",
                        Description = $"VirusTotal 有 {malicious} 個防毒引擎判定此檔案為惡意（另有 {suspicious} 個可疑）",
                        ScoreDelta = Math.Min(95, 50 + malicious * 5),
                        Details = $"僅查詢 SHA-256 ({sha256[..16]}...)，未上傳原始檔案"
                    }, true);
                }

                return (null, true);
            }

            return (null, false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Offline or invalid key
            return (null, false);
        }
    }
}
