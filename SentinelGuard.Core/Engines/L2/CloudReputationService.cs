using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L2;

/// <summary>
/// Privacy-First (Hash-Only) Cloud Threat Reputation Service.
/// NEVER uploads user files — only queries SHA-256 hash against:
/// 1. abuse.ch MalwareBazaar (free public API)
/// 2. VirusTotal v3 (optional, requires user-provided API key)
/// </summary>
public sealed class CloudReputationService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(8)
    };

    private readonly ConcurrentDictionary<string, EvidenceItem?> _memoryCache = new(StringComparer.OrdinalIgnoreCase);

    public async Task<EvidenceItem?> LookupHashAsync(string sha256, string? virusTotalApiKey = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sha256)) return null;

        if (_memoryCache.TryGetValue(sha256, out var cached))
        {
            return cached;
        }

        EvidenceItem? result = await QueryMalwareBazaarAsync(sha256, cancellationToken);

        if (result is null && !string.IsNullOrWhiteSpace(virusTotalApiKey))
        {
            result = await QueryVirusTotalAsync(sha256, virusTotalApiKey.Trim(), cancellationToken);
        }

        _memoryCache[sha256] = result;
        return result;
    }

    private static async Task<EvidenceItem?> QueryMalwareBazaarAsync(string sha256, CancellationToken cancellationToken)
    {
        try
        {
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["query"] = "get_info",
                ["hash"] = sha256
            });

            using var resp = await Http.PostAsync("https://mb-api.abuse.ch/api/v1/", content, cancellationToken);
            if (!resp.IsSuccessStatusCode) return null;

            var json = await resp.Content.ReadAsStringAsync(cancellationToken);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            if (root.TryGetProperty("query_status", out var status) &&
                string.Equals(status.GetString(), "ok", StringComparison.OrdinalIgnoreCase) &&
                root.TryGetProperty("data", out var data) &&
                data.ValueKind == JsonValueKind.Array &&
                data.GetArrayLength() > 0)
            {
                var first = data[0];
                string signature = first.TryGetProperty("signature", out var sigProp) && sigProp.ValueKind == JsonValueKind.String
                    ? sigProp.GetString() ?? "KnownMalware"
                    : "KnownMalware";

                return new EvidenceItem
                {
                    Layer = "L2-Cloud",
                    Engine = "MalwareBazaar (Hash-Only)",
                    RuleName = signature,
                    Description = $"雲端威脅情報 (MalwareBazaar) 確認此雜湊為已知惡意樣本: {signature}",
                    ScoreDelta = 95,
                    Details = $"僅查詢 SHA-256 ({sha256[..16]}...)，未上傳原始檔案"
                };
            }
        }
        catch
        {
            // Network offline or API rate limit — fail gracefully
        }

        return null;
    }

    private static async Task<EvidenceItem?> QueryVirusTotalAsync(string sha256, string apiKey, CancellationToken cancellationToken)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256}");
            req.Headers.Add("x-apikey", apiKey);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            using var resp = await Http.SendAsync(req, cancellationToken);
            if (!resp.IsSuccessStatusCode) return null;

            var json = await resp.Content.ReadAsStringAsync(cancellationToken);
            using var doc = JsonDocument.Parse(json);

            if (doc.RootElement.TryGetProperty("data", out var data) &&
                data.TryGetProperty("attributes", out var attrs) &&
                attrs.TryGetProperty("last_analysis_stats", out var stats))
            {
                int malicious = stats.TryGetProperty("malicious", out var m) ? m.GetInt32() : 0;
                int suspicious = stats.TryGetProperty("suspicious", out var s) ? s.GetInt32() : 0;

                if (malicious >= 3)
                {
                    return new EvidenceItem
                    {
                        Layer = "L2-Cloud",
                        Engine = "VirusTotal (Hash-Only)",
                        RuleName = $"VT_Malicious_{malicious}_Engines",
                        Description = $"VirusTotal 有 {malicious} 個防毒引擎判定此檔案為惡意（另有 {suspicious} 個可疑）",
                        ScoreDelta = Math.Min(95, 50 + malicious * 5),
                        Details = $"僅查詢 SHA-256 ({sha256[..16]}...)，未上傳原始檔案"
                    };
                }
            }
        }
        catch
        {
            // Offline or invalid key
        }

        return null;
    }
}
