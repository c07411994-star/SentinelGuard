using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L3;

/// <summary>
/// L3 Sigma-style Behavioral Detection Rule Engine.
/// Evaluates Sysmon events (Event ID 1, 10, 11, 13) and User-mode Process events
/// against MITRE ATT&CK mapped rules.
/// </summary>
public sealed class SigmaRuleEngine
{
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };
    private volatile IReadOnlyList<SigmaBehaviorRule> _rules = [];

    public string RulesFilePath { get; }
    public IReadOnlyList<SigmaBehaviorRule> Rules => _rules;

    public SigmaRuleEngine(string rulesFilePath)
    {
        RulesFilePath = rulesFilePath;
        ReloadRules();
    }

    public void ReloadRules()
    {
        if (string.IsNullOrWhiteSpace(RulesFilePath) || !File.Exists(RulesFilePath))
        {
            _rules = [];
            return;
        }

        try
        {
            var json = File.ReadAllText(RulesFilePath);
            var loaded = JsonSerializer.Deserialize<List<SigmaBehaviorRule>>(json, JsonOpts);
            if (loaded is null)
            {
                return;
            }

            var sanitized = new List<SigmaBehaviorRule>(loaded.Count);
            foreach (var rule in loaded)
            {
                if (rule is null) continue;
                rule.Id ??= string.Empty;
                rule.Name ??= string.Empty;
                rule.MitreTechnique ??= string.Empty;
                rule.Description ??= string.Empty;
                rule.EventIds ??= [];
                rule.ParentImageContainsAny = SanitizeNeedles(rule.ParentImageContainsAny);
                rule.ImageContainsAny = SanitizeNeedles(rule.ImageContainsAny);
                rule.CommandLineContainsAny = SanitizeNeedles(rule.CommandLineContainsAny);
                rule.CommandLineContainsAll = SanitizeNeedles(rule.CommandLineContainsAll);
                rule.TargetObjectContainsAny = SanitizeNeedles(rule.TargetObjectContainsAny);

                // Ignore completely unconstrained rules that would match every event on the OS
                bool hasAnyCondition =
                    rule.ParentImageContainsAny.Count > 0 ||
                    rule.ImageContainsAny.Count > 0 ||
                    rule.CommandLineContainsAny.Count > 0 ||
                    rule.CommandLineContainsAll.Count > 0 ||
                    rule.TargetObjectContainsAny.Count > 0;

                if (hasAnyCondition)
                {
                    sanitized.Add(rule);
                }
            }

            // Atomic snapshot swap — thread-safe against concurrent Evaluate()
            _rules = sanitized;
        }
        catch
        {
            // Keep resilient (preserve existing valid rules if user edits JSON with syntax error)
        }
    }

    public List<BehaviorAlert> Evaluate(BehaviorEventData ev)
    {
        var alerts = new List<BehaviorAlert>();
        if (ev is null) return alerts;

        var snapshot = _rules;
        foreach (var rule in snapshot)
        {
            if (IsMatch(rule, ev))
            {
                alerts.Add(new BehaviorAlert
                {
                    TimestampUtc = ev.TimestampUtc,
                    Source = ev.Source ?? string.Empty,
                    EventId = ev.EventId,
                    RuleId = rule.Id,
                    RuleName = rule.Name,
                    MitreTechnique = rule.MitreTechnique,
                    Severity = rule.Severity,
                    Description = rule.Description,
                    ProcessId = ev.ProcessId,
                    ProcessName = SafeFileName(ev.Image),
                    ImagePath = ev.Image ?? string.Empty,
                    ParentProcessName = SafeFileName(ev.ParentImage),
                    CommandLine = ev.CommandLine ?? string.Empty,
                    TargetObject = ev.TargetObject ?? string.Empty
                });
            }
        }
        return alerts;
    }

    private static List<string> SanitizeNeedles(List<string>? needles)
    {
        if (needles is null || needles.Count == 0) return [];
        var clean = new List<string>(needles.Count);
        foreach (var n in needles)
        {
            if (!string.IsNullOrEmpty(n))
            {
                clean.Add(n);
            }
        }
        return clean;
    }

    private static string SafeFileName(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        try
        {
            return Path.GetFileName(path);
        }
        catch
        {
            int idx = path.LastIndexOfAny(['\\', '/']);
            return idx >= 0 && idx + 1 < path.Length ? path[(idx + 1)..] : path;
        }
    }

    private static bool IsMatch(SigmaBehaviorRule rule, BehaviorEventData ev)
    {
        if (rule.EventIds is { Count: > 0 } && !rule.EventIds.Contains(ev.EventId))
        {
            return false;
        }

        if (rule.ParentImageContainsAny is { Count: > 0 } &&
            !ContainsAny(ev.ParentImage, rule.ParentImageContainsAny))
        {
            return false;
        }

        if (rule.ImageContainsAny is { Count: > 0 } &&
            !ContainsAny(ev.Image, rule.ImageContainsAny))
        {
            return false;
        }

        if (rule.CommandLineContainsAny is { Count: > 0 } &&
            !ContainsAny(ev.CommandLine, rule.CommandLineContainsAny))
        {
            return false;
        }

        if (rule.CommandLineContainsAll is { Count: > 0 } &&
            !ContainsAll(ev.CommandLine, rule.CommandLineContainsAll))
        {
            return false;
        }

        if (rule.TargetObjectContainsAny is { Count: > 0 } &&
            !ContainsAny(ev.TargetObject, rule.TargetObjectContainsAny))
        {
            return false;
        }

        return true;
    }

    private static bool ContainsAny(string? haystack, List<string> needles)
    {
        if (string.IsNullOrEmpty(haystack)) return false;
        foreach (var needle in needles)
        {
            if (!string.IsNullOrEmpty(needle) && haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool ContainsAll(string? haystack, List<string> needles)
    {
        if (string.IsNullOrEmpty(haystack)) return false;
        foreach (var needle in needles)
        {
            if (string.IsNullOrEmpty(needle)) continue;
            if (!haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }
}
