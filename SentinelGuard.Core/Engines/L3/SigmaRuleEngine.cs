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
    private readonly List<SigmaBehaviorRule> _rules = [];
    public string RulesFilePath { get; }
    public IReadOnlyList<SigmaBehaviorRule> Rules => _rules;

    public SigmaRuleEngine(string rulesFilePath)
    {
        RulesFilePath = rulesFilePath;
        ReloadRules();
    }

    public void ReloadRules()
    {
        _rules.Clear();
        if (!File.Exists(RulesFilePath)) return;

        try
        {
            var json = File.ReadAllText(RulesFilePath);
            var loaded = JsonSerializer.Deserialize<List<SigmaBehaviorRule>>(json, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });
            if (loaded is not null)
            {
                _rules.AddRange(loaded);
            }
        }
        catch
        {
            // Keep resilient if user edits JSON with syntax error
        }
    }

    public List<BehaviorAlert> Evaluate(BehaviorEventData ev)
    {
        var alerts = new List<BehaviorAlert>();
        foreach (var rule in _rules)
        {
            if (IsMatch(rule, ev))
            {
                alerts.Add(new BehaviorAlert
                {
                    TimestampUtc = ev.TimestampUtc,
                    Source = ev.Source,
                    EventId = ev.EventId,
                    RuleId = rule.Id,
                    RuleName = rule.Name,
                    MitreTechnique = rule.MitreTechnique,
                    Severity = rule.Severity,
                    Description = rule.Description,
                    ProcessId = ev.ProcessId,
                    ProcessName = Path.GetFileName(ev.Image),
                    ImagePath = ev.Image,
                    ParentProcessName = Path.GetFileName(ev.ParentImage),
                    CommandLine = ev.CommandLine,
                    TargetObject = ev.TargetObject
                });
            }
        }
        return alerts;
    }

    private static bool IsMatch(SigmaBehaviorRule rule, BehaviorEventData ev)
    {
        if (rule.EventIds.Count > 0 && !rule.EventIds.Contains(ev.EventId))
        {
            return false;
        }

        if (rule.ParentImageContainsAny.Count > 0 &&
            !ContainsAny(ev.ParentImage, rule.ParentImageContainsAny))
        {
            return false;
        }

        if (rule.ImageContainsAny.Count > 0 &&
            !ContainsAny(ev.Image, rule.ImageContainsAny))
        {
            return false;
        }

        if (rule.CommandLineContainsAny.Count > 0 &&
            !ContainsAny(ev.CommandLine, rule.CommandLineContainsAny))
        {
            return false;
        }

        if (rule.CommandLineContainsAll.Count > 0 &&
            !ContainsAll(ev.CommandLine, rule.CommandLineContainsAll))
        {
            return false;
        }

        if (rule.TargetObjectContainsAny.Count > 0 &&
            !ContainsAny(ev.TargetObject, rule.TargetObjectContainsAny))
        {
            return false;
        }

        return true;
    }

    private static bool ContainsAny(string haystack, List<string> needles)
    {
        if (string.IsNullOrEmpty(haystack)) return false;
        foreach (var needle in needles)
        {
            if (haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static bool ContainsAll(string haystack, List<string> needles)
    {
        if (string.IsNullOrEmpty(haystack)) return false;
        foreach (var needle in needles)
        {
            if (!haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }
}
