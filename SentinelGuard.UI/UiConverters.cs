using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using SentinelGuard.Core.Models;

namespace SentinelGuard.UI;

internal static class FrozenBrushes
{
    public static SolidColorBrush Create(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
        brush.Freeze();
        return brush;
    }

    // Threat Foreground
    public static readonly SolidColorBrush FgCritical = Create("#FCA5A5");
    public static readonly SolidColorBrush FgHigh = Create("#FDBA74");
    public static readonly SolidColorBrush FgMedium = Create("#FDE047");
    public static readonly SolidColorBrush FgLow = Create("#7DD3FC");
    public static readonly SolidColorBrush FgClean = Create("#6EE7B7");

    // Threat Background
    public static readonly SolidColorBrush BgCritical = Create("#450A0A");
    public static readonly SolidColorBrush BgHigh = Create("#431407");
    public static readonly SolidColorBrush BgMedium = Create("#422006");
    public static readonly SolidColorBrush BgLow = Create("#082F49");
    public static readonly SolidColorBrush BgClean = Create("#052E16");

    // Threat Border
    public static readonly SolidColorBrush BdCritical = Create("#DC2626");
    public static readonly SolidColorBrush BdHigh = Create("#EA580C");
    public static readonly SolidColorBrush BdMedium = Create("#D97706");
    public static readonly SolidColorBrush BdLow = Create("#0284C7");
    public static readonly SolidColorBrush BdClean = Create("#059669");

    // Alert Status Foreground
    public static readonly SolidColorBrush StatusPending = Create("#9CA3B5");
    public static readonly SolidColorBrush StatusFrozen = Create("#7DD3FC");
    public static readonly SolidColorBrush StatusResumed = Create("#6EE7B7");
    public static readonly SolidColorBrush StatusKilled = Create("#FCA5A5");
}

public sealed class ThreatLevelToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var level = value is ThreatLevel tl ? tl : ThreatLevel.Clean;
        return level switch
        {
            ThreatLevel.Critical => FrozenBrushes.FgCritical,
            ThreatLevel.High => FrozenBrushes.FgHigh,
            ThreatLevel.Medium => FrozenBrushes.FgMedium,
            ThreatLevel.Low => FrozenBrushes.FgLow,
            _ => FrozenBrushes.FgClean
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ThreatLevelToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var level = value is ThreatLevel tl ? tl : ThreatLevel.Clean;
        return level switch
        {
            ThreatLevel.Critical => FrozenBrushes.BgCritical,
            ThreatLevel.High => FrozenBrushes.BgHigh,
            ThreatLevel.Medium => FrozenBrushes.BgMedium,
            ThreatLevel.Low => FrozenBrushes.BgLow,
            _ => FrozenBrushes.BgClean
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ThreatLevelToBorderConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var level = value is ThreatLevel tl ? tl : ThreatLevel.Clean;
        return level switch
        {
            ThreatLevel.Critical => FrozenBrushes.BdCritical,
            ThreatLevel.High => FrozenBrushes.BdHigh,
            ThreatLevel.Medium => FrozenBrushes.BdMedium,
            ThreatLevel.Low => FrozenBrushes.BdLow,
            _ => FrozenBrushes.BdClean
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class UtcToLocalTimeConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is DateTime dt)
        {
            var local = dt.Kind == DateTimeKind.Utc ? dt.ToLocalTime() : dt;
            var fmt = parameter as string ?? "HH:mm:ss";
            return local.ToString(fmt);
        }
        return string.Empty;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToQuarantineLabelConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is true ? "已隔離" : "—";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BehaviorProcessDisplayConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is BehaviorAlert alert)
        {
            var name = string.IsNullOrWhiteSpace(alert.ProcessName) ? "未知行程" : alert.ProcessName;
            return alert.ProcessId > 0 ? $"{name} ({alert.ProcessId})" : name;
        }
        return string.Empty;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class AlertStatusToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return (value as string) switch
        {
            "已凍結" => FrozenBrushes.StatusFrozen,
            "已恢復" => FrozenBrushes.StatusResumed,
            "已終止" => FrozenBrushes.StatusKilled,
            _ => FrozenBrushes.StatusPending
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
