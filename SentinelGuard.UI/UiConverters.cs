using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;
using SentinelGuard.Core.Models;

namespace SentinelGuard.UI;

public sealed class ThreatLevelToForegroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var level = value is ThreatLevel tl ? tl : ThreatLevel.Clean;
        string hex = level switch
        {
            ThreatLevel.Critical => "#FCA5A5",
            ThreatLevel.High => "#FDBA74",
            ThreatLevel.Medium => "#FDE047",
            ThreatLevel.Low => "#7DD3FC",
            _ => "#6EE7B7"
        };
        return new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ThreatLevelToBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var level = value is ThreatLevel tl ? tl : ThreatLevel.Clean;
        string hex = level switch
        {
            ThreatLevel.Critical => "#450A0A",
            ThreatLevel.High => "#431407",
            ThreatLevel.Medium => "#422006",
            ThreatLevel.Low => "#082F49",
            _ => "#052E16"
        };
        return new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ThreatLevelToBorderConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var level = value is ThreatLevel tl ? tl : ThreatLevel.Clean;
        string hex = level switch
        {
            ThreatLevel.Critical => "#DC2626",
            ThreatLevel.High => "#EA580C",
            ThreatLevel.Medium => "#D97706",
            ThreatLevel.Low => "#0284C7",
            _ => "#059669"
        };
        return new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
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
