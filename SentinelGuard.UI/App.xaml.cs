using System.Windows;

namespace SentinelGuard.UI;

public partial class App : Application
{
    public static bool StartMinimizedToTray { get; private set; }
    public static string? UpdatedToVersion { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        StartMinimizedToTray = e.Args.Any(a =>
            a.Equals("--minimized", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/minimized", StringComparison.OrdinalIgnoreCase));

        for (int i = 0; i < e.Args.Length - 1; i++)
        {
            if (e.Args[i].Equals("--updated-to", StringComparison.OrdinalIgnoreCase))
            {
                var safeVer = new string(e.Args[i + 1]
                    .Trim()
                    .TrimStart('v', 'V')
                    .Where(c => char.IsLetterOrDigit(c) || c == '.' || c == '-')
                    .Take(24)
                    .ToArray());
                if (!string.IsNullOrEmpty(safeVer))
                {
                    UpdatedToVersion = safeVer;
                }
                break;
            }
        }

        base.OnStartup(e);
    }
}
