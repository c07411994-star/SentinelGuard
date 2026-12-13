using System.Windows;

namespace SentinelGuard.UI;

public partial class App : Application
{
    public static bool StartMinimizedToTray { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        StartMinimizedToTray = e.Args.Any(a =>
            a.Equals("--minimized", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/minimized", StringComparison.OrdinalIgnoreCase));

        base.OnStartup(e);
    }
}
