using System.IO;
using System.Windows;
using SentinelGuard.Core.Services;

namespace SentinelGuard.UI;

public partial class App : Application
{
    private const string InstanceMutexName = @"Local\SentinelGuard.SingleInstance";
    private const string ShowWindowEventName = @"Local\SentinelGuard.ShowWindow";
    private const long MaxErrorLogBytes = 512 * 1024;

    private static Mutex? _instanceMutex;
    private static EventWaitHandle? _showWindowEvent;

    public static bool StartMinimizedToTray { get; private set; }
    public static string? UpdatedToVersion { get; private set; }

    /// <summary>Set once the main window has been constructed.</summary>
    public static bool MainWindowReady { get; set; }

    /// <summary>Version whose update was just rolled back; it must not be retried silently in this session.</summary>
    public static string? FailedUpdateVersion { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        if (!AcquireSingleInstance())
        {
            // Shutdown() would still create StartupUri's window, and with it a second set of monitors
            Environment.Exit(0);
        }

        // An unexpected error in one event handler must not take the whole protection process down
        DispatcherUnhandledException += (_, args) =>
        {
            LogError(args.Exception);
            // Without a main window there is nothing to keep alive: swallowing the error would leave an invisible
            // process that holds the single-instance lock and blocks every later launch
            args.Handled = MainWindowReady;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) => LogError(args.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            LogError(args.Exception);
            args.SetObserved();
        };

        StartMinimizedToTray = e.Args.Any(a =>
            a.Equals("--minimized", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/minimized", StringComparison.OrdinalIgnoreCase));
        UpdatedToVersion = GetVersionArgument(e.Args, "--updated-to");
        FailedUpdateVersion = GetVersionArgument(e.Args, "--update-failed");

        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        base.OnExit(e);
        _instanceMutex?.Dispose();
    }

    /// <summary>Calls back (on a pool thread) whenever the user launches SentinelGuard again.</summary>
    public static void OnShowWindowRequested(Action callback)
    {
        if (_showWindowEvent is null) return;
        ThreadPool.RegisterWaitForSingleObject(
            _showWindowEvent, (_, _) => callback(), null, Timeout.Infinite, executeOnlyOnce: false);
    }

    /// <summary>
    /// Two instances would double every monitor and overwrite each other's quarantine index, which holds the only
    /// copy of the decryption keys.
    /// </summary>
    private static bool AcquireSingleInstance()
    {
        try
        {
            _instanceMutex = new Mutex(initiallyOwned: false, InstanceMutexName);
            _showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName);
            if (TryOwnMutex(0)) return true;

            // Ask the running instance to show itself. If it is on its way out, wait and take over instead.
            _showWindowEvent.Set();
            if (!TryOwnMutex(3000)) return false;
            _showWindowEvent.Reset();
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            // These names exist but this process may not open them: the running instance was started as administrator
            MessageBox.Show("SentinelGuard 已在執行中（以系統管理員身分啟動），請從系統匣圖示開啟。",
                "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Information);
            return false;
        }
        catch
        {
            return true; // Never refuse to start protection because of a naming conflict
        }
    }

    private static bool TryOwnMutex(int timeoutMs)
    {
        try
        {
            return _instanceMutex!.WaitOne(timeoutMs);
        }
        catch (AbandonedMutexException)
        {
            return true;
        }
    }

    private static string? GetVersionArgument(string[] args, string name)
    {
        int i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (i < 0 || i + 1 >= args.Length) return null;
        var version = AppUpdateService.SanitizeVersion(args[i + 1]);
        return version.Length > 0 ? version : null;
    }

    internal static void LogError(Exception? ex)
    {
        if (ex is null) return;
        try
        {
            var dir = (Current?.MainWindow as MainWindow)?.AppDataDirectory
                ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelGuard");
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, "error.log");
            if (File.Exists(path) && new FileInfo(path).Length > MaxErrorLogBytes)
            {
                File.Move(path, path + ".old", overwrite: true);
            }
            File.AppendAllText(path, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {ex}{Environment.NewLine}{Environment.NewLine}");
        }
        catch { }
    }
}
