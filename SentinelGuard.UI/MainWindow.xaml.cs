using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using SentinelGuard.Core.Engines.L3;
using SentinelGuard.Core.Models;
using SentinelGuard.Core.Services;

namespace SentinelGuard.UI;

public partial class MainWindow : Window
{
    private const string StartupRunRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupRunValueName = "SentinelGuard";
    private const string DefaultGitHubRepo = "c07411994-star/SentinelGuard";
    private static readonly Regex ValidGitHubRepoRegex = new(@"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", RegexOptions.Compiled);

    private enum ToastTone { Info, Success, Warning, Error }

    // Cached frozen brushes for zero-allocation status updates
    private static readonly SolidColorBrush ShieldSafeBg = FrozenBrushes.Create("#102C28");
    private static readonly SolidColorBrush ShieldSafeBd = FrozenBrushes.Create("#1F5C52");
    private static readonly SolidColorBrush ShieldSafeFg = FrozenBrushes.Create("#34D399");
    private static readonly SolidColorBrush ShieldWarnBg = FrozenBrushes.Create("#2B2110");
    private static readonly SolidColorBrush ShieldWarnBd = FrozenBrushes.Create("#785315");
    private static readonly SolidColorBrush ShieldWarnFg = FrozenBrushes.Create("#FBBF24");

    private static readonly SolidColorBrush BadgeOkBg = FrozenBrushes.Create("#0F2D25");
    private static readonly SolidColorBrush BadgeOkBd = FrozenBrushes.Create("#1F6652");
    private static readonly SolidColorBrush BadgeOkFg = FrozenBrushes.Create("#6EE7B7");
    private static readonly SolidColorBrush BadgeErrBg = FrozenBrushes.Create("#381518");
    private static readonly SolidColorBrush BadgeErrBd = FrozenBrushes.Create("#8B2930");
    private static readonly SolidColorBrush BadgeErrFg = FrozenBrushes.Create("#FCA5A5");
    private static readonly SolidColorBrush BadgeWarnBg = FrozenBrushes.Create("#2B2110");
    private static readonly SolidColorBrush BadgeWarnBd = FrozenBrushes.Create("#785315");
    private static readonly SolidColorBrush BadgeWarnFg = FrozenBrushes.Create("#FDE047");

    private static readonly SolidColorBrush ToastInfoDot = FrozenBrushes.Create("#2DD4BF");
    private static readonly SolidColorBrush ToastInfoBd = FrozenBrushes.Create("#1E4A4C");
    private static readonly SolidColorBrush ToastOkDot = FrozenBrushes.Create("#34D399");
    private static readonly SolidColorBrush ToastOkBd = FrozenBrushes.Create("#1F6652");
    private static readonly SolidColorBrush ToastWarnDot = FrozenBrushes.Create("#FBBF24");
    private static readonly SolidColorBrush ToastWarnBd = FrozenBrushes.Create("#785315");
    private static readonly SolidColorBrush ToastErrDot = FrozenBrushes.Create("#F87171");
    private static readonly SolidColorBrush ToastErrBd = FrozenBrushes.Create("#8B2930");

    private readonly ScanOrchestrator _orchestrator;
    private readonly TrayIconManager _trayIcon;
    private readonly CancellationTokenSource _lifecycleCts = new();
    private readonly DispatcherTimer _toastTimer;

    private CancellationTokenSource? _scanCts;
    private long _scanGeneration;
    private bool _isScanRunning;
    private AppUpdateCheckResult? _latestAppRelease;
    private StagedAppUpdate? _stagedAppUpdate;
    private int _stagingUpdateInFlight;
    private int _applyingStagedUpdate;
    private bool _isExitingApplication;
    private bool _hasShownTrayHint;
    private bool _suppressToggleEvents;

    // Stored event handlers for clean unsubscription on shutdown
    private readonly Action<string> _realtimeLogHandler;
    private readonly Action<string> _behaviorStatusHandler;
    private readonly Action<string> _networkLogHandler;
    private readonly Action<string> _autoUpdateOutputHandler;

    private readonly List<FileScanReport> _allScanReports = [];
    private readonly ObservableCollection<FileScanReport> _visibleScanReports = [];
    private readonly ObservableCollection<FileScanReport> _realtimeEvents = [];
    private readonly ObservableCollection<BehaviorAlert> _behaviorAlerts = [];
    private readonly ObservableCollection<OutboundConnectionInfo> _outboundConnections = [];
    private readonly ObservableCollection<FirewallRuleRecord> _firewallRules = [];
    private readonly ObservableCollection<QuarantineRecord> _quarantineRecords = [];
    private readonly ObservableCollection<string> _activityFeed = [];

    public string AppDataDirectory { get; }

    public MainWindow()
    {
        InitializeComponent();

        _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4.2) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            ToastBanner.Visibility = Visibility.Collapsed;
        };

        _orchestrator = new ScanOrchestrator();
        AppDataDirectory = _orchestrator.AppDataDirectory;
        _trayIcon = new TrayIconManager();
        _trayIcon.ShowWindowRequested += OnTrayShowWindowRequested;
        _trayIcon.QuickScanRequested += OnTrayQuickScanRequested;
        _trayIcon.UpdateDbRequested += OnTrayUpdateDbRequested;
        _trayIcon.ToggleRealtimeRequested += OnTrayToggleRealtimeRequested;
        _trayIcon.ExitApplicationRequested += OnTrayExitRequested;

        ScanResultsGrid.ItemsSource = _visibleScanReports;
        RealtimeEventsGrid.ItemsSource = _realtimeEvents;
        BehaviorAlertsGrid.ItemsSource = _behaviorAlerts;
        NetworkConnectionsGrid.ItemsSource = _outboundConnections;
        FirewallRulesGrid.ItemsSource = _firewallRules;
        QuarantineGrid.ItemsSource = _quarantineRecords;
        DashboardActivityList.ItemsSource = _activityFeed;

        _realtimeLogHandler = msg => Dispatch(() => LogActivity(msg));
        _behaviorStatusHandler = mode => Dispatch(() => BehaviorModeText.Text = $"目前模式：{mode}");
        _networkLogHandler = msg => Dispatch(() => LogActivity(msg));
        _autoUpdateOutputHandler = line => Dispatch(() => AppendEngineLog(line));

        _orchestrator.RealtimeMonitor.FileScanned += OnRealtimeFileScanned;
        _orchestrator.RealtimeMonitor.LogMessage += _realtimeLogHandler;
        _orchestrator.BehaviorMonitor.AlertRaised += OnBehaviorAlertRaised;
        _orchestrator.BehaviorMonitor.StatusChanged += _behaviorStatusHandler;
        _orchestrator.NetworkMonitor.ConnectionsUpdated += OnOutboundConnectionsUpdated;
        _orchestrator.NetworkMonitor.NetworkAlertRaised += OnBehaviorAlertRaised;
        _orchestrator.NetworkMonitor.LogMessage += _networkLogHandler;
        _orchestrator.AutoUpdater.OutputLine += _autoUpdateOutputHandler;
        _orchestrator.AutoUpdater.UpdateCompleted += OnAutoUpdateCompleted;

        App.OnShowWindowRequested(() => Dispatch(RestoreFromTray));

        Loaded += MainWindow_Loaded;
        App.MainWindowReady = true;
    }

    private void OnTrayShowWindowRequested() => Dispatch(RestoreFromTray);

    private void OnTrayQuickScanRequested() => Dispatch(() =>
    {
        RestoreFromTray();
        NavScanHub.IsChecked = true;
        SubTabScanner.IsChecked = true;
        if (_isScanRunning)
        {
            ShowToast("掃描已在進行中。", ToastTone.Info);
            return;
        }
        _ = RunQuickScanUiAsync();
    });

    private void OnTrayUpdateDbRequested() => Dispatch(() => _ = TriggerBackgroundDbUpdateAsync(showToast: true));
    private void OnTrayToggleRealtimeRequested() => Dispatch(ToggleRealtimeProtection);
    private void OnTrayExitRequested() => Dispatch(ExitApplicationCompletely);

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        WindowThemeHelper.ApplyDarkTitleBar(this);
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        var ver = AppUpdateService.GetCurrentVersionString();

        // Protection first, and every step on its own: a failure in one must not keep the others from running
        bool monitorsOk = RunStartupStep("即時檔案防護", () =>
        {
            if (_orchestrator.Settings.Current.RealtimeProtectionEnabled) _orchestrator.RealtimeMonitor.Start();
        });
        monitorsOk &= RunStartupStep("異常行為監控", _orchestrator.BehaviorMonitor.Start);
        monitorsOk &= RunStartupStep("對外連線監控", _orchestrator.NetworkMonitor.Start);
        RunStartupStep("自動更新", _orchestrator.AutoUpdater.Start);

        RunStartupStep("載入設定", LoadSettingsIntoUi);
        RunStartupStep("版本資訊", () =>
        {
            SidebarVersionText.Text = _orchestrator.IsPortableMode ? $"v{ver} · 隨身移動版" : $"v{ver} · 本機運算";
            if (_orchestrator.IsPortableMode)
            {
                BrandSubtitle.Text = "隨身移動版";
                OptStartWithWindows.IsEnabled = false;
                StartWithWindowsTitle.Text = "Windows 開機自動啟動（隨身移動版不適用）";
                StartWithWindowsDesc.Text = "隨身移動版不寫入目標電腦的開機機碼，保持免安裝無痕特性。";
            }
        });
        RunStartupStep("隔離保險庫", RefreshQuarantineList);
        RunStartupStep("防火牆規則", () => RefreshFirewallRulesList());
        RunStartupStep("防護開關", SyncProtectionToggles);
        LogActivity(monitorsOk
            ? $"SentinelGuard v{ver} 已啟動，各項防護就緒。"
            : $"SentinelGuard v{ver} 已啟動，但部分防護未能啟動。");

        try
        {
            await RefreshHealthStatusAsync();
        }
        catch (Exception ex)
        {
            ReportStartupFailure("防護狀態", ex);
        }

        RunStartupStep("軟體更新檢查", () =>
        {
            if (_orchestrator.Settings.Current.AutoCheckAppUpdatesOnStartup ||
                _orchestrator.Settings.Current.SilentAutoUpdateApp)
            {
                _ = RunAppUpdateLoopAsync(_lifecycleCts.Token);
            }
        });

        RunStartupStep("縮小至系統匣", () =>
        {
            if (App.StartMinimizedToTray) MinimizeToTray(showHint: false);
        });

        RunStartupStep("更新結果通知", () => ShowUpdateResult(ver));
    }

    private bool RunStartupStep(string name, Action step)
    {
        try
        {
            step();
            return true;
        }
        catch (Exception ex)
        {
            ReportStartupFailure(name, ex);
            return false;
        }
    }

    private void ReportStartupFailure(string name, Exception ex)
    {
        App.LogError(ex);
        LogActivity($"[啟動異常] {name}：{ex.Message}");
    }

    private void ShowUpdateResult(string ver)
    {
        if (App.FailedUpdateVersion is { } failedVersion)
        {
            LogActivity($"[軟體更新] v{failedVersion} 套用失敗，已還原為原版本 v{ver}。");
            _trayIcon.ShowNotification(
                $"SentinelGuard v{failedVersion} 更新失敗",
                $"已還原為原版本 v{ver}，防護不受影響。請至「設定」手動更新。",
                isWarning: true);
        }

        if (!string.IsNullOrWhiteSpace(App.UpdatedToVersion))
        {
            LogActivity($"[軟體更新] 已於背景自動靜默更新至 v{App.UpdatedToVersion}。");
            _trayIcon.ShowNotification(
                $"SentinelGuard 已自動更新至 v{App.UpdatedToVersion}",
                "背景靜默升級完成，所有設定、離線規則與隔離庫皆已完整保留。");
            if (IsVisible)
            {
                ShowToast($"已自動更新至 SentinelGuard v{App.UpdatedToVersion}。", ToastTone.Success);
            }
        }
    }

    private void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (!_isExitingApplication && _orchestrator.Settings.Current.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            MinimizeToTray(showHint: !_hasShownTrayHint);
            return;
        }

        _isExitingApplication = true;
        _toastTimer.Stop();

        try { _lifecycleCts.Cancel(); } catch { }
        try { _scanCts?.Cancel(); } catch { }

        // Unsubscribe all background callbacks before disposing services to avoid shutdown races
        _trayIcon.ShowWindowRequested -= OnTrayShowWindowRequested;
        _trayIcon.QuickScanRequested -= OnTrayQuickScanRequested;
        _trayIcon.UpdateDbRequested -= OnTrayUpdateDbRequested;
        _trayIcon.ToggleRealtimeRequested -= OnTrayToggleRealtimeRequested;
        _trayIcon.ExitApplicationRequested -= OnTrayExitRequested;

        _orchestrator.RealtimeMonitor.FileScanned -= OnRealtimeFileScanned;
        _orchestrator.RealtimeMonitor.LogMessage -= _realtimeLogHandler;
        _orchestrator.BehaviorMonitor.AlertRaised -= OnBehaviorAlertRaised;
        _orchestrator.BehaviorMonitor.StatusChanged -= _behaviorStatusHandler;
        _orchestrator.NetworkMonitor.ConnectionsUpdated -= OnOutboundConnectionsUpdated;
        _orchestrator.NetworkMonitor.NetworkAlertRaised -= OnBehaviorAlertRaised;
        _orchestrator.NetworkMonitor.LogMessage -= _networkLogHandler;
        _orchestrator.AutoUpdater.OutputLine -= _autoUpdateOutputHandler;
        _orchestrator.AutoUpdater.UpdateCompleted -= OnAutoUpdateCompleted;

        if (Volatile.Read(ref _applyingStagedUpdate) == 0 && _stagedAppUpdate is not null)
        {
            AppUpdateService.CleanupStagedUpdate(_stagedAppUpdate);
            _stagedAppUpdate = null;
        }

        _trayIcon.Dispose();
        _orchestrator.Dispose();
        _scanCts?.Dispose();
        _lifecycleCts.Dispose();
    }

    // ==================== KEYBOARD SHORTCUTS & TOAST ====================

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (Keyboard.Modifiers == ModifierKeys.Control)
        {
            switch (e.Key)
            {
                case Key.D1:
                case Key.NumPad1:
                    NavHome.IsChecked = true;
                    e.Handled = true;
                    return;
                case Key.D2:
                case Key.NumPad2:
                    NavScanHub.IsChecked = true;
                    e.Handled = true;
                    return;
                case Key.D3:
                case Key.NumPad3:
                    NavProtectHub.IsChecked = true;
                    e.Handled = true;
                    return;
                case Key.D4:
                case Key.NumPad4:
                    NavSettings.IsChecked = true;
                    e.Handled = true;
                    return;
            }
        }
        else if (e.Key == Key.Escape)
        {
            if (ToastBanner.Visibility == Visibility.Visible)
            {
                _toastTimer.Stop();
                ToastBanner.Visibility = Visibility.Collapsed;
                e.Handled = true;
            }
            else if (ViewScanHub.Visibility == Visibility.Visible && EvidenceDrawer.Visibility == Visibility.Visible)
            {
                ScanResultsGrid.SelectedItem = null;
                EvidenceDrawer.Visibility = Visibility.Collapsed;
                e.Handled = true;
            }
        }
    }

    private void ShowToast(string message, ToastTone tone = ToastTone.Info)
    {
        if (_isExitingApplication) return;
        _toastTimer.Stop();
        ToastMessageText.Text = message;
        (ToastAccentDot.Fill, ToastBanner.BorderBrush) = tone switch
        {
            ToastTone.Success => (ToastOkDot, ToastOkBd),
            ToastTone.Warning => (ToastWarnDot, ToastWarnBd),
            ToastTone.Error => (ToastErrDot, ToastErrBd),
            _ => (ToastInfoDot, ToastInfoBd)
        };
        ToastBanner.Visibility = Visibility.Visible;
        _toastTimer.Start();
    }

    private void BtnDismissToast_Click(object sender, RoutedEventArgs e)
    {
        _toastTimer.Stop();
        ToastBanner.Visibility = Visibility.Collapsed;
    }

    // ==================== SYSTEM TRAY & MEMORY TRIM ====================

    private void BtnMinimizeToTray_Click(object sender, RoutedEventArgs e) => MinimizeToTray(showHint: !_hasShownTrayHint);

    private void MinimizeToTray(bool showHint)
    {
        Hide();
        ShowInTaskbar = false;
        TrimProcessMemory();

        bool pendingSilentApply = _stagedAppUpdate is not null &&
            !_isScanRunning &&
            _orchestrator.Settings.Current.SilentAutoUpdateApp;

        if (pendingSilentApply)
        {
            _ = ScheduleSilentApplyWhenIdleAsync(_lifecycleCts.Token);
            return;
        }

        if (showHint)
        {
            _hasShownTrayHint = true;
            _trayIcon.ShowNotification(
                "SentinelGuard 已縮小至系統匣",
                "即時防護與對外連線監控仍在背景運作。連點右下角盾牌圖示可隨時開啟。");
        }
    }

    private static void TrimProcessMemory()
    {
        try
        {
            GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(2, GCCollectionMode.Optimized, blocking: false);
            SetProcessWorkingSetSize(GetCurrentProcess(), new IntPtr(-1), new IntPtr(-1));
        }
        catch { }
    }

    private void RestoreFromTray()
    {
        ShowInTaskbar = true;
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
        _ = RefreshHealthStatusAsync();
    }

    private void ExitApplicationCompletely()
    {
        _isExitingApplication = true;
        Close();
    }

    // ==================== 4-PILLAR NAVIGATION & SEGMENTED SUB-TABS ====================

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;

        ViewHome.Visibility = NavHome.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewScanHub.Visibility = NavScanHub.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewProtectHub.Visibility = NavProtectHub.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = NavSettings.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

        if (NavScanHub.IsChecked == true) RefreshQuarantineList();
        if (NavProtectHub.IsChecked == true && SubTabNetwork.IsChecked == true)
        {
            RefreshFirewallRulesList();
            OnOutboundConnectionsUpdated(_orchestrator.NetworkMonitor.LatestConnections);
        }
        if (NavHome.IsChecked == true || NavSettings.IsChecked == true)
        {
            _ = RefreshHealthStatusAsync();
        }
    }

    private void ScanSubTab_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        SubViewScanner.Visibility = SubTabScanner.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        SubViewQuarantine.Visibility = SubTabQuarantine.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        if (SubTabQuarantine.IsChecked == true) RefreshQuarantineList();
    }

    private void ProtectSubTab_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        SubViewRealtime.Visibility = SubTabRealtime.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        SubViewNetwork.Visibility = SubTabNetwork.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        SubViewBehavior.Visibility = SubTabBehavior.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

        if (SubTabNetwork.IsChecked == true)
        {
            RefreshFirewallRulesList();
            OnOutboundConnectionsUpdated(_orchestrator.NetworkMonitor.LatestConnections);
        }
    }

    private void BtnToggleActivityDrawer_Click(object sender, RoutedEventArgs e)
    {
        bool open = DashboardActivityList.Visibility != Visibility.Visible;
        DashboardActivityList.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        BtnClearActivityFeed.Visibility = open && _activityFeed.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        TxtToggleActivityLabel.Text = open ? "收合紀錄" : "展開紀錄";
        ActivityChevronRotate.Angle = open ? 180 : 0;
    }

    private void BtnClearActivityFeed_Click(object sender, RoutedEventArgs e)
    {
        _activityFeed.Clear();
        HomeLatestActivityText.Text = "活動紀錄已清除。";
        BtnClearActivityFeed.Visibility = Visibility.Collapsed;
    }

    // ==================== HOME & HEALTH STATUS ====================

    private async Task RefreshHealthStatusAsync()
    {
        if (_isExitingApplication) return;
        EngineHealthStatus status;
        try
        {
            status = await _orchestrator.GetHealthStatusAsync();
        }
        catch (Exception ex)
        {
            if (_isExitingApplication) return;
            App.LogError(ex);
            HomeShieldHalo.Background = ShieldWarnBg;
            HomeShieldHalo.BorderBrush = ShieldWarnBd;
            HomeShieldVector.Stroke = ShieldWarnFg;
            HomeHeroTitle.Text = "無法確認防護狀態";
            HomeHeroSubtitle.Text = "讀取引擎狀態時發生錯誤，詳情請見 error.log。";
            return;
        }

        Dispatch(() =>
        {
            SyncProtectionToggles();

            // Card 1: Real-time File Protection
            int folderCount = _orchestrator.Settings.Current.MonitoredFolders.Count;
            HomeRealtimeDesc.Text = status.RealtimeMonitorActive
                ? $"即時監控 {folderCount} 個高風險目錄"
                : "已暫停，新下載檔案不會自動檢查";
            RealtimeStatusDesc.Text = status.RealtimeMonitorActive
                ? $"運作中 — 正在即時監控 {folderCount} 個資料夾（略過未完成暫存檔）"
                : "已暫停 — 開啟後會自動掃描新下載與新建檔案";

            // Card 2: Network & Behavior Protection
            bool netOrBeh = status.NetworkMonitorActive || status.BehaviorMonitorActive;
            HomeNetEdrDesc.Text = netOrBeh
                ? $"監測 {status.ActiveOutboundConnections} 條對外連線 · {status.SigmaRuleCount} 條行為規則"
                : "已暫停，可隨時點開關恢復監測";
            BehaviorModeText.Text = $"目前模式：{_orchestrator.BehaviorMonitor.ActiveMode}";
            if (status.SigmaRuleCount > 0)
            {
                BehaviorEmptySubtitle.Text = $"背景已載入 {status.SigmaRuleCount} 條 MITRE ATT&CK 行為規則，發現異常啟動鏈或勒索特徵時會即時在此顯示。";
            }

            // Card 3: Offline Engines & Database
            BtnHomeWakeClamd.Visibility = (status.ClamAvAvailable && status.ClamDatabasePresent && !status.ClamdRunning)
                ? Visibility.Visible : Visibility.Collapsed;

            if (status.ClamAvAvailable && status.ClamdRunning)
            {
                SetBadgePill(HomeEngineBadgeBg, HomeEngineBadge, true, "常駐中");
                HomeEngineDesc.Text = "ClamAV 常駐 · YARA 就緒";
            }
            else if (status.ClamAvAvailable && status.ClamDatabasePresent)
            {
                SetBadgePill(HomeEngineBadgeBg, HomeEngineBadge, true, "省電待命");
                HomeEngineDesc.Text = "離線病毒庫與規則就緒";
            }
            else if (status.YaraXAvailable)
            {
                SetBadgePill(HomeEngineBadgeBg, HomeEngineBadge, null, "待更新庫");
                HomeEngineDesc.Text = "YARA 就緒 · 待下載病毒庫";
            }
            else
            {
                SetBadgePill(HomeEngineBadgeBg, HomeEngineBadge, null, "原生啟發");
                HomeEngineDesc.Text = "PE 與腳本分析運作中";
            }

            // Hero Status
            bool allPaused = !status.RealtimeMonitorActive && !netOrBeh;
            bool protectedNow = status.RealtimeMonitorActive && status.NetworkMonitorActive && status.BehaviorMonitorActive;
            HomeShieldHalo.Background = protectedNow ? ShieldSafeBg : ShieldWarnBg;
            HomeShieldHalo.BorderBrush = protectedNow ? ShieldSafeBd : ShieldWarnBd;
            HomeShieldVector.Stroke = protectedNow ? ShieldSafeFg : ShieldWarnFg;
            HomeHeroTitle.Text = protectedNow ? "您的電腦受到保護" : allPaused ? "背景防護已全部暫停" : "部分背景防護已暫停";
            HomeHeroSubtitle.Text = protectedNow
                ? (status.CacheEntryCount > 0
                    ? $"已快取 {status.CacheEntryCount:N0} 個安全檔，即時防護與對外連線監控運作中。"
                    : "即時防護與對外連線監控運作中，隨時可一鍵快速檢測。")
                : allPaused
                    ? "背景監控目前未啟用，您仍可隨時手動執行快速或資料夾掃描。"
                    : $"目前未啟用：{string.Join("、", PausedProtections(status))}。";

            // Settings ClamAV Status
            UpdateClamShortInfoText();
            ClamStatusInfo.Text = status.ClamAvAvailable
                ? $"路徑：{status.ClamAvDirectory} | 病毒庫：{(status.ClamDatabasePresent ? "已就緒" : "未下載")} | clamd：{(status.ClamdRunning ? "常駐中" : "省電休眠中")}"
                : "未偵測到 ClamAV。";

            _trayIcon.UpdateStatus(status.RealtimeMonitorActive, status.ClamdRunning);
        });
    }

    private static IEnumerable<string> PausedProtections(EngineHealthStatus status)
    {
        if (!status.RealtimeMonitorActive) yield return "即時檔案防護";
        if (!status.NetworkMonitorActive) yield return "對外連線監控";
        if (!status.BehaviorMonitorActive) yield return "異常行為監控";
    }

    private void UpdateClamShortInfoText()
    {
        var lastUpdateStr = _orchestrator.Settings.Current.LastClamDbUpdateUtc is DateTime lastUtc
            ? lastUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
            : "隨附離線庫";
        SettingsClamShortInfo.Text = $"每 {_orchestrator.Settings.Current.AutoUpdateIntervalHours} 小時自動檢查更新（上次：{lastUpdateStr}）。";
    }

    private void SyncProtectionToggles()
    {
        _suppressToggleEvents = true;
        try
        {
            ToggleHomeRealtime.IsChecked = _orchestrator.RealtimeMonitor.IsRunning;
            ToggleRealtimePage.IsChecked = _orchestrator.RealtimeMonitor.IsRunning;

            bool netAndBeh = _orchestrator.NetworkMonitor.IsRunning || _orchestrator.BehaviorMonitor.IsRunning;
            ToggleHomeNetEdr.IsChecked = netAndBeh;
            ToggleNetworkPage.IsChecked = _orchestrator.NetworkMonitor.IsRunning;
            ToggleBehaviorPage.IsChecked = _orchestrator.BehaviorMonitor.IsRunning;
        }
        finally
        {
            _suppressToggleEvents = false;
        }
    }

    private void ToggleHomeRealtime_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvents) return;
        ToggleRealtimeProtection();
    }

    private void ToggleRealtimePage_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvents) return;
        ToggleRealtimeProtection();
    }

    private async void ToggleRealtimeProtection()
    {
        if (_orchestrator.RealtimeMonitor.IsRunning)
        {
            _orchestrator.RealtimeMonitor.Stop();
            _orchestrator.Settings.Current.RealtimeProtectionEnabled = false;
            ShowToast("已暫停即時檔案防護。", ToastTone.Warning);
        }
        else
        {
            _orchestrator.RealtimeMonitor.Start();
            _orchestrator.Settings.Current.RealtimeProtectionEnabled = true;
            ShowToast("已開啟即時檔案防護。", ToastTone.Success);
        }
        _orchestrator.Settings.Save();
        await RefreshHealthStatusAsync();
    }

    private async void ToggleHomeNetEdr_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvents) return;
        bool turnOn = ToggleHomeNetEdr.IsChecked == true;
        if (turnOn)
        {
            _orchestrator.NetworkMonitor.Start();
            _orchestrator.BehaviorMonitor.Start();
            ShowToast("已開啟網路與行為防護。", ToastTone.Success);
        }
        else
        {
            _orchestrator.NetworkMonitor.Stop();
            _orchestrator.BehaviorMonitor.Stop();
            ShowToast("已暫停網路與行為防護。", ToastTone.Warning);
        }
        await RefreshHealthStatusAsync();
    }

    private async void ToggleNetworkPage_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvents) return;
        if (ToggleNetworkPage.IsChecked == true)
        {
            _orchestrator.NetworkMonitor.Start();
            ShowToast("已開啟網路對外連線監控。", ToastTone.Success);
        }
        else
        {
            _orchestrator.NetworkMonitor.Stop();
            ShowToast("已暫停網路對外連線監控。", ToastTone.Warning);
        }
        OnOutboundConnectionsUpdated(_orchestrator.NetworkMonitor.LatestConnections);
        await RefreshHealthStatusAsync();
    }

    private async void ToggleBehaviorPage_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvents) return;
        if (ToggleBehaviorPage.IsChecked == true)
        {
            _orchestrator.BehaviorMonitor.Start();
            ShowToast("已開啟異常行為監控。", ToastTone.Success);
        }
        else
        {
            _orchestrator.BehaviorMonitor.Stop();
            ShowToast("已暫停異常行為監控。", ToastTone.Warning);
        }
        await RefreshHealthStatusAsync();
    }

    private async void BtnQuickScanFromDash_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanRunning) return;
        NavScanHub.IsChecked = true;
        SubTabScanner.IsChecked = true;
        await RunQuickScanUiAsync();
    }

    private async void BtnFolderScanFromDash_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanRunning) return;
        var dlg = new OpenFolderDialog { Title = "選擇要掃描的資料夾" };
        if (dlg.ShowDialog() == true)
        {
            NavScanHub.IsChecked = true;
            SubTabScanner.IsChecked = true;
            await RunScanAsync([dlg.FolderName], forceDeepScan: false, title: $"資料夾掃描：{Path.GetFileName(dlg.FolderName)}");
        }
    }

    private async void BtnRunSelfTest_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanRunning) return;
        try
        {
            var testDir = Path.Combine(Path.GetTempPath(), "SentinelGuard_SelfTest");
            var samplePath = EicarTestHelper.CreateBenignHeuristicTestScript(testDir);
            LogActivity($"已建立無害安全自測樣本：{Path.GetFileName(samplePath)}");

            NavScanHub.IsChecked = true;
            SubTabScanner.IsChecked = true;
            await RunScanAsync([samplePath], forceDeepScan: true, title: "安全自測掃描");

            var simulatedAlerts = _orchestrator.BehaviorMonitor.TriggerSimulatedAlert();
            LogActivity($"安全自測完成（行為規則命中 {simulatedAlerts.Count} 條）。");
            ShowToast($"安全自測完成，行為規則命中 {simulatedAlerts.Count} 條。", ToastTone.Success);
        }
        catch (Exception ex)
        {
            ShowToast($"安全自測失敗：{ex.Message}", ToastTone.Warning);
        }
    }

    // ==================== SCANNER ====================

    private async void BtnQuickScan_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanRunning) return;
        await RunQuickScanUiAsync();
    }

    private async void BtnFolderScan_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanRunning) return;
        var dlg = new OpenFolderDialog { Title = "選擇要掃描的資料夾" };
        if (dlg.ShowDialog() == true)
        {
            await RunScanAsync([dlg.FolderName], forceDeepScan: false, title: $"資料夾掃描：{Path.GetFileName(dlg.FolderName)}");
        }
    }

    private async void BtnSingleFileScan_Click(object sender, RoutedEventArgs e)
    {
        if (_isScanRunning) return;
        var dlg = new OpenFileDialog { Title = "選擇要執行深度多引擎掃描的檔案" };
        if (dlg.ShowDialog() == true)
        {
            await RunScanAsync([dlg.FileName], forceDeepScan: true, title: $"單檔深度掃描：{Path.GetFileName(dlg.FileName)}");
        }
    }

    private void BtnCancelScan_Click(object sender, RoutedEventArgs e)
    {
        BtnCancelScan.IsEnabled = false;
        BtnCancelScan.Content = "中止中...";
        try { _scanCts?.Cancel(); } catch { }
        ScanStatusText.Text = "正在中止掃描...";
    }

    private Task RunQuickScanUiAsync() =>
        RunScanInternalAsync(
            title: "快速掃描",
            scanFunc: (onProgress, onThreat, ct) => _orchestrator.RunQuickScanAsync(onProgress, onThreat, ct));

    private Task RunScanAsync(IEnumerable<string> targets, bool forceDeepScan, string title) =>
        RunScanInternalAsync(
            title,
            (onProgress, onThreat, ct) => _orchestrator.ScanFoldersAsync(targets, forceDeepScan, onProgress, onThreat, ct));

    private async Task RunScanInternalAsync(
        string title,
        Func<Action<ScanProgressInfo>, Action<FileScanReport>, CancellationToken, Task<List<FileScanReport>>> scanFunc)
    {
        if (_isScanRunning) return;

        long myGen = ++_scanGeneration;
        var previousCts = _scanCts;
        var localCts = new CancellationTokenSource();
        _scanCts = localCts;
        if (previousCts is not null)
        {
            try { previousCts.Cancel(); } catch { }
            previousCts.Dispose();
        }
        var ct = localCts.Token;

        _isScanRunning = true;
        SetScanBusy(true);
        _allScanReports.Clear();
        _visibleScanReports.Clear();
        ResetEvidenceDrawer();
        ScannerEmptyState.Visibility = Visibility.Collapsed;
        ScannerFilteredEmptyState.Visibility = Visibility.Collapsed;
        ScanResultsGrid.Visibility = Visibility.Visible;
        ScanProgressArea.Visibility = Visibility.Visible;
        ScanProgressBar.Value = 0;
        ScanStatusText.Text = $"正在執行 {title}...";
        ScanStatsText.Text = "";
        LogActivity($"開始 {title}");

        try
        {
            var reports = await scanFunc(
                p => Dispatch(() =>
                {
                    if (localCts.IsCancellationRequested || myGen != _scanGeneration) return;
                    ScanProgressBar.Value = p.Percent;
                    ScanStatusText.Text = p.TotalFiles == 0
                        ? p.CurrentFile
                        : $"掃描中：{Path.GetFileName(p.CurrentFile)}";
                    ScanStatsText.Text = $"已掃描 {p.ScannedFiles}/{p.TotalFiles} · 快取 {p.CacheHits} · 可疑 {p.ThreatsFound}";
                }),
                threat => Dispatch(() =>
                {
                    if (localCts.IsCancellationRequested || myGen != _scanGeneration) return;
                    LogActivity($"[偵測警告] {threat.FileName}（分數 {threat.RiskScore}）");
                }),
                ct);

            if (myGen != _scanGeneration) return;

            _allScanReports.AddRange(reports);
            ApplyScanFilter();

            int threatCount = reports.Count(r => r.ThreatLevel >= ThreatLevel.Medium);
            int unsureCount = reports.Count(r => r.NotScanned || r.Inconclusive);
            string unsureText = unsureCount > 0 ? $"，未完整檢查 {unsureCount} 檔" : "";
            int cacheCount = reports.Count(r => r.FromCache);
            ScanProgressBar.Value = 100;
            ScanStatusText.Text = FileScanReport.DescribeTotals(reports);
            ScanStatsText.Text = $"共 {reports.Count} 檔 · 快取 {cacheCount} · 可疑 {threatCount}";
            LogActivity($"{title}完成（{reports.Count} 檔，可疑 {threatCount} 檔{unsureText}）。");

            if (threatCount > 0 && _visibleScanReports.Count > 0)
            {
                ScanResultsGrid.SelectedIndex = 0;
            }
        }
        catch (OperationCanceledException)
        {
            if (myGen != _scanGeneration) return;
            ScanStatusText.Text = "掃描已取消。";
            LogActivity("掃描已手動取消。");
            if (_allScanReports.Count == 0)
            {
                ScanResultsGrid.Visibility = Visibility.Collapsed;
                ScannerEmptyState.Visibility = Visibility.Visible;
            }
        }
        catch (Exception ex)
        {
            if (myGen != _scanGeneration) return;
            ScanStatusText.Text = $"掃描失敗：{ex.Message}";
            ShowToast($"掃描失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            if (myGen == _scanGeneration)
            {
                _isScanRunning = false;
                SetScanBusy(false);
                await RefreshHealthStatusAsync();
                TrimProcessMemory();

                if (!IsVisible && _stagedAppUpdate is not null && _orchestrator.Settings.Current.SilentAutoUpdateApp)
                {
                    _ = ScheduleSilentApplyWhenIdleAsync(_lifecycleCts.Token);
                }
            }
        }
    }

    private void SetScanBusy(bool busy)
    {
        BtnQuickScan.IsEnabled = !busy;
        BtnFolderScan.IsEnabled = !busy;
        BtnSingleFileScan.IsEnabled = !busy;
        BtnDashQuickScan.IsEnabled = !busy;
        BtnDashFolderScan.IsEnabled = !busy;
        BtnDashSelfTest.IsEnabled = !busy;

        BtnCancelScan.Content = "停止";
        BtnCancelScan.IsEnabled = busy;
        BtnCancelScan.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ChkOnlyThreats_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyScanFilter();
    }

    private void BtnShowAllScanResults_Click(object sender, RoutedEventArgs e)
    {
        ChkOnlyThreats.IsChecked = false;
    }

    private void ApplyScanFilter()
    {
        var previousSelected = ScanResultsGrid.SelectedItem as FileScanReport;
        _visibleScanReports.Clear();
        bool onlyThreats = ChkOnlyThreats.IsChecked == true;
        foreach (var r in _allScanReports)
        {
            if (!onlyThreats || r.ThreatLevel >= ThreatLevel.Low)
            {
                _visibleScanReports.Add(r);
            }
        }

        if (_allScanReports.Count == 0)
        {
            ScannerEmptyState.Visibility = _isScanRunning ? Visibility.Collapsed : Visibility.Visible;
            ScannerFilteredEmptyState.Visibility = Visibility.Collapsed;
            ScanResultsGrid.Visibility = _isScanRunning ? Visibility.Visible : Visibility.Collapsed;
            ResetEvidenceDrawer();
            return;
        }

        if (_visibleScanReports.Count == 0 && onlyThreats)
        {
            ScannerEmptyState.Visibility = Visibility.Collapsed;
            int unsure = _allScanReports.Count(r => r.NotScanned || r.Inconclusive);
            ScannerFilteredEmptyTitle.Text = unsure == 0 ? "所有已掃描檔案皆安全" : "未發現可疑項目，但部分檔案未完整檢查";
            ScannerFilteredEmptyDesc.Text = unsure == 0
                ? $"本次共檢查 {_allScanReports.Count:N0} 個檔案，未偵測到任何可疑項目。"
                : $"本次共 {_allScanReports.Count:N0} 個檔案，其中 {unsure:N0} 個未掃描或未能完整檢查，無法確認是否安全。";
            ScannerFilteredEmptyState.Visibility = Visibility.Visible;
            ScanResultsGrid.Visibility = Visibility.Collapsed;
            ResetEvidenceDrawer();
            return;
        }

        ScannerEmptyState.Visibility = Visibility.Collapsed;
        ScannerFilteredEmptyState.Visibility = Visibility.Collapsed;
        ScanResultsGrid.Visibility = Visibility.Visible;

        if (previousSelected is not null && _visibleScanReports.Contains(previousSelected))
        {
            ScanResultsGrid.SelectedItem = previousSelected;
        }
        else
        {
            ResetEvidenceDrawer();
        }
    }

    private void ResetEvidenceDrawer()
    {
        EvidenceDrawer.Visibility = Visibility.Collapsed;
        EvidenceTitle.Text = string.Empty;
        EvidenceMeta.Text = string.Empty;
        EvidenceMeta.ToolTip = null;
        EvidenceGrid.ItemsSource = null;
        BtnQuarantineSelected.IsEnabled = false;
        BtnExcludeSelected.IsEnabled = false;
        BtnOpenFileLocation.IsEnabled = false;
    }

    private void ScanResultsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is FileScanReport report)
        {
            EvidenceDrawer.Visibility = Visibility.Visible;
            string quarTag = report.Quarantined ? " · 已隔離" : "";
            EvidenceTitle.Text = $"{report.FileName} — 風險分數 {report.RiskScore}/100（{report.ThreatLevelDisplay}{quarTag}）";
            string sigText = report.IsSignatureValid ? $"有效簽章 ({report.SignerName})"
                : report.IsSigned ? $"無效簽章 ({report.SignerName})" : "未簽署";
            string shaShort = string.IsNullOrEmpty(report.Sha256) ? "免雜湊快速通過" : report.Sha256[..Math.Min(20, report.Sha256.Length)] + "...";
            EvidenceMeta.Text = $"{report.FilePath}  |  熵值 {report.Entropy:F2}  |  {sigText}  |  SHA-256: {shaShort}";
            EvidenceMeta.ToolTip = $"路徑：{report.FilePath}\n熵值：{report.Entropy:F2} | 簽章：{sigText}\nSHA-256：{(string.IsNullOrEmpty(report.Sha256) ? "未計算" : report.Sha256)}";
            EvidenceGrid.ItemsSource = report.Evidences;

            bool exists = !report.Quarantined && File.Exists(report.FilePath);
            BtnQuarantineSelected.IsEnabled = exists;
            BtnExcludeSelected.IsEnabled = true;
            BtnOpenFileLocation.IsEnabled = exists;
        }
        else
        {
            ResetEvidenceDrawer();
        }
    }

    private void BtnCopyEvidenceMeta_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report) return;
        string payload = string.IsNullOrEmpty(report.Sha256)
            ? report.FilePath
            : $"{report.FilePath}\nSHA-256: {report.Sha256}";
        CopyTextSafely(payload, "已複製檔案路徑與 SHA-256 雜湊值。");
    }

    private void BtnCloseEvidence_Click(object sender, RoutedEventArgs e)
    {
        ScanResultsGrid.SelectedItem = null;
        ResetEvidenceDrawer();
    }

    private async void BtnQuarantineSelected_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report) return;

        var confirm = MessageBox.Show(
            $"確定要將檔案加密移至隔離保險庫嗎？\n\n{report.FilePath}",
            "確認隔離", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        BtnQuarantineSelected.IsEnabled = false;
        BtnOpenFileLocation.IsEnabled = false;
        try
        {
            var (ok, msg, _) = await Task.Run(() => _orchestrator.Quarantine.QuarantineFile(report));
            LogActivity(msg);
            if (ok)
            {
                report.Quarantined = true;
                ScanResultsGrid.Items.Refresh();
                EvidenceTitle.Text = $"{report.FileName} — 風險分數 {report.RiskScore}/100（{report.ThreatLevelDisplay} · 已隔離）";
                RefreshQuarantineList();
                ShowToast(msg, ToastTone.Success);
            }
            else
            {
                bool stillExists = File.Exists(report.FilePath);
                BtnQuarantineSelected.IsEnabled = stillExists;
                BtnOpenFileLocation.IsEnabled = stillExists;
                ShowToast(msg, ToastTone.Error);
            }
        }
        catch (Exception ex)
        {
            bool stillExists = File.Exists(report.FilePath);
            BtnQuarantineSelected.IsEnabled = stillExists;
            BtnOpenFileLocation.IsEnabled = stillExists;
            ShowToast($"隔離失敗：{ex.Message}", ToastTone.Error);
        }
    }

    private void BtnExcludeSelected_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report) return;
        if (!_orchestrator.Settings.Current.ExcludedPaths.Contains(report.FilePath, StringComparer.OrdinalIgnoreCase))
        {
            _orchestrator.Settings.Current.ExcludedPaths = [.. _orchestrator.Settings.Current.ExcludedPaths, report.FilePath];
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
            LogActivity($"已加入排除白名單：{report.FileName}");
            ShowToast($"已將「{report.FileName}」加入排除白名單。", ToastTone.Success);
        }
        else
        {
            ShowToast("此檔案已在排除白名單中。", ToastTone.Info);
        }
    }

    private void BtnOpenFileLocation_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report) return;
        if (!File.Exists(report.FilePath))
        {
            BtnOpenFileLocation.IsEnabled = false;
            ShowToast("找不到該檔案，可能已被移動或隔離。", ToastTone.Warning);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{report.FilePath}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowToast($"無法開啟檔案位置：{ex.Message}", ToastTone.Error);
        }
    }

    // ==================== REALTIME FOLDER GUARD ====================

    private void OnRealtimeFileScanned(FileScanReport report)
    {
        Dispatch(() =>
        {
            _realtimeEvents.Insert(0, report);
            while (_realtimeEvents.Count > 150) _realtimeEvents.RemoveAt(_realtimeEvents.Count - 1);

            RealtimeEmptyState.Visibility = Visibility.Collapsed;
            RealtimeEventsGrid.Visibility = Visibility.Visible;

            if (report.ThreatLevel >= ThreatLevel.Medium)
            {
                LogActivity($"[即時防護] 發現可疑檔案：{report.FileName}（分數 {report.RiskScore}）");
                if (!IsVisible)
                {
                    _trayIcon.ShowNotification(
                        $"即時防護偵測到{report.ThreatLevelDisplay}",
                        $"{report.FileName}（分數 {report.RiskScore}）",
                        isWarning: true);
                }
            }
        });
    }

    private void ChkAutoQuarantine_Changed(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressToggleEvents) return;
        _orchestrator.Settings.Current.AutoQuarantineEnabled = ChkAutoQuarantine.IsChecked == true;
        _orchestrator.Settings.Save();
    }

    private void BtnSaveThreshold_Click(object sender, RoutedEventArgs e)
    {
        if (int.TryParse(TxtAutoQuarantineThreshold.Text.Trim(), out int val) && val is >= 30 and <= 100)
        {
            _orchestrator.Settings.Current.AutoQuarantineThreshold = val;
            _orchestrator.Settings.Save();
            LogActivity($"自動隔離門檻已更新為 {val} 分。");
            ShowToast($"自動隔離門檻已更新為 {val} 分。", ToastTone.Success);
        }
        else
        {
            ShowToast("請輸入 30 至 100 之間的整數。", ToastTone.Warning);
        }
    }

    private void MonitoredFoldersList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        BtnRemoveMonitoredFolder.IsEnabled = MonitoredFoldersList.SelectedItem is string;
    }

    private async void BtnAddMonitoredFolder_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "選擇要加入即時防護的資料夾" };
        if (dlg.ShowDialog() != true) return;

        if (_orchestrator.Settings.Current.MonitoredFolders.Contains(dlg.FolderName, StringComparer.OrdinalIgnoreCase))
        {
            ShowToast("此資料夾已在監控清單中。", ToastTone.Info);
            return;
        }

        _orchestrator.Settings.Current.MonitoredFolders = [.. _orchestrator.Settings.Current.MonitoredFolders, dlg.FolderName];
        _orchestrator.Settings.Save();
        LoadSettingsIntoUi();
        if (_orchestrator.RealtimeMonitor.IsRunning) _orchestrator.RealtimeMonitor.Start();
        ShowToast($"已新增監控資料夾：{Path.GetFileName(dlg.FolderName)}", ToastTone.Success);
        await RefreshHealthStatusAsync();
    }

    private async void BtnRemoveMonitoredFolder_Click(object sender, RoutedEventArgs e)
    {
        if (MonitoredFoldersList.SelectedItem is string folder)
        {
            _orchestrator.Settings.Current.MonitoredFolders = _orchestrator.Settings.Current.MonitoredFolders.Where(f => f != folder).ToList();
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
            if (_orchestrator.RealtimeMonitor.IsRunning) _orchestrator.RealtimeMonitor.Start();
            ShowToast($"已移除監控資料夾：{Path.GetFileName(folder)}", ToastTone.Info);
            await RefreshHealthStatusAsync();
        }
    }

    // ==================== BEHAVIOR EDR ====================

    private void OnBehaviorAlertRaised(BehaviorAlert alert)
    {
        Dispatch(() =>
        {
            _behaviorAlerts.Insert(0, alert);
            while (_behaviorAlerts.Count > 150) _behaviorAlerts.RemoveAt(_behaviorAlerts.Count - 1);

            BehaviorEmptyState.Visibility = Visibility.Collapsed;
            BehaviorAlertsGrid.Visibility = Visibility.Visible;
            BehaviorActionBar.Visibility = Visibility.Visible;

            LogActivity($"[行為告警] {alert.RuleName} ({alert.ProcessName})");
            if (!IsVisible && alert.Severity >= ThreatLevel.High)
            {
                _trayIcon.ShowNotification($"行為告警 ({alert.MitreTechnique})", $"{alert.RuleName}\n{alert.ProcessName}", isWarning: true);
            }
        });
    }

    private void BtnSimulateBehaviorAlert_Click(object sender, RoutedEventArgs e)
    {
        var hits = _orchestrator.BehaviorMonitor.TriggerSimulatedAlert();
        ShowToast($"模擬事件驗證完成，命中 {hits.Count} 條行為規則。", ToastTone.Success);
    }

    private void BtnCopySysmonInstall_Click(object sender, RoutedEventArgs e)
    {
        const string cmd = "winget install --exact --id Microsoft.Sysinternals.Sysmon --accept-package-agreements; if ($?) { sysmon64 -accepteula -i }";
        CopyTextSafely(cmd, "已複製 Sysmon 安裝指令（相容 PowerShell 5.1），請以管理員權限執行。");
    }

    private void BehaviorAlertsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is BehaviorAlert alert)
        {
            BehaviorSelectedInfo.Text = $"{alert.ProcessName} (PID {alert.ProcessId}) · {alert.Description}";
            bool actionable = alert.ProcessId > 4 && alert.ProcessId != Environment.ProcessId;
            BtnSuspendProcess.IsEnabled = actionable;
            BtnResumeProcess.IsEnabled = actionable;
            BtnKillProcess.IsEnabled = actionable;
        }
        else
        {
            BehaviorSelectedInfo.Text = "點選上方告警以執行處置。";
            BtnSuspendProcess.IsEnabled = false;
            BtnResumeProcess.IsEnabled = false;
            BtnKillProcess.IsEnabled = false;
        }
    }

    private async void BtnSuspendProcess_Click(object sender, RoutedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is not BehaviorAlert alert) return;
        BtnSuspendProcess.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => ProcessActionService.SuspendProcess(alert.ProcessId, alert.ProcessName));
            if (ok) { alert.Status = "已凍結"; BehaviorAlertsGrid.Items.Refresh(); }
            LogActivity(msg);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        finally
        {
            BtnSuspendProcess.IsEnabled = BehaviorAlertsGrid.SelectedItem is BehaviorAlert a && a.ProcessId > 4 && a.ProcessId != Environment.ProcessId;
        }
    }

    private async void BtnResumeProcess_Click(object sender, RoutedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is not BehaviorAlert alert) return;
        BtnResumeProcess.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => ProcessActionService.ResumeProcess(alert.ProcessId, alert.ProcessName));
            if (ok) { alert.Status = "已恢復"; BehaviorAlertsGrid.Items.Refresh(); }
            LogActivity(msg);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        finally
        {
            BtnResumeProcess.IsEnabled = BehaviorAlertsGrid.SelectedItem is BehaviorAlert a && a.ProcessId > 4 && a.ProcessId != Environment.ProcessId;
        }
    }

    private async void BtnKillProcess_Click(object sender, RoutedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is not BehaviorAlert alert) return;
        if (MessageBox.Show($"確定要終止行程 {alert.ProcessName} (PID {alert.ProcessId})？", "確認終止", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        BtnKillProcess.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => ProcessActionService.TerminateProcess(alert.ProcessId, alert.ProcessName));
            if (ok) { alert.Status = "已終止"; BehaviorAlertsGrid.Items.Refresh(); }
            LogActivity(msg);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        finally
        {
            BtnKillProcess.IsEnabled = BehaviorAlertsGrid.SelectedItem is BehaviorAlert a && a.ProcessId > 4 && a.ProcessId != Environment.ProcessId;
        }
    }

    // ==================== NETWORK OUTBOUND MONITOR & FIREWALL ====================

    private void OnOutboundConnectionsUpdated(IReadOnlyList<OutboundConnectionInfo> connections)
    {
        Dispatch(() =>
        {
            if (!IsVisible) return;

            if (ViewHome.Visibility == Visibility.Visible && _orchestrator.NetworkMonitor.IsRunning)
            {
                HomeNetEdrDesc.Text = $"監測 {connections.Count} 條對外連線 · {_orchestrator.Sigma.Rules.Count} 條行為規則";
            }

            if (ViewProtectHub.Visibility != Visibility.Visible || SubViewNetwork.Visibility != Visibility.Visible)
            {
                return;
            }

            string? selectedKey = NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo sel
                ? $"{sel.ProcessId}:{sel.RemoteEndpoint}" : null;

            _outboundConnections.Clear();
            OutboundConnectionInfo? restored = null;
            foreach (var conn in connections)
            {
                _outboundConnections.Add(conn);
                if (selectedKey is not null && $"{conn.ProcessId}:{conn.RemoteEndpoint}" == selectedKey)
                {
                    restored = conn;
                }
            }
            if (restored is not null) NetworkConnectionsGrid.SelectedItem = restored;

            bool running = _orchestrator.NetworkMonitor.IsRunning;
            bool hasConnections = _outboundConnections.Count > 0;
            NetworkConnectionsGrid.Visibility = hasConnections ? Visibility.Visible : Visibility.Collapsed;
            NetworkEmptyState.Visibility = hasConnections ? Visibility.Collapsed : Visibility.Visible;
            if (!hasConnections)
            {
                NetworkEmptyTitle.Text = running ? "目前無活躍對外連線" : "對外連線監控已暫停";
                NetworkEmptyDesc.Text = running
                    ? "系統每 2.5 秒自動掃描對外 TCP 連線並即時比對惡意 C2 IP 名單。"
                    : "點選右上角開關即可恢復即時追蹤對外連線。";
            }

            int suspicious = connections.Count(c => c.ThreatLevel >= ThreatLevel.Medium);
            NetworkStatusText.Text = running
                ? $"監控中 — {connections.Count} 條對外連線（可疑 {suspicious} 條）· 惡意名單 {_orchestrator.NetworkMonitor.MaliciousIpCount:N0} 筆"
                : "對外連線監控已暫停";
        });
    }

    private async void BtnUpdateNetFeed_Click(object sender, RoutedEventArgs e)
    {
        BtnUpdateNetFeed.IsEnabled = false;
        BtnUpdateNetFeed.Content = "更新中...";
        NetworkStatusText.Text = "正在同步 abuse.ch 與 Emerging Threats 惡意 IP 名單...";
        try
        {
            var (ok, msg) = await _orchestrator.NetworkMonitor.UpdateThreatFeedAsync();
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
            await RefreshHealthStatusAsync();
        }
        catch (Exception ex)
        {
            ShowToast($"更新惡意名單失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnUpdateNetFeed.Content = "更新惡意名單";
            BtnUpdateNetFeed.IsEnabled = true;
        }
    }

    private void BtnSimulateC2_Click(object sender, RoutedEventArgs e)
    {
        var alert = _orchestrator.NetworkMonitor.TriggerSimulatedC2Alert();
        ShowToast($"模擬惡意 C2 偵測成功（目標 {alert.TargetObject}），已記至行為監控。", ToastTone.Info);
    }

    private void NetworkConnectionsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo conn)
        {
            var pathText = string.IsNullOrEmpty(conn.ProcessPath) ? "（系統受保護行程）" : conn.ProcessPath;
            NetworkSelectedInfo.Text = $"{conn.ProcessName} (PID {conn.ProcessId}) -> {conn.RemoteEndpoint}  |  {pathText}";
            BtnBlockSelectedApp.IsEnabled = !string.IsNullOrWhiteSpace(conn.ProcessPath) && File.Exists(conn.ProcessPath);
            BtnBlockRemoteIp.IsEnabled = !string.IsNullOrWhiteSpace(conn.RemoteAddress);
            bool actionable = conn.ProcessId > 4 && conn.ProcessId != Environment.ProcessId;
            BtnNetSuspendProcess.IsEnabled = actionable;
            BtnNetKillProcess.IsEnabled = actionable;
        }
        else
        {
            NetworkSelectedInfo.Text = "點選上方連線檢視執行檔路徑與處置動作。";
            BtnBlockSelectedApp.IsEnabled = false;
            BtnBlockRemoteIp.IsEnabled = false;
            BtnNetSuspendProcess.IsEnabled = false;
            BtnNetKillProcess.IsEnabled = false;
        }
    }

    private async void BtnBlockSelectedApp_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn || string.IsNullOrWhiteSpace(conn.ProcessPath)) return;
        if (MessageBox.Show($"確定要在 Windows 防火牆禁止此程式聯網？\n\n{conn.ProcessPath}", "禁止程式聯網", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;

        string targetPath = conn.ProcessPath;
        BtnBlockSelectedApp.IsEnabled = false;
        BtnBlockSelectedApp.Content = "套用中...";
        try
        {
            var (ok, msg) = await Task.Run(() => _orchestrator.NetworkMonitor.BlockProgramOutbound(targetPath));
            RefreshFirewallRulesList(expandIfAny: ok);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        catch (Exception ex)
        {
            ShowToast($"建立防火牆規則失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnBlockSelectedApp.Content = "禁止此程式聯網";
            BtnBlockSelectedApp.IsEnabled = NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo c &&
                !string.IsNullOrWhiteSpace(c.ProcessPath) && File.Exists(c.ProcessPath);
        }
    }

    private async void BtnBrowseBlockApp_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Title = "選擇要禁止對外聯網的執行檔 (.exe)", Filter = "Windows 執行檔 (*.exe)|*.exe|所有檔案 (*.*)|*.*" };
        if (dlg.ShowDialog() != true) return;

        BtnBrowseBlockApp.IsEnabled = false;
        BtnBrowseBlockApp.Content = "套用中...";
        try
        {
            var (ok, msg) = await Task.Run(() => _orchestrator.NetworkMonitor.BlockProgramOutbound(dlg.FileName));
            RefreshFirewallRulesList(expandIfAny: ok);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        catch (Exception ex)
        {
            ShowToast($"建立防火牆規則失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnBrowseBlockApp.Content = "預選程式斷網";
            BtnBrowseBlockApp.IsEnabled = true;
        }
    }

    private async void BtnBlockRemoteIp_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn) return;
        if (MessageBox.Show($"確定要在 Windows 防火牆封鎖連往 {conn.RemoteAddress} 的所有出站連線？", "封鎖遠端 IP", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;

        string targetIp = conn.RemoteAddress;
        BtnBlockRemoteIp.IsEnabled = false;
        BtnBlockRemoteIp.Content = "封鎖中...";
        try
        {
            var (ok, msg) = await Task.Run(() => _orchestrator.NetworkMonitor.BlockRemoteIp(targetIp));
            RefreshFirewallRulesList(expandIfAny: ok);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        catch (Exception ex)
        {
            ShowToast($"封鎖 IP 失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnBlockRemoteIp.Content = "封鎖 IP";
            BtnBlockRemoteIp.IsEnabled = NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo c &&
                !string.IsNullOrWhiteSpace(c.RemoteAddress);
        }
    }

    private async void BtnNetSuspendProcess_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn) return;
        BtnNetSuspendProcess.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => ProcessActionService.SuspendProcess(conn.ProcessId, conn.ProcessName));
            LogActivity(msg);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        finally
        {
            BtnNetSuspendProcess.IsEnabled = NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo c &&
                c.ProcessId > 4 && c.ProcessId != Environment.ProcessId;
        }
    }

    private async void BtnNetKillProcess_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn) return;
        if (MessageBox.Show($"確定要終止行程 {conn.ProcessName} (PID {conn.ProcessId})？", "確認終止", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        BtnNetKillProcess.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => ProcessActionService.TerminateProcess(conn.ProcessId, conn.ProcessName));
            LogActivity(msg);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        finally
        {
            BtnNetKillProcess.IsEnabled = NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo c &&
                c.ProcessId > 4 && c.ProcessId != Environment.ProcessId;
        }
    }

    private void RefreshFirewallRulesList(bool expandIfAny = false)
    {
        _firewallRules.Clear();
        foreach (var rule in _orchestrator.NetworkMonitor.GetManagedFirewallRules())
        {
            _firewallRules.Add(rule);
        }
        bool hasRules = _firewallRules.Count > 0;
        FirewallRulesExpander.Header = $"已建立的防火牆封鎖規則（{_firewallRules.Count} 條）";
        FirewallEmptyHint.Visibility = hasRules ? Visibility.Collapsed : Visibility.Visible;
        FirewallRulesGrid.Visibility = hasRules ? Visibility.Visible : Visibility.Collapsed;
        FirewallRulesActions.Visibility = hasRules ? Visibility.Visible : Visibility.Collapsed;
        if (expandIfAny && hasRules) FirewallRulesExpander.IsExpanded = true;
        BtnUnblockRule.IsEnabled = FirewallRulesGrid.SelectedItem is FirewallRuleRecord;
    }

    private void FirewallRulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        BtnUnblockRule.IsEnabled = FirewallRulesGrid.SelectedItem is FirewallRuleRecord;
    }

    private async void BtnUnblockRule_Click(object sender, RoutedEventArgs e)
    {
        if (FirewallRulesGrid.SelectedItem is not FirewallRuleRecord rec) return;
        if (MessageBox.Show($"確定要解除封鎖，恢復正常聯網？\n\n{rec.Target}", "解除封鎖", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;

        BtnUnblockRule.IsEnabled = false;
        BtnUnblockRule.Content = "解除中...";
        try
        {
            var (ok, msg) = await Task.Run(() => _orchestrator.NetworkMonitor.UnblockFirewallRule(rec.RuleName));
            RefreshFirewallRulesList();
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        catch (Exception ex)
        {
            ShowToast($"解除封鎖失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnUnblockRule.Content = "一鍵解除封鎖";
            BtnUnblockRule.IsEnabled = FirewallRulesGrid.SelectedItem is FirewallRuleRecord;
        }
    }

    // ==================== QUARANTINE VAULT ====================

    private void RefreshQuarantineList()
    {
        List<QuarantineRecord> records;
        try
        {
            records = _orchestrator.Quarantine.GetAllRecords();
        }
        catch (Exception ex)
        {
            // Keep the last known list: an unreadable index is not an empty vault
            App.LogError(ex);
            LogActivity($"無法讀取隔離紀錄：{ex.Message}");
            SubTabQuarantine.Content = "隔離保險庫（無法讀取）";
            return;
        }

        _quarantineRecords.Clear();
        foreach (var rec in records)
        {
            _quarantineRecords.Add(rec);
        }

        SubTabQuarantine.Content = $"隔離保險庫 ({_quarantineRecords.Count})";
        bool hasItems = _quarantineRecords.Count > 0;
        QuarantineEmptyState.Visibility = hasItems ? Visibility.Collapsed : Visibility.Visible;
        QuarantineGrid.Visibility = hasItems ? Visibility.Visible : Visibility.Collapsed;
        QuarantineDirText.Text = $"保險庫路徑：{_orchestrator.Quarantine.VaultDirectory}";
        BtnRestoreQuarantine.IsEnabled = false;
        BtnDeleteQuarantine.IsEnabled = false;
    }

    private void QuarantineGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        bool has = QuarantineGrid.SelectedItem is QuarantineRecord;
        BtnRestoreQuarantine.IsEnabled = has;
        BtnDeleteQuarantine.IsEnabled = has;
    }

    private async void BtnRestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineRecord rec) return;
        BtnRestoreQuarantine.IsEnabled = false;
        BtnDeleteQuarantine.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => _orchestrator.Quarantine.RestoreFile(rec.Id));
            LogActivity(msg);
            RefreshQuarantineList();
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Error);
        }
        catch (Exception ex)
        {
            RefreshQuarantineList();
            ShowToast($"還原失敗：{ex.Message}", ToastTone.Error);
        }
    }

    private async void BtnDeleteQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineRecord rec) return;
        if (MessageBox.Show($"確定要永久刪除「{rec.OriginalFileName}」？此動作無法復原。", "永久刪除", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        BtnRestoreQuarantine.IsEnabled = false;
        BtnDeleteQuarantine.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() => _orchestrator.Quarantine.DeletePermanently(rec.Id));
            LogActivity(msg);
            RefreshQuarantineList();
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
        }
        catch (Exception ex)
        {
            RefreshQuarantineList();
            ShowToast($"永久刪除失敗：{ex.Message}", ToastTone.Error);
        }
    }

    // ==================== SETTINGS, ONLINE UPDATER & CLAMAV ====================

    private void LoadSettingsIntoUi()
    {
        _suppressToggleEvents = true;
        try
        {
            var s = _orchestrator.Settings.Current;
            AppVersionText.Text = $"SentinelGuard v{AppUpdateService.GetCurrentVersionString()}";
            TxtGitHubRepo.Text = string.IsNullOrWhiteSpace(s.GitHubUpdateRepo) ? DefaultGitHubRepo : s.GitHubUpdateRepo;
            OptAutoCheckAppUpdate.IsChecked = s.AutoCheckAppUpdatesOnStartup;

            OptMinimizeToTray.IsChecked = s.MinimizeToTrayOnClose;
            OptSilentAutoUpdate.IsChecked = s.SilentAutoUpdateApp;
            OptAutoUpdateClam.IsChecked = s.AutoUpdateClamDbEnabled;
            TxtUpdateIntervalHours.Text = s.AutoUpdateIntervalHours.ToString();
            OptAutoStartClamd.IsChecked = s.AutoStartClamdAfterUpdate;
            OptStartWithWindows.IsChecked = IsWindowsStartupEnabled();

            OptHashCache.IsChecked = s.EnableHashCache;
            OptLowCpuMode.IsChecked = s.LowCpuModeEnabled;
            OptSkipMediaQuickScan.IsChecked = s.SkipMediaFilesInQuickScan;
            OptTrustSigned.IsChecked = s.TrustValidSignedBinaries;
            OptPeHeuristics.IsChecked = s.EnablePeHeuristics;
            OptYaraX.IsChecked = s.EnableYaraX;
            OptClamAv.IsChecked = s.EnableClamAv;
            OptClamFallback.IsChecked = s.UseClamScanFallback;
            OptCloudHash.IsChecked = s.EnableCloudHashLookup;
            TxtVtApiKey.Text = s.VirusTotalApiKey;
            TxtAbuseChAuthKey.Text = s.AbuseChAuthKey;
            ChkAutoQuarantine.IsChecked = s.AutoQuarantineEnabled;
            TxtAutoQuarantineThreshold.Text = s.AutoQuarantineThreshold.ToString();

            MonitoredFoldersList.ItemsSource = null;
            MonitoredFoldersList.ItemsSource = s.MonitoredFolders;
            BtnRemoveMonitoredFolder.IsEnabled = false;

            ExclusionsList.ItemsSource = null;
            ExclusionsList.ItemsSource = s.ExcludedPaths;
            BtnRemoveExclusion.IsEnabled = false;
            ExclusionsCountText.Text = s.ExcludedPaths.Count > 0
                ? $"已排除 {s.ExcludedPaths.Count} 個路徑（不會被即時防護或掃描檢查）。"
                : "目前沒有排除路徑。";
        }
        finally
        {
            _suppressToggleEvents = false;
        }
    }

    private void QuickSettingToggle_Click(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressToggleEvents) return;
        var s = _orchestrator.Settings.Current;
        s.MinimizeToTrayOnClose = OptMinimizeToTray.IsChecked == true;
        s.SilentAutoUpdateApp = OptSilentAutoUpdate.IsChecked == true;
        s.AutoUpdateClamDbEnabled = OptAutoUpdateClam.IsChecked == true;
        s.LowCpuModeEnabled = OptLowCpuMode.IsChecked == true;
        s.AutoStartClamdAfterUpdate = OptAutoStartClamd.IsChecked == true;
        if (!_orchestrator.IsPortableMode)
        {
            SetWindowsStartupEnabled(OptStartWithWindows.IsChecked == true);
        }
        _orchestrator.Settings.Save();
        LogActivity("已即時儲存偏好設定。");
        ShowToast("偏好設定已儲存。", ToastTone.Success);

        if (s.SilentAutoUpdateApp && _latestAppRelease is { IsUpdateAvailable: true } rel && _stagedAppUpdate is null)
        {
            _ = StageUpdateForSilentApplyAsync(rel, _lifecycleCts.Token);
        }
    }

    private void BtnSaveSettings_Click(object sender, RoutedEventArgs e)
    {
        var repoInput = string.IsNullOrWhiteSpace(TxtGitHubRepo.Text) ? DefaultGitHubRepo : TxtGitHubRepo.Text.Trim().Trim('/');
        if (!ValidGitHubRepoRegex.IsMatch(repoInput))
        {
            ShowToast("GitHub 儲存庫格式無效，請使用「owner/repo」格式。", ToastTone.Warning);
            return;
        }

        if (!int.TryParse(TxtUpdateIntervalHours.Text.Trim(), out int intervalHours) || intervalHours < 4 || intervalHours > 168)
        {
            ShowToast("病毒庫自動更新間隔須為 4 至 168 小時之間的整數。", ToastTone.Warning);
            return;
        }

        var s = _orchestrator.Settings.Current;
        s.GitHubUpdateRepo = repoInput;
        s.AutoCheckAppUpdatesOnStartup = OptAutoCheckAppUpdate.IsChecked == true;
        s.SilentAutoUpdateApp = OptSilentAutoUpdate.IsChecked == true;
        s.MinimizeToTrayOnClose = OptMinimizeToTray.IsChecked == true;
        s.AutoUpdateClamDbEnabled = OptAutoUpdateClam.IsChecked == true;
        s.AutoUpdateIntervalHours = intervalHours;
        s.AutoStartClamdAfterUpdate = OptAutoStartClamd.IsChecked == true;
        if (!_orchestrator.IsPortableMode) SetWindowsStartupEnabled(OptStartWithWindows.IsChecked == true);

        s.EnableHashCache = OptHashCache.IsChecked == true;
        s.LowCpuModeEnabled = OptLowCpuMode.IsChecked == true;
        s.SkipMediaFilesInQuickScan = OptSkipMediaQuickScan.IsChecked == true;
        s.TrustValidSignedBinaries = OptTrustSigned.IsChecked == true;
        s.EnablePeHeuristics = OptPeHeuristics.IsChecked == true;
        s.EnableYaraX = OptYaraX.IsChecked == true;
        s.EnableClamAv = OptClamAv.IsChecked == true;
        s.UseClamScanFallback = OptClamFallback.IsChecked == true;
        s.EnableCloudHashLookup = OptCloudHash.IsChecked == true;
        s.VirusTotalApiKey = TxtVtApiKey.Text.Trim();
        s.AbuseChAuthKey = TxtAbuseChAuthKey.Text.Trim();
        _orchestrator.Settings.Save();

        UpdateClamShortInfoText();
        LogActivity("已儲存全部進階設定。");
        if (s.EnableCloudHashLookup && s.VirusTotalApiKey.Length == 0 && s.AbuseChAuthKey.Length == 0)
        {
            ShowToast("設定已儲存，但雲端雜湊查詢需要至少一組金鑰才會生效。", ToastTone.Warning);
            return;
        }
        ShowToast("進階設定已儲存。", ToastTone.Success);
    }

    private async void BtnClearCache_Click(object sender, RoutedEventArgs e)
    {
        BtnClearCache.IsEnabled = false;
        try
        {
            await Task.Run(() => _orchestrator.Cache.Clear());
            LogActivity("已清除掃描快取。");
            await RefreshHealthStatusAsync();
            ShowToast("掃描快取已清除。", ToastTone.Success);
        }
        catch (Exception ex)
        {
            ShowToast($"清除快取失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnClearCache.IsEnabled = true;
        }
    }

    private async void BtnReloadEngines_Click(object sender, RoutedEventArgs e)
    {
        BtnReloadEngines.IsEnabled = false;
        BtnReloadEngines.Content = "載入中...";
        try
        {
            var customYara = _orchestrator.Settings.Current.CustomYaraXPath;
            var customClam = _orchestrator.Settings.Current.CustomClamAvDir;
            await Task.Run(() =>
            {
                _orchestrator.YaraX.RefreshDiscovery(customYara);
                _orchestrator.YaraX.EnsureCompiledRules(forceRecompile: true);
                _orchestrator.ClamAv.RefreshDiscovery(customClam);
                _orchestrator.Sigma.ReloadRules();
            });
            await RefreshHealthStatusAsync();
            LogActivity("已重新載入所有規則與引擎。");
            ShowToast("已重新載入 YARA、ClamAV 與 Sigma 規則。", ToastTone.Success);
        }
        catch (Exception ex)
        {
            ShowToast($"重新載入引擎失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnReloadEngines.Content = "重新載入規則";
            BtnReloadEngines.IsEnabled = true;
        }
    }

    private async Task RunAppUpdateLoopAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(8), ct);
            while (!ct.IsCancellationRequested && !_isExitingApplication)
            {
                if (_orchestrator.Settings.Current.AutoCheckAppUpdatesOnStartup ||
                    _orchestrator.Settings.Current.SilentAutoUpdateApp)
                {
                    await CheckAndMaybeStageAppUpdateAsync(ct);
                }

                await Task.Delay(TimeSpan.FromHours(6), ct);
            }
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    private async Task CheckAndMaybeStageAppUpdateAsync(CancellationToken ct)
    {
        try
        {
            var check = await _orchestrator.AppUpdater.CheckForUpdatesAsync(_orchestrator.Settings.Current.GitHubUpdateRepo, ct);
            if (ct.IsCancellationRequested || _isExitingApplication || !check.Success) return;

            bool silentEnabled = _orchestrator.Settings.Current.SilentAutoUpdateApp;
            bool canAutoDownload = check.IsUpdateAvailable && !string.IsNullOrWhiteSpace(check.DownloadUrl);

            Dispatch(() =>
            {
                _latestAppRelease = check;
                if (_stagedAppUpdate is null || !_stagedAppUpdate.Version.Equals(check.LatestVersion, StringComparison.OrdinalIgnoreCase))
                {
                    AppUpdateStatusText.Text = check.StatusMessage;
                    BtnApplyAppUpdate.Content = "立即更新";
                }
                BtnApplyAppUpdate.Visibility = canAutoDownload ? Visibility.Visible : Visibility.Collapsed;

                if (check.IsUpdateAvailable && !silentEnabled)
                {
                    LogActivity($"[軟體更新] {check.StatusMessage}");
                    _trayIcon.ShowNotification("發現 SentinelGuard 新版本", $"{check.StatusMessage}\n請至「設定」一鍵更新。");
                }
            });

            if (canAutoDownload && silentEnabled)
            {
                await StageUpdateForSilentApplyAsync(check, ct);
            }
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    private async Task StageUpdateForSilentApplyAsync(AppUpdateCheckResult release, CancellationToken ct)
    {
        // Retrying a version that was just rolled back would restart the app in an endless loop
        if (App.FailedUpdateVersion is { } failedVersion &&
            failedVersion.Equals(AppUpdateService.SanitizeVersion(release.LatestVersion), StringComparison.OrdinalIgnoreCase))
        {
            Dispatch(() => AppUpdateStatusText.Text = $"v{failedVersion} 上次自動套用失敗，請改為手動更新。");
            return;
        }

        if (_stagedAppUpdate is not null &&
            _stagedAppUpdate.Version.Equals(release.LatestVersion, StringComparison.OrdinalIgnoreCase))
        {
            Dispatch(() =>
            {
                if (!IsVisible && !_isScanRunning)
                {
                    TryApplyStagedUpdate(relaunchMinimized: true, notifyUpdatedVersion: true);
                }
            });
            return;
        }

        if (Interlocked.Exchange(ref _stagingUpdateInFlight, 1) != 0) return;
        try
        {
            Dispatch(() =>
            {
                LogActivity($"[靜默更新] 發現 v{release.LatestVersion}，正在背景下載並驗證 SHA-256...");
                AppUpdateStatusText.Text = $"發現 v{release.LatestVersion}，正在背景靜默下載與驗證 SHA-256...";
            });

            var (ok, staged, msg) = await _orchestrator.AppUpdater.StageUpdateAsync(release, null, ct);
            if (ct.IsCancellationRequested || _isExitingApplication)
            {
                AppUpdateService.CleanupStagedUpdate(staged);
                return;
            }

            if (!ok || staged is null)
            {
                Dispatch(() =>
                {
                    LogActivity($"[靜默更新] {msg}");
                    AppUpdateStatusText.Text = $"{release.StatusMessage}（背景預下載失敗，可改為手動點擊更新）";
                });
                return;
            }

            var oldStaged = Interlocked.Exchange(ref _stagedAppUpdate, staged);
            AppUpdateService.CleanupStagedUpdate(oldStaged);

            Dispatch(() =>
            {
                AppUpdateStatusText.Text = $"v{staged.Version} 已通過 SHA-256 驗證備妥，將於縮至系統匣閒置時無聲升級（或點擊立即套用）。";
                BtnApplyAppUpdate.Content = "立即套用重啟";
                BtnApplyAppUpdate.Visibility = Visibility.Visible;
                LogActivity($"[靜默更新] v{staged.Version} 已通過 SHA-256 驗證並備妥。");

                if (!IsVisible && !_isScanRunning && _orchestrator.Settings.Current.SilentAutoUpdateApp)
                {
                    TryApplyStagedUpdate(relaunchMinimized: true, notifyUpdatedVersion: true);
                }
            });
        }
        catch (OperationCanceledException) { }
        catch { }
        finally
        {
            Interlocked.Exchange(ref _stagingUpdateInFlight, 0);
        }
    }

    private async Task ScheduleSilentApplyWhenIdleAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(2), ct);
            if (ct.IsCancellationRequested || _isExitingApplication) return;

            Dispatch(() =>
            {
                if (!IsVisible && !_isScanRunning &&
                    _stagedAppUpdate is not null &&
                    _orchestrator.Settings.Current.SilentAutoUpdateApp)
                {
                    TryApplyStagedUpdate(relaunchMinimized: true, notifyUpdatedVersion: true);
                }
            });
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    private bool TryApplyStagedUpdate(bool relaunchMinimized, bool notifyUpdatedVersion)
    {
        var staged = _stagedAppUpdate;
        if (staged is null) return false;
        if (Interlocked.Exchange(ref _applyingStagedUpdate, 1) != 0) return false;

        var (ok, msg) = _orchestrator.AppUpdater.LaunchStagedUpdate(staged, relaunchMinimized, notifyUpdatedVersion);
        if (ok)
        {
            LogActivity($"[靜默更新] {msg}");
            ExitApplicationCompletely();
            return true;
        }

        Interlocked.Exchange(ref _applyingStagedUpdate, 0);
        LogActivity($"[靜默更新] {msg}");
        return false;
    }

    private async void BtnCheckAppUpdate_Click(object sender, RoutedEventArgs e)
    {
        var repo = string.IsNullOrWhiteSpace(TxtGitHubRepo.Text) ? DefaultGitHubRepo : TxtGitHubRepo.Text.Trim().Trim('/');
        if (!ValidGitHubRepoRegex.IsMatch(repo))
        {
            ShowToast("GitHub 儲存庫格式無效，請先於進階設定修正。", ToastTone.Warning);
            return;
        }

        BtnCheckAppUpdate.IsEnabled = false;
        BtnCheckAppUpdate.Content = "檢查中...";
        BtnApplyAppUpdate.Visibility = Visibility.Collapsed;
        try
        {
            _orchestrator.Settings.Current.GitHubUpdateRepo = repo;
            _orchestrator.Settings.Save();

            AppUpdateStatusText.Text = $"正在檢查 GitHub ({repo}) 最新版本...";
            var check = await _orchestrator.AppUpdater.CheckForUpdatesAsync(repo, _lifecycleCts.Token);
            _latestAppRelease = check;
            bool alreadyStaged = _stagedAppUpdate is not null &&
                check.IsUpdateAvailable &&
                _stagedAppUpdate.Version.Equals(check.LatestVersion, StringComparison.OrdinalIgnoreCase);

            AppUpdateStatusText.Text = alreadyStaged
                ? $"v{_stagedAppUpdate!.Version} 已於背景驗證備妥，可立即套用或待縮至系統匣自動升級。"
                : check.StatusMessage;
            BtnApplyAppUpdate.Content = alreadyStaged ? "立即套用重啟" : "立即更新";
            BtnApplyAppUpdate.Visibility = (check.IsUpdateAvailable && !string.IsNullOrWhiteSpace(check.DownloadUrl))
                ? Visibility.Visible : Visibility.Collapsed;
            LogActivity($"[更新檢查] {check.StatusMessage}");
            ShowToast(check.StatusMessage, check.IsUpdateAvailable ? ToastTone.Info : ToastTone.Success);

            if (check.IsUpdateAvailable && !alreadyStaged && _orchestrator.Settings.Current.SilentAutoUpdateApp)
            {
                _ = StageUpdateForSilentApplyAsync(check, _lifecycleCts.Token);
            }
        }
        catch (Exception ex)
        {
            AppUpdateStatusText.Text = $"檢查更新失敗：{ex.Message}";
            ShowToast($"檢查更新失敗：{ex.Message}", ToastTone.Warning);
        }
        finally
        {
            BtnCheckAppUpdate.Content = "檢查更新";
            BtnCheckAppUpdate.IsEnabled = true;
        }
    }

    private async void BtnApplyAppUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_latestAppRelease is null || !_latestAppRelease.IsUpdateAvailable) return;

        bool alreadyStaged = _stagedAppUpdate is not null &&
            _stagedAppUpdate.Version.Equals(_latestAppRelease.LatestVersion, StringComparison.OrdinalIgnoreCase);

        var prompt = alreadyStaged
            ? $"SentinelGuard v{_latestAppRelease.LatestVersion} 已於背景下載並通過 SHA-256 驗證。\n是否立即重啟套用更新？（所有設定與隔離庫皆會保留）"
            : $"準備下載並套用 SentinelGuard v{_latestAppRelease.LatestVersion}。\n通過 SHA-256 驗證後將自動重啟，所有設定與隔離庫皆會保留。";

        if (MessageBox.Show(prompt, "確認線上更新", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;

        if (alreadyStaged)
        {
            if (!TryApplyStagedUpdate(relaunchMinimized: false, notifyUpdatedVersion: false))
            {
                ShowToast("暫存更新檔已失效，請重新點擊檢查更新。", ToastTone.Warning);
            }
            return;
        }

        BtnCheckAppUpdate.IsEnabled = false;
        BtnApplyAppUpdate.IsEnabled = false;
        AppUpdateProgressBar.Visibility = Visibility.Visible;
        AppUpdateProgressBar.Value = 5;
        AppUpdateStatusText.Text = $"正在下載 v{_latestAppRelease.LatestVersion}...";

        try
        {
            var (ok, msg) = await _orchestrator.AppUpdater.DownloadAndStageUpdateAsync(
                _latestAppRelease,
                pct => Dispatch(() => AppUpdateProgressBar.Value = pct),
                _lifecycleCts.Token);

            AppUpdateStatusText.Text = msg;
            LogActivity($"[軟體更新] {msg}");

            if (ok)
            {
                ExitApplicationCompletely();
                return;
            }

            ShowToast(msg, ToastTone.Warning);
        }
        catch (Exception ex)
        {
            AppUpdateStatusText.Text = $"更新失敗：{ex.Message}";
            ShowToast($"線上更新失敗：{ex.Message}", ToastTone.Error);
        }

        AppUpdateProgressBar.Visibility = Visibility.Collapsed;
        BtnCheckAppUpdate.IsEnabled = true;
        BtnApplyAppUpdate.IsEnabled = true;
    }

    private void BtnOpenGitHubRepo_Click(object sender, RoutedEventArgs e)
    {
        var repo = string.IsNullOrWhiteSpace(TxtGitHubRepo.Text) ? DefaultGitHubRepo : TxtGitHubRepo.Text.Trim().Trim('/');
        if (!ValidGitHubRepoRegex.IsMatch(repo))
        {
            ShowToast("GitHub 儲存庫格式無效。", ToastTone.Warning);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo($"https://github.com/{repo}") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowToast($"無法開啟瀏覽器：{ex.Message}", ToastTone.Error);
        }
    }

    private async Task TriggerBackgroundDbUpdateAsync(bool showToast)
    {
        LogActivity("開始更新 ClamAV 病毒庫...");
        try
        {
            var (ok, msg) = await _orchestrator.AutoUpdater.RunUpdateNowAsync(silentMode: showToast);
            if (showToast) _trayIcon.ShowNotification("ClamAV 病毒庫更新", msg, isWarning: !ok);
        }
        catch (Exception ex)
        {
            LogActivity($"ClamAV 病毒庫更新失敗：{ex.Message}");
        }
    }

    private void OnAutoUpdateCompleted(bool success, string message)
    {
        Dispatch(() =>
        {
            LogActivity(message);
            _ = RefreshHealthStatusAsync();
        });
    }

    private async void BtnUpdateClamDb_Click(object sender, RoutedEventArgs e)
    {
        BtnUpdateClamDb.IsEnabled = false;
        BtnUpdateClamDb.Content = "更新中...";
        EngineConsoleOutput.Clear();
        AppendEngineLog("正在執行 freshclam 更新 ClamAV 病毒庫...");
        try
        {
            var (ok, msg) = await _orchestrator.AutoUpdater.RunUpdateNowAsync(silentMode: false);
            AppendEngineLog(msg);
            LogActivity(msg);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
            await RefreshHealthStatusAsync();
        }
        catch (Exception ex)
        {
            AppendEngineLog($"更新發生例外：{ex.Message}");
            ShowToast($"病毒庫更新失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnUpdateClamDb.Content = "立即更新病毒庫";
            BtnUpdateClamDb.IsEnabled = true;
        }
    }

    private async void BtnStartClamd_Click(object sender, RoutedEventArgs e)
    {
        BtnStartClamd.IsEnabled = false;
        BtnHomeWakeClamd.IsEnabled = false;
        BtnHomeWakeClamd.Content = "啟動中...";
        AppendEngineLog("正在啟動 clamd 記憶體常駐引擎...");
        try
        {
            var (ok, msg) = await _orchestrator.ClamAv.StartClamdAsync(
                _orchestrator.Settings.Current.ClamdPort,
                line => Dispatch(() => AppendEngineLog(line)));
            AppendEngineLog(msg);
            LogActivity(msg);
            ShowToast(msg, ok ? ToastTone.Success : ToastTone.Warning);
            await RefreshHealthStatusAsync();
        }
        catch (Exception ex)
        {
            AppendEngineLog($"啟動 clamd 失敗：{ex.Message}");
            ShowToast($"啟動 clamd 失敗：{ex.Message}", ToastTone.Error);
        }
        finally
        {
            BtnHomeWakeClamd.Content = "啟動常駐";
            BtnStartClamd.IsEnabled = true;
            BtnHomeWakeClamd.IsEnabled = true;
        }
    }

    private async void BtnStopClamd_Click(object sender, RoutedEventArgs e)
    {
        BtnStopClamd.IsEnabled = false;
        try
        {
            await Task.Run(() => _orchestrator.ClamAv.StopManagedClamd());
            AppendEngineLog("已停止 clamd 常駐引擎並釋放記憶體。");
            ShowToast("已停止 clamd 並釋放記憶體。", ToastTone.Info);
            await RefreshHealthStatusAsync();
        }
        finally
        {
            BtnStopClamd.IsEnabled = true;
        }
    }

    private void BtnOpenYaraFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(_orchestrator.YaraX.RulesDirectory);
            Process.Start(new ProcessStartInfo("explorer.exe", _orchestrator.YaraX.RulesDirectory) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowToast($"無法開啟規則資料夾：{ex.Message}", ToastTone.Error);
        }
    }

    private void ExclusionsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        BtnRemoveExclusion.IsEnabled = ExclusionsList.SelectedItem is string;
    }

    private void BtnAddExclusion_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "選擇要排除掃描的資料夾" };
        if (dlg.ShowDialog() != true) return;

        if (_orchestrator.Settings.Current.ExcludedPaths.Contains(dlg.FolderName, StringComparer.OrdinalIgnoreCase))
        {
            ShowToast("此路徑已在排除白名單中。", ToastTone.Info);
            return;
        }

        _orchestrator.Settings.Current.ExcludedPaths = [.. _orchestrator.Settings.Current.ExcludedPaths, dlg.FolderName];
        _orchestrator.Settings.Save();
        LoadSettingsIntoUi();
        ShowToast($"已新增排除路徑：{Path.GetFileName(dlg.FolderName)}", ToastTone.Success);
    }

    private void BtnRemoveExclusion_Click(object sender, RoutedEventArgs e)
    {
        if (ExclusionsList.SelectedItem is string path)
        {
            _orchestrator.Settings.Current.ExcludedPaths = _orchestrator.Settings.Current.ExcludedPaths.Where(p => p != path).ToList();
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
            ShowToast("已移除選取的排除路徑。", ToastTone.Info);
        }
    }

    // ==================== HELPERS ====================

    private void CopyTextSafely(string text, string successMessage)
    {
        try
        {
            Clipboard.SetText(text);
            ShowToast(successMessage, ToastTone.Success);
        }
        catch (Exception ex)
        {
            ShowToast($"剪貼簿暫時被其他程式鎖定，請重試（{ex.Message}）。", ToastTone.Warning);
        }
    }

    private static bool IsWindowsStartupEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupRunRegistryPath, writable: false);
            return key?.GetValue(StartupRunValueName) is string val && !string.IsNullOrWhiteSpace(val);
        }
        catch { return false; }
    }

    private static void SetWindowsStartupEnabled(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupRunRegistryPath, writable: true);
            if (key is null) return;
            if (enable && !string.IsNullOrWhiteSpace(Environment.ProcessPath))
                key.SetValue(StartupRunValueName, $"\"{Environment.ProcessPath}\" --minimized");
            else
                key.DeleteValue(StartupRunValueName, throwOnMissingValue: false);
        }
        catch { }
    }

    private void LogActivity(string message)
    {
        var stamped = $"[{DateTime.Now:HH:mm:ss}] {message}";
        _activityFeed.Insert(0, stamped);
        while (_activityFeed.Count > 80) _activityFeed.RemoveAt(_activityFeed.Count - 1);
        HomeLatestActivityText.Text = stamped;
        if (DashboardActivityList.Visibility == Visibility.Visible)
        {
            BtnClearActivityFeed.Visibility = Visibility.Visible;
        }
    }

    private void AppendEngineLog(string line)
    {
        EngineConsoleOutput.AppendText(line + Environment.NewLine);
        EngineConsoleOutput.ScrollToEnd();
    }

    private static void SetBadgePill(Border container, TextBlock badge, bool? ok, string text)
    {
        badge.Text = text;
        (container.Background, container.BorderBrush, badge.Foreground) = ok switch
        {
            true => (BadgeOkBg, BadgeOkBd, BadgeOkFg),
            false => (BadgeErrBg, BadgeErrBd, BadgeErrFg),
            null => (BadgeWarnBg, BadgeWarnBd, BadgeWarnFg)
        };
    }

    private void Dispatch(Action action)
    {
        if (_isExitingApplication || Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
            return;

        if (Dispatcher.CheckAccess())
        {
            action();
        }
        else
        {
            _ = Dispatcher.BeginInvoke(() =>
            {
                if (_isExitingApplication || Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
                    return;
                action();
            });
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessWorkingSetSize(IntPtr hProcess, IntPtr dwMinimumWorkingSetSize, IntPtr dwMaximumWorkingSetSize);
}
