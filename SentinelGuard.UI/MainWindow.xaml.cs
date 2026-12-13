using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using SentinelGuard.Core.Engines.L3;
using SentinelGuard.Core.Models;
using SentinelGuard.Core.Services;

namespace SentinelGuard.UI;

public partial class MainWindow : Window
{
    private const string StartupRunRegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupRunValueName = "SentinelGuard";

    private readonly ScanOrchestrator _orchestrator;
    private readonly TrayIconManager _trayIcon;
    private CancellationTokenSource? _scanCts;
    private AppUpdateCheckResult? _latestAppRelease;
    private bool _isExitingApplication;
    private bool _hasShownTrayHint;
    private bool _suppressToggleEvents;

    private readonly List<FileScanReport> _allScanReports = [];
    private readonly ObservableCollection<FileScanReport> _visibleScanReports = [];
    private readonly ObservableCollection<FileScanReport> _realtimeEvents = [];
    private readonly ObservableCollection<BehaviorAlert> _behaviorAlerts = [];
    private readonly ObservableCollection<OutboundConnectionInfo> _outboundConnections = [];
    private readonly ObservableCollection<FirewallRuleRecord> _firewallRules = [];
    private readonly ObservableCollection<QuarantineRecord> _quarantineRecords = [];
    private readonly ObservableCollection<string> _activityFeed = [];

    public MainWindow()
    {
        InitializeComponent();

        _orchestrator = new ScanOrchestrator();
        _trayIcon = new TrayIconManager();
        _trayIcon.ShowWindowRequested += () => Dispatch(RestoreFromTray);
        _trayIcon.QuickScanRequested += () => Dispatch(() =>
        {
            RestoreFromTray();
            NavScanHub.IsChecked = true;
            SubTabScanner.IsChecked = true;
            _ = RunQuickScanUiAsync();
        });
        _trayIcon.UpdateDbRequested += () => Dispatch(() => _ = TriggerBackgroundDbUpdateAsync(showToast: true));
        _trayIcon.ToggleRealtimeRequested += () => Dispatch(() => ToggleRealtimeProtection());
        _trayIcon.ExitApplicationRequested += () => Dispatch(ExitApplicationCompletely);

        ScanResultsGrid.ItemsSource = _visibleScanReports;
        RealtimeEventsGrid.ItemsSource = _realtimeEvents;
        BehaviorAlertsGrid.ItemsSource = _behaviorAlerts;
        NetworkConnectionsGrid.ItemsSource = _outboundConnections;
        FirewallRulesGrid.ItemsSource = _firewallRules;
        QuarantineGrid.ItemsSource = _quarantineRecords;
        DashboardActivityList.ItemsSource = _activityFeed;

        _orchestrator.RealtimeMonitor.FileScanned += OnRealtimeFileScanned;
        _orchestrator.RealtimeMonitor.LogMessage += msg => Dispatch(() => LogActivity(msg));
        _orchestrator.BehaviorMonitor.AlertRaised += OnBehaviorAlertRaised;
        _orchestrator.BehaviorMonitor.StatusChanged += mode => Dispatch(() => BehaviorModeText.Text = $"目前模式：{mode}");
        _orchestrator.NetworkMonitor.ConnectionsUpdated += OnOutboundConnectionsUpdated;
        _orchestrator.NetworkMonitor.NetworkAlertRaised += OnBehaviorAlertRaised;
        _orchestrator.NetworkMonitor.LogMessage += msg => Dispatch(() => LogActivity(msg));
        _orchestrator.AutoUpdater.OutputLine += line => Dispatch(() => AppendEngineLog(line));
        _orchestrator.AutoUpdater.UpdateCompleted += OnAutoUpdateCompleted;

        Loaded += MainWindow_Loaded;
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        WindowThemeHelper.ApplyDarkTitleBar(this);
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        LoadSettingsIntoUi();

        var ver = AppUpdateService.GetCurrentVersionString();
        SidebarVersionText.Text = _orchestrator.IsPortableMode ? $"v{ver} · 隨身移動版" : $"v{ver} · 本機運算";
        if (_orchestrator.IsPortableMode)
        {
            BrandSubtitle.Text = "隨身移動版";
            OptStartWithWindows.IsEnabled = false;
            StartWithWindowsTitle.Text = "Windows 開機自動啟動（隨身移動版不適用）";
            StartWithWindowsDesc.Text = "隨身移動版不寫入目標電腦的開機機碼，保持免安裝無痕特性。";
        }

        RefreshQuarantineList();

        if (_orchestrator.Settings.Current.RealtimeProtectionEnabled)
        {
            _orchestrator.RealtimeMonitor.Start();
        }
        _orchestrator.BehaviorMonitor.Start();
        _orchestrator.NetworkMonitor.Start();
        RefreshFirewallRulesList();
        _orchestrator.AutoUpdater.Start();

        SyncProtectionToggles();
        LogActivity($"SentinelGuard v{ver} 已啟動，各項防護就緒。");
        await RefreshHealthStatusAsync();

        if (_orchestrator.Settings.Current.AutoCheckAppUpdatesOnStartup)
        {
            _ = CheckAppUpdateSilentlyAsync();
        }

        if (App.StartMinimizedToTray)
        {
            MinimizeToTray(showHint: false);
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

        _scanCts?.Cancel();
        _trayIcon.Dispose();
        _orchestrator.Dispose();
    }

    // ==================== SYSTEM TRAY & MEMORY TRIM ====================

    private void BtnMinimizeToTray_Click(object sender, RoutedEventArgs e) => MinimizeToTray(showHint: !_hasShownTrayHint);

    private void MinimizeToTray(bool showHint)
    {
        Hide();
        ShowInTaskbar = false;
        TrimProcessMemory();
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
        BtnToggleActivityDrawer.Content = open ? "收合紀錄 ▴" : "展開紀錄 ▾";
    }

    // ==================== HOME & HEALTH STATUS ====================

    private async Task RefreshHealthStatusAsync()
    {
        var status = await _orchestrator.GetHealthStatusAsync();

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
            bool protectedNow = status.RealtimeMonitorActive || netOrBeh;
            HomeShieldHalo.Background = protectedNow ? BrushHex("#102C28") : BrushHex("#2B2110");
            HomeShieldHalo.BorderBrush = protectedNow ? BrushHex("#1F5C52") : BrushHex("#785315");
            HomeShieldVector.Stroke = protectedNow ? BrushHex("#34D399") : BrushHex("#FBBF24");
            HomeHeroTitle.Text = protectedNow ? "您的電腦受到保護" : "部分背景防護已暫停";
            HomeHeroSubtitle.Text = protectedNow
                ? (status.CacheEntryCount > 0
                    ? $"已快取 {status.CacheEntryCount:N0} 個安全檔，即時防護與對外連線監控運作中。"
                    : "即時防護與對外連線監控運作中，隨時可一鍵快速檢測。")
                : "背景監控目前未啟用，您仍可隨時手動執行快速或資料夾掃描。";

            // Settings ClamAV Status
            var lastUpdateStr = _orchestrator.Settings.Current.LastClamDbUpdateUtc is DateTime lastUtc
                ? lastUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                : "隨附離線庫";
            SettingsClamShortInfo.Text = $"每 {_orchestrator.Settings.Current.AutoUpdateIntervalHours} 小時自動檢查更新（上次：{lastUpdateStr}）。";
            ClamStatusInfo.Text = status.ClamAvAvailable
                ? $"路徑：{status.ClamAvDirectory} | 病毒庫：{(status.ClamDatabasePresent ? "已就緒" : "未下載")} | clamd：{(status.ClamdRunning ? "常駐中" : "省電休眠中")}"
                : "未偵測到 ClamAV。";

            _trayIcon.UpdateStatus(status.RealtimeMonitorActive, status.ClamdRunning);
        });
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
        }
        else
        {
            _orchestrator.RealtimeMonitor.Start();
            _orchestrator.Settings.Current.RealtimeProtectionEnabled = true;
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
        }
        else
        {
            _orchestrator.NetworkMonitor.Stop();
            _orchestrator.BehaviorMonitor.Stop();
        }
        await RefreshHealthStatusAsync();
    }

    private async void ToggleNetworkPage_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvents) return;
        if (ToggleNetworkPage.IsChecked == true) _orchestrator.NetworkMonitor.Start();
        else _orchestrator.NetworkMonitor.Stop();
        await RefreshHealthStatusAsync();
    }

    private async void ToggleBehaviorPage_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvents) return;
        if (ToggleBehaviorPage.IsChecked == true) _orchestrator.BehaviorMonitor.Start();
        else _orchestrator.BehaviorMonitor.Stop();
        await RefreshHealthStatusAsync();
    }

    private async void BtnQuickScanFromDash_Click(object sender, RoutedEventArgs e)
    {
        NavScanHub.IsChecked = true;
        SubTabScanner.IsChecked = true;
        await RunQuickScanUiAsync();
    }

    private async void BtnFolderScanFromDash_Click(object sender, RoutedEventArgs e)
    {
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
        }
        catch (Exception ex)
        {
            MessageBox.Show($"安全自測失敗：{ex.Message}", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ==================== SCANNER ====================

    private async void BtnQuickScan_Click(object sender, RoutedEventArgs e) => await RunQuickScanUiAsync();

    private async void BtnFolderScan_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "選擇要掃描的資料夾" };
        if (dlg.ShowDialog() == true)
        {
            await RunScanAsync([dlg.FolderName], forceDeepScan: false, title: $"資料夾掃描：{Path.GetFileName(dlg.FolderName)}");
        }
    }

    private async void BtnSingleFileScan_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Title = "選擇要執行深度多引擎掃描的檔案" };
        if (dlg.ShowDialog() == true)
        {
            await RunScanAsync([dlg.FileName], forceDeepScan: true, title: $"單檔深度掃描：{Path.GetFileName(dlg.FileName)}");
        }
    }

    private void BtnCancelScan_Click(object sender, RoutedEventArgs e)
    {
        _scanCts?.Cancel();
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
        _scanCts?.Cancel();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        SetScanBusy(true);
        _allScanReports.Clear();
        _visibleScanReports.Clear();
        EvidenceDrawer.Visibility = Visibility.Collapsed;
        ScannerEmptyState.Visibility = Visibility.Collapsed;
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
                    ScanProgressBar.Value = p.Percent;
                    ScanStatusText.Text = p.TotalFiles == 0
                        ? p.CurrentFile
                        : $"掃描中：{Path.GetFileName(p.CurrentFile)}";
                    ScanStatsText.Text = $"已掃描 {p.ScannedFiles}/{p.TotalFiles} · 快取 {p.CacheHits} · 可疑 {p.ThreatsFound}";
                }),
                threat => Dispatch(() => LogActivity($"[偵測警告] {threat.FileName}（分數 {threat.RiskScore}）")),
                ct);

            _allScanReports.AddRange(reports);
            ApplyScanFilter();

            int threatCount = reports.Count(r => r.ThreatLevel >= ThreatLevel.Medium);
            int cacheCount = reports.Count(r => r.FromCache);
            ScanProgressBar.Value = 100;
            ScanStatusText.Text = threatCount > 0
                ? $"掃描完成：發現 {threatCount} 個可疑項目，點選列表檢視詳細證據。"
                : $"掃描完成：共檢查 {reports.Count} 個檔案，未發現威脅。";
            ScanStatsText.Text = $"共 {reports.Count} 檔 · 快取 {cacheCount} · 可疑 {threatCount}";
            LogActivity($"{title}完成（{reports.Count} 檔，可疑 {threatCount} 檔）。");

            if (threatCount > 0 && _visibleScanReports.Count > 0)
            {
                ScanResultsGrid.SelectedIndex = 0;
            }
        }
        catch (OperationCanceledException)
        {
            ScanStatusText.Text = "掃描已取消。";
            LogActivity("掃描已手動取消。");
        }
        catch (Exception ex)
        {
            ScanStatusText.Text = $"掃描失敗：{ex.Message}";
        }
        finally
        {
            SetScanBusy(false);
            await RefreshHealthStatusAsync();
            TrimProcessMemory();
        }
    }

    private void SetScanBusy(bool busy)
    {
        BtnQuickScan.IsEnabled = !busy;
        BtnFolderScan.IsEnabled = !busy;
        BtnSingleFileScan.IsEnabled = !busy;
        BtnCancelScan.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ChkOnlyThreats_Changed(object sender, RoutedEventArgs e) => ApplyScanFilter();

    private void ApplyScanFilter()
    {
        _visibleScanReports.Clear();
        bool onlyThreats = ChkOnlyThreats.IsChecked == true;
        foreach (var r in _allScanReports)
        {
            if (!onlyThreats || r.ThreatLevel >= ThreatLevel.Low)
            {
                _visibleScanReports.Add(r);
            }
        }
    }

    private void ScanResultsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is FileScanReport report)
        {
            EvidenceDrawer.Visibility = Visibility.Visible;
            EvidenceTitle.Text = $"{report.FileName} — 風險分數 {report.RiskScore}/100（{report.ThreatLevelDisplay}）";
            string sigText = report.IsSignatureValid ? $"有效簽章 ({report.SignerName})"
                : report.IsSigned ? $"無效簽章 ({report.SignerName})" : "未簽署";
            string shaShort = string.IsNullOrEmpty(report.Sha256) ? "免雜湊快速通過" : report.Sha256[..Math.Min(20, report.Sha256.Length)] + "...";
            EvidenceMeta.Text = $"{report.FilePath}  |  熵值 {report.Entropy:F2}  |  {sigText}  |  SHA-256: {shaShort}";
            EvidenceGrid.ItemsSource = report.Evidences;

            BtnQuarantineSelected.IsEnabled = !report.Quarantined && File.Exists(report.FilePath);
            BtnExcludeSelected.IsEnabled = true;
            BtnOpenFileLocation.IsEnabled = File.Exists(report.FilePath);
        }
    }

    private void BtnCloseEvidence_Click(object sender, RoutedEventArgs e)
    {
        ScanResultsGrid.SelectedItem = null;
        EvidenceDrawer.Visibility = Visibility.Collapsed;
    }

    private void BtnQuarantineSelected_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report) return;

        var confirm = MessageBox.Show(
            $"確定要將檔案加密移至隔離保險庫嗎？\n\n{report.FilePath}",
            "確認隔離", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var (ok, msg, _) = _orchestrator.Quarantine.QuarantineFile(report);
        MessageBox.Show(msg, "隔離結果", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Error);
        LogActivity(msg);
        RefreshQuarantineList();
        BtnQuarantineSelected.IsEnabled = !ok;
    }

    private void BtnExcludeSelected_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report) return;
        if (!_orchestrator.Settings.Current.ExcludedPaths.Contains(report.FilePath, StringComparer.OrdinalIgnoreCase))
        {
            _orchestrator.Settings.Current.ExcludedPaths.Add(report.FilePath);
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
            LogActivity($"已加入排除白名單：{report.FileName}");
            MessageBox.Show("已加入排除白名單。", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void BtnOpenFileLocation_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report || !File.Exists(report.FilePath)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{report.FilePath}\"") { UseShellExecute = true });
    }

    // ==================== REALTIME FOLDER GUARD ====================

    private void OnRealtimeFileScanned(FileScanReport report)
    {
        Dispatch(() =>
        {
            _realtimeEvents.Insert(0, report);
            while (_realtimeEvents.Count > 150) _realtimeEvents.RemoveAt(_realtimeEvents.Count - 1);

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
        if (!IsLoaded) return;
        _orchestrator.Settings.Current.AutoQuarantineEnabled = ChkAutoQuarantine.IsChecked == true;
        _orchestrator.Settings.Save();
    }

    private void BtnSaveThreshold_Click(object sender, RoutedEventArgs e)
    {
        if (int.TryParse(TxtAutoQuarantineThreshold.Text, out int val) && val is >= 30 and <= 100)
        {
            _orchestrator.Settings.Current.AutoQuarantineThreshold = val;
            _orchestrator.Settings.Save();
            LogActivity($"自動隔離門檻已更新為 {val} 分。");
        }
        else
        {
            MessageBox.Show("請輸入 30 至 100 之間的整數。", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void BtnAddMonitoredFolder_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "選擇要加入即時防護的資料夾" };
        if (dlg.ShowDialog() == true &&
            !_orchestrator.Settings.Current.MonitoredFolders.Contains(dlg.FolderName, StringComparer.OrdinalIgnoreCase))
        {
            _orchestrator.Settings.Current.MonitoredFolders.Add(dlg.FolderName);
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
            if (_orchestrator.RealtimeMonitor.IsRunning) _orchestrator.RealtimeMonitor.Start();
            await RefreshHealthStatusAsync();
        }
    }

    private async void BtnRemoveMonitoredFolder_Click(object sender, RoutedEventArgs e)
    {
        if (MonitoredFoldersList.SelectedItem is string folder)
        {
            _orchestrator.Settings.Current.MonitoredFolders.Remove(folder);
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
            if (_orchestrator.RealtimeMonitor.IsRunning) _orchestrator.RealtimeMonitor.Start();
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
        MessageBox.Show($"模擬事件驗證完成，命中 {hits.Count} 條行為規則。", "行為監控測試", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void BtnCopySysmonInstall_Click(object sender, RoutedEventArgs e)
    {
        const string cmd = "winget install --exact --id Microsoft.Sysinternals.Sysmon --accept-package-agreements && sysmon64 -accepteula -i";
        Clipboard.SetText(cmd);
        MessageBox.Show($"已複製 Sysmon 安裝指令至剪貼簿！\n請以系統管理員 PowerShell 執行：\n{cmd}", "Sysmon 核心升級", MessageBoxButton.OK, MessageBoxImage.Information);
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
            BtnSuspendProcess.IsEnabled = false;
            BtnResumeProcess.IsEnabled = false;
            BtnKillProcess.IsEnabled = false;
        }
    }

    private void BtnSuspendProcess_Click(object sender, RoutedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is not BehaviorAlert alert) return;
        var (ok, msg) = ProcessActionService.SuspendProcess(alert.ProcessId);
        if (ok) { alert.Status = "已凍結"; BehaviorAlertsGrid.Items.Refresh(); }
        MessageBox.Show(msg, "行程處置", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        LogActivity(msg);
    }

    private void BtnResumeProcess_Click(object sender, RoutedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is not BehaviorAlert alert) return;
        var (ok, msg) = ProcessActionService.ResumeProcess(alert.ProcessId);
        if (ok) { alert.Status = "已恢復"; BehaviorAlertsGrid.Items.Refresh(); }
        MessageBox.Show(msg, "行程處置", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        LogActivity(msg);
    }

    private void BtnKillProcess_Click(object sender, RoutedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is not BehaviorAlert alert) return;
        if (MessageBox.Show($"確定要終止行程 {alert.ProcessName} (PID {alert.ProcessId})？", "確認終止", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        var (ok, msg) = ProcessActionService.TerminateProcess(alert.ProcessId);
        if (ok) { alert.Status = "已終止"; BehaviorAlertsGrid.Items.Refresh(); }
        MessageBox.Show(msg, "行程處置", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        LogActivity(msg);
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

            int suspicious = connections.Count(c => c.ThreatLevel >= ThreatLevel.Medium);
            NetworkStatusText.Text = _orchestrator.NetworkMonitor.IsRunning
                ? $"監控中 — {connections.Count} 條對外連線（可疑 {suspicious} 條）· 惡意名單 {_orchestrator.NetworkMonitor.MaliciousIpCount:N0} 筆"
                : "對外連線監控已暫停";
        });
    }

    private async void BtnUpdateNetFeed_Click(object sender, RoutedEventArgs e)
    {
        BtnUpdateNetFeed.IsEnabled = false;
        NetworkStatusText.Text = "正在同步 abuse.ch 與 Emerging Threats 惡意 IP 名單...";
        var (ok, msg) = await _orchestrator.NetworkMonitor.UpdateThreatFeedAsync();
        MessageBox.Show(msg, "惡意 IP 情報更新", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        BtnUpdateNetFeed.IsEnabled = true;
        await RefreshHealthStatusAsync();
    }

    private void BtnSimulateC2_Click(object sender, RoutedEventArgs e)
    {
        var alert = _orchestrator.NetworkMonitor.TriggerSimulatedC2Alert();
        MessageBox.Show($"模擬惡意 C2 連線偵測成功！\n\n目標：{alert.TargetObject}\n說明：{alert.Description}",
            "網路威脅測試", MessageBoxButton.OK, MessageBoxImage.Information);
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
            BtnBlockSelectedApp.IsEnabled = false;
            BtnBlockRemoteIp.IsEnabled = false;
            BtnNetSuspendProcess.IsEnabled = false;
            BtnNetKillProcess.IsEnabled = false;
        }
    }

    private void BtnBlockSelectedApp_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn || string.IsNullOrWhiteSpace(conn.ProcessPath)) return;
        if (MessageBox.Show($"確定要在 Windows 防火牆禁止此程式聯網？\n\n{conn.ProcessPath}", "禁止程式聯網", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.BlockProgramOutbound(conn.ProcessPath);
        RefreshFirewallRulesList(expandIfAny: ok);
        MessageBox.Show(msg, "防火牆規則", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void BtnBrowseBlockApp_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Title = "選擇要禁止對外聯網的執行檔 (.exe)", Filter = "Windows 執行檔 (*.exe)|*.exe|所有檔案 (*.*)|*.*" };
        if (dlg.ShowDialog() != true) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.BlockProgramOutbound(dlg.FileName);
        RefreshFirewallRulesList(expandIfAny: ok);
        MessageBox.Show(msg, "防火牆規則", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void BtnBlockRemoteIp_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn) return;
        if (MessageBox.Show($"確定要在 Windows 防火牆封鎖連往 {conn.RemoteAddress} 的所有出站連線？", "封鎖遠端 IP", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.BlockRemoteIp(conn.RemoteAddress);
        RefreshFirewallRulesList(expandIfAny: ok);
        MessageBox.Show(msg, "防火牆封鎖結果", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void BtnNetSuspendProcess_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn) return;
        var (ok, msg) = ProcessActionService.SuspendProcess(conn.ProcessId);
        LogActivity(msg);
        MessageBox.Show(msg, "行程處置", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void BtnNetKillProcess_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn) return;
        if (MessageBox.Show($"確定要終止行程 {conn.ProcessName} (PID {conn.ProcessId})？", "確認終止", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        var (ok, msg) = ProcessActionService.TerminateProcess(conn.ProcessId);
        LogActivity(msg);
        MessageBox.Show(msg, "行程處置", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void RefreshFirewallRulesList(bool expandIfAny = false)
    {
        _firewallRules.Clear();
        foreach (var rule in _orchestrator.NetworkMonitor.GetManagedFirewallRules())
        {
            _firewallRules.Add(rule);
        }
        FirewallRulesExpander.Header = $"已建立的防火牆封鎖規則（{_firewallRules.Count} 條）";
        if (expandIfAny && _firewallRules.Count > 0) FirewallRulesExpander.IsExpanded = true;
        BtnUnblockRule.IsEnabled = FirewallRulesGrid.SelectedItem is FirewallRuleRecord;
    }

    private void FirewallRulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        BtnUnblockRule.IsEnabled = FirewallRulesGrid.SelectedItem is FirewallRuleRecord;
    }

    private void BtnUnblockRule_Click(object sender, RoutedEventArgs e)
    {
        if (FirewallRulesGrid.SelectedItem is not FirewallRuleRecord rec) return;
        if (MessageBox.Show($"確定要解除封鎖，恢復正常聯網？\n\n{rec.Target}", "解除封鎖", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.UnblockFirewallRule(rec.RuleName);
        RefreshFirewallRulesList();
        MessageBox.Show(msg, "解除封鎖", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    // ==================== QUARANTINE VAULT ====================

    private void RefreshQuarantineList()
    {
        _quarantineRecords.Clear();
        foreach (var rec in _orchestrator.Quarantine.GetAllRecords())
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

    private void BtnRestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineRecord rec) return;
        var (ok, msg) = _orchestrator.Quarantine.RestoreFile(rec.Id);
        MessageBox.Show(msg, "還原結果", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Error);
        LogActivity(msg);
        RefreshQuarantineList();
    }

    private void BtnDeleteQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if (QuarantineGrid.SelectedItem is not QuarantineRecord rec) return;
        if (MessageBox.Show($"確定要永久刪除「{rec.OriginalFileName}」？此動作無法復原。", "永久刪除", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        var (_, msg) = _orchestrator.Quarantine.DeletePermanently(rec.Id);
        LogActivity(msg);
        RefreshQuarantineList();
    }

    // ==================== SETTINGS, ONLINE UPDATER & CLAMAV ====================

    private void LoadSettingsIntoUi()
    {
        var s = _orchestrator.Settings.Current;
        AppVersionText.Text = $"SentinelGuard v{AppUpdateService.GetCurrentVersionString()}";
        TxtGitHubRepo.Text = string.IsNullOrWhiteSpace(s.GitHubUpdateRepo) ? "c07411994-star/SentinelGuard" : s.GitHubUpdateRepo;
        OptAutoCheckAppUpdate.IsChecked = s.AutoCheckAppUpdatesOnStartup;

        OptMinimizeToTray.IsChecked = s.MinimizeToTrayOnClose;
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
        ChkAutoQuarantine.IsChecked = s.AutoQuarantineEnabled;
        TxtAutoQuarantineThreshold.Text = s.AutoQuarantineThreshold.ToString();

        MonitoredFoldersList.ItemsSource = null;
        MonitoredFoldersList.ItemsSource = s.MonitoredFolders;
        ExclusionsList.ItemsSource = null;
        ExclusionsList.ItemsSource = s.ExcludedPaths;
    }

    private void QuickSettingToggle_Click(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        var s = _orchestrator.Settings.Current;
        s.MinimizeToTrayOnClose = OptMinimizeToTray.IsChecked == true;
        s.AutoUpdateClamDbEnabled = OptAutoUpdateClam.IsChecked == true;
        s.LowCpuModeEnabled = OptLowCpuMode.IsChecked == true;
        s.AutoStartClamdAfterUpdate = OptAutoStartClamd.IsChecked == true;
        if (!_orchestrator.IsPortableMode)
        {
            SetWindowsStartupEnabled(OptStartWithWindows.IsChecked == true);
        }
        _orchestrator.Settings.Save();
        LogActivity("已即時儲存偏好設定。");
    }

    private void BtnSaveSettings_Click(object sender, RoutedEventArgs e)
    {
        var s = _orchestrator.Settings.Current;
        s.GitHubUpdateRepo = string.IsNullOrWhiteSpace(TxtGitHubRepo.Text) ? "c07411994-star/SentinelGuard" : TxtGitHubRepo.Text.Trim();
        s.AutoCheckAppUpdatesOnStartup = OptAutoCheckAppUpdate.IsChecked == true;
        s.MinimizeToTrayOnClose = OptMinimizeToTray.IsChecked == true;
        s.AutoUpdateClamDbEnabled = OptAutoUpdateClam.IsChecked == true;
        if (int.TryParse(TxtUpdateIntervalHours.Text, out int intervalHours) && intervalHours is >= 4 and <= 168)
        {
            s.AutoUpdateIntervalHours = intervalHours;
        }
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
        _orchestrator.Settings.Save();
        LogActivity("已儲存全部進階設定。");
        MessageBox.Show("設定已儲存。", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void BtnClearCache_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.Cache.Clear();
        LogActivity("已清除掃描快取。");
        await RefreshHealthStatusAsync();
        MessageBox.Show("掃描快取已清除。", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void BtnReloadEngines_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.YaraX.RefreshDiscovery(_orchestrator.Settings.Current.CustomYaraXPath);
        _orchestrator.YaraX.EnsureCompiledRules(forceRecompile: true);
        _orchestrator.ClamAv.RefreshDiscovery(_orchestrator.Settings.Current.CustomClamAvDir);
        _orchestrator.Sigma.ReloadRules();
        await RefreshHealthStatusAsync();
        LogActivity("已重新載入所有規則與引擎。");
    }

    private async Task CheckAppUpdateSilentlyAsync()
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(8));
            var check = await _orchestrator.AppUpdater.CheckForUpdatesAsync(_orchestrator.Settings.Current.GitHubUpdateRepo);
            Dispatch(() =>
            {
                _latestAppRelease = check;
                AppUpdateStatusText.Text = check.StatusMessage;
                BtnApplyAppUpdate.Visibility = (check.IsUpdateAvailable && !string.IsNullOrWhiteSpace(check.DownloadUrl))
                    ? Visibility.Visible : Visibility.Collapsed;
                if (check.IsUpdateAvailable)
                {
                    LogActivity($"[軟體更新] {check.StatusMessage}");
                    _trayIcon.ShowNotification("發現 SentinelGuard 新版本", $"{check.StatusMessage}\n請至「設定」一鍵更新。");
                }
            });
        }
        catch { }
    }

    private async void BtnCheckAppUpdate_Click(object sender, RoutedEventArgs e)
    {
        BtnCheckAppUpdate.IsEnabled = false;
        BtnApplyAppUpdate.Visibility = Visibility.Collapsed;
        var repo = string.IsNullOrWhiteSpace(TxtGitHubRepo.Text) ? "c07411994-star/SentinelGuard" : TxtGitHubRepo.Text.Trim();
        _orchestrator.Settings.Current.GitHubUpdateRepo = repo;
        _orchestrator.Settings.Save();

        AppUpdateStatusText.Text = $"正在檢查 GitHub ({repo}) 最新版本...";
        var check = await _orchestrator.AppUpdater.CheckForUpdatesAsync(repo);
        _latestAppRelease = check;
        AppUpdateStatusText.Text = check.StatusMessage;
        BtnApplyAppUpdate.Visibility = (check.IsUpdateAvailable && !string.IsNullOrWhiteSpace(check.DownloadUrl))
            ? Visibility.Visible : Visibility.Collapsed;
        LogActivity($"[更新檢查] {check.StatusMessage}");
        BtnCheckAppUpdate.IsEnabled = true;
    }

    private async void BtnApplyAppUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_latestAppRelease is null || !_latestAppRelease.IsUpdateAvailable) return;

        if (MessageBox.Show(
                $"準備下載並套用 SentinelGuard v{_latestAppRelease.LatestVersion}。\n通過 SHA-256 驗證後將自動重啟，所有設定與隔離庫皆會保留。",
                "確認線上更新", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;

        BtnCheckAppUpdate.IsEnabled = false;
        BtnApplyAppUpdate.IsEnabled = false;
        AppUpdateProgressBar.Visibility = Visibility.Visible;
        AppUpdateProgressBar.Value = 5;
        AppUpdateStatusText.Text = $"正在下載 v{_latestAppRelease.LatestVersion}...";

        var (ok, msg) = await _orchestrator.AppUpdater.DownloadAndStageUpdateAsync(
            _latestAppRelease,
            pct => Dispatch(() => AppUpdateProgressBar.Value = pct));

        AppUpdateStatusText.Text = msg;
        LogActivity($"[軟體更新] {msg}");

        if (ok)
        {
            ExitApplicationCompletely();
        }
        else
        {
            AppUpdateProgressBar.Visibility = Visibility.Collapsed;
            BtnCheckAppUpdate.IsEnabled = true;
            BtnApplyAppUpdate.IsEnabled = true;
            MessageBox.Show(msg, "線上更新失敗", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnOpenGitHubRepo_Click(object sender, RoutedEventArgs e)
    {
        var repo = string.IsNullOrWhiteSpace(TxtGitHubRepo.Text) ? "c07411994-star/SentinelGuard" : TxtGitHubRepo.Text.Trim().Trim('/');
        Process.Start(new ProcessStartInfo($"https://github.com/{repo}") { UseShellExecute = true });
    }

    private async Task TriggerBackgroundDbUpdateAsync(bool showToast)
    {
        LogActivity("開始更新 ClamAV 病毒庫...");
        var (ok, msg) = await _orchestrator.AutoUpdater.RunUpdateNowAsync(silentMode: showToast);
        if (showToast) _trayIcon.ShowNotification("ClamAV 病毒庫更新", msg, isWarning: !ok);
    }

    private void OnAutoUpdateCompleted(bool success, string message)
    {
        Dispatch(async () =>
        {
            LogActivity(message);
            await RefreshHealthStatusAsync();
        });
    }

    private async void BtnUpdateClamDb_Click(object sender, RoutedEventArgs e)
    {
        BtnUpdateClamDb.IsEnabled = false;
        EngineConsoleOutput.Clear();
        AppendEngineLog("正在執行 freshclam 更新 ClamAV 病毒庫...");
        var (_, msg) = await _orchestrator.AutoUpdater.RunUpdateNowAsync(silentMode: false);
        AppendEngineLog(msg);
        LogActivity(msg);
        BtnUpdateClamDb.IsEnabled = true;
        await RefreshHealthStatusAsync();
    }

    private async void BtnStartClamd_Click(object sender, RoutedEventArgs e)
    {
        BtnStartClamd.IsEnabled = false;
        BtnHomeWakeClamd.IsEnabled = false;
        AppendEngineLog("正在啟動 clamd 記憶體常駐引擎...");
        var (_, msg) = await _orchestrator.ClamAv.StartClamdAsync(
            _orchestrator.Settings.Current.ClamdPort,
            line => Dispatch(() => AppendEngineLog(line)));
        AppendEngineLog(msg);
        LogActivity(msg);
        BtnStartClamd.IsEnabled = true;
        BtnHomeWakeClamd.IsEnabled = true;
        await RefreshHealthStatusAsync();
    }

    private async void BtnStopClamd_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.ClamAv.StopManagedClamd();
        AppendEngineLog("已停止 clamd 常駐引擎並釋放記憶體。");
        await RefreshHealthStatusAsync();
    }

    private void BtnOpenYaraFolder_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(_orchestrator.YaraX.RulesDirectory);
        Process.Start(new ProcessStartInfo("explorer.exe", _orchestrator.YaraX.RulesDirectory) { UseShellExecute = true });
    }

    private void BtnAddExclusion_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "選擇要排除掃描的資料夾" };
        if (dlg.ShowDialog() == true &&
            !_orchestrator.Settings.Current.ExcludedPaths.Contains(dlg.FolderName, StringComparer.OrdinalIgnoreCase))
        {
            _orchestrator.Settings.Current.ExcludedPaths.Add(dlg.FolderName);
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
        }
    }

    private void BtnRemoveExclusion_Click(object sender, RoutedEventArgs e)
    {
        if (ExclusionsList.SelectedItem is string path)
        {
            _orchestrator.Settings.Current.ExcludedPaths.Remove(path);
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
        }
    }

    // ==================== HELPERS ====================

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
            true => (BrushHex("#0F2D25"), BrushHex("#1F6652"), BrushHex("#6EE7B7")),
            false => (BrushHex("#381518"), BrushHex("#8B2930"), BrushHex("#FCA5A5")),
            null => (BrushHex("#2B2110"), BrushHex("#785315"), BrushHex("#FDE047"))
        };
    }

    private static SolidColorBrush BrushHex(string hex) =>
        (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;

    private void Dispatch(Action action)
    {
        if (Dispatcher.CheckAccess()) action();
        else Dispatcher.Invoke(action);
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessWorkingSetSize(IntPtr hProcess, IntPtr dwMinimumWorkingSetSize, IntPtr dwMaximumWorkingSetSize);
}
