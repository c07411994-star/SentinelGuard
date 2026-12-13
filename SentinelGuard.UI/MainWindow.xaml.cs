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
        Icon = _trayIcon.CreateWpfWindowIcon();
        _trayIcon.ShowWindowRequested += () => Dispatch(RestoreFromTray);
        _trayIcon.QuickScanRequested += () => Dispatch(() =>
        {
            RestoreFromTray();
            NavScanner.IsChecked = true;
            _ = RunQuickScanUiAsync();
        });
        _trayIcon.UpdateDbRequested += () => Dispatch(() => _ = TriggerBackgroundDbUpdateAsync(showToast: true));
        _trayIcon.ToggleRealtimeRequested += () => Dispatch(() => BtnToggleRealtime_Click(this, new RoutedEventArgs()));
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
        if (_orchestrator.IsPortableMode)
        {
            BrandSubtitle.Text = "隨身移動版 (離線就緒)";
            OptStartWithWindows.IsEnabled = false;
            OptStartWithWindows.Content = "Windows 開機自動啟動（隨身移動版不寫入本機機碼）";
        }
        RefreshQuarantineList();

        if (_orchestrator.Settings.Current.RealtimeProtectionEnabled)
        {
            _orchestrator.RealtimeMonitor.Start();
        }
        UpdateRealtimeButtons();

        _orchestrator.BehaviorMonitor.Start();
        UpdateBehaviorButtons();

        _orchestrator.NetworkMonitor.Start();
        UpdateNetworkButtons();
        RefreshFirewallRulesList();

        _orchestrator.AutoUpdater.Start();

        LogActivity($"SentinelGuard v{AppUpdateService.GetCurrentVersionString()} 已啟動，多層混合防護與自動更新排程就緒。");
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
                "SentinelGuard 已縮小至右下角系統匣",
                "即時防護、行為監控與定時病毒庫更新仍在背景運作。連點圖示可隨時開啟視窗，右鍵可完全結束。");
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
    }

    private void ExitApplicationCompletely()
    {
        _isExitingApplication = true;
        Close();
    }

    private async Task TriggerBackgroundDbUpdateAsync(bool showToast)
    {
        LogActivity("開始執行 ClamAV 病毒庫背景更新...");
        var (ok, msg) = await _orchestrator.AutoUpdater.RunUpdateNowAsync(silentMode: showToast);
        if (showToast)
        {
            _trayIcon.ShowNotification("ClamAV 病毒庫更新", msg, isWarning: !ok);
        }
    }

    private void OnAutoUpdateCompleted(bool success, string message)
    {
        Dispatch(async () =>
        {
            LogActivity(success ? $"[自動更新成功] {message}" : $"[自動更新訊息] {message}");
            await RefreshHealthStatusAsync();
        });
    }

    // ==================== NAVIGATION ====================

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;

        ViewDashboard.Visibility = NavDashboard.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewScanner.Visibility = NavScanner.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewRealtime.Visibility = NavRealtime.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewBehavior.Visibility = NavBehavior.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewNetwork.Visibility = NavNetwork.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewQuarantine.Visibility = NavQuarantine.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = NavSettings.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

        if (NavQuarantine.IsChecked == true) RefreshQuarantineList();
        if (NavNetwork.IsChecked == true)
        {
            RefreshFirewallRulesList();
            OnOutboundConnectionsUpdated(_orchestrator.NetworkMonitor.LatestConnections);
        }
        if (NavDashboard.IsChecked == true || NavSettings.IsChecked == true)
        {
            _ = RefreshHealthStatusAsync();
        }
    }

    // ==================== HEALTH & DASHBOARD ====================

    private async Task RefreshHealthStatusAsync()
    {
        var status = await _orchestrator.GetHealthStatusAsync();

        Dispatch(() =>
        {
            DashStatCache.Text = $"{status.CacheEntryCount:N0} 檔";
            DashStatQuarantine.Text = $"{status.QuarantineCount:N0} 項";
            DashStatAlerts.Text = $"{_behaviorAlerts.Count:N0} 則";
            DashStatAlerts.Foreground = _behaviorAlerts.Count > 0 ? BrushHex("#FBBF24") : BrushHex("#F3F5F8");
            DashStatQuarantine.Foreground = status.QuarantineCount > 0 ? BrushHex("#F87171") : BrushHex("#F3F5F8");

            if (status.ClamAvAvailable && status.ClamdRunning)
            {
                DashStatClam.Text = "常駐就緒";
                DashStatClam.Foreground = BrushHex("#34D399");
                DashStatClamSub.Text = "clamd 記憶體高速掃描";
            }
            else if (status.ClamAvAvailable && status.ClamDatabasePresent)
            {
                DashStatClam.Text = "病毒庫就緒";
                DashStatClam.Foreground = BrushHex("#2DD4BF");
                DashStatClamSub.Text = "可啟動常駐引擎加速";
            }
            else if (status.ClamAvAvailable)
            {
                DashStatClam.Text = "待更新";
                DashStatClam.Foreground = BrushHex("#FBBF24");
                DashStatClamSub.Text = "排程將於背景自動下載";
            }
            else
            {
                DashStatClam.Text = "未安裝";
                DashStatClam.Foreground = BrushHex("#9CA3B5");
                DashStatClamSub.Text = "僅使用其餘三層引擎";
            }

            // L0
            SetBadgePill(L0BadgeBg, L0Badge, true, "運作中");
            L0Detail.Text = $"已快取 {status.CacheEntryCount:N0} 個安全檔案，搭配 Windows Authenticode 數位簽章驗證";

            // L1
            if (status.YaraXAvailable)
            {
                SetBadgePill(L1BadgeBg, L1Badge, true, "已就緒");
                L1Detail.Text = $"原生 PE 與腳本分析 + {status.YaraXVersion}（已預編譯 {status.YaraRuleFileCount} 份規則）";
            }
            else
            {
                SetBadgePill(L1BadgeBg, L1Badge, null, "部分啟用");
                L1Detail.Text = "PE 與腳本啟發分析運作中；未偵測到 YARA-X (yr.exe)";
            }

            // L2
            BtnDashStartClamd.Visibility = (status.ClamAvAvailable && status.ClamDatabasePresent && !status.ClamdRunning)
                ? Visibility.Visible : Visibility.Collapsed;

            if (status.ClamAvAvailable && status.ClamdRunning)
            {
                SetBadgePill(L2BadgeBg, L2Badge, true, "常駐中");
                L2Detail.Text = $"{status.ClamAvVersion} 記憶體常駐模式運作中";
            }
            else if (status.ClamAvAvailable && status.ClamDatabasePresent)
            {
                SetBadgePill(L2BadgeBg, L2Badge, null, "待常駐");
                L2Detail.Text = $"{status.ClamAvVersion} 病毒庫已下載完成，可立即啟動記憶體常駐";
            }
            else if (status.ClamAvAvailable)
            {
                SetBadgePill(L2BadgeBg, L2Badge, null, "待更新");
                L2Detail.Text = $"{status.ClamAvVersion} 尚未下載病毒庫，背景排程將自動更新";
            }
            else
            {
                SetBadgePill(L2BadgeBg, L2Badge, false, "未安裝");
                L2Detail.Text = "未偵測到 ClamAV，可透過 winget 安裝 Cisco.ClamAV";
            }

            var lastUpdateStr = _orchestrator.Settings.Current.LastClamDbUpdateUtc is DateTime lastUtc
                ? lastUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                : "尚未更新";

            ClamStatusInfo.Text = status.ClamAvAvailable
                ? $"安裝路徑：{status.ClamAvDirectory} | 病毒庫：{(status.ClamDatabasePresent ? "已就緒" : "尚未下載")}（上次更新：{lastUpdateStr}）| 常駐引擎：{(status.ClamdRunning ? "執行中" : "未啟動")}"
                : "尚未偵測到 ClamAV (clamd.exe)。";

            _trayIcon.UpdateStatus(status.RealtimeMonitorActive, status.ClamdRunning);

            // L3
            if (status.BehaviorMonitorActive)
            {
                SetBadgePill(L3BadgeBg, L3Badge, true, status.SysmonRunning ? "Sysmon 核心級" : "運作中");
                L3Detail.Text = $"已載入 {status.SigmaRuleCount} 條 Sigma 規則（{(status.SysmonRunning ? "Sysmon 事件串流" : "使用者層行程監控")}）";
            }
            else
            {
                SetBadgePill(L3BadgeBg, L3Badge, false, "已停用");
                L3Detail.Text = $"已載入 {status.SigmaRuleCount} 條 Sigma 規則（目前暫停監控）";
            }

            // Network Outbound Monitor
            if (status.NetworkMonitorActive)
            {
                SetBadgePill(NetBadgeBg, NetBadge, true, "監控中");
                NetDetail.Text = $"目前偵測 {status.ActiveOutboundConnections} 條對外 TCP 連線，載入 {status.MaliciousIpCount:N0} 筆惡意 C2 IP 情報";
            }
            else
            {
                SetBadgePill(NetBadgeBg, NetBadge, false, "已停用");
                NetDetail.Text = $"已暫停對外連線監控（已載入 {status.MaliciousIpCount:N0} 筆惡意 IP 情報）";
            }

            // Hero status & glowing shield emblem
            bool allSafe = status.RealtimeMonitorActive || status.BehaviorMonitorActive;
            DashHeroShieldBg.Background = allSafe ? BrushHex("#102C28") : BrushHex("#2B2110");
            DashHeroShieldBg.BorderBrush = allSafe ? BrushHex("#1F5C52") : BrushHex("#785315");
            DashHeroShieldIcon.Stroke = allSafe ? BrushHex("#34D399") : BrushHex("#FBBF24");
            DashHeroTitle.Text = allSafe ? "系統防護運作中" : "背景防護已暫停";
            DashHeroSubtitle.Text = allSafe
                ? "即時資料夾防護與行為監控正常運作，隨時可執行快速或深度掃描。"
                : "背景監控目前為暫停狀態，您仍可手動執行檔案掃描。";
        });
    }

    private async void BtnRefreshStatus_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.YaraX.RefreshDiscovery(_orchestrator.Settings.Current.CustomYaraXPath);
        _orchestrator.YaraX.EnsureCompiledRules(forceRecompile: true);
        _orchestrator.ClamAv.RefreshDiscovery(_orchestrator.Settings.Current.CustomClamAvDir);
        await RefreshHealthStatusAsync();
        LogActivity("已重新檢查所有防護引擎健康狀態。");
    }

    private async void BtnRunSelfTest_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var testDir = Path.Combine(Path.GetTempPath(), "SentinelGuard_SelfTest");
            var samplePath = EicarTestHelper.CreateBenignHeuristicTestScript(testDir);
            LogActivity($"已建立無害測試腳本樣本：{samplePath}");

            NavScanner.IsChecked = true;
            await RunScanAsync([samplePath], forceDeepScan: true, title: "安全自測掃描（無害模擬樣本）");

            var simulatedAlerts = _orchestrator.BehaviorMonitor.TriggerSimulatedAlert();
            LogActivity($"已完成 L1/L2 掃描與 L3 Sigma 行為測試（命中 {simulatedAlerts.Count} 條行為規則）。");
        }
        catch (Exception ex)
        {
            MessageBox.Show($"執行安全自測時發生錯誤：{ex.Message}", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void BtnQuickScanFromDash_Click(object sender, RoutedEventArgs e)
    {
        NavScanner.IsChecked = true;
        await RunQuickScanUiAsync();
    }

    // ==================== SCANNER ====================

    private async void BtnQuickScan_Click(object sender, RoutedEventArgs e)
    {
        await RunQuickScanUiAsync();
    }

    private Task RunQuickScanUiAsync() =>
        RunScanInternalAsync(
            title: "快速掃描（執行中程式／啟動項／高風險下載）",
            scanFunc: (onProgress, onThreat, ct) => _orchestrator.RunQuickScanAsync(onProgress, onThreat, ct));

    private async void BtnFolderScan_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "選擇要掃描的資料夾" };
        if (dlg.ShowDialog() == true)
        {
            await RunScanAsync([dlg.FolderName], forceDeepScan: false, title: $"資料夾掃描：{dlg.FolderName}");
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
        EvidenceGrid.ItemsSource = null;
        EvidenceTitle.Text = "威脅證據明細 — 點選上方檔案檢視評分依據";
        EvidenceMeta.Text = string.Empty;
        ScanProgressBar.Value = 0;
        ScanStatusText.Text = $"正在執行 {title}...";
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
                    ScanStatsText.Text = $"已掃描 {p.ScannedFiles}/{p.TotalFiles}  |  快取 {p.CacheHits}  |  可疑 {p.ThreatsFound}";
                }),
                threat => Dispatch(() =>
                {
                    LogActivity($"[偵測警告] {threat.FileName}（分數 {threat.RiskScore} — {threat.Summary}）");
                }),
                ct);

            _allScanReports.AddRange(reports);
            ApplyScanFilter();

            int threatCount = reports.Count(r => r.ThreatLevel >= ThreatLevel.Medium);
            int cacheCount = reports.Count(r => r.FromCache);
            ScanProgressBar.Value = 100;
            ScanStatusText.Text = threatCount > 0
                ? $"掃描完成！共發現 {threatCount} 個可疑或威脅檔案，請檢視下方證據鏈處置。"
                : $"掃描完成！共檢查 {reports.Count} 個檔案，未發現威脅。";
            ScanStatsText.Text = $"已掃描: {reports.Count}/{reports.Count} | 快取命中: {cacheCount} | 可疑/威脅: {threatCount}";
            LogActivity($"{title} 完成：共 {reports.Count} 檔（快取 {cacheCount}，可疑/威脅 {threatCount}）。");

            if (_visibleScanReports.Count > 0)
            {
                ScanResultsGrid.SelectedIndex = 0;
            }
        }
        catch (OperationCanceledException)
        {
            ScanStatusText.Text = "掃描已由使用者手動取消。";
            LogActivity("掃描已取消。");
        }
        catch (Exception ex)
        {
            ScanStatusText.Text = $"掃描發生錯誤：{ex.Message}";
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
        BtnCancelScan.IsEnabled = busy;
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
            EvidenceTitle.Text = $"{report.FileName} — 風險分數 {report.RiskScore}/100（{report.ThreatLevelDisplay}）";
            string sigText = report.IsSignatureValid ? $"有效簽章 ({report.SignerName})"
                : report.IsSigned ? $"無效簽章 ({report.SignerName})" : "未簽署";
            EvidenceMeta.Text = $"路徑: {report.FilePath} | SHA-256: {(string.IsNullOrEmpty(report.Sha256) ? "N/A" : report.Sha256[..Math.Min(24, report.Sha256.Length)] + "...")} | 熵值: {report.Entropy:F2} | 簽章: {sigText}";
            EvidenceGrid.ItemsSource = report.Evidences;

            BtnQuarantineSelected.IsEnabled = !report.Quarantined && File.Exists(report.FilePath);
            BtnExcludeSelected.IsEnabled = true;
            BtnOpenFileLocation.IsEnabled = File.Exists(report.FilePath);
        }
        else
        {
            BtnQuarantineSelected.IsEnabled = false;
            BtnExcludeSelected.IsEnabled = false;
            BtnOpenFileLocation.IsEnabled = false;
        }
    }

    private void BtnQuarantineSelected_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report) return;

        var confirm = MessageBox.Show(
            $"確定要將檔案加密移至隔離保險庫嗎？\n\n檔案：{report.FilePath}\n風險分數：{report.RiskScore} ({report.ThreatLevelDisplay})",
            "確認隔離檔案", MessageBoxButton.YesNo, MessageBoxImage.Warning);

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
            LogActivity($"已加入排除白名單：{report.FilePath}");
            MessageBox.Show("已將此檔案加入排除白名單。", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void BtnOpenFileLocation_Click(object sender, RoutedEventArgs e)
    {
        if (ScanResultsGrid.SelectedItem is not FileScanReport report || !File.Exists(report.FilePath)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{report.FilePath}\"") { UseShellExecute = true });
    }

    // ==================== REALTIME MONITOR ====================

    private void OnRealtimeFileScanned(FileScanReport report)
    {
        Dispatch(() =>
        {
            _realtimeEvents.Insert(0, report);
            while (_realtimeEvents.Count > 200) _realtimeEvents.RemoveAt(_realtimeEvents.Count - 1);

            if (report.ThreatLevel >= ThreatLevel.Medium)
            {
                LogActivity($"[即時防護告警] {report.FileName} 風險 {report.RiskScore} — {report.Summary}");
                if (!IsVisible)
                {
                    _trayIcon.ShowNotification(
                        $"⚠ 即時防護偵測到{report.ThreatLevelDisplay}",
                        $"{report.FileName}（風險 {report.RiskScore} 分）\n{report.Summary}",
                        isWarning: true);
                }
            }
        });
    }

    private async void BtnToggleRealtime_Click(object sender, RoutedEventArgs e)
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
        UpdateRealtimeButtons();
        await RefreshHealthStatusAsync();
    }

    private void UpdateRealtimeButtons()
    {
        bool running = _orchestrator.RealtimeMonitor.IsRunning;
        BtnToggleRealtime.Content = running ? "停用即時防護" : "啟用即時防護";
        RealtimeStatusDesc.Text = running
            ? $"運作中 — 正在即時監控 {_orchestrator.Settings.Current.MonitoredFolders.Count} 個資料夾"
            : "已暫停 — 新下載檔案不會自動背景掃描";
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
            LogActivity($"自動隔離風險門檻已更新為 {val} 分。");
        }
        else
        {
            MessageBox.Show("請輸入 30 至 100 之間的整數。", "輸入錯誤", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnAddMonitoredFolder_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "選擇要加入即時防護的資料夾" };
        if (dlg.ShowDialog() == true)
        {
            if (!_orchestrator.Settings.Current.MonitoredFolders.Contains(dlg.FolderName, StringComparer.OrdinalIgnoreCase))
            {
                _orchestrator.Settings.Current.MonitoredFolders.Add(dlg.FolderName);
                _orchestrator.Settings.Save();
                LoadSettingsIntoUi();
                if (_orchestrator.RealtimeMonitor.IsRunning) _orchestrator.RealtimeMonitor.Start();
                UpdateRealtimeButtons();
            }
        }
    }

    private void BtnRemoveMonitoredFolder_Click(object sender, RoutedEventArgs e)
    {
        if (MonitoredFoldersList.SelectedItem is string folder)
        {
            _orchestrator.Settings.Current.MonitoredFolders.Remove(folder);
            _orchestrator.Settings.Save();
            LoadSettingsIntoUi();
            if (_orchestrator.RealtimeMonitor.IsRunning) _orchestrator.RealtimeMonitor.Start();
            UpdateRealtimeButtons();
        }
    }

    // ==================== BEHAVIOR EDR ====================

    private void OnBehaviorAlertRaised(BehaviorAlert alert)
    {
        Dispatch(() =>
        {
            _behaviorAlerts.Insert(0, alert);
            while (_behaviorAlerts.Count > 200) _behaviorAlerts.RemoveAt(_behaviorAlerts.Count - 1);
            DashStatAlerts.Text = $"{_behaviorAlerts.Count:N0} 則";
            DashStatAlerts.Foreground = _behaviorAlerts.Count > 0 ? BrushHex("#FBBF24") : BrushHex("#F3F5F8");
            LogActivity($"[EDR 行為告警] {alert.MitreTechnique} {alert.RuleName} (PID {alert.ProcessId}: {alert.ProcessName})");
            if (!IsVisible && alert.Severity >= ThreatLevel.High)
            {
                _trayIcon.ShowNotification(
                    $"⚠ EDR 行為告警 ({alert.MitreTechnique})",
                    $"{alert.RuleName}\n行程：{alert.ProcessName} (PID {alert.ProcessId})",
                    isWarning: true);
            }
        });
    }

    private async void BtnToggleBehavior_Click(object sender, RoutedEventArgs e)
    {
        if (_orchestrator.BehaviorMonitor.IsRunning)
            _orchestrator.BehaviorMonitor.Stop();
        else
            _orchestrator.BehaviorMonitor.Start();

        UpdateBehaviorButtons();
        await RefreshHealthStatusAsync();
    }

    private void UpdateBehaviorButtons()
    {
        BtnToggleBehavior.Content = _orchestrator.BehaviorMonitor.IsRunning ? "停用行為監控" : "啟用行為監控";
        BehaviorModeText.Text = $"目前模式：{_orchestrator.BehaviorMonitor.ActiveMode}";
    }

    private void BtnSimulateBehaviorAlert_Click(object sender, RoutedEventArgs e)
    {
        var hits = _orchestrator.BehaviorMonitor.TriggerSimulatedAlert();
        MessageBox.Show($"模擬事件驗證完成，Sigma 引擎成功命中 {hits.Count} 條行為偵測規則！",
            "EDR 行為規則驗證", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void BtnCopySysmonInstall_Click(object sender, RoutedEventArgs e)
    {
        const string cmd = "winget install --exact --id Microsoft.Sysinternals.Sysmon --accept-package-agreements && sysmon64 -accepteula -i";
        Clipboard.SetText(cmd);
        MessageBox.Show(
            $"已複製微軟官方 Sysmon 安裝指令至剪貼簿！\n\n請以「系統管理員身分」開啟 PowerShell 貼上執行：\n{cmd}\n\n安裝完成後重啟行為監控，SentinelGuard 會自動升級為核心級事件串流。",
            "升級 Sysmon 核心級監控", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void BehaviorAlertsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (BehaviorAlertsGrid.SelectedItem is BehaviorAlert alert)
        {
            BehaviorSelectedInfo.Text = $"選取：{alert.ProcessName} (PID {alert.ProcessId}) | 父行程：{alert.ParentProcessName} | {alert.Description}";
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
        var confirm = MessageBox.Show($"確定要強制終止行程 {alert.ProcessName} (PID {alert.ProcessId}) 嗎？",
            "確認終止行程", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var (ok, msg) = ProcessActionService.TerminateProcess(alert.ProcessId);
        if (ok) { alert.Status = "已終止"; BehaviorAlertsGrid.Items.Refresh(); }
        MessageBox.Show(msg, "行程處置", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        LogActivity(msg);
    }

    // ==================== NETWORK OUTBOUND MONITOR ====================

    private void OnOutboundConnectionsUpdated(IReadOnlyList<OutboundConnectionInfo> connections)
    {
        Dispatch(() =>
        {
            // Skip heavy WPF DataGrid collection churn when window is hidden in tray or user is on another tab
            if (!IsVisible)
            {
                return;
            }

            if (ViewDashboard.Visibility == Visibility.Visible && _orchestrator.NetworkMonitor.IsRunning)
            {
                NetDetail.Text = $"目前偵測 {connections.Count} 條對外 TCP 連線，載入 {_orchestrator.NetworkMonitor.MaliciousIpCount:N0} 筆惡意 C2 IP 情報";
            }

            if (ViewNetwork.Visibility != Visibility.Visible)
            {
                return;
            }

            string? selectedKey = NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo sel
                ? $"{sel.ProcessId}:{sel.RemoteEndpoint}"
                : null;

            _outboundConnections.Clear();
            OutboundConnectionInfo? restoredSelection = null;
            foreach (var conn in connections)
            {
                _outboundConnections.Add(conn);
                if (selectedKey is not null && $"{conn.ProcessId}:{conn.RemoteEndpoint}" == selectedKey)
                {
                    restoredSelection = conn;
                }
            }

            if (restoredSelection is not null)
            {
                NetworkConnectionsGrid.SelectedItem = restoredSelection;
            }

            int suspiciousCount = connections.Count(c => c.ThreatLevel >= ThreatLevel.Medium);
            NetworkStatusText.Text = _orchestrator.NetworkMonitor.IsRunning
                ? $"監控中 — 目前 {connections.Count} 條對外連線（可疑 {suspiciousCount} 條）| 惡意 C2 IP 情報庫：{_orchestrator.NetworkMonitor.MaliciousIpCount:N0} 筆"
                : "對外連線監控已暫停";
        });
    }

    private async void BtnToggleNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (_orchestrator.NetworkMonitor.IsRunning)
            _orchestrator.NetworkMonitor.Stop();
        else
            _orchestrator.NetworkMonitor.Start();

        UpdateNetworkButtons();
        await RefreshHealthStatusAsync();
    }

    private void UpdateNetworkButtons()
    {
        BtnToggleNetwork.Content = _orchestrator.NetworkMonitor.IsRunning ? "停用監控" : "啟用監控";
    }

    private async void BtnUpdateNetFeed_Click(object sender, RoutedEventArgs e)
    {
        BtnUpdateNetFeed.IsEnabled = false;
        NetworkStatusText.Text = "正在從 abuse.ch Feodo Tracker 與 Emerging Threats 同步惡意 IP 名單...";
        var (ok, msg) = await _orchestrator.NetworkMonitor.UpdateThreatFeedAsync();
        MessageBox.Show(msg, "惡意 IP 情報更新", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        BtnUpdateNetFeed.IsEnabled = true;
        await RefreshHealthStatusAsync();
    }

    private void BtnSimulateC2_Click(object sender, RoutedEventArgs e)
    {
        var alert = _orchestrator.NetworkMonitor.TriggerSimulatedC2Alert();
        MessageBox.Show($"模擬惡意 C2 連線驗證成功！\n\n規則：{alert.RuleName}\n目標：{alert.TargetObject}\n說明：{alert.Description}",
            "網路威脅偵測測試", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void NetworkConnectionsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is OutboundConnectionInfo conn)
        {
            var pathText = string.IsNullOrEmpty(conn.ProcessPath) ? "（系統或受保護行程）" : conn.ProcessPath;
            NetworkSelectedInfo.Text = $"{conn.ProcessName} (PID {conn.ProcessId}) -> {conn.RemoteEndpoint} | 路徑：{pathText}";
            BtnBlockSelectedApp.IsEnabled = !string.IsNullOrWhiteSpace(conn.ProcessPath) && File.Exists(conn.ProcessPath);
            BtnBlockRemoteIp.IsEnabled = !string.IsNullOrWhiteSpace(conn.RemoteAddress);
            bool procActionable = conn.ProcessId > 4 && conn.ProcessId != Environment.ProcessId;
            BtnNetSuspendProcess.IsEnabled = procActionable;
            BtnNetKillProcess.IsEnabled = procActionable;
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

        var confirm = MessageBox.Show(
            $"確定要在 Windows 防火牆禁止此程式所有對外聯網嗎？\n\n程式：{conn.ProcessPath}\n（不影響其他軟體，隨時可於下方列表一鍵解除）",
            "禁止程式聯網", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.BlockProgramOutbound(conn.ProcessPath);
        RefreshFirewallRulesList();
        MessageBox.Show(msg, "Windows 防火牆規則", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void BtnBrowseBlockApp_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "選擇要禁止對外聯網的執行檔 (.exe)",
            Filter = "Windows 執行檔 (*.exe)|*.exe|所有檔案 (*.*)|*.*"
        };
        if (dlg.ShowDialog() != true) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.BlockProgramOutbound(dlg.FileName);
        RefreshFirewallRulesList();
        MessageBox.Show(msg, "Windows 防火牆規則", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void BtnBlockRemoteIp_Click(object sender, RoutedEventArgs e)
    {
        if (NetworkConnectionsGrid.SelectedItem is not OutboundConnectionInfo conn) return;

        var confirm = MessageBox.Show(
            $"確定要在 Windows 防火牆建立出站封鎖規則，阻斷連往 {conn.RemoteAddress} 的所有連線嗎？\n（此動作會請求 Windows 系統管理員確認）",
            "封鎖遠端 IP", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.BlockRemoteIp(conn.RemoteAddress);
        RefreshFirewallRulesList();
        MessageBox.Show(msg, "Windows 防火牆封鎖結果", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void RefreshFirewallRulesList()
    {
        _firewallRules.Clear();
        foreach (var rule in _orchestrator.NetworkMonitor.GetManagedFirewallRules())
        {
            _firewallRules.Add(rule);
        }
        FirewallRulesHeader.Text = $"已建立的防火牆封鎖規則（{_firewallRules.Count} 條）";
        BtnUnblockRule.IsEnabled = FirewallRulesGrid.SelectedItem is FirewallRuleRecord;
    }

    private void FirewallRulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        BtnUnblockRule.IsEnabled = FirewallRulesGrid.SelectedItem is FirewallRuleRecord;
    }

    private void BtnUnblockRule_Click(object sender, RoutedEventArgs e)
    {
        if (FirewallRulesGrid.SelectedItem is not FirewallRuleRecord rec) return;

        var confirm = MessageBox.Show(
            $"確定要解除此防火牆封鎖規則，恢復正常聯網嗎？\n\n類型：{rec.RuleType}\n對象：{rec.Target}",
            "解除防火牆封鎖", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        var (ok, msg) = _orchestrator.NetworkMonitor.UnblockFirewallRule(rec.RuleName);
        RefreshFirewallRulesList();
        MessageBox.Show(msg, "解除封鎖結果", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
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
        var confirm = MessageBox.Show($"確定要終止對外連線行程 {conn.ProcessName} (PID {conn.ProcessId}) 嗎？",
            "確認終止行程", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var (ok, msg) = ProcessActionService.TerminateProcess(conn.ProcessId);
        LogActivity(msg);
        MessageBox.Show(msg, "行程處置", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    // ==================== QUARANTINE ====================

    private void RefreshQuarantineList()
    {
        _quarantineRecords.Clear();
        foreach (var rec in _orchestrator.Quarantine.GetAllRecords())
        {
            _quarantineRecords.Add(rec);
        }
        QuarantineDirText.Text = $"隔離保險庫路徑：{_orchestrator.Quarantine.VaultDirectory}（共 {_quarantineRecords.Count} 筆）";
        DashStatQuarantine.Text = $"{_quarantineRecords.Count:N0} 項";
        DashStatQuarantine.Foreground = _quarantineRecords.Count > 0 ? BrushHex("#F87171") : BrushHex("#F3F5F8");
    }

    private void BtnRefreshQuarantine_Click(object sender, RoutedEventArgs e) => RefreshQuarantineList();

    private void QuarantineGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        bool hasSelection = QuarantineGrid.SelectedItem is QuarantineRecord;
        BtnRestoreQuarantine.IsEnabled = hasSelection;
        BtnDeleteQuarantine.IsEnabled = hasSelection;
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
        var confirm = MessageBox.Show($"確定要永久刪除「{rec.OriginalFileName}」嗎？此動作無法復原。",
            "確認永久刪除", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var (ok, msg) = _orchestrator.Quarantine.DeletePermanently(rec.Id);
        LogActivity(msg);
        RefreshQuarantineList();
    }

    // ==================== ENGINES & SETTINGS ====================

    private void LoadSettingsIntoUi()
    {
        var s = _orchestrator.Settings.Current;
        AppVersionText.Text = $"目前版本：v{AppUpdateService.GetCurrentVersionString()}";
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
        if (!_orchestrator.IsPortableMode)
        {
            SetWindowsStartupEnabled(OptStartWithWindows.IsChecked == true);
        }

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
        LogActivity("已儲存防護管線與隱私設定。");
        MessageBox.Show("設定已儲存。", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void BtnClearCache_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.Cache.Clear();
        LogActivity("已清除 L0 高速檔案掃描快取。");
        await RefreshHealthStatusAsync();
        MessageBox.Show("L0 雜湊快取已清除。", "SentinelGuard", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void BtnReloadEngines_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.YaraX.RefreshDiscovery(_orchestrator.Settings.Current.CustomYaraXPath);
        _orchestrator.YaraX.EnsureCompiledRules(forceRecompile: true);
        _orchestrator.ClamAv.RefreshDiscovery(_orchestrator.Settings.Current.CustomClamAvDir);
        _orchestrator.Sigma.ReloadRules();
        await RefreshHealthStatusAsync();
        LogActivity("已重新載入 YARA-X、ClamAV 與 Sigma 規則引擎。");
    }

    private async Task CheckAppUpdateSilentlyAsync()
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(8));
            var repo = _orchestrator.Settings.Current.GitHubUpdateRepo;
            var check = await _orchestrator.AppUpdater.CheckForUpdatesAsync(repo);
            Dispatch(() =>
            {
                _latestAppRelease = check;
                AppUpdateStatusText.Text = check.StatusMessage;
                BtnApplyAppUpdate.IsEnabled = check.IsUpdateAvailable && !string.IsNullOrWhiteSpace(check.DownloadUrl);
                if (check.IsUpdateAvailable)
                {
                    LogActivity($"[軟體更新] {check.StatusMessage} — 可至「引擎與設定」一鍵下載套用。");
                    _trayIcon.ShowNotification("發現 SentinelGuard 新版本", $"{check.StatusMessage}\n請開啟「引擎與設定」一鍵更新。");
                }
            });
        }
        catch { }
    }

    private async void BtnCheckAppUpdate_Click(object sender, RoutedEventArgs e)
    {
        BtnCheckAppUpdate.IsEnabled = false;
        BtnApplyAppUpdate.IsEnabled = false;
        var repo = string.IsNullOrWhiteSpace(TxtGitHubRepo.Text) ? "c07411994-star/SentinelGuard" : TxtGitHubRepo.Text.Trim();
        _orchestrator.Settings.Current.GitHubUpdateRepo = repo;
        _orchestrator.Settings.Save();

        AppUpdateStatusText.Text = $"正在連線 GitHub ({repo}) 檢查最新版本...";
        var check = await _orchestrator.AppUpdater.CheckForUpdatesAsync(repo);
        _latestAppRelease = check;
        AppUpdateStatusText.Text = check.StatusMessage;
        BtnApplyAppUpdate.IsEnabled = check.IsUpdateAvailable && !string.IsNullOrWhiteSpace(check.DownloadUrl);
        LogActivity($"[軟體更新檢查] {check.StatusMessage}");
        BtnCheckAppUpdate.IsEnabled = true;
    }

    private async void BtnApplyAppUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_latestAppRelease is null || !_latestAppRelease.IsUpdateAvailable) return;

        var confirm = MessageBox.Show(
            $"準備下載並套用 SentinelGuard v{_latestAppRelease.LatestVersion}。\n\n下載完成並通過 SHA-256 校驗後將自動重新啟動套用更新，原有設定、快取、隔離區與病毒庫都會完整保留。\n\n是否立即更新？",
            "確認線上更新", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        BtnCheckAppUpdate.IsEnabled = false;
        BtnApplyAppUpdate.IsEnabled = false;
        AppUpdateProgressBar.Visibility = Visibility.Visible;
        AppUpdateProgressBar.Value = 5;
        AppUpdateStatusText.Text = $"正在下載 v{_latestAppRelease.LatestVersion} 並驗證 SHA-256...";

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

    private async void BtnUpdateClamDb_Click(object sender, RoutedEventArgs e)
    {
        BtnUpdateClamDb.IsEnabled = false;
        EngineConsoleOutput.Clear();
        AppendEngineLog("正在執行 freshclam 下載最新 Cisco ClamAV 官方病毒庫（首次約 200MB，請稍候）...");

        var (ok, msg) = await _orchestrator.AutoUpdater.RunUpdateNowAsync(silentMode: false);

        AppendEngineLog(msg);
        LogActivity(msg);
        BtnUpdateClamDb.IsEnabled = true;
        await RefreshHealthStatusAsync();
    }

    private async void BtnStartClamd_Click(object sender, RoutedEventArgs e)
    {
        BtnStartClamd.IsEnabled = false;
        BtnDashStartClamd.IsEnabled = false;
        AppendEngineLog("正在啟動 clamd 記憶體常駐引擎...");

        var (ok, msg) = await _orchestrator.ClamAv.StartClamdAsync(
            _orchestrator.Settings.Current.ClamdPort,
            line => Dispatch(() => AppendEngineLog(line)));

        AppendEngineLog(msg);
        LogActivity(msg);
        BtnStartClamd.IsEnabled = true;
        BtnDashStartClamd.IsEnabled = true;
        await RefreshHealthStatusAsync();
    }

    private async void BtnStopClamd_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.ClamAv.StopManagedClamd();
        AppendEngineLog("已停止由 SentinelGuard 管理的 clamd 服務。");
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
        if (dlg.ShowDialog() == true)
        {
            if (!_orchestrator.Settings.Current.ExcludedPaths.Contains(dlg.FolderName, StringComparer.OrdinalIgnoreCase))
            {
                _orchestrator.Settings.Current.ExcludedPaths.Add(dlg.FolderName);
                _orchestrator.Settings.Save();
                LoadSettingsIntoUi();
            }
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
        catch
        {
            return false;
        }
    }

    private static void SetWindowsStartupEnabled(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(StartupRunRegistryPath, writable: true);
            if (key is null) return;

            if (enable)
            {
                var exePath = Environment.ProcessPath;
                if (!string.IsNullOrWhiteSpace(exePath))
                {
                    key.SetValue(StartupRunValueName, $"\"{exePath}\" --minimized");
                }
            }
            else
            {
                key.DeleteValue(StartupRunValueName, throwOnMissingValue: false);
            }
        }
        catch { }
    }

    private void LogActivity(string message)
    {
        _activityFeed.Insert(0, $"[{DateTime.Now:HH:mm:ss}] {message}");
        while (_activityFeed.Count > 100) _activityFeed.RemoveAt(_activityFeed.Count - 1);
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
