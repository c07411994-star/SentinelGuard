using System.Drawing;
using System.Windows;
using Forms = System.Windows.Forms;

namespace SentinelGuard.UI;

/// <summary>
/// Manages the Windows System Tray (Notification Area) icon using the unified embedded
/// SentinelGuard.ico resource (identical to the taskbar, title bar, and Explorer executable icon).
/// </summary>
public sealed class TrayIconManager : IDisposable
{
    private readonly Forms.NotifyIcon _notifyIcon;
    private readonly Forms.ContextMenuStrip _menu;
    private readonly Forms.ToolStripMenuItem _realtimeMenuItem;
    private readonly Icon _shieldIcon;
    private bool _disposed;

    public event Action? ShowWindowRequested;
    public event Action? QuickScanRequested;
    public event Action? UpdateDbRequested;
    public event Action? ToggleRealtimeRequested;
    public event Action? ExitApplicationRequested;

    public TrayIconManager()
    {
        _shieldIcon = LoadUnifiedShieldIcon();

        _menu = new Forms.ContextMenuStrip();
        _menu.Items.Add("開啟 SentinelGuard 主視窗", null, (_, _) => ShowWindowRequested?.Invoke());
        _menu.Items.Add(new Forms.ToolStripSeparator());
        _menu.Items.Add("立即快速掃描", null, (_, _) => QuickScanRequested?.Invoke());
        _menu.Items.Add("立即背景更新 ClamAV 病毒庫", null, (_, _) => UpdateDbRequested?.Invoke());

        _realtimeMenuItem = new Forms.ToolStripMenuItem("即時防護：運作中", null, (_, _) => ToggleRealtimeRequested?.Invoke());
        _menu.Items.Add(_realtimeMenuItem);

        _menu.Items.Add(new Forms.ToolStripSeparator());
        _menu.Items.Add("完全結束 SentinelGuard", null, (_, _) => ExitApplicationRequested?.Invoke());

        _notifyIcon = new Forms.NotifyIcon
        {
            Icon = _shieldIcon,
            Text = "SentinelGuard — 多引擎防護運作中",
            ContextMenuStrip = _menu,
            Visible = true
        };

        _notifyIcon.DoubleClick += (_, _) => ShowWindowRequested?.Invoke();
    }

    public void UpdateStatus(bool realtimeActive, bool clamdRunning)
    {
        if (_disposed) return;
        try
        {
            _realtimeMenuItem.Text = realtimeActive ? "即時防護：運作中（點此停用）" : "即時防護：已停用（點此啟用）";
            var tip = $"SentinelGuard — 即時防護:{(realtimeActive ? "開" : "關")} | ClamAV:{(clamdRunning ? "常駐" : "待命")}";
            _notifyIcon.Text = tip.Length > 63 ? tip[..63] : tip;
        }
        catch { }
    }

    public void ShowNotification(string title, string message, bool isWarning = false)
    {
        if (_disposed) return;
        try
        {
            _notifyIcon.ShowBalloonTip(
                4500,
                title,
                message,
                isWarning ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
        }
        catch { }
    }

    private static Icon LoadUnifiedShieldIcon()
    {
        try
        {
            var res = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/SentinelGuard.ico"));
            if (res?.Stream is not null)
            {
                using var stream = res.Stream;
                return new Icon(stream, new System.Drawing.Size(32, 32));
            }
        }
        catch { }

        try
        {
            var exePath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exePath))
            {
                var associated = Icon.ExtractAssociatedIcon(exePath);
                if (associated is not null) return associated;
            }
        }
        catch { }

        return SystemIcons.Shield;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            _notifyIcon.Visible = false;
            _notifyIcon.ContextMenuStrip = null;
            _notifyIcon.Dispose();
            _menu.Dispose();
            _shieldIcon.Dispose();
        }
        catch { }
    }
}
