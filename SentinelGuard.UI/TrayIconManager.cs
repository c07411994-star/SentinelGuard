using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using Forms = System.Windows.Forms;

namespace SentinelGuard.UI;

/// <summary>
/// Manages the Windows System Tray (Notification Area) icon, custom shield icon rendering,
/// context menu actions, and desktop balloon alerts.
/// </summary>
public sealed class TrayIconManager : IDisposable
{
    private readonly Forms.NotifyIcon _notifyIcon;
    private readonly Forms.ToolStripMenuItem _realtimeMenuItem;
    private readonly Icon _shieldIcon;
    private readonly IntPtr _iconHandle;

    public event Action? ShowWindowRequested;
    public event Action? QuickScanRequested;
    public event Action? UpdateDbRequested;
    public event Action? ToggleRealtimeRequested;
    public event Action? ExitApplicationRequested;

    public TrayIconManager()
    {
        (_shieldIcon, _iconHandle) = CreateShieldIcon();

        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("開啟 SentinelGuard 主視窗", null, (_, _) => ShowWindowRequested?.Invoke());
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("⚡ 立即快速掃描", null, (_, _) => QuickScanRequested?.Invoke());
        menu.Items.Add("⬇ 立即背景更新 ClamAV 病毒庫", null, (_, _) => UpdateDbRequested?.Invoke());

        _realtimeMenuItem = new Forms.ToolStripMenuItem("🛡 即時防護：運作中", null, (_, _) => ToggleRealtimeRequested?.Invoke());
        menu.Items.Add(_realtimeMenuItem);

        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("❌ 完全結束 SentinelGuard", null, (_, _) => ExitApplicationRequested?.Invoke());

        _notifyIcon = new Forms.NotifyIcon
        {
            Icon = _shieldIcon,
            Text = "SentinelGuard — 多引擎防護運作中",
            ContextMenuStrip = menu,
            Visible = true
        };

        _notifyIcon.DoubleClick += (_, _) => ShowWindowRequested?.Invoke();
    }

    public System.Windows.Media.ImageSource CreateWpfWindowIcon()
    {
        var src = System.Windows.Interop.Imaging.CreateBitmapSourceFromHIcon(
            _iconHandle,
            System.Windows.Int32Rect.Empty,
            System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
        src.Freeze();
        return src;
    }

    public void UpdateStatus(bool realtimeActive, bool clamdRunning)
    {
        _realtimeMenuItem.Text = realtimeActive ? "🛡 即時防護：運作中（點此停用）" : "⚠ 即時防護：已停用（點此啟用）";
        var tip = $"SentinelGuard — 即時防護:{(realtimeActive ? "開" : "關")} | ClamAV:{(clamdRunning ? "常駐" : "待命")}";
        // NotifyIcon.Text max length is 63 chars
        _notifyIcon.Text = tip.Length > 63 ? tip[..63] : tip;
    }

    public void ShowNotification(string title, string message, bool isWarning = false)
    {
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

    private static (Icon Icon, IntPtr Handle) CreateShieldIcon()
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            var shieldPoints = new[]
            {
                new Point(16, 2),
                new Point(28, 7),
                new Point(27, 17),
                new Point(16, 30),
                new Point(5, 17),
                new Point(4, 7)
            };

            using var fillBrush = new LinearGradientBrush(
                new Rectangle(0, 0, 32, 32),
                Color.FromArgb(6, 182, 212),
                Color.FromArgb(14, 116, 144),
                LinearGradientMode.Vertical);
            using var borderPen = new Pen(Color.FromArgb(224, 242, 254), 1.8f);
            using var checkPen = new Pen(Color.White, 2.6f)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
                LineJoin = LineJoin.Round
            };

            g.FillPolygon(fillBrush, shieldPoints);
            g.DrawPolygon(borderPen, shieldPoints);
            g.DrawLines(checkPen, [new Point(10, 16), new Point(14, 21), new Point(22, 11)]);
        }

        IntPtr hIcon = bmp.GetHicon();
        return (Icon.FromHandle(hIcon), hIcon);
    }

    public void Dispose()
    {
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _shieldIcon.Dispose();
        if (_iconHandle != IntPtr.Zero)
        {
            DestroyIcon(_iconHandle);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
