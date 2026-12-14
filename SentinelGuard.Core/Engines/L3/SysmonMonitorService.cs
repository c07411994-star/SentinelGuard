using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Engines.L3;

/// <summary>
/// L3 Behavioral Telemetry Collector (Zero-NuGet pure Win32 native implementation):
/// - Primary: Subscribes to Microsoft-Windows-Sysmon/Operational via native wevtapi.dll (EvtSubscribe)
///   for real-time Event IDs 1, 10, 13 when Sysmon is installed and running.
/// - Fallback: Runs a lightweight native Win32 process snapshot monitor (CreateToolhelp32Snapshot +
///   QueryFullProcessImageName) so behavioral Sigma rules still protect without Admin/Sysmon.
/// </summary>
public sealed class SysmonMonitorService : IDisposable
{
    private const string SysmonLogName = "Microsoft-Windows-Sysmon/Operational";
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint SERVICE_RUNNING = 0x00000004;
    private const uint EvtSubscribeToFutureEvents = 1;
    private const uint EvtRenderEventXml = 1;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private readonly SigmaRuleEngine _sigmaEngine;
    private readonly object _stateLock = new();
    private IntPtr _evtSubscriptionHandle = IntPtr.Zero;
    private EvtSubscribeCallback? _callbackKeepAlive;
    private CancellationTokenSource? _pollCts;

    public bool IsRunning { get; private set; }
    public string ActiveMode { get; private set; } = "未啟動";

    public event Action<BehaviorAlert>? AlertRaised;
    public event Action<string>? StatusChanged;

    public SysmonMonitorService(SigmaRuleEngine sigmaEngine)
    {
        _sigmaEngine = sigmaEngine;
    }

    public static (bool Installed, bool Running) CheckSysmonStatus()
    {
        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return (false, false);

        try
        {
            foreach (var name in new[] { "Sysmon64", "Sysmon" })
            {
                IntPtr svc = OpenServiceW(scm, name, SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero) continue;

                try
                {
                    if (QueryServiceStatus(svc, out var status))
                    {
                        return (true, status.dwCurrentState == SERVICE_RUNNING);
                    }
                    return (true, false);
                }
                finally
                {
                    CloseServiceHandle(svc);
                }
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }

        return (false, false);
    }

    public void Start()
    {
        string mode;
        lock (_stateLock)
        {
            if (IsRunning) return;

            var (installed, running) = CheckSysmonStatus();
            if (installed && running && TryStartSysmonSubscription())
            {
                IsRunning = true;
                ActiveMode = "Sysmon 核心事件串流 (wevtapi Event ID 1/10/13)";
                mode = ActiveMode;
            }
            else
            {
                StartNativeProcessMonitor();
                IsRunning = true;
                ActiveMode = "使用者層行程行為監控 (無須管理員 — 安裝 Sysmon 可升級核心級)";
                mode = ActiveMode;
            }
        }

        StatusChanged?.Invoke(mode);
    }

    public void Stop()
    {
        IntPtr subHandle;
        CancellationTokenSource? cts;
        lock (_stateLock)
        {
            IsRunning = false;
            ActiveMode = "已停用";
            subHandle = _evtSubscriptionHandle;
            _evtSubscriptionHandle = IntPtr.Zero;
            cts = _pollCts;
            _pollCts = null;
        }

        if (subHandle != IntPtr.Zero)
        {
            try { EvtClose(subHandle); } catch { }
            lock (_stateLock)
            {
                if (_evtSubscriptionHandle == IntPtr.Zero)
                {
                    _callbackKeepAlive = null;
                }
            }
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            try { cts.Dispose(); } catch { }
        }

        StatusChanged?.Invoke("已停用");
    }

    public List<BehaviorAlert> TriggerSimulatedAlert()
    {
        var simulated = new BehaviorEventData
        {
            EventId = 1,
            Source = "模擬安全測試 (Simulated EDR Test)",
            TimestampUtc = DateTime.UtcNow,
            ProcessId = Environment.ProcessId,
            ParentImage = @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            Image = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            CommandLine = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand VGVzdFNlbnRpbmVsR3VhcmQ= # 模擬測試 (無實際執行)"
        };

        var alerts = _sigmaEngine.Evaluate(simulated);
        foreach (var alert in alerts)
        {
            alert.Status = "模擬驗證成功";
            AlertRaised?.Invoke(alert);
        }
        return alerts;
    }

    private bool TryStartSysmonSubscription()
    {
        try
        {
            _callbackKeepAlive = OnSysmonCallback;
            const string query = "*[System[(EventID=1 or EventID=10 or EventID=13)]]";
            _evtSubscriptionHandle = EvtSubscribe(
                IntPtr.Zero,
                IntPtr.Zero,
                SysmonLogName,
                query,
                IntPtr.Zero,
                IntPtr.Zero,
                _callbackKeepAlive,
                EvtSubscribeToFutureEvents);

            return _evtSubscriptionHandle != IntPtr.Zero;
        }
        catch
        {
            _evtSubscriptionHandle = IntPtr.Zero;
            _callbackKeepAlive = null;
            return false;
        }
    }

    private uint OnSysmonCallback(int action, IntPtr userContext, IntPtr eventHandle)
    {
        if (!IsRunning || action != 1 || eventHandle == IntPtr.Zero) return 0; // EvtSubscribeActionDeliver = 1

        try
        {
            var xml = RenderEventXml(eventHandle);
            if (string.IsNullOrEmpty(xml)) return 0;

            var ev = ParseSysmonXml(xml);
            if (ev is null) return 0;

            foreach (var alert in _sigmaEngine.Evaluate(ev))
            {
                AlertRaised?.Invoke(alert);
            }
        }
        catch { }

        return 0;
    }

    private static string RenderEventXml(IntPtr eventHandle)
    {
        EvtRender(IntPtr.Zero, eventHandle, EvtRenderEventXml, 0, IntPtr.Zero, out int bufferUsed, out _);
        if (bufferUsed <= 0 || bufferUsed > 256 * 1024) return string.Empty;

        IntPtr buffer = Marshal.AllocHGlobal(bufferUsed);
        try
        {
            if (EvtRender(IntPtr.Zero, eventHandle, EvtRenderEventXml, bufferUsed, buffer, out _, out _))
            {
                return Marshal.PtrToStringUni(buffer) ?? string.Empty;
            }
            return string.Empty;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static BehaviorEventData? ParseSysmonXml(string xml)
    {
        var doc = XDocument.Parse(xml);
        int eventId = 0;
        var eventIdEl = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "EventID");
        if (eventIdEl is not null) int.TryParse(eventIdEl.Value, out eventId);

        var dataMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dataEl in doc.Descendants().Where(x => x.Name.LocalName == "Data"))
        {
            var name = dataEl.Attribute("Name")?.Value;
            if (!string.IsNullOrEmpty(name))
            {
                dataMap[name] = dataEl.Value;
            }
        }

        int pid = 0;
        if (dataMap.TryGetValue("ProcessId", out var pidStr) || dataMap.TryGetValue("SourceProcessId", out pidStr))
            int.TryParse(pidStr, out pid);

        int ppid = 0;
        if (dataMap.TryGetValue("ParentProcessId", out var ppidStr))
            int.TryParse(ppidStr, out ppid);

        string image = dataMap.TryGetValue("Image", out var img) ? img
            : dataMap.TryGetValue("SourceImage", out var srcImg) ? srcImg : string.Empty;

        string parentImage = dataMap.TryGetValue("ParentImage", out var pImg) ? pImg : string.Empty;
        string cmdLine = dataMap.TryGetValue("CommandLine", out var cmd) ? cmd : string.Empty;
        string targetObj = dataMap.TryGetValue("TargetObject", out var tgt) ? tgt
            : dataMap.TryGetValue("TargetImage", out var tgtImg) ? tgtImg : string.Empty;

        return new BehaviorEventData
        {
            EventId = eventId,
            Source = "Sysmon",
            TimestampUtc = DateTime.UtcNow,
            ProcessId = pid,
            ParentProcessId = ppid,
            Image = image,
            ParentImage = parentImage,
            CommandLine = cmdLine,
            TargetObject = targetObj
        };
    }

    private void StartNativeProcessMonitor()
    {
        _pollCts = new CancellationTokenSource();
        var ct = _pollCts.Token;

        _ = Task.Run(async () =>
        {
            var known = SnapshotProcesses();

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(2000, ct);
                    var current = SnapshotProcesses();

                    foreach (var kv in current)
                    {
                        if (known.ContainsKey(kv.Key)) continue;

                        int pid = kv.Key;
                        var (exeName, parentPid) = kv.Value;
                        string fullPath = TryGetProcessImagePath(pid) ?? exeName;
                        string parentName = current.TryGetValue(parentPid, out var pInfo)
                            ? pInfo.ExeName
                            : (known.TryGetValue(parentPid, out var prevParent) ? prevParent.ExeName : string.Empty);

                        var ev = new BehaviorEventData
                        {
                            EventId = 1,
                            Source = "ProcessMonitor",
                            TimestampUtc = DateTime.UtcNow,
                            ProcessId = pid,
                            ParentProcessId = parentPid,
                            Image = fullPath,
                            ParentImage = parentName,
                            CommandLine = fullPath
                        };

                        foreach (var alert in _sigmaEngine.Evaluate(ev))
                        {
                            AlertRaised?.Invoke(alert);
                        }
                    }

                    known = current;
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch { }
            }
        }, ct);
    }

    private static Dictionary<int, (string ExeName, int ParentPid)> SnapshotProcesses()
    {
        var map = new Dictionary<int, (string, int)>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;

        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (Process32FirstW(snap, ref entry))
            {
                do
                {
                    map[(int)entry.th32ProcessID] = (entry.szExeFile, (int)entry.th32ParentProcessID);
                } while (Process32NextW(snap, ref entry));
            }
        }
        finally
        {
            CloseHandle(snap);
        }

        return map;
    }

    private static string? TryGetProcessImagePath(int pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return null;

        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageNameW(hProc, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public void Dispose() => Stop();

    // ==================== NATIVE WIN32 IMPORTS ====================

    private delegate uint EvtSubscribeCallback(int action, IntPtr userContext, IntPtr eventHandle);

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr EvtSubscribe(
        IntPtr session, IntPtr signalEvent, string channelPath, string query,
        IntPtr bookmark, IntPtr context, EvtSubscribeCallback callback, uint flags);

    [DllImport("wevtapi.dll", SetLastError = true)]
    private static extern bool EvtRender(
        IntPtr context, IntPtr fragment, uint flags, int bufferSize,
        IntPtr buffer, out int bufferUsed, out int propertyCount);

    [DllImport("wevtapi.dll", SetLastError = true)]
    private static extern bool EvtClose(IntPtr handle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }
}
