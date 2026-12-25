using System.Diagnostics;
using System.Runtime.InteropServices;

namespace SentinelGuard.Core.Engines.L3;

/// <summary>
/// Safe Process Response Actions (Suspend / Resume / Terminate) with critical OS process guardrails.
/// Pass the name the user saw as expectedName so a reused PID is never acted on.
/// </summary>
public static class ProcessActionService
{
    private const uint PROCESS_SUSPEND_RESUME = 0x0800;

    private static readonly HashSet<string> ProtectedSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "Registry", "Memory Compression", "smss", "csrss", "wininit", "services", "lsass", "lsaiso",
        "winlogon", "svchost", "dwm", "explorer", "MsMpEng", "NisSrv", "SecurityHealthService",
        "SentinelGuard", "SentinelGuard.UI", "clamd", "freshclam", "yr"
    };

    public static (bool Success, string Message) SuspendProcess(int pid, string? expectedName = null)
    {
        if (!ValidateTarget(pid, expectedName, out var processName, out var error))
            return (false, error);

        IntPtr hProc = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (hProc == IntPtr.Zero)
        {
            return (false, $"無法開啟行程 {processName} (PID {pid})，可能需要以系統管理員身分執行。");
        }

        try
        {
            int status = NtSuspendProcess(hProc);
            return status == 0
                ? (true, $"已成功凍結行程 {processName} (PID {pid})。")
                : (false, $"凍結行程失敗 (NTSTATUS: 0x{status:X8})。");
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public static (bool Success, string Message) ResumeProcess(int pid, string? expectedName = null)
    {
        if (!ValidateTarget(pid, expectedName, out var processName, out var error))
            return (false, error);

        IntPtr hProc = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (hProc == IntPtr.Zero)
        {
            return (false, $"無法開啟行程 {processName} (PID {pid})，可能需要以系統管理員身分執行。");
        }

        try
        {
            int status = NtResumeProcess(hProc);
            return status == 0
                ? (true, $"已恢復執行行程 {processName} (PID {pid})。")
                : (false, $"恢復行程失敗 (NTSTATUS: 0x{status:X8})。");
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public static (bool Success, string Message) TerminateProcess(int pid, string? expectedName = null)
    {
        if (!ValidateTarget(pid, expectedName, out var processName, out var error))
            return (false, error);

        try
        {
            using var proc = Process.GetProcessById(pid);
            if (!proc.ProcessName.Equals(processName, StringComparison.OrdinalIgnoreCase))
            {
                return (false, $"PID {pid} 已變更為其他行程 ({proc.ProcessName})，已中止終止操作。");
            }
            proc.Kill(entireProcessTree: true);
            return (true, $"已強制終止行程樹 {processName} (PID {pid})。");
        }
        catch (ArgumentException)
        {
            return (false, $"行程 {processName} (PID {pid}) 已自行結束。");
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return (false, $"存取被拒，無法終止 {processName} (PID {pid})，可能需要以系統管理員身分執行。");
        }
        catch (Exception ex)
        {
            return (false, $"終止行程失敗: {ex.Message}");
        }
    }

    private static bool ValidateTarget(int pid, string? expectedName, out string processName, out string error)
    {
        processName = string.Empty;
        error = string.Empty;

        if (pid <= 4 || pid == Environment.ProcessId)
        {
            error = "拒絕操作系統核心或 SentinelGuard 自身行程。";
            return false;
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            processName = proc.ProcessName;

            // Alerts stay on screen long after the process exits, and Windows reuses PIDs
            if (!string.IsNullOrWhiteSpace(expectedName) &&
                !processName.Equals(TrimExe(expectedName), StringComparison.OrdinalIgnoreCase))
            {
                error = $"PID {pid} 已由其他行程 ({processName}) 使用，原行程 {expectedName} 已結束，未執行任何操作。";
                return false;
            }

            if (ProtectedSystemProcesses.Contains(processName) &&
                !NativeProcess.IsImpostor(processName, NativeProcess.TryGetImagePath(pid)))
            {
                error = $"安全防護攔截：禁止對關鍵系統行程 ({processName}) 執行凍結或終止操作。";
                return false;
            }
            return true;
        }
        catch
        {
            error = $"找不到 PID {pid}，該行程可能已經結束。";
            return false;
        }
    }

    private static string TrimExe(string name)
    {
        name = name.Trim();
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr processHandle);
}
