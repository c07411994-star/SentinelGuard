using System.Runtime.InteropServices;
using System.Text;

namespace SentinelGuard.Core.Engines.L3;

/// <summary>Process queries that work without administrator rights.</summary>
internal static class NativeProcess
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int ProcessCommandLineInformation = 60; // Windows 8.1+

    public static string? TryGetImagePath(int pid)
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

    public static string? TryGetCommandLine(int pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return null;

        IntPtr buffer = IntPtr.Zero;
        try
        {
            _ = NtQueryInformationProcess(hProc, ProcessCommandLineInformation, IntPtr.Zero, 0, out int needed);
            if (needed <= 0 || needed > 128 * 1024) return null;

            buffer = Marshal.AllocHGlobal(needed);
            if (NtQueryInformationProcess(hProc, ProcessCommandLineInformation, buffer, needed, out _) != 0) return null;

            // The buffer starts with a UNICODE_STRING whose Buffer points at the text that follows it
            var text = Marshal.PtrToStructure<UNICODE_STRING>(buffer);
            return text.Buffer == IntPtr.Zero ? null : Marshal.PtrToStringUni(text.Buffer, text.Length / 2);
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseHandle(hProc);
        }
    }

    /// <summary>True when the path is inside the Windows directory.</summary>
    public static bool IsUnderWindowsDirectory(string path)
    {
        var windows = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        return windows.Length > 0 && path.StartsWith(windows + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    // Core OS processes that always run from the Windows directory
    private static readonly HashSet<string> WindowsResidentProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "smss", "csrss", "wininit", "services", "lsass", "lsaiso", "winlogon", "svchost", "dwm", "explorer"
    };

    /// <summary>
    /// Malware likes to call itself svchost.exe. A core-process name running from outside the Windows directory is
    /// an impostor and must not enjoy the "never touch critical processes" guardrail.
    /// </summary>
    public static bool IsImpostor(string processName, string? imagePath) =>
        !string.IsNullOrEmpty(imagePath) &&
        WindowsResidentProcesses.Contains(processName) &&
        !IsUnderWindowsDirectory(imagePath);

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int infoClass, IntPtr info, int length, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
