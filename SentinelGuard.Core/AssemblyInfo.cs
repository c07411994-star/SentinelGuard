using System.Runtime.InteropServices;

// Load every native dependency from System32 only. By default Windows looks next to the executable first, so a
// wevtapi.dll or iphlpapi.dll dropped beside a portable copy in Downloads would run inside the antivirus.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
