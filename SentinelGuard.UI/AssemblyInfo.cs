using System.Runtime.InteropServices;

// See SentinelGuard.Core/AssemblyInfo.cs: never resolve native DLLs from the application directory
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
