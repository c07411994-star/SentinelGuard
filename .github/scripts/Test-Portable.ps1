<#
.SYNOPSIS
Builds the portable edition, starts it through its batch file, and checks that it runs on its own .NET 10 runtime
and keeps its data inside its folder. Runs on GitHub Actions under Windows PowerShell 5.1.
#>

# Keep the UTF-8 BOM on this file: 5.1 would otherwise misread the Chinese file name
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot)
# The space checks that the batch file quotes its path
$portable = Join-Path $env:RUNNER_TEMP 'portable test\SentinelGuard-Portable'

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

& (Join-Path $repo 'Build-Portable.ps1') -OutputRoot $portable -SkipZip

Assert (-not (Test-Path (Join-Path $portable 'runtime'))) 'the bundle still has a runtime folder'
# yr.exe is on the runner's PATH; checked before the start because the app would compile the rules itself
Assert (Test-Path (Join-Path $portable 'data\compiled_rules.yarc')) 'the YARA rules were not precompiled'
# Without it the app would keep its data in the user's profile
Assert (Test-Path (Join-Path $portable 'portable.flag')) 'portable.flag is missing'
$exe = Join-Path $portable 'SentinelGuard.exe'
# The app writes this on its first start; the build already creates data\ itself
$settings = Join-Path $portable 'data\settings.json'
Assert (-not (Test-Path $settings)) 'the bundle ships a settings.json'
$logs = (Join-Path $portable 'data\error.log'), (Join-Path $env:LOCALAPPDATA 'SentinelGuard\error.log')
foreach ($log in $logs) { Assert (-not (Test-Path $log)) "$log exists before the app started" }

function Get-PortableProcess { Get-Process SentinelGuard -ErrorAction SilentlyContinue | Where-Object Path -eq $exe }

try {
    Start-Process (Join-Path $portable '啟動_SentinelGuard.bat') -WorkingDirectory $env:RUNNER_TEMP
    for ($i = 0; $i -lt 60; $i++) {
        $p = Get-PortableProcess
        if ($p -and $p.MainWindowHandle -ne 0) { break }
        Start-Sleep -Milliseconds 500
    }
    Assert ($null -ne $p) 'the batch file did not start the app'
    Assert ($p.MainWindowHandle -ne 0) 'the main window never appeared'
    # Without a runtime the launcher shows an error box, which counts as a window: coreclr.dll is the real proof
    $clr = $p.Modules | Where-Object ModuleName -eq 'coreclr.dll'
    Assert ($null -ne $clr) "no .NET runtime was loaded (window '$($p.MainWindowTitle)')"
    Assert ($clr.FileName -eq (Join-Path $portable 'coreclr.dll')) "the runtime came from $($clr.FileName)"
    Assert ($clr.FileVersionInfo.FileMajorPart -eq 10) "the runtime is version $($clr.FileVersionInfo.FileVersion)"
    # Some startup work only fails after the window is up
    Start-Sleep -Seconds 5
    $p.Refresh()
    Assert (-not $p.HasExited) 'the app exited after its window opened'
    Assert (Test-Path $settings) 'the app did not keep its data inside the portable folder'
    foreach ($log in $logs) {
        if (Test-Path $log) {
            Get-Content $log | Out-Host
            throw "the app logged an error to $log"
        }
    }
    "window '$($p.MainWindowTitle)' is up on $($clr.FileName) $($clr.FileVersionInfo.FileVersion); data is in $(Split-Path $settings)"
}
finally {
    # /t also ends the engines the app itself started
    foreach ($left in @(Get-PortableProcess)) {
        taskkill /pid $left.Id /t /f
        $left.WaitForExit()
    }
}

# taskkill leaves its own exit code behind, which would otherwise become the result of the step
exit 0
