<#
.SYNOPSIS
Installs v1.0.4, copies a published app over it the way the v1.0.4 updater does, and checks that the result starts
on the .NET 10 runtime from its own folder. Runs on GitHub Actions (pwsh 7).
#>
param([Parameter(Mandatory = $true)][string]$PublishDir)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$publishDir = (Resolve-Path $PublishDir).Path
$work = Join-Path $env:RUNNER_TEMP 'upgrade-test'
New-Item -ItemType Directory -Path $work | Out-Null

# The version whose updater we must stay compatible with; not to be bumped with new releases
$release = 'https://github.com/c07411994-star/SentinelGuard/releases/download/v1.0.4'
$oldZip = Join-Path $work 'SentinelGuard-app.zip'
Invoke-WebRequest "$release/SentinelGuard-app.zip" -OutFile $oldZip
$oldZipHash = '00225c6489f66e0bb737e58be02bd5ed6fbd241551603a63d502edfa58dc0df2'
if ((Get-FileHash $oldZip -Algorithm SHA256).Hash -ne $oldZipHash) { throw 'The v1.0.4 archive does not match its SHA-256' }

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Assert-NoErrorLog([string]$Path) {
    if (Test-Path $Path) {
        Get-Content $Path | Out-Host
        throw "the app logged an error to $Path"
    }
}

function Test-Upgrade([string]$Name, [switch]$Portable) {
    $installDir = Join-Path $work $Name
    Expand-Archive $oldZip $installDir
    $userFiles = @()
    if ($Portable) {
        $userFiles = @('data\keep.txt', 'rules\yara\user.yar') | ForEach-Object { Join-Path $installDir $_ }
        New-Item -ItemType Directory -Force -Path (Join-Path $installDir 'runtime'), (Split-Path $userFiles[0]), (Split-Path $userFiles[1]) | Out-Null
        Set-Content (Join-Path $installDir 'portable.flag') 'SentinelGuard Portable Mode Enabled'
        Set-Content $userFiles[0] 'keep me'
        Set-Content $userFiles[1] 'rule user_rule { condition: false }'
    }
    $before = @($userFiles | ForEach-Object { (Get-FileHash $_).Hash })

    # The v1.0.4 updater runs this exact line from a batch file
    $swap = Join-Path $work "$Name.bat"
    Set-Content $swap "@xcopy /e /y /q /i `"$publishDir\*`" `"$installDir\`""
    & $swap
    Assert ($LASTEXITCODE -eq 0) "xcopy failed with code $LASTEXITCODE"

    # The runner points DOTNET_ROOT at its own .NET, which a user's PC would not
    Remove-Item Env:DOTNET_ROOT, Env:DOTNET_ROOT_X64, Env:DOTNET_MULTILEVEL_LOOKUP -ErrorAction SilentlyContinue
    if ($Portable) {
        $env:DOTNET_ROOT = Join-Path $installDir 'runtime'
        $env:DOTNET_MULTILEVEL_LOOKUP = '0'
    }

    $p = Start-Process (Join-Path $installDir 'SentinelGuard.exe') -PassThru
    try {
        for ($i = 0; $i -lt 60 -and -not $p.HasExited -and $p.MainWindowHandle -eq 0; $i++) { Start-Sleep -Milliseconds 500; $p.Refresh() }
        Assert (-not $p.HasExited) "the app exited with code $($p.ExitCode)"
        Assert ($p.MainWindowHandle -ne 0) 'the main window never appeared'
        # Without a runtime the launcher shows an error box, which counts as a window: coreclr.dll is the real proof
        $clr = $p.Modules | Where-Object ModuleName -eq 'coreclr.dll'
        Assert ($null -ne $clr) "no .NET runtime was loaded (window '$($p.MainWindowTitle)')"
        Assert ($clr.FileName -eq (Join-Path $installDir 'coreclr.dll')) "the runtime came from $($clr.FileName)"
        Assert ($clr.FileVersionInfo.FileMajorPart -eq 10) "the runtime is version $($clr.FileVersionInfo.FileVersion)"
        # Some startup work only fails after the window is up
        Start-Sleep -Seconds 5
        Assert (-not $p.HasExited) "the app exited with code $($p.ExitCode) after its window opened"
        $dataDir = if ($Portable) { Join-Path $installDir 'data' } else { Join-Path $env:LOCALAPPDATA 'SentinelGuard' }
        Assert-NoErrorLog (Join-Path $dataDir 'error.log')
        for ($i = 0; $i -lt $userFiles.Count; $i++) {
            Assert ((Test-Path $userFiles[$i]) -and (Get-FileHash $userFiles[$i]).Hash -eq $before[$i]) "$($userFiles[$i]) was lost or changed"
        }
        "${Name}: window '$($p.MainWindowTitle)' is up on $($clr.FileName) $($clr.FileVersionInfo.FileVersion)"
    }
    finally {
        # Single instance: the next scenario can only start once this one is gone
        if (-not $p.HasExited) { $p.Kill($true) }
        $p.WaitForExit()
    }
}

# Run both even if the first fails: they break for different reasons
$failures = @()
foreach ($scenario in @{ Name = 'installed' }, @{ Name = 'portable'; Portable = $true }) {
    try { Test-Upgrade @scenario }
    catch { $failures += "$($scenario.Name): $_"; Write-Host "FAILED $($failures[-1])" }
}
if ($failures) { throw "Upgrade from v1.0.4 failed. $($failures -join '; ')" }
