<#
.SYNOPSIS
Publishes the self-contained app folder that every distribution (release zip, portable bundle, CI) is made from.
.PARAMETER OutputDir
Folder for the result. It must be missing, empty, or hold a previous publish, which is replaced.
.PARAMETER Version
Version to stamp, e.g. 1.1.0. Defaults to the one in SentinelGuard.UI.csproj.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDir,
    [string]$Version
)

# Must also run on Windows PowerShell 5.1: keep the UTF-8 BOM on this file
$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
$publishDir = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutputDir).TrimEnd('\', '/')

# Lists the files a publish would not have put there: anything that is neither in the folder's own
# deps.json nor a rule file of this repository. An installed copy with user data is therefore refused.
function Get-ForeignFile([string]$Directory) {
    $known = @("SentinelGuard.exe", "SentinelGuard.deps.json", "SentinelGuard.runtimeconfig.json")
    $depsPath = Join-Path $Directory "SentinelGuard.deps.json"
    if (Test-Path -LiteralPath $depsPath) {
        $deps = Get-Content -LiteralPath $depsPath -Raw | ConvertFrom-Json
        foreach ($target in $deps.targets.PSObject.Properties) {
            foreach ($package in $target.Value.PSObject.Properties) {
                foreach ($kind in "runtime", "native", "resources") {
                    $files = $package.Value.$kind
                    if ($files) { $known += $files.PSObject.Properties | ForEach-Object { $_.Name } }
                }
            }
        }
    }
    foreach ($file in Get-ChildItem -LiteralPath $Directory -Recurse -File -Force) {
        $relative = $file.FullName.Substring($Directory.Length + 1).Replace('\', '/')
        $isRule = $relative -like "rules/*" -and (Test-Path -LiteralPath (Join-Path $ProjectRoot $relative))
        # deps.json leaves out the runtime's own translations: go by the library they belong to
        $library = $relative -replace '^zh-Hant/(.+)\.resources\.dll$', '$1.dll'
        if ($known -notcontains $library -and -not $isRule) { $relative }
    }
}

if (Test-Path -LiteralPath $publishDir -PathType Leaf) { throw "輸出路徑是檔案，不是資料夾：$publishDir" }
if (Test-Path -LiteralPath $publishDir) {
    $foreign = @(Get-ForeignFile $publishDir)
    if ($foreign.Count -gt 0) {
        throw "輸出資料夾含有不是由發布產生的檔案（例如 $($foreign[0])），為避免誤刪已停止。請改用其他資料夾，或自行清空：$publishDir"
    }
    Get-ChildItem -LiteralPath $publishDir -Force | Remove-Item -Recurse -Force
}

$versionArgs = @()
if ($Version) { $versionArgs += "-p:Version=$Version" }

# NuGet.Config has no sources on purpose: only this script may fetch Microsoft's runtime packs
dotnet publish (Join-Path $ProjectRoot "SentinelGuard.UI/SentinelGuard.UI.csproj") `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=false -p:DebugType=none `
    -p:SatelliteResourceLanguages=zh-Hant `
    -p:RestoreSources=https://api.nuget.org/v3/index.json `
    $versionArgs -o $publishDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish 失敗（結束代碼 $LASTEXITCODE）" }

# Clients install this automatically, so an incomplete runtime must stop here
$required = @(
    "SentinelGuard.exe", "hostfxr.dll", "coreclr.dll", "PresentationNative_cor3.dll",
    "rules/yara/sentinel_personal_threats.yar"
)
$missing = @($required | Where-Object { -not (Test-Path -LiteralPath (Join-Path $publishDir $_)) })
if ($missing.Count -gt 0) { throw "發布結果缺少檔案：$($missing -join '、')" }
