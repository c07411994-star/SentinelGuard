<#
.SYNOPSIS
Fails when the latest release ships an older .NET 10 runtime than the newest patch on NuGet. Runs on pwsh 7.
.PARAMETER ReleaseZip
A local release archive to check instead of downloading the latest release.
.PARAMETER IndexFile
A local copy of the NuGet version index to use instead of downloading it.
#>
param(
    [string]$ReleaseZip,
    [string]$IndexFile,
    [string]$Repository = $env:GITHUB_REPOSITORY
)

# Anything that cannot be read must fail the run: missing data never counts as up to date
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$retry = @{ MaximumRetryCount = 3; RetryIntervalSec = 10; TimeoutSec = 120 }

function Get-Remote([string]$What, [scriptblock]$Request) {
    try { & $Request }
    catch { throw "無法取得${What}：$($_.Exception.Message)" }
}

$indexUrl = 'https://api.nuget.org/v3-flatcontainer/microsoft.windowsdesktop.app.runtime.win-x64/index.json'
$index = if ($IndexFile) { Get-Content -LiteralPath $IndexFile -Raw | ConvertFrom-Json }
         else { Get-Remote ' NuGet 版本清單' { Invoke-RestMethod $indexUrl @retry } }
# Previews and release candidates carry a suffix and are left out
$latest = $index.versions | Where-Object { $_ -match '^10\.0\.\d+$' } | ForEach-Object { [version]$_ } |
    Sort-Object | Select-Object -Last 1
if (-not $latest) { throw 'NuGet 版本清單中沒有任何 10.0 正式版' }

$download = $null
try {
    if (-not $ReleaseZip) {
        if (-not $Repository) { throw '沒有指定要檢查的儲存庫（-Repository）' }
        $headers = @{ Accept = 'application/vnd.github+json' }
        if ($env:GITHUB_TOKEN) { $headers.Authorization = "Bearer $env:GITHUB_TOKEN" }
        $release = Get-Remote '最新 Release 資訊' {
            Invoke-RestMethod "https://api.github.com/repos/$Repository/releases/latest" -Headers $headers @retry
        }
        $asset = $release.assets | Where-Object name -eq 'SentinelGuard-app.zip'
        if (-not $asset) { throw "最新 Release $($release.tag_name) 沒有 SentinelGuard-app.zip" }
        "檢查 Release $($release.tag_name)"
        $download = Join-Path ([IO.Path]::GetTempPath()) "SentinelGuard-app-$([guid]::NewGuid()).zip"
        Get-Remote " $($release.tag_name) 的更新檔" { Invoke-WebRequest $asset.browser_download_url -OutFile $download @retry }
        $ReleaseZip = $download
    }

    $archive = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $ReleaseZip).ProviderPath)
    try {
        $entry = $archive.GetEntry('SentinelGuard.runtimeconfig.json')
        if (-not $entry) { throw '更新檔根目錄沒有 SentinelGuard.runtimeconfig.json' }
        $reader = [IO.StreamReader]::new($entry.Open())
        try { $options = ($reader.ReadToEnd() | ConvertFrom-Json).runtimeOptions }
        finally { $reader.Dispose() }
    }
    finally { $archive.Dispose() }
}
finally {
    if ($download -and (Test-Path -LiteralPath $download)) { Remove-Item -LiteralPath $download }
}

if (-not $options) { throw 'SentinelGuard.runtimeconfig.json 沒有 runtimeOptions' }
# Only a self-contained publish lists includedFrameworks
if (-not $options.includedFrameworks) {
    '尚未發布自包含版'
    return
}
$shipped = ($options.includedFrameworks | Where-Object name -eq 'Microsoft.WindowsDesktop.App').version
if (-not $shipped) { throw 'includedFrameworks 中沒有 Microsoft.WindowsDesktop.App 的版本' }

if ([version]$shipped -lt $latest) {
    throw "已發布版本內含的 .NET 執行環境是 $shipped，最新修補版是 $latest。請發布新版本。"
}
"已發布版本內含的 .NET 執行環境是 $shipped，最新修補版是 $latest，不需要重新發布。"
