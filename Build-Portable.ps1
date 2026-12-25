param(
    [string]$OutputRoot = "$env:USERPROFILE\Downloads\SentinelGuard-Portable",
    [string]$ZipPath = "$env:USERPROFILE\Downloads\SentinelGuard-Portable-win-x64.zip",
    [switch]$SkipZip
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "=== 1. 停止執行中的 SentinelGuard 與 clamd ==="
Stop-Process -Name SentinelGuard -ErrorAction SilentlyContinue
Stop-Process -Name clamd -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600

Write-Host "=== 2. 編譯發布 SentinelGuard (含原生盾牌圖示，避開單檔加殼誤報) ==="
$publishDir = Join-Path $ProjectRoot "publish_clean"
if (Test-Path $publishDir) { Remove-Item -Path $publishDir -Recurse -Force -ErrorAction SilentlyContinue }
dotnet publish (Join-Path $ProjectRoot "SentinelGuard.UI\SentinelGuard.UI.csproj") `
    -c Release -r win-x64 --self-contained false `
    -p:PublishSingleFile=false -p:DebugType=none -p:_RequiresILLinkPack=false `
    -o $publishDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

Write-Host "=== 3. 建立移動版目錄結構：$OutputRoot ==="
if (Test-Path $OutputRoot) { Remove-Item -Path $OutputRoot -Recurse -Force }
$dirs = @(
    $OutputRoot,
    (Join-Path $OutputRoot "rules\yara"),
    (Join-Path $OutputRoot "rules\sigma"),
    (Join-Path $OutputRoot "rules\network"),
    (Join-Path $OutputRoot "tools\clamav"),
    (Join-Path $OutputRoot "data\clamav\db"),
    (Join-Path $OutputRoot "runtime\host\fxr"),
    (Join-Path $OutputRoot "runtime\shared\Microsoft.NETCore.App"),
    (Join-Path $OutputRoot "runtime\shared\Microsoft.WindowsDesktop.App")
)
foreach ($d in $dirs) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

# Core app binaries (clean multi-file .NET 9 build with native embedded shield icon) + portable flag
foreach ($f in @("SentinelGuard.exe", "SentinelGuard.dll", "SentinelGuard.Core.dll", "SentinelGuard.deps.json", "SentinelGuard.runtimeconfig.json")) {
    $srcFile = Join-Path $publishDir $f
    if (Test-Path $srcFile) { Copy-Item $srcFile (Join-Path $OutputRoot $f) -Force }
}
$icoSrc = Join-Path $ProjectRoot "SentinelGuard.UI\Assets\SentinelGuard.ico"
if (Test-Path $icoSrc) {
    Copy-Item $icoSrc (Join-Path $OutputRoot "SentinelGuard.ico") -Force
}
Set-Content -Path (Join-Path $OutputRoot "portable.flag") -Value "SentinelGuard Portable Mode Enabled" -Encoding UTF8

# Rules
Copy-Item (Join-Path $ProjectRoot "rules\yara\*") (Join-Path $OutputRoot "rules\yara\") -Force
Copy-Item (Join-Path $ProjectRoot "rules\sigma\*") (Join-Path $OutputRoot "rules\sigma\") -Force
Copy-Item (Join-Path $ProjectRoot "rules\network\*") (Join-Path $OutputRoot "rules\network\") -Force

# Copy cached online malicious IP blocklist into portable data if already synced
$localNetList = Join-Path $env:LOCALAPPDATA "SentinelGuard\network_blocklist.txt"
if (Test-Path $localNetList) {
    Copy-Item $localNetList (Join-Path $OutputRoot "data\network_blocklist.txt") -Force
}

# Bundled YARA-X + pre-compiled .yarc
Write-Host "=== 4. 封裝 VirusTotal YARA-X 與預編譯規則 ==="
$yrExe = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\VirusTotal.YARA-X*\yr.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
if (-not $yrExe) { $yrExe = (Get-Command yr.exe -ErrorAction SilentlyContinue).Source }
if ($yrExe -and (Test-Path $yrExe)) {
    Copy-Item $yrExe (Join-Path $OutputRoot "tools\yr.exe") -Force
    & (Join-Path $OutputRoot "tools\yr.exe") compile --disable-warnings --ignore-invalid-rules `
        --output (Join-Path $OutputRoot "data\compiled_rules.yarc") `
        (Join-Path $OutputRoot "rules\yara")
}

# Bundled ClamAV runtime ONLY (exclude ~900MB .pdb/.lib developer symbols)
Write-Host "=== 5. 封裝精簡版 ClamAV 執行檔與離線病毒庫 ==="
$clamSrc = "C:\Program Files\ClamAV"
if (Test-Path $clamSrc) {
    $clamFiles = @("clamd.exe", "clamscan.exe", "freshclam.exe", "COPYING.txt")
    foreach ($f in $clamFiles) {
        $src = Join-Path $clamSrc $f
        if (Test-Path $src) { Copy-Item $src (Join-Path $OutputRoot "tools\clamav\$f") -Force }
    }
    Get-ChildItem $clamSrc -Filter "*.dll" | ForEach-Object {
        Copy-Item $_.FullName (Join-Path $OutputRoot "tools\clamav\$($_.Name)") -Force
    }
}

$localDb = Join-Path $env:LOCALAPPDATA "SentinelGuard\clamav\db"
if (Test-Path $localDb) {
    Copy-Item (Join-Path $localDb "*") (Join-Path $OutputRoot "data\clamav\db\") -Force
}

# Bundled private .NET 9 Desktop Runtime (so it runs on PCs without .NET 9 installed!)
Write-Host "=== 6. 封裝私有 .NET 9 桌面執行環境 (免裝 .NET 即可啟動) ==="
$dotnetRoot = "C:\Program Files\dotnet"
$netVer = (Get-ChildItem "$dotnetRoot\shared\Microsoft.WindowsDesktop.App" -Directory | Where-Object { $_.Name -match "^9\.\d+\.\d+$" } | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1).Name
if ($netVer) {
    Copy-Item "$dotnetRoot\dotnet.exe" (Join-Path $OutputRoot "runtime\dotnet.exe") -Force
    Copy-Item "$dotnetRoot\host\fxr\$netVer" (Join-Path $OutputRoot "runtime\host\fxr\$netVer") -Recurse -Force
    Copy-Item "$dotnetRoot\shared\Microsoft.NETCore.App\$netVer" (Join-Path $OutputRoot "runtime\shared\Microsoft.NETCore.App\$netVer") -Recurse -Force
    Copy-Item "$dotnetRoot\shared\Microsoft.WindowsDesktop.App\$netVer" (Join-Path $OutputRoot "runtime\shared\Microsoft.WindowsDesktop.App\$netVer") -Recurse -Force
}

# Clean CMD portable launcher (avoids wscript.exe/.vbs antivirus false positives)
$batContent = @'
@echo off
setlocal
set "BASE=%~dp0"
set "DOTNET_ROOT=%BASE%runtime"
set "DOTNET_MULTILEVEL_LOOKUP=0"
start "" "%BASE%SentinelGuard.exe"
'@
Set-Content -Path (Join-Path $OutputRoot "啟動_SentinelGuard.bat") -Value $batContent -Encoding ASCII

# Create a ready-to-use Windows shortcut with our unified shield icon
try {
    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut((Join-Path $OutputRoot "SentinelGuard 啟動捷徑.lnk"))
    $lnk.TargetPath = "%ComSpec%"
    $lnk.Arguments = '/c "啟動_SentinelGuard.bat"'
    $lnk.WorkingDirectory = ""
    $lnk.WindowStyle = 7
    $lnk.IconLocation = (Join-Path $OutputRoot "SentinelGuard.ico") + ",0"
    $lnk.Description = "啟動 SentinelGuard 隨身移動版（使用私有 .NET 9 環境）"
    $lnk.Save()
} catch {}

# Portable README
$readme = @'
SentinelGuard 隨身移動版 (Windows x64 離線完全套件)
====================================================

【如何啟動（完全免安裝）】
1. 雙擊「啟動_SentinelGuard.bat」（會自動使用隨附私有 .NET 9 環境，無需系統預裝 .NET）
   - 若目標電腦已安裝 .NET 9 桌面執行環境，也可直接雙擊「SentinelGuard.exe」。

【無網路環境下具備的 4 層離線防護能力】
1. 數位簽章與快取加速：原生驗證 Windows 執行檔數位簽章，並將快取儲存在本資料夾 data\ 內。
2. 靜態啟發與 YARA-X：內建 PE 加殼熵值、RWX 區段、行程注入 API 鏈、惡意腳本分析，並隨附 VirusTotal YARA-X 1.25.0 與預編譯規則。
3. ClamAV 完整離線病毒庫：隨附 Cisco ClamAV 1.5.5 與最新官方離線病毒庫 (main.cvd / daily.cvd / bytecode.cvd)，完全斷網依然能偵測數十萬種已知病毒與惡意程式。
4. 行為監控 (EDR)：內建 7 條 MITRE ATT&CK Sigma 行為規則（無須管理員或網路即可運作）。

【可攜無痕特性】
- 所有設定檔、掃描快取、AES-256 加密隔離保險庫、ClamAV 病毒庫全部集中保存在本目錄下的 data\ 資料夾內，不會寫入開機機碼或污染目標電腦。
- 連上網路時會自動於背景更新 ClamAV 病毒庫；斷網時則自動無縫使用隨附的離線病毒庫。
'@
Set-Content -Path (Join-Path $OutputRoot "README_移動版說明.txt") -Value $readme -Encoding UTF8

# Do NOT hardcode settings.json so first launch on any PC automatically detects that user's Downloads/Desktop/Startup!
# AutoUpdateService inspects the bundled .cvd/.cld file dates automatically.

$totalMb = (Get-ChildItem $OutputRoot -Recurse -File | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("=== 移動版組裝完成！總大小：{0:N1} MB ===" -f $totalMb)

if (-not $SkipZip) {
    Write-Host "=== 7. 壓縮打包為可攜 ZIP：$ZipPath ==="
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    Compress-Archive -Path $OutputRoot -DestinationPath $ZipPath -CompressionLevel Optimal
    $zipMb = (Get-Item $ZipPath).Length / 1MB
    Write-Host ("=== ZIP 打包完成：{0} ({1:N1} MB) ===" -f $ZipPath, $zipMb)
}
