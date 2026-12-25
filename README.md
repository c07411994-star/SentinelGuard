# SentinelGuard — 開源多引擎混合防毒與行為監控平台 (C# / .NET 10 WPF)

SentinelGuard 是一套專為 Windows 設計、**隱私優先、透明可解釋、與 Windows Defender 和平共存**的四層混合式防護套件。它整合了開源安全引擎（VirusTotal **YARA-X**、Cisco **ClamAV**、**Sigma** 行為規則）與原生 Win32 安全 API，針對主流商業防毒常見的黑箱告警、隱私上傳、過重資源佔用等痛點進行重新設計。

## 四層防禦管線架構

| 層級 | 模組 | 核心功能 |
| :--- | :--- | :--- |
| **L0 快速過濾與信任層** | `ScanCacheService`、`AuthenticodeVerifier` | 零相依高速持久化雜湊快取（未異動檔案 0ms 跳過；規則、引擎或病毒庫更新後自動失效重掃）＋ 原生 Win32 `WinVerifyTrust` 數位簽章驗證 |
| **L1 靜態啟發與規則層** | `PeHeuristicAnalyzer`、`YaraXEngine` | 原生 PE 熵值／加殼區段／RWX 區段／高風險 API 鏈（行程注入、鍵盤側錄）分析、雙重副檔名偽裝偵測、惡意腳本分析、VirusTotal **YARA-X** 規則掃描 |
| **L2 深度解包與雲端情報** | `ClamAvEngine`、`CloudReputationService` | Cisco **ClamAV**（支援 `clamd` 記憶體常駐 TCP `zINSTREAM` 串流高速掃描＋免管理員可攜式設定＋`freshclam` 自動更新）＋ 隱私優先 **Hash-Only** 雲端查詢（MalwareBazaar 需免費的 abuse.ch Auth-Key、VirusTotal 需 API Key；絕不上傳原檔） |
| **L3 行為監控 EDR** | `SysmonMonitorService`、`SigmaRuleEngine`、`ProcessActionService` | 內建 7 條 MITRE ATT&CK Sigma 行為規則；自動偵測並透過 `wevtapi.dll` 訂閱微軟官方 **Sysmon** 核心事件（未安裝 Sysmon 時自動降級為免管理員行程監控），支援行程凍結／恢復／終止（含核心系統行程防誤殺保護） |

## 其他核心模組
- **主程式線上自動更新 (`AppUpdateService`)**：透過 GitHub Releases API（預設追蹤 `c07411994-star/SentinelGuard`）自動檢查新版本，下載 `SentinelGuard-app.zip` 並驗證 `.sha256` 雜湊以排除下載損毀，自動原地更新並重啟；替換失敗時會還原舊版並提示，不會反覆重試同一版本。設定、快取、隔離庫、離線病毒庫與 `tools/` 都會保留；`rules/` 內的內建規則檔會被新版覆寫，自行新增的規則檔不受影響。雜湊檔與更新檔來自同一個 Release，無法防範發布帳號遭入侵。隨身版升級到 v1.1.0 後，舊的 `runtime\` 資料夾不再使用，可以自行刪除。程式不會自動刪它。
- **即時對外網路連線監控與輕量防火牆 (`NetworkMonitorService`)**：透過原生 Win32 `iphlpapi.dll` 即時盤點全機對外 TCP 連線與所屬行程，比對隨附離線＋可自動同步之 **abuse.ch Feodo Tracker / Emerging Threats** 惡意 C2 IP 黑名單與高風險 LOLBin／後門埠偵測；支援一鍵透過 Windows 防火牆**禁止指定程式聯網**（含預選 `.exe` 斷網與核心系統行程防誤鎖護欄）、封鎖遠端 IP，以及集中式已封鎖規則清單與一鍵解除封鎖。
- **22 條個人高危 YARA-X 規則庫**：涵蓋竊密木馬（瀏覽器密碼／Discord Token／加密錢包／剪貼簿劫持）、常見遠端木馬（AsyncRAT／Quasar／Remcos／njRAT）、AI／GitHub 惡意 Python／Node.js／批次腳本、惡意 `.lnk`／`.hta`／巨集與 UAC 繞過。
- **右下角系統匣常駐 (`TrayIconManager`)**：點右上角 `✕` 或側邊欄按鈕即可縮入系統匣背景防護（不佔工作列），支援雙擊叫回、右鍵快速掃描／更新病毒庫／完全結束、背景威脅氣球通知與選配 Windows 開機自動啟動（`--minimized`）。
- **背景定時自動更新資料庫 (`AutoUpdateService`)**：支援每 12 小時（可自訂 4–168 小時）以低優先權自動執行 `freshclam` 更新 ClamAV 病毒庫，更新完成後自動熱重載（`zRELOAD`）或啟動 `clamd`。
- **低干擾節能掃描模式**：YARA-X 自動預編譯為 `.yarc` 並採 `--scan-list` 批次掃描＋`--cpu-limit 25`，搭配快速掃描略過純媒體檔，大幅降低 CPU 佔用。
- **即時資料夾防護 (`RealtimeMonitorService`)**：監控下載／桌面／啟動項等高風險目錄，自動略過瀏覽器未完成暫存檔（`.crdownload`、`.part`、`.tmp`），支援高風險自動加密隔離。
- **AES-256 加密隔離保險庫 (`QuarantineService`)**：將威脅檔案以 AES-256-CBC 加密封裝為 `.sgq` 無害檔並刪除原檔，還原時自動校驗 SHA-256 完整性。金鑰索引會先寫入並保留備份，確認成功後才刪除原檔。
- **零第三方 NuGet 相依**：完全採用 .NET 10 標準庫與原生 Windows API（`wintrust.dll`、`wevtapi.dll`、`advapi32.dll`、`ntdll.dll`、`kernel32.dll`），離線即可秒速編譯。

## 發布與維護

推送 `vX.Y.Z` 格式的標籤（例如 `v1.1.0`）就會自動建置並發布新版本。發布版本自帶 .NET 10 執行環境，使用者不會從 Windows Update 拿到它的安全修補，必須由我們重新發布。

`.NET runtime check` 工作流程每週比對一次最新 Release 內含的執行環境與 NuGet 上最新的 10.0 修補版，也可以在 Actions 頁面手動執行。如果它因為版本較舊而失敗，請把版號加一並推送標籤（例如目前是 `v1.1.0` 就推送 `v1.1.1`），發布流程會自動帶入最新的 .NET 10 修補版。如果失敗原因是下載或連線錯誤，重新執行即可。

儲存庫超過 60 天沒有任何活動時，GitHub 會停用排程，需要到 Actions 頁面重新啟用。

## 快速啟動

```powershell
# 編譯整套專案
dotnet build SentinelGuard.sln -c Release

# 啟動桌面應用程式
.\SentinelGuard.UI\bin\Release\net10.0-windows\SentinelGuard.exe

# 執行自動化端對端驗證測試（每次 push 也會由 GitHub Actions 在 Windows 上執行）
dotnet run --project SentinelGuard.Tests\SentinelGuard.Tests.csproj -c Release

# 一鍵重新打包完整離線隨身移動版 (含 .NET 10 執行環境、YARA-X、ClamAV 與離線病毒庫)
powershell -ExecutionPolicy Bypass -File .\Build-Portable.ps1
```

## 選配：升級核心級行為監控（Sysmon）
若希望 L3 行為監控升級為微軟簽章核心級事件串流（包含機碼持久化與 LSASS 記憶體存取偵測），請以系統管理員身分執行：

```powershell
winget install --exact --id Microsoft.Sysinternals.Sysmon --accept-package-agreements
sysmon64 -accepteula -i
```
