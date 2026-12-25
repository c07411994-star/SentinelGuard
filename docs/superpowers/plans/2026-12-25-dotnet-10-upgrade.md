# .NET 10 升級 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 讓 SentinelGuard 改用 .NET 10 LTS，既有使用者透過自動更新升級後仍能直接啟動，不必另外安裝執行環境。

**Architecture:** 分兩次發布。v1.0.5 留在 .NET 9，先補好更新失敗時的還原。v1.1.0 改為 .NET 10，並把執行環境一起放進更新檔（自包含，self-contained）。發布、CI 與隨身版共用同一支發布腳本，確保測過的就是發出去的內容。

**Tech Stack:** C# / .NET 10 WPF、PowerShell 7、GitHub Actions（windows-latest）

**Spec:** 沒有獨立規格文件，依據是下方「現況與決策」。

## 現況與決策

.NET 9 已於 2026-11-10 停止支援。.NET 10 是 LTS，支援到 2028 年 11 月。

程式碼不是障礙：三個專案把 `net9.0-windows` 換成 `net10.0-windows` 後，都能編譯，0 錯誤、0 警告。測試還沒在 .NET 10 上跑過，由 Task 2 執行。

風險在自動更新。v1.0.2 至 v1.0.4 會下載最新 Release 的 `SentinelGuard-app.zip` 並覆蓋安裝目錄，不檢查執行環境。只改目標框架就發布，會有兩群人在更新後打不開程式：

- 只裝了 .NET 9 的電腦。
- 隨身版使用者，因為 `runtime\` 裡只有 .NET 9。

| | A. 自包含（建議） | B. 沿用系統執行環境 |
|---|---|---|
| 更新檔大小 | 約 66 MB | 約 0.3 MB |
| 使用者要先裝 .NET 10 | 不用 | 要 |
| 舊版直接升級 | 可啟動 | 沒裝 .NET 10 就打不開 |
| 隨身版 | 不再需要 `runtime\` | 每台都要重新下載整包 |
| .NET 安全修補 | 必須由我們發新版 | 由使用者的 Windows Update 或手動安裝處理 |

採用 A。代價是每次更新下載量變大，而且 .NET 每月修補時我們也要跟著發版，Task 5 會加上提醒。

**改成自包含後不能退回。** 安裝目錄裡一旦有 `hostfxr.dll`，啟動程式就會把該目錄當成自包含版。v1.1.0 之後若要撤回，只能發布版號更高、同樣自包含的版本。

## Global Constraints

- 目標框架：`net10.0-windows`；執行平台：`win-x64`。
- Release 資產名稱維持 `SentinelGuard-app.zip` 與 `SentinelGuard-app.zip.sha256`，舊版靠這兩個檔名找更新。
- zip 根目錄直接放 `SentinelGuard.exe`，不多包一層資料夾。
- 不新增第三方 NuGet 套件。`NuGet.Config` 維持清空來源；只有發布腳本能用 `-p:RestoreSources=https://api.nuget.org/v3/index.json` 取得 Microsoft 官方執行環境。
- `PublishSingleFile=false`，避免單檔加殼被其他防毒誤報。
- 建置維持 `-warnaserror`。不得略過或停用測試。
- 使用者看得到的文字使用繁體中文。
- `data\`、`tools\`、`portable.flag` 與使用者自行新增的規則檔，更新前後都要保留。

## Review Focus

1. 更新途中有檔案被鎖住：還原後不能留下新版的 `hostfxr.dll`，否則舊版打不開。（Task 1）
2. 從 v1.0.4 跳過 v1.0.5 直接升級，且電腦沒有 .NET 10：應能啟動。（Task 3）
3. 隨身版升級後，啟動批次檔仍把 `DOTNET_ROOT` 指向舊的 .NET 9：應使用程式目錄內的 .NET 10。（Task 3）
4. 發布檔缺少部分執行環境檔案：CI 應該失敗，不能等到使用者下載才發現。（Task 3）
5. .NET 發布安全修補而我們沒有跟上：維護者應收到通知。（Task 5）

## 發布順序

1. 合併目前的體檢修正與 Task 1，發布 v1.0.5（.NET 9）。
2. 等約兩週，讓多數使用者先拿到有還原機制的更新程式。這段期間可以進行 Task 2 至 5，但不要發布。
3. 發布 v1.1.0（.NET 10）。

---

### Task 1: 更新失敗時移除新版多出的檔案（v1.0.5）

目前的還原只會把舊檔蓋回去，不會刪掉新版才有的檔案。

**Files:**
- Modify: `SentinelGuard.Core/Services/AppUpdateService.cs`（`BuildSwapScript`）
- Modify: `SentinelGuard.UI/SentinelGuard.UI.csproj`（`<Version>`）
- Test: `SentinelGuard.Tests/Program.cs`（回歸 #30b）

**Interfaces:**
- Produces: `BuildSwapScript` 簽章不變。呼叫當下會比對 `staged.PayloadDirectory` 與 `staged.TargetDirectory`，把目標目錄原本沒有的檔案寫進 `:failed` 區段刪除。

- [ ] **Step 1: 在 #30b 的條件加入失敗斷言**

```csharp
!File.Exists(Path.Combine(swapResults[1].Target, "rules", "r.yar"))
```

`RunSwapAsync` 的 payload 另加一個根目錄檔案 `b_new.dll`。xcopy 會在碰到被鎖住的 `z.txt` 前複製它，藉此確認測試真的走到「已複製再刪除」。同時斷言：

```csharp
ReadIn(0, "b_new.dll") == "new"        // #30a 成功時存在
ReadIn(1, "b_new.dll") == "(missing)"  // #30b 還原後不存在
```

- [ ] **Step 2: 推送並確認 CI 失敗**

Expected: `[FAIL] 回歸 #30b`，其餘通過。測試需要 Win32，只能在 Windows CI 或 Windows 電腦上跑。

- [ ] **Step 3: 實作**

在 `:failed` 的 xcopy 還原之前，為每個新增檔案輸出一行 `del /f /q "<目標路徑>" >nul 2>&1`，路徑套用既有的 `Esc()`。

- [ ] **Step 4: 推送並確認 CI 通過**

Expected: `ALL CHECKS PASSED (57 passed, 0 failures)`

- [ ] **Step 5: 版號改為 `1.0.5` 並提交**

```bash
git commit -am "fix(update): remove files added by a failed update when rolling back"
```

### Task 2: 目標框架改為 .NET 10

**Files:**
- Modify: 三個 `.csproj`（`<TargetFramework>`）
- Modify: `.github/workflows/ci.yml`、`.github/workflows/release.yml`（`dotnet-version: '10.0.x'` 與步驟名稱）
- Modify: `README.md`（標題、零相依說明、`net10.0-windows` 路徑）

- [ ] **Step 1: 改完後在 Linux 或 Windows 編譯**

Run: `dotnet build SentinelGuard.sln -c Release -warnaserror -p:EnableWindowsTargeting=true`
Expected: `0 Warning(s)`、`0 Error(s)`。Linux 上若要求下載套件，加上 Global Constraints 的 `RestoreSources` 參數。

- [ ] **Step 2: 推送並確認 CI**

Expected: 57 項測試與 UI 冒煙測試全部通過。若有失敗，先查 .NET 10 的 breaking changes 文件找出原因，再改產品程式碼。

- [ ] **Step 3: 提交**

```bash
git commit -am "build: target .NET 10 LTS"
```

### Task 3: 共用發布腳本與升級測試

**Files:**
- Create: `Publish-App.ps1`
- Modify: `.github/workflows/ci.yml`、`.github/workflows/release.yml`

**Interfaces:**
- Produces: `Publish-App.ps1 -OutputDir <path> [-Version <x.y.z>]`。產出可直接壓縮的自包含目錄；`dotnet publish` 失敗時擲出例外。未指定 `-Version` 時採用 csproj 的版本。

- [ ] **Step 1: 建立 `Publish-App.ps1`**

以 `dotnet publish` 發布 `SentinelGuard.UI`，參數固定為：

```
-c Release -r win-x64 --self-contained true
-p:PublishSingleFile=false -p:DebugType=none
-p:SatelliteResourceLanguages=zh-Hant
-p:RestoreSources=https://api.nuget.org/v3/index.json
```

結束前檢查以下檔案都存在，缺一個就擲出例外：`SentinelGuard.exe`、`hostfxr.dll`、`coreclr.dll`、`PresentationNative_cor3.dll`、`rules\yara\sentinel_personal_threats.yar`。

- [ ] **Step 2: 在 CI 加入升級測試「Upgrade from v1.0.4」**

各準備一個目錄，跑下列兩種情境：

| 情境 | 起始內容 | 啟動環境 |
|---|---|---|
| 安裝版 | 解壓 v1.0.4 的 `SentinelGuard-app.zip` | 不設定 `DOTNET_ROOT` |
| 隨身版 | 同上，加上 `portable.flag`、`data\keep.txt`、`rules\yara\user.yar`、空的 `runtime\` | `DOTNET_ROOT` 指向該 `runtime\` |

用 v1.0.4 更新腳本的同一行指令覆蓋：`xcopy /e /y /q /i "<發布目錄>\*" "<安裝目錄>\"`。接著啟動 `SentinelGuard.exe` 並斷言：

```powershell
$p.MainWindowHandle -ne 0
$clr = $p.Modules | Where-Object ModuleName -eq 'coreclr.dll'
$clr.FileName -eq (Join-Path $installDir 'coreclr.dll')
$clr.FileVersionInfo.FileMajorPart -eq 10
```

隨身版另外斷言 `data\keep.txt` 與 `rules\yara\user.yar` 仍在。程式只允許單一執行個體，所以兩種情境要依序執行，各自結束自己啟動的行程後再跑下一個。

- [ ] **Step 3: 確認測試抓得到問題**

暫時把 `--self-contained` 改成 `false` 並移除 Step 1 的檔案檢查，推送後 CI 應該失敗。還原後再推送，CI 應該通過。

- [ ] **Step 4: `release.yml` 改用同一支腳本**

以 `Publish-App.ps1 -OutputDir release_stage -Version $ver` 取代現有的 `dotnet publish`；壓縮來源由固定的五個檔案改為 `release_stage\*`。沒有版本標籤時不要退回寫死的 `1.0.4`，改用 csproj 的版本。

用 `workflow_dispatch` 手動執行一次。這種執行方式不會建立 Release。
Expected: 工作成功，zip 介於 50 MB 與 90 MB，根目錄有 `SentinelGuard.exe`。

- [ ] **Step 5: 提交**

```bash
git add Publish-App.ps1 .github && git commit -m "build: ship a self-contained .NET 10 app and test the upgrade path"
```

### Task 4: 隨身版改用自包含

**Files:**
- Modify: `Build-Portable.ps1`
- Modify: `SentinelGuard.Core/Services/AppUpdateService.cs`（移除 `BuildSwapScript` 的 `DOTNET_ROOT` 區段）
- Modify: `README.md`

**Interfaces:**
- Consumes: `Publish-App.ps1 -OutputDir <path>`

- [ ] **Step 1: 改寫打包流程**

- 以 `Publish-App.ps1` 產生程式檔，整個目錄複製到 `$OutputRoot`。
- 刪除第 6 節（封裝私有 .NET 9）與 `runtime\` 目錄。
- `啟動_SentinelGuard.bat` 保留檔名，內容只剩啟動 `SentinelGuard.exe`，讓既有捷徑繼續有效。
- 隨附說明改成「可直接雙擊 `SentinelGuard.exe`，不需安裝 .NET」。

- [ ] **Step 2: 在沒有安裝 .NET 的 Windows 電腦或 Windows 沙箱驗證**

Run: `powershell -ExecutionPolicy Bypass -File .\Build-Portable.ps1`
Expected: 批次檔與 `SentinelGuard.exe` 都能開啟主視窗；側邊欄顯示「隨身移動版」；設定寫入 `data\`。這一步需要人工操作。

- [ ] **Step 3: README 說明既有隨身版**

加入一句：升級到 v1.1.0 後，舊的 `runtime\` 資料夾不再使用，可以自行刪除。程式不會自動刪它。

- [ ] **Step 4: 推送、確認 CI 通過並提交**

```bash
git commit -am "build: make the portable edition self-contained"
```

### Task 5: .NET 修補提醒

**Files:**
- Create: `.github/workflows/runtime-check.yml`
- Modify: `README.md`

- [ ] **Step 1: 建立每週執行的工作流程，並支援 `workflow_dispatch`**

- 目前最新修補版：讀取 `https://api.nuget.org/v3-flatcontainer/microsoft.windowsdesktop.app.runtime.win-x64/index.json`，取 `10.0.*` 正式版的最大值，以 `[version]` 比較。
- 已發布的版本：下載最新 Release 的 zip，讀取 `SentinelGuard.runtimeconfig.json` 中 `includedFrameworks` 的 `Microsoft.WindowsDesktop.App`。
- 已發布版本較舊就讓工作失敗，訊息寫明兩個版本號。權限只需 `contents: read`。
- 找不到 `includedFrameworks`（v1.1.0 發布前）時顯示「尚未發布自包含版」並正常結束。

- [ ] **Step 2: 手動執行一次**

Expected: v1.1.0 發布前顯示「尚未發布自包含版」並成功。排程只在預設分支生效，所以要合併到 `main` 後再確認。

- [ ] **Step 3: README 加入維護說明並提交**

說明工作流程失敗時的處理方式：版號加一並推送標籤，發布流程會自動帶入最新的 .NET 10 修補版。

```bash
git add .github README.md && git commit -m "ci: warn when a release ships an outdated .NET runtime"
```

### Task 6: 發布 v1.1.0

- [ ] **Step 1:** csproj 版號改為 `1.1.0`，確認 CI 全數通過，合併到 `main`。
- [ ] **Step 2:** 由維護者推送標籤 `v1.1.0`。發布後會自動送到使用者的電腦，因此這一步必須由維護者決定。
- [ ] **Step 3:** 在一台只裝 .NET 9 的 Windows 電腦上安裝 v1.0.5，按「檢查更新」升級。確認主視窗開啟、版本顯示 1.1.0，隔離區與設定都還在。
- [ ] **Step 4:** 若有嚴重問題，修正後發布 v1.1.1。不要撤下 Release 後改發 .NET 9 的舊式更新檔，原因見「改成自包含後不能退回」。
