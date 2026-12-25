<#
.SYNOPSIS
Checks that Publish-App.ps1 refuses, and leaves untouched, every output folder that is not its own.
All folders used are disposable copies in RUNNER_TEMP.
.PARAMETER PublishDir
A finished publish to copy from.
#>
param([Parameter(Mandatory = $true)][string]$PublishDir)

$ErrorActionPreference = 'Stop'
$publish = Join-Path $PSScriptRoot '../../Publish-App.ps1'
$work = Join-Path $env:RUNNER_TEMP 'guard-test'
$linkTarget = Join-Path $work 'link-target'
New-Item -ItemType Directory -Path $linkTarget | Out-Null
Set-Content (Join-Path $linkTarget 'keep.txt') 'keep'

function New-Folder([string]$Name, [string]$File) {
    $path = Join-Path $work $Name
    New-Item -ItemType Directory -Force -Path (Split-Path (Join-Path $path $File)) | Out-Null
    Set-Content (Join-Path $path $File) 'keep'
    $path
}

function New-PublishCopy([string]$Name) {
    $path = Join-Path $work $Name
    Copy-Item $PublishDir $path -Recurse
    $path
}

function Assert-Refused([string]$OutputDir, [string]$Reason, [string]$KeptFile) {
    $message = $null
    try { & $publish -OutputDir $OutputDir } catch { $message = "$_" }
    if ($null -eq $message) { throw "$OutputDir was accepted" }
    if ($message -notlike "*$Reason*") { throw "$OutputDir was refused for another reason: $message" }
    if (-not (Test-Path $KeptFile)) { throw "$KeptFile is gone" }
    "Refused as expected: $message"
}

$unrelated = New-Folder 'unrelated' 'keep.txt'
Assert-Refused $unrelated '不是先前的發布結果' (Join-Path $unrelated 'keep.txt')

$rulesOnly = New-Folder 'rules-only' 'rules/yara/sentinel_core.yar'
Assert-Refused $rulesOnly '不是先前的發布結果' (Join-Path $rulesOnly 'rules/yara/sentinel_core.yar')

$userRule = New-PublishCopy 'user-rule'
Set-Content (Join-Path $userRule 'rules/yara/user.yar') 'keep'
Assert-Refused $userRule 'user.yar' (Join-Path $userRule 'rules/yara/user.yar')

$linkInside = New-PublishCopy 'link-inside'
New-Item -ItemType Junction -Path (Join-Path $linkInside 'linked') -Value $linkTarget | Out-Null
Assert-Refused $linkInside '含有連結' (Join-Path $linkTarget 'keep.txt')

$linkItself = Join-Path $work 'link-itself'
New-Item -ItemType Junction -Path $linkItself -Value $linkTarget | Out-Null
Assert-Refused $linkItself '含有連結' (Join-Path $linkTarget 'keep.txt')

# A drive letter that only stands for a disposable folder
subst.exe T: $unrelated
try { Assert-Refused 'T:\' '磁碟機根目錄' (Join-Path $unrelated 'keep.txt') }
finally { subst.exe T: /d }
