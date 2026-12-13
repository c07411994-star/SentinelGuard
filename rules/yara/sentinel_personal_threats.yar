/*
 * SentinelGuard Personal Threat YARA-X Ruleset (High-Signal, Low-False-Positive)
 * Covers: Infostealers (Browser/Discord/Crypto/Clipper), Common RATs,
 *         Supply-Chain Python/Node.js/Batch Stealers, Malicious LNK/HTA/Macro, UAC Bypass.
 */

rule Infostealer_Browser_Credentials_Harvester
{
    meta:
        description = "Detects Chromium/Edge credential & cookie harvesting combined with decryption or webhook exfiltration"
        severity = "critical"
        score = 85
        mitre = "T1555.003"
    strings:
        $db1 = "Login Data" ascii wide
        $db2 = "Local State" ascii wide
        $db3 = "Web Data" ascii wide
        $dec1 = "CryptUnprotectData" ascii wide
        $dec2 = "encrypted_key" ascii wide
        $dec3 = "os_crypt" ascii wide
        $ex1 = "discord.com/api/webhooks" ascii wide nocase
        $ex2 = "discordapp.com/api/webhooks" ascii wide nocase
        $ex3 = "api.telegram.org/bot" ascii wide nocase
        $ex4 = "WinHttpSendRequest" ascii wide
    condition:
        filesize < 20MB and (any of ($db*)) and (any of ($dec*)) and (any of ($ex*))
}

rule Infostealer_Discord_Token_Stealer
{
    meta:
        description = "Detects Discord encrypted token extraction (dQw4w9WgXcQ) or leveldb token stealer with webhook exfiltration"
        severity = "critical"
        score = 85
        mitre = "T1528"
    strings:
        $tok = "dQw4w9WgXcQ" ascii wide
        $lvl = "Local Storage\\leveldb" ascii wide nocase
        $lvl2 = "Local Storage/leveldb" ascii wide nocase
        $wh1 = "discord.com/api/webhooks" ascii wide nocase
        $wh2 = "discordapp.com/api/webhooks" ascii wide nocase
        $wh3 = "api.telegram.org/bot" ascii wide nocase
        $api = "discord.com/api/v9/users/@me" ascii wide nocase
    condition:
        filesize < 15MB and (($tok and (any of ($wh*) or $api)) or (($lvl or $lvl2) and any of ($wh*)))
}

rule Infostealer_Crypto_Wallet_Or_Telegram_Stealer
{
    meta:
        description = "Detects harvesting of crypto wallet extensions/files or Telegram tdata combined with exfiltration"
        severity = "high"
        score = 80
        mitre = "T1005"
    strings:
        $w1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide // MetaMask Chrome ID
        $w2 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide // Phantom Wallet ID
        $w3 = "\\Exodus\\exodus.wallet" ascii wide nocase
        $w4 = "\\Electrum\\wallets" ascii wide nocase
        $w5 = "\\Telegram Desktop\\tdata" ascii wide nocase
        $ex1 = "discord.com/api/webhooks" ascii wide nocase
        $ex2 = "api.telegram.org/bot" ascii wide nocase
        $ex3 = "sendDocument" ascii wide
        $ex4 = "multipart/form-data" ascii wide
    condition:
        filesize < 20MB and (2 of ($w*) or (any of ($w*) and any of ($ex*)))
}

rule Infostealer_Clipboard_Crypto_Clipper
{
    meta:
        description = "Detects clipboard hijacker replacing copied cryptocurrency wallet addresses"
        severity = "high"
        score = 75
        mitre = "T1115"
    strings:
        $cb1 = "GetClipboardData" ascii wide
        $cb2 = "SetClipboardData" ascii wide
        $cb3 = "AddClipboardFormatListener" ascii wide
        $rx1 = "^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}$" ascii wide
        $rx2 = "^0x[a-fA-F0-9]{40}$" ascii wide
        $rx3 = "^T[A-Za-z1-9]{33}$" ascii wide
        $rx4 = "^[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}$" ascii wide
    condition:
        filesize < 15MB and (($cb1 and $cb2) or $cb3) and (any of ($rx*))
}

rule RAT_AsyncRAT_Or_Quasar_Indicators
{
    meta:
        description = "Detects characteristic AsyncRAT or QuasarRAT remote access trojan strings"
        severity = "critical"
        score = 90
        mitre = "T1219"
    strings:
        $a1 = "AsyncClient" ascii wide
        $a2 = "Anti_Analysis" ascii wide
        $a3 = "Packet.Read" ascii wide
        $a4 = "Stub.exe" ascii wide
        $q1 = "Quasar.Client" ascii wide
        $q2 = "Quasar.Common" ascii wide
        $q3 = "DoSendQuickCommand" ascii wide
        $q4 = "GetKeyloggerLogsResponse" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and ((3 of ($a*)) or (2 of ($q*)))
}

rule RAT_Remcos_Or_njRAT_Indicators
{
    meta:
        description = "Detects Remcos or njRAT remote access trojan artifacts"
        severity = "critical"
        score = 90
        mitre = "T1219"
    strings:
        $r1 = "Remcos_Mutex_Inj" ascii wide
        $r2 = "Breaking-Security.Net" ascii wide
        $r3 = "remcos" ascii wide nocase
        $r4 = "Watchdog" ascii wide
        $n1 = "njq8" ascii wide
        $n2 = "cmd.exe /c ping 0 -n 2 & del" ascii wide nocase
        $n3 = "SEE_MASK_NOZONECHECKS" ascii wide
    condition:
        filesize < 15MB and ($r1 or ($r2 and $r3 and $r4) or ($n1 and ($n2 or $n3)))
}

rule Suspicious_Python_Stealer_Or_Obfuscated_Exec
{
    meta:
        description = "Detects malicious Python script combining base64/exec obfuscation or secret theft with external exfiltration"
        severity = "high"
        score = 75
        mitre = "T1059.006"
    strings:
        $obf1 = "exec(base64.b64decode(" ascii
        $obf2 = "exec(zlib.decompress(" ascii
        $obf3 = "exec(marshal.loads(" ascii
        $net1 = "urllib.request" ascii
        $net2 = "requests.post" ascii
        $net3 = "discord.com/api/webhooks" ascii nocase
        $net4 = "api.telegram.org/bot" ascii nocase
        $sec1 = "os.environ" ascii
        $sec2 = "Login Data" ascii
        $sec3 = "CryptUnprotectData" ascii
    condition:
        filesize < 2MB and (
            (any of ($obf*) and any of ($net*)) or
            (($net3 or $net4) and any of ($sec*))
        )
}

rule Suspicious_NodeJS_Stealer_Or_Backdoor
{
    meta:
        description = "Detects malicious JavaScript/Node.js payload executing obfuscated commands or exfiltrating via webhooks"
        severity = "high"
        score = 75
        mitre = "T1059.007"
    strings:
        $cp1 = "child_process" ascii
        $cp2 = "execSync(" ascii
        $obf = "eval(Buffer.from(" ascii
        $wh1 = "discord.com/api/webhooks" ascii nocase
        $wh2 = "api.telegram.org/bot" ascii nocase
        $env = "process.env" ascii
    condition:
        filesize < 2MB and (
            ($obf and ($cp1 or $cp2)) or
            (($wh1 or $wh2) and ($env or $cp1))
        )
}

rule Suspicious_Batch_Hidden_Dropper
{
    meta:
        description = "Detects batch script downloading and launching hidden payloads into Temp/AppData"
        severity = "high"
        score = 70
        mitre = "T1059.003"
    strings:
        $dl1 = "certutil" ascii nocase
        $dl2 = "-urlcache" ascii nocase
        $dl3 = "bitsadmin" ascii nocase
        $dl4 = "curl -s" ascii nocase
        $dl5 = "Invoke-WebRequest" ascii nocase
        $loc1 = "%temp%" ascii nocase
        $loc2 = "%appdata%" ascii nocase
        $loc3 = "%public%" ascii nocase
        $hid1 = "attrib +h" ascii nocase
        $hid2 = "-windowstyle hidden" ascii nocase
        $hid3 = "-w hidden" ascii nocase
        $hid4 = "start /b" ascii nocase
    condition:
        filesize < 512KB and (($dl1 and $dl2) or any of ($dl3, $dl4, $dl5)) and any of ($loc*) and any of ($hid*)
}

rule Malicious_LNK_Shell_Downloader
{
    meta:
        description = "Detects Windows shortcut (.lnk) launching hidden shell commands to download remote payloads"
        severity = "critical"
        score = 85
        mitre = "T1547.009"
    strings:
        $lnk_hdr = { 4C 00 00 00 01 14 02 00 }
        $sh1 = "powershell" ascii wide nocase
        $sh2 = "mshta" ascii wide nocase
        $sh3 = "wscript" ascii wide nocase
        $sh4 = "cmd.exe" ascii wide nocase
        $act1 = "http://" ascii wide nocase
        $act2 = "https://" ascii wide nocase
        $act3 = "-encodedcommand" ascii wide nocase
        $act4 = "-enc " ascii wide nocase
        $act5 = "downloadstring" ascii wide nocase
        $act6 = "-w hidden" ascii wide nocase
    condition:
        $lnk_hdr at 0 and filesize < 512KB and (any of ($sh*)) and (any of ($act*))
}

rule Malicious_HTA_Or_VBS_Dropper
{
    meta:
        description = "Detects HTA/VBS script downloading and executing files via ADODB.Stream and WScript.Shell"
        severity = "high"
        score = 80
        mitre = "T1218.005"
    strings:
        $ws = "WScript.Shell" ascii wide nocase
        $http1 = "MSXML2.XMLHTTP" ascii wide nocase
        $http2 = "WinHttp.WinHttpRequest" ascii wide nocase
        $http3 = "ServerXMLHTTP" ascii wide nocase
        $st = "ADODB.Stream" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase
    condition:
        filesize < 2MB and $ws and (any of ($http*)) and ($st or $save)
}

rule Malicious_Office_Macro_AutoExec_Shell
{
    meta:
        description = "Detects Office macro combining AutoOpen/Document_Open with shell execution or remote download"
        severity = "high"
        score = 75
        mitre = "T1566.001"
    strings:
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $exec1 = "WScript.Shell" ascii wide nocase
        $exec2 = "URLDownloadToFile" ascii wide nocase
        $exec3 = "PowerShell" ascii wide nocase
        $exec4 = "cmd.exe /c" ascii wide nocase
    condition:
        filesize < 10MB and (any of ($auto*)) and (2 of ($exec*))
}

rule Suspicious_UAC_Bypass_Registry_Hijack
{
    meta:
        description = "Detects classic Windows UAC bypass via fodhelper/eventvwr registry hijack (DelegateExecute)"
        severity = "high"
        score = 75
        mitre = "T1548.002"
    strings:
        $reg1 = "ms-settings\\Shell\\Open\\command" ascii wide nocase
        $reg2 = "mscfile\\shell\\open\\command" ascii wide nocase
        $del = "DelegateExecute" ascii wide nocase
        $bin1 = "fodhelper.exe" ascii wide nocase
        $bin2 = "computerdefaults.exe" ascii wide nocase
        $bin3 = "eventvwr.exe" ascii wide nocase
    condition:
        filesize < 15MB and (($reg1 or $reg2) and ($del or any of ($bin*)))
}

rule Persistence_Hidden_ScheduledTask_Dropper
{
    meta:
        description = "Detects script creating elevated logon scheduled task pointing to Temp/AppData"
        severity = "medium"
        score = 55
        mitre = "T1053.005"
    strings:
        $sc = "schtasks" ascii wide nocase
        $cr = "/create" ascii wide nocase
        $trg1 = "onlogon" ascii wide nocase
        $trg2 = "onstart" ascii wide nocase
        $hi = "/rl highest" ascii wide nocase
        $dir1 = "\\AppData\\" ascii wide nocase
        $dir2 = "\\Temp\\" ascii wide nocase
    condition:
        filesize < 2MB and $sc and $cr and ($trg1 or $trg2 or $hi) and ($dir1 or $dir2)
}

rule Suspicious_Keylogger_With_Exfiltration
{
    meta:
        description = "Detects keystroke logging combined with webhook, Telegram, or SMTP exfiltration"
        severity = "high"
        score = 75
        mitre = "T1056.001"
    strings:
        $k1 = "pynput.keyboard" ascii
        $k2 = "GetAsyncKeyState" ascii wide
        $k3 = "SetWindowsHookEx" ascii wide
        $ex1 = "discord.com/api/webhooks" ascii wide nocase
        $ex2 = "api.telegram.org/bot" ascii wide nocase
        $ex3 = "smtplib.SMTP" ascii
    condition:
        filesize < 10MB and (any of ($k*)) and (any of ($ex*))
}
