/*
 * SentinelGuard Core YARA-X Ruleset
 * Designed for high-signal, low-false-positive Windows threat detection.
 */

rule EICAR_Standard_AV_Test
{
    meta:
        description = "Detects standard EICAR antivirus test pattern"
        severity = "critical"
        score = 100
        mitre = "TEST-EICAR"
    strings:
        $hdr = { 58 35 4F 21 50 25 40 41 50 5B 34 }
        $sig = "ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $hdr at 0 and $sig
}

rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download cradle combined with in-memory execution"
        severity = "high"
        score = 70
        mitre = "T1059.001"
    strings:
        $iex1 = "Invoke-Expression" nocase
        $iex2 = "IEX(" nocase
        $iex3 = "IEX (" nocase
        $dl1 = "Net.WebClient" nocase
        $dl2 = "DownloadString" nocase
        $dl3 = "DownloadData" nocase
        $dl4 = "Invoke-WebRequest" nocase
        $ev1 = "Bypass" nocase
        $ev2 = "FromBase64String" nocase
        $ev3 = "EncodedCommand" nocase
    condition:
        filesize < 2MB and (any of ($iex*)) and (any of ($dl*)) and (any of ($ev*))
}

rule Suspicious_AMSI_Or_Defender_Bypass_Script
{
    meta:
        description = "Script attempting to disable AMSI or add Windows Defender exclusions"
        severity = "high"
        score = 75
        mitre = "T1562.001"
    strings:
        $amsi1 = "amsiInitFailed" nocase
        $amsi2 = "AmsiUtils" nocase
        $amsi3 = "AmsiScanBuffer" nocase
        $def1 = "Add-MpPreference" nocase
        $def2 = "Set-MpPreference" nocase
        $def3 = "DisableRealtimeMonitoring" nocase
        $def4 = "ExclusionPath" nocase
    condition:
        filesize < 2MB and (any of ($amsi*) or (($def1 or $def2) and ($def3 or $def4)))
}

rule Suspicious_Ransomware_ShadowCopy_Wiper
{
    meta:
        description = "References Volume Shadow Copy deletion and recovery disabling commands"
        severity = "critical"
        score = 85
        mitre = "T1490"
    strings:
        $vss1 = "vssadmin" nocase
        $vss2 = "delete shadows" nocase
        $wmic = "shadowcopy delete" nocase
        $bcd = "recoveryenabled no" nocase
        $wb = "delete catalog -quiet" nocase
    condition:
        filesize < 5MB and (($vss1 and $vss2) or $wmic or ($bcd and ($vss1 or $wb)))
}

rule Suspicious_PE_Process_Injection_APIs
{
    meta:
        description = "PE binary referencing classic remote process injection API chain"
        severity = "medium"
        score = 45
        mitre = "T1055"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "QueueUserAPC" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 15MB and $a1 and $a2 and ($a3 or $a4 or $a5)
}

rule Suspicious_Credential_Dump_Indicators
{
    meta:
        description = "Binary or script referencing LSASS memory dumping indicators"
        severity = "high"
        score = 70
        mitre = "T1003.001"
    strings:
        $s1 = "MiniDumpWriteDump" ascii wide
        $s2 = "lsass.exe" ascii wide nocase
        $s3 = "SeDebugPrivilege" ascii wide
        $s4 = "comsvcs.dll" ascii wide nocase
        $s5 = "sekurlsa" ascii wide nocase
    condition:
        filesize < 15MB and (($s1 and $s2 and $s3) or ($s4 and $s2) or $s5)
}

rule Suspicious_Script_Reverse_Shell
{
    meta:
        description = "Script containing TCP reverse shell constructs"
        severity = "high"
        score = 70
        mitre = "T1059"
    strings:
        $tcp = "System.Net.Sockets.TCPClient" nocase
        $stream = "GetStream()" nocase
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $iex = "iex" nocase
    condition:
        filesize < 2MB and $tcp and $stream and ($cmd1 or $cmd2 or $iex)
}
