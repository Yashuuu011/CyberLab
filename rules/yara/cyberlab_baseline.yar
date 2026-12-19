/*
    CyberLab Baseline Static Research YARA Rules
    Safe educational & heuristic rules only. No malicious payloads included.
*/

rule CyberLab_EICAR_Test_File
{
    meta:
        description = "Detects the benign industry-standard EICAR antivirus test string"
        severity = "LOW"
        category = "test_signature"
        author = "CyberLab"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule CyberLab_Suspicious_PowerShell_Encoded_Command
{
    meta:
        description = "Flags encoded PowerShell invocation indicators for analyst review"
        severity = "MEDIUM"
        category = "heuristic_script"
        author = "CyberLab"
    strings:
        $ps = "powershell" nocase ascii wide
        $enc1 = "-enc " nocase ascii wide
        $enc2 = "-encodedcommand" nocase ascii wide
        $bypass = "bypass" nocase ascii wide
    condition:
        $ps and ($enc1 or $enc2) and $bypass
}

rule CyberLab_PE_Packed_Section_Indicator
{
    meta:
        description = "Identifies common packer section names inside PE files for manual triage"
        severity = "MEDIUM"
        category = "heuristic_pe"
        author = "CyberLab"
    strings:
        $mz = { 4D 5A }
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $aspack = ".aspack" ascii
    condition:
        $mz at 0 and any of ($upx0, $upx1, $aspack)
}

