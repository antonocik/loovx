/*
 * Vigil YARA rules.
 *
 * These are the static rules the detector loads at start-up. Keep them cheap:
 * every scanned file is handed to this file.
 */

rule EICAR_Test_String
{
    meta:
        description = "Standard inert antivirus test string"
        severity = "malicious"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule PowerShell_Encoded_Payload
{
    meta:
        description = "PowerShell running a base64 encoded command"
        severity = "malicious"
    strings:
        $enc = "-encodedcommand" nocase
        $enc_short = "-enc " nocase
        $b64 = "frombase64string" nocase
        $iex = "invoke-expression" nocase
    condition:
        2 of them
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "Script pulls a payload over HTTP"
        severity = "malicious"
    strings:
        $a = "downloadstring" nocase
        $b = "invoke-webrequest" nocase
        $c = "msxml2.xmlhttp" nocase
        $d = "bitsadmin /transfer" nocase
    condition:
        2 of them
}

rule Discovery_And_Disable_Defender
{
    meta:
        description = "Attempts to switch off real-time protection"
        severity = "malicious"
    strings:
        $a = "set-mppreference" nocase
        $b = "disablerealtimemonitoring" nocase
        $c = "add-mppreference -exclusionpath" nocase
    condition:
        2 of them
}

rule Ransom_Note_Language
{
    meta:
        description = "Text typical of a ransom note"
        severity = "suspicious"
    strings:
        $a = "your files have been encrypted" nocase
        $b = "send bitcoin" nocase
        $c = "decrypt your files" nocase
    condition:
        2 of them
}

rule UPX_Packed_Executable
{
    meta:
        description = "PE image with UPX section names"
        severity = "suspicious"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Credential_Dumping_Tool
{
    meta:
        description = "Text left behind by common credential dumpers"
        severity = "malicious"
    strings:
        $a = "mimikatz" nocase
        $b = "sekurlsa::logonpasswords" nocase
        $c = "lsadump::sam" nocase
    condition:
        any of them
}
