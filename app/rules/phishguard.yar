/*
  Eagle-Eyes PhishGuard bundled YARA rules.
  Static indicators only; a match is evidence, not proof of malice.
*/

rule PG_Credential_Harvester_HTML
{
    meta:
        description = "HTML page harvesting credentials/OTP to an external endpoint"
        severity = "high"
    strings:
        $form = /<form[^>]+action\s*=\s*["']https?:\/\// nocase
        $pass = /type\s*=\s*["']password["']/ nocase
        $otp = "otp" nocase
        $otp_ar = "رمز التحقق"
        $user = /name\s*=\s*["'](username|user|email|login)["']/ nocase
    condition:
        filesize < 5MB and $form and $pass and ($otp or $otp_ar or $user)
}

rule PG_Macro_Dropper
{
    meta:
        description = "Office macro auto-exec with download/shell indicators"
        severity = "critical"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $dl1 = "URLDownloadToFile" nocase
        $dl2 = "MSXML2.XMLHTTP" nocase
        $dl3 = "ADODB.Stream" nocase
        $shell = "WScript.Shell" nocase
        $ps = "powershell" nocase
    condition:
        filesize < 20MB and 1 of ($auto*) and (1 of ($dl*) or $shell or $ps)
}

rule PG_Fake_Bank_Lure
{
    meta:
        description = "Fake UAE bank/government lure text with urgency and secret ask"
        severity = "high"
    strings:
        $b1 = "Emirates NBD" nocase
        $b2 = "ADCB" nocase
        $b3 = "Mashreq" nocase
        $b4 = "UAE PASS" nocase
        $b5 = "Abu Dhabi Police" nocase
        $b6 = "شرطة أبوظبي"
        $b7 = "سالك"
        $u1 = "verify now" nocase
        $u2 = "account will be frozen" nocase
        $u3 = "تحقق الآن"
        $u4 = "سيتم تجميد"
        $s1 = "send the OTP" nocase
        $s2 = "enter your password" nocase
        $s3 = "رمز التحقق"
    condition:
        filesize < 5MB and 1 of ($b*) and 1 of ($u*) and 1 of ($s*)
}
