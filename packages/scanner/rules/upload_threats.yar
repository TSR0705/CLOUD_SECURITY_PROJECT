// Upload-specific content rules.
//
// These target the attack the file-upload literature returns to most often: uploading a
// server-side script (web shell) that turns an upload form into remote code execution
// (Lee et al., NDSS 2020; Chen et al., IEEE TIFS 2024; Oz et al., WWW 2024). Extension
// allowlisting stops ".php" itself, so these rules look for the script *content* hidden in an
// allowed type: a .txt, a JPEG comment, a GIF header, etc.
//
// Mandatory meta: severity + confidence (validated by scripts/validate-yara-rules.mjs).
// Optional meta "label" is the short name shown on the dashboard.

rule SUG_Webshell_PHP_Command_Execution {
  meta:
    description = "PHP code that runs operating-system commands taken from the HTTP request (web shell)"
    label = "PHP web shell"
    severity = "critical"
    confidence = "high"
  strings:
    $open1 = "<?php" nocase
    $open2 = "<?="
    $exec = /\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|assert|eval)\s*\(/ nocase
    $input = /\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\s*\[/
  condition:
    ($open1 or $open2) and $exec and $input
}

rule SUG_Webshell_PHP_Obfuscated_Eval {
  meta:
    description = "PHP that evaluates decoded or decompressed code (typical obfuscated web shell loader)"
    label = "Obfuscated PHP web shell"
    severity = "critical"
    confidence = "high"
  strings:
    $open1 = "<?php" nocase
    $open2 = "<?="
    $eval = /\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(/ nocase
  condition:
    ($open1 or $open2) and $eval
}

rule SUG_Webshell_JSP_ASPX_Command_Execution {
  meta:
    description = "JSP or ASP.NET code that starts a process from request input (web shell)"
    label = "JSP / ASPX web shell"
    severity = "critical"
    confidence = "high"
  strings:
    $jsp_exec = /Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(/
    $jsp_pb = "new ProcessBuilder("
    $jsp_in = "request.getParameter("
    $asp_exec = /(System\.Diagnostics\.)?Process\s*\.\s*Start\s*\(/
    $asp_in = /Request\s*(\.\s*(QueryString|Form|Params))?\s*\[/
  condition:
    (($jsp_exec or $jsp_pb) and $jsp_in) or ($asp_exec and $asp_in)
}

rule SUG_Suspicious_Script_Downloader {
  meta:
    description = "Command line that downloads and runs code from the internet (PowerShell / certutil / mshta)"
    label = "Download-and-run script"
    severity = "medium"
    confidence = "medium"
  strings:
    $iex1 = /\b(IEX|Invoke-Expression)\b/ nocase
    $dl1 = "DownloadString" nocase
    $dl2 = "DownloadFile" nocase
    $dl3 = /\b(Invoke-WebRequest|iwr|Start-BitsTransfer)\b/ nocase
    $dl4 = "Net.WebClient" nocase
    $enc = /powershell(\.exe)?\s+[^\r\n]{0,40}-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase
    $cert = /certutil(\.exe)?\s+[^\r\n]{0,20}-urlcache\s+[^\r\n]{0,20}-f\s+https?:\/\//  nocase
    $mshta = /mshta(\.exe)?\s+["']?https?:\/\// nocase
  condition:
    ($iex1 and any of ($dl*)) or $enc or $cert or $mshta
}
