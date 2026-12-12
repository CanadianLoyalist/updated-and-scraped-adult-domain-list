<#
.SYNOPSIS
    Exele Standalone Windows Client (v9.7 - Atomic MoveFileEx, Zero-Alloc Watcher, Split Whitelists & Reversible DoH)
    Compatible with Windows 10 (1809-22H2) & Windows 11 (22H2-25H2+) on Windows PowerShell 5.1 & PowerShell 7+
    Repository: https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 3)]
    [int]$Mode = 0,
    [switch]$AdultOnly,
    [switch]$WithSocial,
    [switch]$RemoveSocial,
    [string]$AllowSocial = "",
    [switch]$SealAdult,
    [switch]$DisableAdult,
    [switch]$EnableAdult,
    [switch]$Uninstall,
    [switch]$Watcher,
    [switch]$Force,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$script:CurrentScriptSource = $null
if ($MyInvocation.MyCommand -and $MyInvocation.MyCommand.ScriptBlock) {
    $script:CurrentScriptSource = $MyInvocation.MyCommand.ScriptBlock.ToString()
}
if ([string]::IsNullOrWhiteSpace($script:CurrentScriptSource)) {
    try {
        $cs = Get-PSCallStack
        if ($cs -and $cs.Count -gt 0 -and $cs[0].Position -and $cs[0].Position.StartScriptPosition) {
            $script:CurrentScriptSource = $cs[0].Position.StartScriptPosition.GetFullScript()
        }
    } catch {}
}

function Invoke-InteractivePause([string]$PromptMessage = "Press Enter to close") {
    if (-not $NonInteractive -and [Environment]::UserInteractive) {
        try {
            Write-Host ""
            [void](Read-Host $PromptMessage)
        } catch {}
    }
}

function Get-CurrentPowerShellExe {
    $fallback = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    try {
        $procPath = (Get-Process -Id $PID -ErrorAction SilentlyContinue).Path
        if (-not [string]::IsNullOrWhiteSpace($procPath) -and (Test-Path -LiteralPath $procPath)) {
            return $procPath
        }
    } catch {}
    return $fallback
}

# 1. Self-Elevate to Administrator (preserving PS 7+ / pwsh.exe & cleaning per-user ACL-restricted temp scripts)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($Watcher) { exit 1 }
    if (-not $NonInteractive) {
        Write-Host "[*] Requesting Administrator privileges..." -ForegroundColor Yellow
    }

    $argList = New-Object System.Collections.Generic.List[string]
    if ($Mode -gt 0)      { $argList.Add("-Mode $Mode") }
    if ($AdultOnly)       { $argList.Add("-AdultOnly") }
    if ($WithSocial)      { $argList.Add("-WithSocial") }
    if ($RemoveSocial)    { $argList.Add("-RemoveSocial") }
    if ($PSBoundParameters.ContainsKey("AllowSocial")) {
        $safeAllow = $AllowSocial.Replace("'", "''")
        $argList.Add("-AllowSocial '$safeAllow'")
    }
    if ($SealAdult)       { $argList.Add("-SealAdult") }
    if ($DisableAdult)    { $argList.Add("-DisableAdult") }
    if ($EnableAdult)     { $argList.Add("-EnableAdult") }
    if ($Uninstall)       { $argList.Add("-Uninstall") }
    if ($Force)           { $argList.Add("-Force") }
    if ($NonInteractive)  { $argList.Add("-NonInteractive") }
    $argStr = $(if ($argList.Count -gt 0) { " " + ($argList -join " ") } else { "" })

    $psExe = Get-CurrentPowerShellExe
    $tempElevDir = $null
    $targetScriptPath = $null
    $waitAndCleanParent = $false

    try {
        if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
            $targetScriptPath = $PSCommandPath
        } else {
            if ([string]::IsNullOrWhiteSpace($script:CurrentScriptSource)) {
                throw "Cannot self-elevate without script source context."
            }
            $tempElevDir = Join-Path ([System.IO.Path]::GetTempPath()) ("exele-elev-" + [Guid]::NewGuid().ToString("N"))
            New-Item -Path $tempElevDir -ItemType Directory -Force | Out-Null

            $dirSec = New-Object System.Security.AccessControl.DirectorySecurity
            $dirSec.SetAccessRuleProtection($true, $false)
            $inh = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
            $prp = [System.Security.AccessControl.PropagationFlags]::None
            $curUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $sysSid     = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
            $admSid     = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
            foreach ($sid in @($curUserSid, $sysSid, $admSid)) {
                $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inh, $prp, [System.Security.AccessControl.AccessControlType]::Allow)
                $dirSec.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $tempElevDir -AclObject $dirSec

            $targetScriptPath = Join-Path $tempElevDir "exele_elevated.ps1"
            [System.IO.File]::WriteAllText($targetScriptPath, $script:CurrentScriptSource, (New-Object System.Text.UTF8Encoding($false)))
            $waitAndCleanParent = $true
        }

        $escapedTarget = $targetScriptPath.Replace("'", "''")
        $escapedTmpDir = $(if ($tempElevDir) { $tempElevDir.Replace("'", "''") } else { "" })
        $interactivePauseFlag = $(if ($NonInteractive) { '$false' } else { '$true' })

        $bootstrap = @"
`$env:EXELE_ELEVATED_WRAPPER = '1'
`$global:ExeleCleanInteractiveExit = `$false
try {
    Unblock-File -LiteralPath '$escapedTarget' -ErrorAction SilentlyContinue
    & '$escapedTarget'$argStr
} catch {
    Write-Host "`n[-] Exele encountered an error: `$_" -ForegroundColor Red
    if (`$_.InvocationInfo -and `$_.InvocationInfo.PositionMessage) {
        Write-Host `$_.InvocationInfo.PositionMessage -ForegroundColor Yellow
    }
} finally {
    if ('$escapedTmpDir' -ne '' -and (Test-Path -LiteralPath '$escapedTmpDir')) {
        Remove-Item -LiteralPath '$escapedTmpDir' -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($interactivePauseFlag -and (-not `$global:ExeleCleanInteractiveExit) -and [Environment]::UserInteractive) {
    Write-Host ''
    try { [void](Read-Host 'Press Enter to close this window') } catch {}
}
"@
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($bootstrap))
        $spArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded)
        if ($waitAndCleanParent) {
            Start-Process -FilePath $psExe -Verb RunAs -ArgumentList $spArgs -Wait
        } else {
            Start-Process -FilePath $psExe -Verb RunAs -ArgumentList $spArgs
        }
    } catch {
        Write-Host "[-] Administrator UAC prompt was cancelled or blocked: $_" -ForegroundColor Red
        Invoke-InteractivePause "Press Enter to close"
    } finally {
        if ($waitAndCleanParent -and $tempElevDir -and (Test-Path -LiteralPath $tempElevDir)) {
            Remove-Item -LiteralPath $tempElevDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    exit 0
}

# --- Constants & Protected Paths ---
$ExeleVersion          = "9.7"
$GitHubRawBase         = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main"
$RawDomainsUrl         = "$GitHubRawBase/raw_domains.txt"
$SocialDomainsUrl      = "$GitHubRawBase/social_media_domains.txt"

$DefaultEtcDir         = "$env:SystemRoot\System32\drivers\etc"
$CanonicalDbRegVal     = "%SystemRoot%\System32\drivers\etc"
$HostsPath             = "$DefaultEtcDir\hosts"
$LegacySystem32Shim    = "$env:SystemRoot\System32\exele.cmd"

$StateDir              = "$env:ProgramData\Exele"
$BinDir                = "$StateDir\bin"
$CliShimPath           = "$BinDir\exele.cmd"
$LegacyAltEtcDir       = "$StateDir\etc"
$StateFile             = "$StateDir\state.json"
$SealFile              = "$StateDir\entropy_seal.json"
$LockedRawFile         = "$StateDir\raw_domains.txt"
$LockedSocialFile      = "$StateDir\social_media_domains.txt"
$SocialAuthFile        = "$StateDir\social_auth.json"
$SocialConfigFile      = "$StateDir\social_config.json"
$OrigHostsBackup       = "$StateDir\hosts.original.bak"
$LocalScript           = "$StateDir\exele.ps1"

$TaskName              = "Exele-AutoUpdate"
$WatcherTaskName       = "Exele-Watcher"
$WatcherMutexName      = "Global\ExeleWindowsHostsWatcherMutex"
$HostsSyncMutexName    = "Global\ExeleHostsSyncMutex"

$TcpParamsReg          = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
$AppPathsReg           = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\exele.exe"
$SessionEnvRegSubKey   = "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"

$StartMarker           = "# >>> ADULT BLOCKLIST START >>>"
$EndMarker             = "# <<< ADULT BLOCKLIST END <<<"
$SocialStartMarker     = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
$SocialEndMarker       = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"
$DisabledLinePrefix    = "# [EXELE-DISABLED] "

$MaxSafeAdultHostnames = 120000
$MinValidAdultDomains  = 5000
$MinValidSocialDomains = 50
$Utf8NoBom             = New-Object System.Text.UTF8Encoding($false)

# --- Compiled C# 5 Fast-Path Engine & Win32 P/Invoke (PS 5.1 & PS 7+ Compatible) ---
if (-not ("ExeleInternal.ExeleFastEngine" -as [type])) {
    $csharpSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace ExeleInternal
{
    public static class ExeleNative
    {
        private const uint MOVEFILE_REPLACE_EXISTING = 0x00000001;
        private const uint MOVEFILE_WRITE_THROUGH    = 0x00000008;
        private const uint WM_SETTINGCHANGE          = 0x001A;
        private const uint SMTO_ABORTIFHUNG          = 0x0002;

        [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageTimeoutW(
            IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
            uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        public static bool MoveFileAtomic(string sourcePath, string destinationPath, out int win32Error)
        {
            bool ok = MoveFileExW(sourcePath, destinationPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
            win32Error = ok ? 0 : Marshal.GetLastWin32Error();
            return ok;
        }

        public static void BroadcastEnvironmentChange()
        {
            try
            {
                UIntPtr res;
                SendMessageTimeoutW(new IntPtr(0xffff), WM_SETTINGCHANGE, UIntPtr.Zero, "Environment", SMTO_ABORTIFHUNG, 1200, out res);
            }
            catch { }
        }
    }

    public class ExeleTimedWebClient : WebClient
    {
        public int TimeoutMs { get; set; }

        public ExeleTimedWebClient()
        {
            this.TimeoutMs = 15000;
            this.Encoding = Encoding.UTF8;
        }

        protected override WebRequest GetWebRequest(Uri address)
        {
            WebRequest req = base.GetWebRequest(address);
            if (req != null)
            {
                req.Timeout = this.TimeoutMs;
                HttpWebRequest httpReq = req as HttpWebRequest;
                if (httpReq != null)
                {
                    httpReq.ReadWriteTimeout = this.TimeoutMs;
                }
            }
            return req;
        }
    }

    public static class ExeleFastEngine
    {
        private const string DisabledPrefix = "# [EXELE-DISABLED] ";
        private const int MaxHostsPerLine   = 9;
        private const int MaxHostsLineChars = 240;
        private const int MaxDomainChars    = 230;

        private static readonly HashSet<string> MultiPartCcTlds = new HashSet<string>(
            new string[] {
                "co.uk","org.uk","me.uk","ac.uk","gov.uk",
                "com.au","net.au","org.au","edu.au",
                "co.jp","ne.jp","or.jp","co.kr","or.kr",
                "com.br","net.br","org.br","com.mx","gob.mx",
                "co.nz","org.nz","co.za","org.za","co.in","net.in",
                "com.cn","net.cn","com.tw","org.tw","com.hk","com.sg",
                "com.tr","com.ar","com.co","com.pe","com.ph","com.my",
                "com.vn","co.id","co.th","co.il","com.ua","com.pl","com.ru"
            },
            StringComparer.OrdinalIgnoreCase);

        public static string CleanDomain(string rawLine, HashSet<string> criticalWhitelist, HashSet<string> extraWhitelist)
        {
            if (string.IsNullOrEmpty(rawLine)) return null;

            int hashIdx = rawLine.IndexOf('#');
            string s = (hashIdx >= 0 ? rawLine.Substring(0, hashIdx) : rawLine).Trim();
            if (s.Length == 0) return null;

            if (s.StartsWith("0.0.0.0", StringComparison.Ordinal) || s.StartsWith("127.0.0.1", StringComparison.Ordinal))
            {
                int pos = (s[0] == '0') ? 7 : 9;
                if (pos >= s.Length || !char.IsWhiteSpace(s[pos])) return null;
                while (pos < s.Length && char.IsWhiteSpace(s[pos])) pos++;
                if (pos >= s.Length) return null;
                int endTok = pos;
                while (endTok < s.Length && !char.IsWhiteSpace(s[endTok])) endTok++;
                s = s.Substring(pos, endTok - pos);
            }

            s = s.ToLowerInvariant();
            if (s.StartsWith("https://", StringComparison.Ordinal)) s = s.Substring(8);
            else if (s.StartsWith("http://", StringComparison.Ordinal)) s = s.Substring(7);

            int cutIdx = -1;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '/' || c == '?' || c == '#' || c == ':')
                {
                    cutIdx = i;
                    break;
                }
            }
            if (cutIdx >= 0) s = s.Substring(0, cutIdx);

            s = s.Trim('.');
            if (s.StartsWith("www.", StringComparison.Ordinal)) s = s.Substring(4);

            if (s.Length < 4 || s.Length > MaxDomainChars) return null;
            if (!IsValidAsciiDomain(s)) return null;

            if (IsDomainWhitelisted(s, criticalWhitelist)) return null;
            if (extraWhitelist != null && IsDomainWhitelisted(s, extraWhitelist)) return null;

            return s;
        }

        public static bool IsValidAsciiDomain(string s)
        {
            int len = s.Length;
            int labelLen = 0;
            int dotCount = 0;
            int lastDotPos = -1;
            char prev = '\0';

            for (int i = 0; i < len; i++)
            {
                char c = s[i];
                if (c == '.')
                {
                    if (labelLen == 0 || labelLen > 63 || prev == '-') return false;
                    dotCount++;
                    lastDotPos = i;
                    labelLen = 0;
                }
                else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')
                {
                    if (labelLen == 0 && c == '-') return false;
                    labelLen++;
                    if (labelLen > 63) return false;
                }
                else
                {
                    return false;
                }
                prev = c;
            }

            if (dotCount < 1 || labelLen < 2 || labelLen > 63 || prev == '-') return false;

            for (int j = lastDotPos + 1; j < len; j++)
            {
                char tc = s[j];
                if (tc < 'a' || tc > 'z') return false;
            }
            return true;
        }

        public static bool IsDomainWhitelisted(string domain, HashSet<string> whitelist)
        {
            if (whitelist == null || whitelist.Count == 0) return false;
            if (whitelist.Contains(domain)) return true;

            int idx = domain.IndexOf('.');
            while (idx >= 0 && idx + 1 < domain.Length)
            {
                string parent = domain.Substring(idx + 1);
                if (parent.IndexOf('.') < 0) break;
                if (whitelist.Contains(parent)) return true;
                idx = domain.IndexOf('.', idx + 1);
            }
            return false;
        }

        private static bool IsRegistrableApex(string domain)
        {
            int firstDot = domain.IndexOf('.');
            if (firstDot < 0) return false;
            int secondDot = domain.IndexOf('.', firstDot + 1);
            if (secondDot < 0) return true;
            int thirdDot = domain.IndexOf('.', secondDot + 1);
            if (thirdDot >= 0) return false;
            string tail = domain.Substring(firstDot + 1);
            return MultiPartCcTlds.Contains(tail);
        }

        public static int CountValidDomains(string rawText, HashSet<string> criticalWhitelist, HashSet<string> extraWhitelist, int stopAt)
        {
            if (string.IsNullOrEmpty(rawText)) return 0;
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (StringReader sr = new StringReader(rawText))
            {
                string line;
                while ((line = sr.ReadLine()) != null)
                {
                    string d = CleanDomain(line, criticalWhitelist, extraWhitelist);
                    if (d != null && seen.Add(d))
                    {
                        if (stopAt > 0 && seen.Count >= stopAt) return seen.Count;
                    }
                }
            }
            return seen.Count;
        }

        public static HashSet<string> BuildAdultHostSet(string rawText, HashSet<string> criticalWhitelist, HashSet<string> socialExclude, int maxTotalHosts)
        {
            HashSet<string> baseSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(rawText)) return baseSet;

            using (StringReader sr = new StringReader(rawText))
            {
                string line;
                while ((line = sr.ReadLine()) != null)
                {
                    string d = CleanDomain(line, criticalWhitelist, socialExclude);
                    if (d != null) baseSet.Add(d);
                }
            }

            if (baseSet.Count == 0) return baseSet;

            string[] sortedBase = new string[baseSet.Count];
            baseSet.CopyTo(sortedBase, 0);
            Array.Sort(sortedBase, StringComparer.Ordinal);

            HashSet<string> outSet = new HashSet<string>(baseSet, StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < sortedBase.Length; i++)
            {
                if (outSet.Count >= maxTotalHosts) break;
                string dom = sortedBase[i];
                if (dom.Length + 4 <= MaxDomainChars && IsRegistrableApex(dom))
                {
                    outSet.Add("www." + dom);
                }
            }
            return outSet;
        }

        public static string FormatHostsBlock(ICollection<string> hostSet, string startMarker, string endMarker)
        {
            if (hostSet == null || hostSet.Count == 0) return string.Empty;

            string[] sorted = new string[hostSet.Count];
            hostSet.CopyTo(sorted, 0);
            Array.Sort(sorted, StringComparer.Ordinal);

            StringBuilder sb = new StringBuilder(sorted.Length * 24 + 128);
            sb.Append(startMarker).Append("\r\n");

            int hostsOnLine = 0;
            int lineChars = 0;

            for (int i = 0; i < sorted.Length; i++)
            {
                string h = sorted[i];
                if (string.IsNullOrEmpty(h)) continue;

                if (hostsOnLine == 0)
                {
                    sb.Append("0.0.0.0\t").Append(h);
                    hostsOnLine = 1;
                    lineChars = 8 + h.Length;
                }
                else if (hostsOnLine < MaxHostsPerLine && (lineChars + 1 + h.Length) <= MaxHostsLineChars)
                {
                    sb.Append(' ').Append(h);
                    hostsOnLine++;
                    lineChars += 1 + h.Length;
                }
                else
                {
                    sb.Append("\r\n0.0.0.0\t").Append(h);
                    hostsOnLine = 1;
                    lineChars = 8 + h.Length;
                }
            }

            if (hostsOnLine > 0) sb.Append("\r\n");
            sb.Append(endMarker);
            return sb.ToString();
        }

        public static string ComputeNormalizedRangeSha256(string text, int startOffset, int length)
        {
            if (string.IsNullOrEmpty(text) || length <= 0 || startOffset < 0 || startOffset + length > text.Length)
                return string.Empty;

            int s = startOffset;
            int e = startOffset + length - 1;
            while (s <= e && char.IsWhiteSpace(text[s])) s++;
            while (e >= s && char.IsWhiteSpace(text[e])) e--;
            if (s > e) return string.Empty;

            using (SHA256 sha = SHA256.Create())
            {
                byte[] buf = new byte[4096];
                int bIdx = 0;
                for (int i = s; i <= e; i++)
                {
                    char c = text[i];
                    if (c == '\r') continue;
                    if (c < 0x80)
                    {
                        buf[bIdx++] = (byte)c;
                        if (bIdx == buf.Length)
                        {
                            sha.TransformBlock(buf, 0, bIdx, null, 0);
                            bIdx = 0;
                        }
                    }
                    else
                    {
                        byte[] mb;
                        if (char.IsHighSurrogate(c) && i + 1 <= e && char.IsLowSurrogate(text[i + 1]))
                        {
                            mb = Encoding.UTF8.GetBytes(new char[] { c, text[i + 1] });
                            i++;
                        }
                        else
                        {
                            mb = Encoding.UTF8.GetBytes(new char[] { c });
                        }
                        for (int m = 0; m < mb.Length; m++)
                        {
                            buf[bIdx++] = mb[m];
                            if (bIdx == buf.Length)
                            {
                                sha.TransformBlock(buf, 0, bIdx, null, 0);
                                bIdx = 0;
                            }
                        }
                    }
                }
                sha.TransformFinalBlock(buf, 0, bIdx);
                byte[] digest = sha.Hash;
                StringBuilder hex = new StringBuilder(64);
                for (int k = 0; k < digest.Length; k++)
                {
                    hex.Append(digest[k].ToString("x2"));
                }
                return hex.ToString();
            }
        }

        public static string ComputeNormalizedSha256(string text)
        {
            if (string.IsNullOrEmpty(text)) return string.Empty;
            return ComputeNormalizedRangeSha256(text, 0, text.Length);
        }

        public static string ComputeMarkerSectionSha256(string hostsText, string startMarker, string endMarker)
        {
            if (string.IsNullOrEmpty(hostsText)) return string.Empty;

            int sIdx = hostsText.IndexOf(startMarker, StringComparison.Ordinal);
            int eIdx = hostsText.IndexOf(endMarker, StringComparison.Ordinal);

            if (sIdx < 0 && eIdx < 0) return string.Empty;
            if (sIdx < 0 || eIdx <= sIdx) return "__MALFORMED__";

            int nextStart = hostsText.IndexOf(startMarker, sIdx + startMarker.Length, StringComparison.Ordinal);
            int nextEnd   = hostsText.IndexOf(endMarker, eIdx + endMarker.Length, StringComparison.Ordinal);
            if (nextStart >= 0 || nextEnd >= 0) return "__MALFORMED__";

            int len = (eIdx + endMarker.Length) - sIdx;
            return ComputeNormalizedRangeSha256(hostsText, sIdx, len);
        }

        public static string StripAllMarkerBlocks(string hostsText, string startMarker, string endMarker)
        {
            if (string.IsNullOrEmpty(hostsText)) return string.Empty;
            string current = hostsText;

            for (int guard = 0; guard < 1024; guard++)
            {
                int sIdx = current.IndexOf(startMarker, StringComparison.Ordinal);
                if (sIdx < 0) break;

                int eIdx = current.IndexOf(endMarker, sIdx + startMarker.Length, StringComparison.Ordinal);
                if (eIdx > sIdx)
                {
                    string before = current.Substring(0, sIdx).TrimEnd(' ', '\t', '\r', '\n');
                    string after  = current.Substring(eIdx + endMarker.Length).TrimStart('\r', '\n');
                    if (before.Length == 0) current = after;
                    else if (after.Length == 0) current = before + "\r\n";
                    else current = before + "\r\n" + after;
                }
                else
                {
                    int lineEnd = current.IndexOf('\n', sIdx);
                    if (lineEnd < 0) current = current.Substring(0, sIdx);
                    else current = current.Substring(0, sIdx) + current.Substring(lineEnd + 1);
                }
            }

            if (current.IndexOf(startMarker, StringComparison.Ordinal) >= 0 ||
                current.IndexOf(endMarker, StringComparison.Ordinal) >= 0)
            {
                StringBuilder cleaned = new StringBuilder(current.Length);
                using (StringReader sr = new StringReader(current))
                {
                    string ln;
                    while ((ln = sr.ReadLine()) != null)
                    {
                        if (ln.IndexOf(startMarker, StringComparison.Ordinal) >= 0 ||
                            ln.IndexOf(endMarker, StringComparison.Ordinal) >= 0)
                        {
                            continue;
                        }
                        cleaned.Append(ln).Append("\r\n");
                    }
                }
                current = cleaned.ToString();
            }

            return current;
        }

        private static bool LineMapsAnyProtectedHost(string mappingLine, HashSet<string> protectedHosts)
        {
            if (protectedHosts == null || protectedHosts.Count == 0 || string.IsNullOrEmpty(mappingLine))
                return false;

            int commentPos = mappingLine.IndexOf('#');
            string codePart = (commentPos >= 0 ? mappingLine.Substring(0, commentPos) : mappingLine).Trim();
            if (codePart.Length == 0) return false;

            string[] tokens = codePart.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2) return false;

            for (int i = 1; i < tokens.Length; i++)
            {
                string tok = tokens[i].TrimEnd('.');
                if (tok.Length > 0 && protectedHosts.Contains(tok)) return true;
            }
            return false;
        }

        public static string SyncOverrideComments(string baseHostsText, HashSet<string> protectedHosts)
        {
            if (string.IsNullOrEmpty(baseHostsText)) return string.Empty;

            StringBuilder sb = new StringBuilder(baseHostsText.Length + 256);
            using (StringReader sr = new StringReader(baseHostsText))
            {
                string rawLine;
                bool first = true;
                while ((rawLine = sr.ReadLine()) != null)
                {
                    if (!first) sb.Append("\r\n");
                    first = false;

                    string trimmedStart = rawLine.TrimStart(' ', '\t');
                    if (trimmedStart.StartsWith(DisabledPrefix, StringComparison.Ordinal))
                    {
                        string restored = trimmedStart.Substring(DisabledPrefix.Length);
                        if (LineMapsAnyProtectedHost(restored, protectedHosts))
                        {
                            sb.Append(DisabledPrefix).Append(restored);
                        }
                        else
                        {
                            sb.Append(restored);
                        }
                    }
                    else if (LineMapsAnyProtectedHost(rawLine, protectedHosts))
                    {
                        sb.Append(DisabledPrefix).Append(rawLine);
                    }
                    else
                    {
                        sb.Append(rawLine);
                    }
                }
            }
            if (sb.Length > 0) sb.Append("\r\n");
            return sb.ToString();
        }

        public static bool HasInconsistentOverrides(string outsideHostsText, HashSet<string> protectedHosts)
        {
            if (string.IsNullOrEmpty(outsideHostsText)) return false;

            using (StringReader sr = new StringReader(outsideHostsText))
            {
                string rawLine;
                while ((rawLine = sr.ReadLine()) != null)
                {
                    string trimmedStart = rawLine.TrimStart(' ', '\t');
                    if (trimmedStart.StartsWith(DisabledPrefix, StringComparison.Ordinal))
                    {
                        string restored = trimmedStart.Substring(DisabledPrefix.Length);
                        if (!LineMapsAnyProtectedHost(restored, protectedHosts)) return true;
                    }
                    else if (LineMapsAnyProtectedHost(rawLine, protectedHosts))
                    {
                        return true;
                    }
                }
            }
            return false;
        }
    }
}
'@
    Add-Type -TypeDefinition $csharpSource -Language CSharp
}

# --- Split Whitelists (Critical Infra Everywhere vs Mainstream Social Excluded Only From Adult) ---
$CriticalInfraWhitelist = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    "google.com","googleapis.com","gstatic.com","googletagmanager.com",
    "google-analytics.com","googlesyndication.com","googlecode.com","gvt1.com","gvt2.com",
    "microsoft.com","windows.com","windowsupdate.com","microsoftonline.com","office.com",
    "office365.com","live.com","msn.com","bing.com","azure.com","visualstudio.com","aka.ms",
    "apple.com","icloud.com","mzstatic.com","cdn-apple.com",
    "cloudflare.com","cloudflareinsights.com","jsdelivr.net","jquery.com","bootstrapcdn.com",
    "fontawesome.com","rocketcdn.me","unpkg.com","akamaized.net","cloudfront.net","amazonaws.com",
    "github.com","githubusercontent.com","github.io","githubassets.com","gitlab.com","bitbucket.org",
    "mozilla.org","mozilla.net","firefox.com","getfirefox.com","brave.com","duckduckgo.com",
    "yahoo.com","yandex.com","mojeek.com","w3.org","schema.org","creativecommons.org",
    "osano.com","gtranslate.net","stackoverflow.com","wikipedia.org","wikimedia.org",
    "wiktionary.org","archive.org","web.archive.org","wordpress.org","wp.com","w.org",
    "pastebin.com","greasyfork.org","openuserjs.org","torproject.org","videolan.org",
    "python.org","pypi.org","npmjs.org","nuget.org","docker.com","docker.io",
    "proton.me","protonmail.com","nordvpn.com","nordvpn.net","nordcdn.com","expressvpn.com",
    "keepersecurity.com","ccleaner.com","apivoid.com","urlvoid.com","ip2location.com","scamadviser.com",
    "amazon.com","amazon.ca","amzn.to","primevideo.com","walmart.com","homedepot.ca","etsy.com",
    "nytimes.com","theguardian.com","bbc.com","cnn.com","forbes.com","wired.com","theverge.com",
    "techcrunch.com","npr.org","abcnews.com","nypost.com","businessinsider.com","mashable.com",
    "lifehacker.com","pcmag.com","cnet.com","imdb.com","rottentomatoes.com","goodreads.com",
    "steamcommunity.com","steampowered.com","soundcloud.com","viki.com","commonsensemedia.org",
    "urbandictionary.com","dictionary.com","merriam-webster.com","cambridge.org","collinsdictionary.com",
    "virgingalactic.ca","virginiadiocese.org","cosmopolitan.com","menshealth.com","glamour.com",
    "askmen.com","rtalabel.org","asacp.org","icra.org","addthis.com","sharethis.com",
    "statcounter.com","alexametrics.com","usefathom.com",
    "licdn.com","giphy.com","tenor.com","vimeo.com","vimeocdn.com","gumroad.com",
    "patreon.com","patreonusercontent.com","capcut.com","meta.com","qq.com","naver.com",
    "daum.net","mail.ru","localhost"
), [System.StringComparer]::OrdinalIgnoreCase)

$SocialExcludeFromAdult = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    "youtube.com","youtu.be","ytimg.com","googlevideo.com","reddit.com","redd.it",
    "twitter.com","x.com","t.co","twimg.com","facebook.com","fb.com","instagram.com",
    "threads.net","threads.com","whatsapp.com","messenger.com","tiktok.com","snapchat.com",
    "linkedin.com","pinterest.com","tumblr.com","imgur.com","medium.com","quora.com",
    "discord.com","discord.gg","discordapp.com","telegram.org","t.me","signal.org",
    "twitch.tv","kick.com","bsky.app","vk.com","badoo.com","tinder.com","bumble.com",
    "hinge.co","match.com","zoosk.com"
), [System.StringComparer]::OrdinalIgnoreCase)

# 18 Atomic Social Media & Video Categories (Collateral workplace/desktop seeds pruned)
$SocialPlatforms = @(
    @{
        Num   = 1
        Id    = "youtube"
        Title = "YouTube (YT, YT Music, YT Kids, Invidious & Piped)"
        Seeds = @("youtube.com","youtu.be","ytimg.com","googlevideo.com","youtube-nocookie.com","youtubekids.com","yt3.ggpht.com","invidious.io","yewtu.be","piped.video","piped.kavin.rocks")
    },
    @{
        Num   = 2
        Id    = "instagram"
        Title = "Instagram (instagram.com, cdninstagram.com & ig.me)"
        Seeds = @("instagram.com","cdninstagram.com","ig.me","igsonar.com")
    },
    @{
        Num   = 3
        Id    = "facebook"
        Title = "Facebook (facebook.com, fb.watch & fbcdn.net)"
        Seeds = @("facebook.com","fb.com","fb.watch","fbcdn.net","fbsbx.com","facebook.net")
    },
    @{
        Num   = 4
        Id    = "threads"
        Title = "Threads (threads.net & threads.com)"
        Seeds = @("threads.net","threads.com")
    },
    @{
        Num   = 5
        Id    = "whatsapp_messenger"
        Title = "WhatsApp & Messenger (whatsapp.com, messenger.com, wa.me & m.me)"
        Seeds = @("whatsapp.com","whatsapp.net","wa.me","messenger.com","m.me")
    },
    @{
        Num   = 6
        Id    = "tiktok"
        Title = "TikTok & Lemon8 (tiktok.com, Douyin & Lemon8)"
        Seeds = @("tiktok.com","tiktokv.com","tiktokcdn.com","tiktokcdn-us.com","musical.ly","byteoversea.com","ibytedtos.com","ibyteimg.com","douyin.com","lemon8-app.com")
    },
    @{
        Num   = 7
        Id    = "twitter_x"
        Title = "X / Twitter (x.com, twitter.com, t.co & Nitter mirrors)"
        Seeds = @("x.com","twitter.com","t.co","twimg.com","twitpic.com","periscope.tv","pscp.tv","fxtwitter.com","vxtwitter.com","fixupx.com","nitter.net","nitter.poast.org","nitter.privacydev.net","xcancel.com")
    },
    @{
        Num   = 8
        Id    = "reddit"
        Title = "Reddit (reddit.com, redd.it, Redlib & Teddit)"
        Seeds = @("reddit.com","redd.it","redditmedia.com","redditstatic.com","redlib.catsarch.com","teddit.net")
    },
    @{
        Num   = 9
        Id    = "snapchat"
        Title = "Snapchat (snapchat.com, sc-cdn.net & Bitmoji)"
        Seeds = @("snapchat.com","sc-cdn.net","snapkit.com","snap.com","bitmoji.com")
    },
    @{
        Num   = 10
        Id    = "discord"
        Title = "Discord (discord.com, discordapp.com & discord.gg)"
        Seeds = @("discord.com","discordapp.com","discordapp.net","discord.gg","discord.media","discordcdn.com","discordstatus.com")
    },
    @{
        Num   = 11
        Id    = "twitch_kick"
        Title = "Twitch, Kick & Live Streams (Twitch, Kick, Bigo, Trovo & DLive)"
        Seeds = @("twitch.tv","ttvnw.net","jtvnw.net","twitchcdn.net","kick.com","bigo.tv","likee.video","trovo.live","dlive.tv","younow.com","afreecatv.com","sooplive.co.kr")
    },
    @{
        Num   = 12
        Id    = "video_platforms"
        Title = "Other Video Sites (Rumble, Dailymotion, Odysee, Bitchute & Bilibili)"
        Seeds = @("rumble.com","dailymotion.com","dmcdn.net","odysee.com","lbry.tv","bitchute.com","bilibili.com","bilibili.tv","hdslb.com","nicovideo.jp","rutube.ru","peertube.tv","nebula.tv","streamable.com","coub.com","veoh.com","metacafe.com")
    },
    @{
        Num   = 13
        Id    = "pinterest"
        Title = "Pinterest (pinterest.com, pinterest.ca & pin.it)"
        Seeds = @("pinterest.com","pinterest.ca","pinterest.co.uk","pinterest.de","pinterest.fr","pinterest.es","pinterest.it","pinterest.jp","pinterest.com.au","pinterest.com.mx","pinimg.com","pin.it")
    },
    @{
        Num   = 14
        Id    = "tumblr_imgur"
        Title = "Tumblr, Imgur, 9GAG & Image Boards (DeviantArt, VSCO, Pixiv & 4chan)"
        Seeds = @("tumblr.com","imgur.com","9gag.com","deviantart.com","sta.sh","wixmp.com","vsco.co","flickr.com","staticflickr.com","500px.com","weheartit.com","knowyourmeme.com","ifunny.co","memedroid.com","imgflip.com","pixiv.net","pximg.net","artstation.com","newgrounds.com","4chan.org","4cdn.org","4channel.org","8kun.top")
    },
    @{
        Num   = 15
        Id    = "decentralized"
        Title = "Bluesky, Mastodon & Fediverse (Lemmy, Truth Social, Gab & Parler)"
        Seeds = @("bsky.app","bsky.social","blueskyweb.xyz","mastodon.social","mastodon.online","mstdn.social","fosstodon.org","hachyderm.io","infosec.exchange","joinmastodon.org","pixelfed.social","lemmy.world","lemmy.ml","sh.itjust.works","kbin.social","nostr.com","primal.net","damus.io","snort.social","minds.com","gab.com","truthsocial.com","gettr.com","parler.com","mewe.com","wt.social","spoutible.com","post.news","cohost.org","hive.blog","steemit.com")
    },
    @{
        Num   = 16
        Id    = "telegram_messengers"
        Title = "Telegram, Signal & Chat Apps (Telegram, Signal, Kik, Viber & WeChat)"
        Seeds = @("telegram.org","t.me","telegram.me","tdesktop.com","telesco.pe","signal.org","signal.art","kik.com","viber.com","line.me","wechat.com","kakaocorp.com","kakao.com","zalo.me","threema.ch","session.org","element.io","matrix.org","wire.com","guilded.gg","revolt.chat","zulip.com","groupme.com","icq.com")
    },
    @{
        Num   = 17
        Id    = "blogs_forums"
        Title = "LinkedIn, Quora, Medium & Fanfic (Substack, Wattpad & AO3)"
        Seeds = @("linkedin.com","lnkd.in","quora.com","quoracdn.net","medium.com","substack.com","ko-fi.com","buymeacoffee.com","fanbox.cc","wattpad.com","archiveofourown.org","fanfiction.net","fictionpress.com","royalroad.com","scribblehub.com","letterboxd.com","spacehey.com","myspace.com","livejournal.com","blogger.com","blogspot.com","ghost.org","hashnode.com","dev.to","slashdot.org","news.ycombinator.com","producthunt.com","somethingawful.com","kiwifarms.st","resetera.com","neogaf.com")
    },
    @{
        Num   = 18
        Id    = "dating_regional"
        Title = "Dating & Regional Social Apps (Tinder, Bumble, Hinge, VK & Nextdoor)"
        Seeds = @("tinder.com","gotinder.com","bumble.com","hinge.co","match.com","okcupid.com","pof.com","plentyoffish.com","eharmony.com","badoo.com","zoosk.com","coffee-meets-bagel.com","happn.com","grindr.com","scruff.com","feeld.co","christianmingle.com","jdate.com","ashleymadison.com","seeking.com","tagged.com","meetme.com","skout.com","yubo.live","omegle.com","ome.tv","chatroulette.com","emeraldchat.com","azarlive.com","vk.com","vk.ru","userapi.com","ok.ru","dzen.ru","weibo.com","weibo.cn","xiaohongshu.com","xhscdn.com","zhihu.com","douban.com","kuaishou.com","band.us","ameblo.jp","mixi.jp","note.com","ptt.cc","dcard.tw","sharechat.com","nextdoor.com","bereal.com","clubhouse.com","aminoapps.com","whisper.sh","yikyak.com","jodel.com","ask.fm","tellonym.me","ngl.link","curiouscat.live","vero.co","fetlife.com")
    }
)

# --- Cross-Session Mutex Security & Protected Storage Helpers ---
try { [void][System.Reflection.Assembly]::Load("System.Threading.AccessControl") } catch {}
try { Add-Type -AssemblyName "System.Threading.AccessControl" -ErrorAction SilentlyContinue } catch {}

function Get-CrossSessionMutexSecurity {
    $mSec     = New-Object System.Security.AccessControl.MutexSecurity
    $sysSid   = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $adminSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $userSid  = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null)

    $fullRights = [System.Security.AccessControl.MutexRights]::FullControl
    $userRights = ([System.Security.AccessControl.MutexRights]::ReadPermissions -bor [System.Security.AccessControl.MutexRights]::Synchronize)

    $mSec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($sysSid, $fullRights, [System.Security.AccessControl.AccessControlType]::Allow)))
    $mSec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($adminSid, $fullRights, [System.Security.AccessControl.AccessControlType]::Allow)))
    $mSec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($userSid, $userRights, [System.Security.AccessControl.AccessControlType]::Allow)))
    return $mSec
}

function New-CrossSessionMutex([string]$MutexName, [bool]$InitiallyOwned, [ref]$CreatedNew) {
    $mSec = Get-CrossSessionMutexSecurity
    $aclType = "System.Threading.MutexAcl" -as [type]
    if ($null -ne $aclType) {
        return $aclType::Create($InitiallyOwned, $MutexName, $CreatedNew, $mSec)
    }
    return (New-Object System.Threading.Mutex($InitiallyOwned, $MutexName, $CreatedNew, $mSec))
}

function Test-IsWatcherRunning {
    $existing = $null
    try {
        $syncRight = [System.Security.AccessControl.MutexRights]::Synchronize
        $aclType = "System.Threading.MutexAcl" -as [type]
        if ($null -ne $aclType) {
            $existing = $aclType::OpenExisting($WatcherMutexName, $syncRight)
        } else {
            $existing = [System.Threading.Mutex]::OpenExisting($WatcherMutexName, $syncRight)
        }
        return $true
    } catch [System.Threading.WaitHandleCannotBeOpenedException] {
        return $false
    } catch {
        return $false
    } finally {
        if ($existing) { $existing.Dispose() }
    }
}

function ConvertTo-SortedStringArray($Collection) {
    if ($null -eq $Collection) { return ,([string[]]@()) }
    $ordComparer = [System.Collections.IComparer][System.StringComparer]::Ordinal
    if ($Collection -is [System.Collections.Generic.ICollection[string]]) {
        $count = $Collection.Count
        if ($count -le 0) { return ,([string[]]@()) }
        $arr = [string[]]::new($count)
        $Collection.CopyTo($arr, 0)
        [System.Array]::Sort($arr, $ordComparer)
        return ,$arr
    }
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($item in $Collection) {
        if ($null -ne $item) {
            $s = [string]$item
            if ($s.Length -gt 0) { [void]$list.Add($s) }
        }
    }
    if ($list.Count -le 0) { return ,([string[]]@()) }
    $arrOut = $list.ToArray()
    [System.Array]::Sort($arrOut, $ordComparer)
    return ,$arrOut
}

function Initialize-StateDir {
    foreach ($dir in @($StateDir, $BinDir)) {
        if (-not (Test-Path -LiteralPath $dir)) {
            New-Item -Path $dir -ItemType Directory -Force | Out-Null
        }
    }
    try {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
        $prop    = [System.Security.AccessControl.PropagationFlags]::None

        $sysSid   = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $adminSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $userSid  = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null)

        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($userSid, [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))

        foreach ($appContainerSidStr in @("S-1-15-2-1", "S-1-15-2-2")) {
            try {
                $acSid = New-Object System.Security.Principal.SecurityIdentifier($appContainerSidStr)
                $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($acSid, [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
            } catch {}
        }
        Set-Acl -LiteralPath $StateDir -AclObject $acl
    } catch {}
}

function Read-ProtectedTextFile([string]$Path, [bool]$ThrowOnContention = $false) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $lastErr = $null
    $delays = @(40, 80, 140, 220, 320, 450)
    for ($attempt = 0; $attempt -lt 6; $attempt++) {
        $fs = $null
        $sr = $null
        try {
            $fs = New-Object System.IO.FileStream(
                $Path,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
            )
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
            return $sr.ReadToEnd()
        } catch {
            $lastErr = $_
            if ($attempt -lt 5) { Start-Sleep -Milliseconds $delays[$attempt] }
        } finally {
            if ($sr) { $sr.Close() }
            if ($fs) { $fs.Close() }
        }
    }
    if ($ThrowOnContention -and $null -ne $lastErr) {
        throw "Transient file contention reading '$Path': $lastErr"
    }
    return $null
}

function Read-JsonObjectStrict([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $lastErr = $null
    $delays = @(40, 80, 140, 220, 320, 450)
    for ($attempt = 0; $attempt -lt 6; $attempt++) {
        try {
            $raw = Read-ProtectedTextFile -Path $Path -ThrowOnContention $true
            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                $parsed = $raw | ConvertFrom-Json
                if ($null -ne $parsed) { return $parsed }
            }
            throw "Empty or null JSON payload in '$Path'."
        } catch {
            $lastErr = $_
            if ($attempt -lt 5) { Start-Sleep -Milliseconds $delays[$attempt] }
        }
    }
    throw "Failed reading valid JSON from existing file '$Path': $lastErr"
}

function Unwrap-JsonArrayField($RawValue) {
    if ($null -eq $RawValue) {
        return @{ Items = @(); WasWrapped = $false }
    }
    # Windows PowerShell 5.1 serializes New-Object-wrapped arrays as { "value": ..., "Count": N }.
    if ((-not ($RawValue -is [System.Array])) -and ($null -ne $RawValue.PSObject.Properties['value'])) {
        $inner = $RawValue.value
        if ($null -eq $inner) {
            return @{ Items = @(); WasWrapped = $true }
        }
        return @{ Items = @($inner); WasWrapped = $true }
    }
    return @{ Items = @($RawValue); WasWrapped = $false }
}

function Write-ProtectedTextFile([string]$Path, [string]$Text, [bool]$ReadOnly = $false) {
    Initialize-StateDir
    $parentDir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }

    $fileName = Split-Path -Leaf $Path
    $randTag  = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $tmpPath  = Join-Path $parentDir "$fileName.$PID.$randTag.tmp"
    $bytes    = $Utf8NoBom.GetBytes($Text)

    try {
        $fs = New-Object System.IO.FileStream(
            $tmpPath,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Close()
        }

        $swapped = $false
        $lastWin32 = 0
        $delays = @(40, 80, 150, 250, 380, 520)
        for ($attempt = 0; $attempt -lt 6; $attempt++) {
            if (Test-Path -LiteralPath $Path) {
                try {
                    $existing = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
                    if ($existing -and $existing.IsReadOnly) { $existing.IsReadOnly = $false }
                } catch {}
            }
            $winErr = 0
            if ([ExeleInternal.ExeleNative]::MoveFileAtomic($tmpPath, $Path, [ref]$winErr)) {
                $swapped = $true
                break
            }
            $lastWin32 = $winErr
            if ($attempt -lt 5) { Start-Sleep -Milliseconds $delays[$attempt] }
        }

        if (-not $swapped) {
            throw (New-Object System.IO.IOException("Atomic MoveFileEx swap failed for '$Path' (Win32 error $lastWin32)."))
        }

        if ($ReadOnly) {
            try {
                $written = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
                if ($written) { $written.IsReadOnly = $true }
            } catch {}
        }
    } finally {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Fetch-UrlText([string]$Url, [bool]$Silent = $false) {
    $sep = $(if ($Url.IndexOf('?') -ge 0) { "&" } else { "?" })
    $bustUrl = "$Url${sep}t=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $wc = $null
        try {
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            } catch {}
            $wc = New-Object ExeleInternal.ExeleTimedWebClient
            $wc.TimeoutMs = 15000
            $wc.Headers.Add("Cache-Control", "no-cache")
            $wc.Headers.Add("User-Agent", "Exele-Windows-Client/$ExeleVersion")
            return $wc.DownloadString($bustUrl)
        } catch {
            if ($attempt -eq 3 -and -not $Silent) {
                Write-Host "[!] Could not download $Url : $_" -ForegroundColor Yellow
            }
            if ($attempt -lt 3) { Start-Sleep -Milliseconds 400 }
        } finally {
            if ($wc) { $wc.Dispose() }
        }
    }
    return $null
}

function Clean-Domain([string]$RawLine, [bool]$EnforceWhitelist = $true) {
    $extra = $(if ($EnforceWhitelist) { $SocialExcludeFromAdult } else { $null })
    return [ExeleInternal.ExeleFastEngine]::CleanDomain($RawLine, $CriticalInfraWhitelist, $extra)
}

function Test-ValidSocialSnapshot([string]$SocText) {
    if ([string]::IsNullOrWhiteSpace($SocText)) { return $false }
    $lead = $SocText.TrimStart()
    if ($lead.StartsWith("<", [System.StringComparison]::OrdinalIgnoreCase)) { return $false }

    $hasCategoryHeader = $false
    $sr = New-Object System.IO.StringReader($SocText)
    try {
        while ($null -ne ($ln = $sr.ReadLine())) {
            $t = $ln.Trim()
            if ($t.StartsWith("#", [System.StringComparison]::Ordinal) -and $t.Length -gt 3) {
                $hasCategoryHeader = $true
                break
            }
        }
    } finally {
        $sr.Close()
    }
    if (-not $hasCategoryHeader) { return $false }

    $validCount = [ExeleInternal.ExeleFastEngine]::CountValidDomains($SocText, $CriticalInfraWhitelist, $null, $MinValidSocialDomains)
    return ($validCount -ge $MinValidSocialDomains)
}

function Sync-LockedDomainSnapshots([bool]$Silent = $false, [bool]$Force = $true) {
    Initialize-StateDir
    $hasRaw    = Test-Path -LiteralPath $LockedRawFile
    $hasSocial = Test-Path -LiteralPath $LockedSocialFile
    if (-not $Force -and $hasRaw -and $hasSocial) { return }

    if (-not $Silent) {
        Write-Host "[*] Syncing verified domain snapshots from GitHub into $StateDir..." -ForegroundColor Cyan
    }

    $rawTxt = Fetch-UrlText -Url $RawDomainsUrl -Silent $Silent
    if (-not [string]::IsNullOrWhiteSpace($rawTxt)) {
        $validAdults = [ExeleInternal.ExeleFastEngine]::CountValidDomains($rawTxt, $CriticalInfraWhitelist, $SocialExcludeFromAdult, $MinValidAdultDomains)
        if ($validAdults -ge $MinValidAdultDomains) {
            Write-ProtectedTextFile -Path $LockedRawFile -Text $rawTxt -ReadOnly $true
        } elseif (-not $Silent) {
            Write-Host "[!] Downloaded raw_domains.txt failed >= $MinValidAdultDomains domain integrity check; keeping existing snapshot." -ForegroundColor Yellow
        }
    }

    $socTxt = Fetch-UrlText -Url $SocialDomainsUrl -Silent $Silent
    if (-not [string]::IsNullOrWhiteSpace($socTxt)) {
        if (Test-ValidSocialSnapshot -SocText $socTxt) {
            Write-ProtectedTextFile -Path $LockedSocialFile -Text $socTxt -ReadOnly $true
        } elseif (-not $Silent) {
            Write-Host "[!] Downloaded social_media_domains.txt failed header/domain validation; keeping existing snapshot." -ForegroundColor Yellow
        }
    }
}

# --- Cryptographic Helpers, Entropy Seal & State ---
function Convert-BytesToHex([byte[]]$Bytes) {
    return ([System.BitConverter]::ToString($Bytes)).Replace("-", "").ToLowerInvariant()
}

function Convert-HexToBytes([string]$Hex) {
    $clean = $Hex.Trim()
    $len = [int]($clean.Length / 2)
    $out = New-Object byte[] $len
    for ($i = 0; $i -lt $clean.Length; $i += 2) {
        $out[[int]($i / 2)] = [Convert]::ToByte($clean.Substring($i, 2), 16)
    }
    return ,$out
}

function Get-StringSha256Hex([string]$Text) {
    return [ExeleInternal.ExeleFastEngine]::ComputeNormalizedSha256($Text)
}

function Get-BytesSha256Hex([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return (Convert-BytesToHex -Bytes ($sha.ComputeHash($Bytes)))
    } finally {
        $sha.Dispose()
    }
}

function Read-MaskedPassword([string]$PromptText) {
    if ($NonInteractive -or (-not [Environment]::UserInteractive)) { return "" }
    $sec = Read-Host $PromptText -AsSecureString
    if (-not $sec) { return "" }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        if ($null -eq $plain) { return "" }
        return [string]$plain
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Get-Pbkdf2HashHex([string]$Password, [byte[]]$SaltBytes, [int]$Iterations, [string]$Algo = "SHA256") {
    $hashAlg = $(if ($Algo -eq "SHA1") { [System.Security.Cryptography.HashAlgorithmName]::SHA1 } else { [System.Security.Cryptography.HashAlgorithmName]::SHA256 })
    $staticMethod = [System.Security.Cryptography.Rfc2898DeriveBytes].GetMethod(
        "Pbkdf2",
        [type[]]@([byte[]], [byte[]], [int], [System.Security.Cryptography.HashAlgorithmName], [int])
    )
    if ($null -ne $staticMethod) {
        $pwBytes = [System.Text.Encoding]::UTF8.GetBytes($Password)
        try {
            $derived = [System.Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($pwBytes, $SaltBytes, $Iterations, $hashAlg, 32)
            return (Convert-BytesToHex -Bytes $derived)
        } finally {
            [Array]::Clear($pwBytes, 0, $pwBytes.Length)
        }
    }

    $kdf = $null
    try {
        $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $SaltBytes, $Iterations, $hashAlg)
        return (Convert-BytesToHex -Bytes ($kdf.GetBytes(32)))
    } finally {
        if ($kdf) { $kdf.Dispose() }
    }
}

function Get-EntropySealInfo {
    if (-not (Test-Path -LiteralPath $SealFile)) {
        return @{ Sealed = $false; Fingerprint = ""; RawJson = "" }
    }
    $raw = Read-ProtectedTextFile -Path $SealFile -ThrowOnContention $true
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        $json = $raw | ConvertFrom-Json
        if ($json.sealed -eq $true -and -not [string]::IsNullOrWhiteSpace($json.commitment_sha256)) {
            $fp = $(if ($json.fingerprint) { [string]$json.fingerprint } else { ([string]$json.commitment_sha256).Substring(0, 16) })
            return @{ Sealed = $true; Fingerprint = $fp; RawJson = $raw }
        }
    }
    return @{ Sealed = $false; Fingerprint = ""; RawJson = "" }
}

function Invoke-CryptographicEntropySeal {
    $existing = Get-EntropySealInfo
    if ($existing.Sealed) {
        Write-Host "[*] Behavioral Adult Entropy Seal is already active ($($existing.Fingerprint))." -ForegroundColor Cyan
        return $true
    }
    if ($NonInteractive -or (-not [Environment]::UserInteractive)) {
        Write-Host "[-] Forging the Entropy Seal requires an interactive console session." -ForegroundColor Red
        return $false
    }

    Write-Host "`n==========================================================================" -ForegroundColor Red
    Write-Host "  WARNING: PERMANENT BEHAVIORAL ENTROPY SEAL (ADULT CONTENT LOCK)" -ForegroundColor Yellow
    Write-Host "==========================================================================" -ForegroundColor Red
    Write-Host "  Forging this seal enforces a high-friction commitment lock inside Exele:"
    Write-Host "    1. Combines 64-byte CSPRNG noise + 32 live keystroke timing jitter samples."
    Write-Host "    2. Discards the ephemeral secret in RAM, saving only a SHA-256 commitment."
    Write-Host "    3. Permanently locks Exele's Adult switch ON and disables Menu/CLI Uninstall."
    Write-Host "    4. Exele-Watcher continuously self-heals C:\Windows\System32\drivers\etc\hosts."
    Write-Host "    5. Note: On desktop Windows, a local Administrator with OS recovery/SYSTEM"
    Write-Host "       tools ultimately controls the kernel; this seal prevents impulsive toggles."
    Write-Host "    6. Social Media [1-18] remains adjustable via your separate password."
    Write-Host "==========================================================================" -ForegroundColor Red

    $confirm = ([string](Read-Host "Type SEAL in all caps to forge the permanent lock (or press Enter to cancel)")).Trim()
    if ($confirm -cne "SEAL") {
        Write-Host "[*] Entropy Seal cancelled. Adult blocklist remains in unsealed switchable mode." -ForegroundColor Yellow
        return $false
    }

    $entropyPool = New-Object System.Collections.Generic.List[byte]
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $csprngBytes = New-Object byte[] 64
    try { $rng.GetBytes($csprngBytes) } finally { $rng.Dispose() }
    $entropyPool.AddRange($csprngBytes)
    $entropyPool.AddRange([System.Text.Encoding]::UTF8.GetBytes([Guid]::NewGuid().ToString("N")))
    $entropyPool.AddRange([BitConverter]::GetBytes([System.Diagnostics.Stopwatch]::GetTimestamp()))

    Write-Host "`n[*] Mash 32 random keys on your keyboard to inject live timing-jitter entropy:" -ForegroundColor Cyan
    $captured = 0
    try {
        while ($captured -lt 32) {
            $keyInfo = [Console]::ReadKey($true)
            $ticks = [System.Diagnostics.Stopwatch]::GetTimestamp()
            $entropyPool.AddRange([BitConverter]::GetBytes($ticks))
            $entropyPool.AddRange([BitConverter]::GetBytes([int]$keyInfo.KeyChar))
            $captured++
            Write-Host -NoNewline "#" -ForegroundColor Green
        }
        Write-Host ""
    } catch {
        for ($r = 1; $r -le 3; $r++) {
            $mash = [string](Read-Host "Mash random characters ($r/3) and press Enter")
            $ticks = [System.Diagnostics.Stopwatch]::GetTimestamp()
            $entropyPool.AddRange([BitConverter]::GetBytes($ticks))
            $entropyPool.AddRange([System.Text.Encoding]::UTF8.GetBytes($mash))
        }
    }

    $salt = New-Object byte[] 32
    $rng2 = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng2.GetBytes($salt) } finally { $rng2.Dispose() }

    $rawPoolArray = $entropyPool.ToArray()
    $entropyPool.Clear()
    [Array]::Clear($csprngBytes, 0, $csprngBytes.Length)

    $ephemeralSecretHex = Get-BytesSha256Hex -Bytes $rawPoolArray
    [Array]::Clear($rawPoolArray, 0, $rawPoolArray.Length)

    $derivedHex = Get-Pbkdf2HashHex -Password $ephemeralSecretHex -SaltBytes $salt -Iterations 200000 -Algo "SHA256"
    $ephemeralSecretHex = $null
    [Array]::Clear($salt, 0, $salt.Length)

    $commitmentHex = Get-StringSha256Hex -Text ("exele-windows-adult-seal-v1:" + $derivedHex)
    $derivedHex = $null

    $fpRaw = $commitmentHex.Substring(0, 16).ToUpperInvariant()
    $fingerprint = "$($fpRaw.Substring(0,4))-$($fpRaw.Substring(4,4))-$($fpRaw.Substring(8,4))-$($fpRaw.Substring(12,4))"

    $sealPayload = [ordered]@{
        sealed            = $true
        version           = 1
        commitment_sha256 = $commitmentHex
        fingerprint       = $fingerprint
        sealed_at_utc     = ([DateTime]::UtcNow.ToString("o"))
    } | ConvertTo-Json

    Write-ProtectedTextFile -Path $SealFile -Text $sealPayload -ReadOnly $true
    Write-Host "[+] Behavioral Adult Entropy Seal forged! Fingerprint: $fingerprint" -ForegroundColor Green
    return $true
}

function Load-AdultState {
    $seal = Get-EntropySealInfo
    $state = @{
        AdultEnabled     = $true
        RawSha256        = ""
        DohManagedValues = [string[]]@()
        DohCreatedKeys   = [string[]]@()
    }
    if (Test-Path -LiteralPath $StateFile) {
        $json = Read-JsonObjectStrict -Path $StateFile
        if ($null -ne $json.adult_enabled) {
            $state.AdultEnabled = [bool]$json.adult_enabled
        }
        if ($json.raw_sha256) {
            $state.RawSha256 = [string]$json.raw_sha256
        }
        if ($null -ne $json.doh_managed_values) {
            $mvList = New-Object System.Collections.Generic.List[string]
            $mvUnwrapped = Unwrap-JsonArrayField -RawValue $json.doh_managed_values
            foreach ($v in $mvUnwrapped.Items) {
                $vs = [string]$v
                if (-not [string]::IsNullOrWhiteSpace($vs)) { [void]$mvList.Add($vs) }
            }
            $state.DohManagedValues = $mvList.ToArray()
        }
        if ($null -ne $json.doh_created_keys) {
            $ckList = New-Object System.Collections.Generic.List[string]
            $ckUnwrapped = Unwrap-JsonArrayField -RawValue $json.doh_created_keys
            foreach ($k in $ckUnwrapped.Items) {
                $ks = [string]$k
                if (-not [string]::IsNullOrWhiteSpace($ks)) { [void]$ckList.Add($ks) }
            }
            $state.DohCreatedKeys = $ckList.ToArray()
        }
    }
    if ($seal.Sealed) {
        $state.AdultEnabled = $true
    }
    return $state
}

function Save-AdultState([bool]$AdultEnabled, [string]$RawSha256 = "", [string[]]$DohManagedValues = $null, [string[]]$DohCreatedKeys = $null) {
    $seal = Get-EntropySealInfo
    if ($seal.Sealed) { $AdultEnabled = $true }

    if ($null -eq $DohManagedValues -or $null -eq $DohCreatedKeys) {
        if (Test-Path -LiteralPath $StateFile) {
            try {
                $prev = Load-AdultState
                if ($null -eq $DohManagedValues) { $DohManagedValues = $prev.DohManagedValues }
                if ($null -eq $DohCreatedKeys)   { $DohCreatedKeys   = $prev.DohCreatedKeys }
            } catch {}
        }
        if ($null -eq $DohManagedValues) { $DohManagedValues = [string[]]@() }
        if ($null -eq $DohCreatedKeys)   { $DohCreatedKeys   = [string[]]@() }
    }

    $payload = [ordered]@{
        adult_enabled      = $AdultEnabled
        raw_sha256         = $RawSha256
        doh_managed_values = @($DohManagedValues)
        doh_created_keys   = @($DohCreatedKeys)
        updated_at_utc     = ([DateTime]::UtcNow.ToString("o"))
    } | ConvertTo-Json -Depth 4
    Write-ProtectedTextFile -Path $StateFile -Text $payload -ReadOnly $false
}

# --- Social Media PBKDF2-SHA256 Password & 1-18 Config ---
function Test-HasSocialPassword {
    if (-not (Test-Path -LiteralPath $SocialAuthFile)) { return $false }
    try {
        $json = Read-JsonObjectStrict -Path $SocialAuthFile
        return ((-not [string]::IsNullOrWhiteSpace([string]$json.hash_hex)) -and (-not [string]::IsNullOrWhiteSpace([string]$json.salt_hex)))
    } catch {
        return $false
    }
}

function Confirm-SocialPassword([bool]$VerifyOnly = $false) {
    if (-not (Test-HasSocialPassword)) {
        if ($VerifyOnly) { return $true }
        if ($NonInteractive -or (-not [Environment]::UserInteractive)) {
            Write-Host "[-] Cannot enable Social Media Lock without an existing password in non-interactive mode." -ForegroundColor Red
            return $false
        }
        Write-Host "`n[*] First-time Social Media Lock setup: create a password to protect your 1-18 Social settings." -ForegroundColor Cyan
        return (Set-SocialPasswordFlow -VerifyExisting $false)
    }

    if ($NonInteractive -or (-not [Environment]::UserInteractive)) {
        Write-Host "[-] Social Media Lock password verification requires an interactive session." -ForegroundColor Red
        return $false
    }

    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $cand = Read-MaskedPassword "Enter Social Media Lock Password"
        if (-not [string]::IsNullOrEmpty($cand)) {
            try {
                $json = Read-JsonObjectStrict -Path $SocialAuthFile
                $salt = Convert-HexToBytes -Hex ([string]$json.salt_hex)
                $algo = $(if ($json.algo -and ([string]$json.algo -eq "SHA1")) { "SHA1" } else { "SHA256" })
                $iters = [int]$json.iterations
                $expected = ([string]$json.hash_hex).ToLowerInvariant()
                $actual = Get-Pbkdf2HashHex -Password $cand -SaltBytes $salt -Iterations $iters -Algo $algo

                if ($actual.Length -eq $expected.Length -and $actual.Length -gt 0) {
                    $diff = 0
                    for ($i = 0; $i -lt $actual.Length; $i++) {
                        $diff = $diff -bor ([int][char]$actual[$i] -bxor [int][char]$expected[$i])
                    }
                    if ($diff -eq 0) { return $true }
                }
            } catch {}
        }
        Write-Host "[-] Incorrect password ($attempt/3)." -ForegroundColor Red
    }
    return $false
}

function Set-SocialPasswordFlow([bool]$VerifyExisting = $true) {
    if ($NonInteractive -or (-not [Environment]::UserInteractive)) {
        Write-Host "[-] Setting a Social Media password requires an interactive console." -ForegroundColor Red
        return $false
    }
    if ($VerifyExisting -and (Test-HasSocialPassword)) {
        Write-Host "[*] Verify your current Social Media Lock password first:" -ForegroundColor Cyan
        if (-not (Confirm-SocialPassword -VerifyOnly $true)) { return $false }
    }

    Initialize-StateDir
    while ($true) {
        $p1 = Read-MaskedPassword "Create Social Media Lock Password (min 6 characters)"
        if ([string]::IsNullOrEmpty($p1) -or $p1.Length -lt 6) {
            Write-Host "[-] Password must be at least 6 characters." -ForegroundColor Red
            continue
        }
        $p2 = Read-MaskedPassword "Confirm Social Media Lock Password"
        if ($p1 -cne $p2) {
            Write-Host "[-] Passwords did not match. Try again." -ForegroundColor Red
            continue
        }
        $salt = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($salt) } finally { $rng.Dispose() }

        $iters = 120000
        $hashHex = Get-Pbkdf2HashHex -Password $p1 -SaltBytes $salt -Iterations $iters -Algo "SHA256"

        $authObj = [ordered]@{
            salt_hex   = (Convert-BytesToHex -Bytes $salt)
            hash_hex   = $hashHex
            iterations = $iters
            algo       = "SHA256"
        } | ConvertTo-Json
        Write-ProtectedTextFile -Path $SocialAuthFile -Text $authObj -ReadOnly $true
        Write-Host "[+] Social Media Lock password saved (PBKDF2-SHA256)." -ForegroundColor Green
        return $true
    }
}

function Load-SocialConfig {
    if (-not (Test-Path -LiteralPath $SocialConfigFile)) {
        return @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
    }
    $cfg = Read-JsonObjectStrict -Path $SocialConfigFile
    $seen = [System.Collections.Generic.HashSet[int]]::new()
    $unwrapped = Unwrap-JsonArrayField -RawValue $cfg.allowed_nums
    foreach ($item in $unwrapped.Items) {
        $parsedInt = 0
        if ([int]::TryParse([string]$item, [ref]$parsedInt) -and $parsedInt -ge 1 -and $parsedInt -le 18) {
            [void]$seen.Add($parsedInt)
        }
    }
    $arr = [int[]]::new($seen.Count)
    if ($seen.Count -gt 0) {
        $seen.CopyTo($arr, 0)
        [System.Array]::Sort($arr)
    }
    $en = [bool]$cfg.enabled
    if ($arr.Length -ge 18) { $en = $false }
    if ($en -and (-not (Test-HasSocialPassword))) {
        $en = $false
        $arr = [int[]]@(1..18)
    }
    if ($unwrapped.WasWrapped) {
        try {
            Save-SocialConfig -Enabled $en -AllowedNums $arr
        } catch {}
    }
    return @{ Enabled = $en; AllowedNums = $arr }
}

function Save-SocialConfig([bool]$Enabled, [int[]]$AllowedNums = @()) {
    if ($Enabled -and (-not (Test-HasSocialPassword))) {
        throw "Cannot enable Social Media blocking without a saved PBKDF2 password in social_auth.json."
    }
    $seen = [System.Collections.Generic.HashSet[int]]::new()
    if ($null -ne $AllowedNums) {
        foreach ($n in $AllowedNums) {
            $ni = [int]$n
            if ($ni -ge 1 -and $ni -le 18) { [void]$seen.Add($ni) }
        }
    }
    if (-not $Enabled -or $seen.Count -ge 18) {
        $Enabled = $false
        $cleanAllowed = [int[]]@(1..18)
    } else {
        $cleanAllowed = [int[]]::new($seen.Count)
        if ($seen.Count -gt 0) {
            $seen.CopyTo($cleanAllowed, 0)
            [System.Array]::Sort($cleanAllowed)
        }
    }
    $obj = [ordered]@{
        enabled      = $Enabled
        allowed_nums = @($cleanAllowed)
    } | ConvertTo-Json -Depth 4
    Write-ProtectedTextFile -Path $SocialConfigFile -Text $obj -ReadOnly $false
}

function Parse-SocialCategoryInput([string]$RawText) {
    $seen = [System.Collections.Generic.HashSet[int]]::new()
    $hasInvalid = $false
    if (-not [string]::IsNullOrWhiteSpace($RawText)) {
        $tokens = $RawText.Split([char[]]@(',', ' ', "`t", ';'), [System.StringSplitOptions]::RemoveEmptyEntries)
        foreach ($tok in $tokens) {
            $parsedInt = 0
            if ([int]::TryParse($tok.Trim(), [ref]$parsedInt) -and $parsedInt -ge 1 -and $parsedInt -le 18) {
                [void]$seen.Add($parsedInt)
            } else {
                $hasInvalid = $true
            }
        }
    }
    $arr = [int[]]::new($seen.Count)
    if ($seen.Count -gt 0) {
        $seen.CopyTo($arr, 0)
        [System.Array]::Sort($arr)
    }
    return @{ Nums = $arr; HasInvalid = $hasInvalid }
}

function Show-AtomicSocialMenu([hashtable]$CurrentCfg) {
    $allowedSet = [System.Collections.Generic.HashSet[int]]::new()
    if (-not [bool]$CurrentCfg.Enabled) {
        foreach ($n in 1..18) { [void]$allowedSet.Add([int]$n) }
    } else {
        foreach ($n in @($CurrentCfg.AllowedNums)) { [void]$allowedSet.Add([int]$n) }
    }

    while ($true) {
        $blockedCount = 18 - $allowedSet.Count
        Write-Host "`n==========================================================================" -ForegroundColor Cyan
        Write-Host "  EXELE ATOMIC SOCIAL MEDIA & VIDEO LOCKER (1-18) - UNLOCKED" -ForegroundColor White
        Write-Host "  Active Status: $blockedCount / 18 Categories BLOCKED" -ForegroundColor Yellow
        Write-Host "==========================================================================" -ForegroundColor Cyan

        foreach ($p in $SocialPlatforms) {
            $numStr = $p.Num.ToString().PadLeft(2, ' ')
            if ($allowedSet.Contains([int]$p.Num)) {
                Write-Host ("  [{0}] [OFF / ALLOWED]  {1}" -f $numStr, $p.Title) -ForegroundColor DarkGray
            } else {
                Write-Host ("  [{0}] [BLOCKED]        {1}" -f $numStr, $p.Title) -ForegroundColor Green
            }
        }

        Write-Host "--------------------------------------------------------------------------" -ForegroundColor Cyan
        Write-Host "  * Type numbers (e.g. 1, 5, 17) to TOGGLE those categories Blocked/Allowed"
        Write-Host "    (Existing settings on all other categories are preserved)"
        Write-Host "  * Type ALL  to BLOCK all 1-18 categories"
        Write-Host "  * Type NONE to ALLOW all 1-18 categories (Adult-Only)"
        Write-Host "  * Type PASS to change your Social Media Lock password"
        Write-Host "  * Type BACK to return to Main Menu without saving changes"
        Write-Host "  * Press [Enter] to save and apply the view shown above"
        Write-Host "==========================================================================" -ForegroundColor Cyan

        $inp = ([string](Read-Host "Selection")).Trim()
        if ([string]::IsNullOrEmpty($inp)) {
            if ($allowedSet.Count -ge 18) {
                return @{ Cancelled = $false; Enabled = $false; AllowedNums = [int[]]@(1..18) }
            }
            $arr = [int[]]::new($allowedSet.Count)
            if ($allowedSet.Count -gt 0) {
                $allowedSet.CopyTo($arr, 0)
                [System.Array]::Sort($arr)
            }
            return @{ Cancelled = $false; Enabled = $true; AllowedNums = $arr }
        }
        if ($inp.Equals("BACK", [System.StringComparison]::OrdinalIgnoreCase) -or $inp.Equals("B", [System.StringComparison]::OrdinalIgnoreCase)) {
            return @{ Cancelled = $true; Enabled = [bool]$CurrentCfg.Enabled; AllowedNums = [int[]]@($CurrentCfg.AllowedNums) }
        }
        if ($inp.Equals("ALL", [System.StringComparison]::OrdinalIgnoreCase)) {
            $allowedSet.Clear()
            continue
        }
        if ($inp.Equals("NONE", [System.StringComparison]::OrdinalIgnoreCase)) {
            $allowedSet.Clear()
            foreach ($n in 1..18) { [void]$allowedSet.Add([int]$n) }
            continue
        }
        if ($inp.Equals("PASS", [System.StringComparison]::OrdinalIgnoreCase)) {
            [void](Set-SocialPasswordFlow -VerifyExisting $true)
            continue
        }

        $parsed = Parse-SocialCategoryInput -RawText $inp
        if ($parsed.Nums.Length -gt 0 -and (-not $parsed.HasInvalid)) {
            foreach ($n in $parsed.Nums) {
                if ($allowedSet.Contains([int]$n)) {
                    [void]$allowedSet.Remove([int]$n)
                } else {
                    [void]$allowedSet.Add([int]$n)
                }
            }
        } else {
            Write-Host "[-] Invalid input. Enter valid numbers 1-18 (e.g. 1, 5, 17), ALL, NONE, PASS, BACK, or Enter." -ForegroundColor Yellow
        }
    }
}

# --- Domain Classification & Block Builders ---
function Classify-SocialDomain([string]$Domain, [string]$SectionHeader) {
    if ([string]::IsNullOrEmpty($Domain)) { return $null }

    foreach ($p in $SocialPlatforms) {
        foreach ($seed in $p.Seeds) {
            if ($Domain.Equals($seed, [System.StringComparison]::OrdinalIgnoreCase) -or
                $Domain.EndsWith(".$seed", [System.StringComparison]::OrdinalIgnoreCase)) {
                return [string]$p.Id
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($SectionHeader)) { return $null }
    $h = $SectionHeader.ToLowerInvariant()

    if ($h.IndexOf("youtube", [System.StringComparison]::Ordinal) -ge 0) { return "youtube" }
    if ($h.IndexOf("instagram", [System.StringComparison]::Ordinal) -ge 0) { return "instagram" }
    if ($h.IndexOf("threads", [System.StringComparison]::Ordinal) -ge 0) { return "threads" }
    if ($h.IndexOf("whatsapp", [System.StringComparison]::Ordinal) -ge 0 -or
        ($h.IndexOf("messenger", [System.StringComparison]::Ordinal) -ge 0 -and $h.IndexOf("telegram", [System.StringComparison]::Ordinal) -lt 0)) {
        return "whatsapp_messenger"
    }
    if ($h.IndexOf("facebook", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("meta", [System.StringComparison]::Ordinal) -ge 0) {
        return "facebook"
    }
    if ($h.IndexOf("twitter", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("x.com", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("nitter", [System.StringComparison]::Ordinal) -ge 0) {
        return "twitter_x"
    }
    if ($h.IndexOf("tiktok", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("bytedance", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("lemon8", [System.StringComparison]::Ordinal) -ge 0) {
        return "tiktok"
    }
    if ($h.IndexOf("reddit", [System.StringComparison]::Ordinal) -ge 0) { return "reddit" }
    if ($h.IndexOf("snapchat", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("bitmoji", [System.StringComparison]::Ordinal) -ge 0) { return "snapchat" }
    if ($h.IndexOf("discord", [System.StringComparison]::Ordinal) -ge 0) { return "discord" }
    if ($h.IndexOf("twitch", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("kick", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("live stream", [System.StringComparison]::Ordinal) -ge 0) {
        return "twitch_kick"
    }
    if ($h.IndexOf("video", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("rumble", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("dailymotion", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("odysee", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("bitchute", [System.StringComparison]::Ordinal) -ge 0) {
        return "video_platforms"
    }
    if ($h.IndexOf("pinterest", [System.StringComparison]::Ordinal) -ge 0) { return "pinterest" }
    if ($h.IndexOf("tumblr", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("imgur", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("9gag", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("image", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("4chan", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("deviantart", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("pixiv", [System.StringComparison]::Ordinal) -ge 0) {
        return "tumblr_imgur"
    }
    if ($h.IndexOf("bluesky", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("mastodon", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("fediverse", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("decentralized", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("lemmy", [System.StringComparison]::Ordinal) -ge 0) {
        return "decentralized"
    }
    if ($h.IndexOf("telegram", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("signal", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("chat", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("wechat", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("viber", [System.StringComparison]::Ordinal) -ge 0) {
        return "telegram_messengers"
    }
    if ($h.IndexOf("linkedin", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("quora", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("medium", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("substack", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("blog", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("forum", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("fanfic", [System.StringComparison]::Ordinal) -ge 0) {
        return "blogs_forums"
    }
    if ($h.IndexOf("dating", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("regional", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("tinder", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("bumble", [System.StringComparison]::Ordinal) -ge 0 -or $h.IndexOf("hinge", [System.StringComparison]::Ordinal) -ge 0) {
        return "dating_regional"
    }
    return $null
}

function Build-AdultHostSetFromSnapshot {
    if (-not (Test-Path -LiteralPath $LockedRawFile)) {
        Sync-LockedDomainSnapshots -Silent $true -Force $true
    }
    $raw = Read-ProtectedTextFile -Path $LockedRawFile -ThrowOnContention $false
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return ,([System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase))
    }
    $set = [ExeleInternal.ExeleFastEngine]::BuildAdultHostSet($raw, $CriticalInfraWhitelist, $SocialExcludeFromAdult, $MaxSafeAdultHostnames)
    return ,$set
}

function Build-BlockedSocialHostnames([hashtable]$SocialCfg) {
    $out = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $SocialCfg -or (-not [bool]$SocialCfg.Enabled)) { return ,$out }

    $allowedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $knownIds   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $SocialPlatforms) { [void]$knownIds.Add([string]$p.Id) }

    if ($null -ne $SocialCfg.AllowedNums) {
        foreach ($num in @($SocialCfg.AllowedNums)) {
            foreach ($p in $SocialPlatforms) {
                if ([int]$p.Num -eq [int]$num) { [void]$allowedIds.Add([string]$p.Id) }
            }
        }
    }
    if ($allowedIds.Count -ge 18) { return ,$out }

    foreach ($p in $SocialPlatforms) {
        if (-not $allowedIds.Contains([string]$p.Id)) {
            foreach ($sd in $p.Seeds) {
                $cleanSeed = Clean-Domain -RawLine $sd -EnforceWhitelist $false
                if ($null -ne $cleanSeed) {
                    [void]$out.Add($cleanSeed)
                    if (($cleanSeed.Length + 4) -le 230 -and $cleanSeed.Split('.').Length -le 3) {
                        [void]$out.Add("www.$cleanSeed")
                    }
                }
            }
        }
    }

    if (-not (Test-Path -LiteralPath $LockedSocialFile)) {
        Sync-LockedDomainSnapshots -Silent $true -Force $false
    }
    $rawSoc = Read-ProtectedTextFile -Path $LockedSocialFile -ThrowOnContention $false
    if (-not [string]::IsNullOrWhiteSpace($rawSoc)) {
        $section = ""
        $srSoc = New-Object System.IO.StringReader($rawSoc)
        try {
            while ($null -ne ($line = $srSoc.ReadLine())) {
                $trimmed = $line.Trim()
                if ([string]::IsNullOrEmpty($trimmed)) { continue }
                if ($trimmed.StartsWith("#", [System.StringComparison]::Ordinal)) {
                    $section = $trimmed
                    continue
                }
                $explicitCat = $null
                $candidateRaw = $trimmed
                $tabIdx = $trimmed.IndexOf([char]9)
                if ($tabIdx -gt 0) {
                    $maybeId = $trimmed.Substring(0, $tabIdx).Trim()
                    if ($knownIds.Contains($maybeId)) {
                        $explicitCat = $maybeId
                        $candidateRaw = $trimmed.Substring($tabIdx + 1).Trim()
                    }
                }
                $dom = Clean-Domain -RawLine $candidateRaw -EnforceWhitelist $false
                if ($null -ne $dom) {
                    $catId = $(if ($null -ne $explicitCat) { $explicitCat } else { Classify-SocialDomain -Domain $dom -SectionHeader $section })
                    if (-not [string]::IsNullOrEmpty($catId) -and (-not $allowedIds.Contains($catId))) {
                        [void]$out.Add($dom)
                        if (($dom.Length + 4) -le 230 -and $dom.Split('.').Length -le 3 -and $out.Count -lt 40000) {
                            [void]$out.Add("www.$dom")
                        }
                    }
                }
            }
        } finally {
            $srSoc.Close()
        }
    }
    return ,$out
}

function Format-HostsMarkerBlock($HostSet, [string]$StartM, [string]$EndM) {
    if ($null -eq $HostSet -or $HostSet.Count -eq 0) { return "" }
    return [ExeleInternal.ExeleFastEngine]::FormatHostsBlock($HostSet, $StartM, $EndM)
}

function Extract-MarkedSection([string]$HostsText, [string]$StartM, [string]$EndM) {
    if ([string]::IsNullOrEmpty($HostsText)) { return "" }
    $sIdx = $HostsText.IndexOf($StartM, [System.StringComparison]::Ordinal)
    $eIdx = $HostsText.IndexOf($EndM, [System.StringComparison]::Ordinal)
    if ($sIdx -ge 0 -and $eIdx -gt $sIdx) {
        return $HostsText.Substring($sIdx, ($eIdx + $EndM.Length) - $sIdx)
    }
    return ""
}

function Replace-OrRemoveBlock([string]$HostsText, [string]$StartM, [string]$EndM, [string]$NewBlockText) {
    $stripped = [ExeleInternal.ExeleFastEngine]::StripAllMarkerBlocks($HostsText, $StartM, $EndM)
    if ([string]::IsNullOrEmpty($NewBlockText)) {
        if ([string]::IsNullOrWhiteSpace($stripped)) { return "" }
        return ($stripped.TrimEnd() + "`r`n")
    }
    $trimmedBase = $stripped.TrimEnd()
    if ([string]::IsNullOrEmpty($trimmedBase)) {
        return ($NewBlockText + "`r`n")
    }
    return ($trimmedBase + "`r`n`r`n" + $NewBlockText + "`r`n")
}

function Strip-BypassOverrideLines([string]$BaseHostsText, $ProtectedHosts) {
    return [ExeleInternal.ExeleFastEngine]::SyncOverrideComments($BaseHostsText, $ProtectedHosts)
}

function Test-HasBypassOverrideLines([string]$HostsText, $ProtectedHosts) {
    $outside = [ExeleInternal.ExeleFastEngine]::StripAllMarkerBlocks($HostsText, $StartMarker, $EndMarker)
    $outside = [ExeleInternal.ExeleFastEngine]::StripAllMarkerBlocks($outside, $SocialStartMarker, $SocialEndMarker)
    return [ExeleInternal.ExeleFastEngine]::HasInconsistentOverrides($outside, $ProtectedHosts)
}

# --- Hosts File Safe I/O, DataBasePath Restoration & Reversible Browser DoH ---
function Test-IsDataBasePathHealthy {
    try {
        $regVal = (Get-ItemProperty -LiteralPath $TcpParamsReg -Name "DataBasePath" -ErrorAction SilentlyContinue).DataBasePath
        if ([string]::IsNullOrWhiteSpace($regVal)) { return $true }
        return ($regVal.Equals($CanonicalDbRegVal, [System.StringComparison]::OrdinalIgnoreCase) -or
                $regVal.Equals($DefaultEtcDir, [System.StringComparison]::OrdinalIgnoreCase))
    } catch {
        return $true
    }
}

function Restore-DefaultDataBasePath {
    try {
        if (-not (Test-IsDataBasePathHealthy)) {
            Set-ItemProperty -LiteralPath $TcpParamsReg -Name "DataBasePath" -Value $CanonicalDbRegVal -Type ExpandString -Force
        }
        if (Test-Path -LiteralPath $LegacyAltEtcDir) {
            Remove-Item -LiteralPath $LegacyAltEtcDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}

function Read-HostsFileSafely {
    if (-not (Test-Path -LiteralPath $HostsPath)) {
        return "# Windows Hosts File`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
    }
    $lastErr = $null
    $delays = @(60, 120, 220, 350, 500, 700)
    for ($attempt = 0; $attempt -lt 6; $attempt++) {
        $fs = $null
        $sr = $null
        try {
            $fs = New-Object System.IO.FileStream(
                $HostsPath,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
            )
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
            return $sr.ReadToEnd()
        } catch {
            $lastErr = $_
            if ($attempt -lt 5) { Start-Sleep -Milliseconds $delays[$attempt] }
        } finally {
            if ($sr) { $sr.Close() }
            if ($fs) { $fs.Close() }
        }
    }
    throw (New-Object System.IO.IOException("Hosts file '$HostsPath' remained locked after 6 read attempts: $lastErr"))
}

function Ensure-OriginalHostsBackup {
    if ((Test-Path -LiteralPath $HostsPath) -and (-not (Test-Path -LiteralPath $OrigHostsBackup))) {
        try {
            $rawOrig = Read-HostsFileSafely
            $cleanOrig = [ExeleInternal.ExeleFastEngine]::StripAllMarkerBlocks($rawOrig, $StartMarker, $EndMarker)
            $cleanOrig = [ExeleInternal.ExeleFastEngine]::StripAllMarkerBlocks($cleanOrig, $SocialStartMarker, $SocialEndMarker)
            $emptySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $cleanOrig = [ExeleInternal.ExeleFastEngine]::SyncOverrideComments($cleanOrig, $emptySet)
            Write-ProtectedTextFile -Path $OrigHostsBackup -Text $cleanOrig -ReadOnly $true
        } catch {}
    }
}

function Write-HostsFileSafely([string]$Content, [bool]$Silent = $false) {
    Restore-DefaultDataBasePath

    $randSuffix = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $tmpHosts   = Join-Path $DefaultEtcDir "hosts.exele.$PID.$randSuffix.tmp"
    $bytes      = $Utf8NoBom.GetBytes($Content)

    try {
        $fs = New-Object System.IO.FileStream(
            $tmpHosts,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Close()
        }

        if (Test-Path -LiteralPath $HostsPath) {
            try {
                $existingHostsAcl = Get-Acl -LiteralPath $HostsPath -ErrorAction SilentlyContinue
                if ($existingHostsAcl -is [System.Security.AccessControl.FileSecurity]) {
                    Set-Acl -LiteralPath $tmpHosts -AclObject $existingHostsAcl -ErrorAction SilentlyContinue
                }
            } catch {}
        }

        $swapped = $false
        $lastErr = 0
        $delays = @(60, 120, 220, 360, 520, 750)
        for ($attempt = 0; $attempt -lt 6; $attempt++) {
            if (Test-Path -LiteralPath $HostsPath) {
                try {
                    $hItem = Get-Item -LiteralPath $HostsPath -Force -ErrorAction SilentlyContinue
                    if ($hItem -and $hItem.IsReadOnly) { $hItem.IsReadOnly = $false }
                } catch {}
            }
            $winErr = 0
            if ([ExeleInternal.ExeleNative]::MoveFileAtomic($tmpHosts, $HostsPath, [ref]$winErr)) {
                $swapped = $true
                break
            }
            $lastErr = $winErr
            if ($attempt -lt 5) { Start-Sleep -Milliseconds $delays[$attempt] }
        }

        if (-not $swapped) {
            throw (New-Object System.IO.IOException("Atomic MoveFileEx swap failed for '$HostsPath' (Win32 error $lastErr)."))
        }

        ipconfig /flushdns | Out-Null
    } finally {
        if (Test-Path -LiteralPath $tmpHosts) {
            Remove-Item -LiteralPath $tmpHosts -Force -ErrorAction SilentlyContinue
        }
    }
}

function Ensure-TrackedPolicyKey([string]$RegPath, [System.Collections.Generic.HashSet[string]]$CreatedSet) {
    $prefix = "HKLM:\SOFTWARE\Policies\"
    if (-not $RegPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        if (-not (Test-Path -LiteralPath $RegPath)) {
            New-Item -Path $RegPath -Force | Out-Null
            [void]$CreatedSet.Add($RegPath)
        }
        return
    }
    $rel = $RegPath.Substring($prefix.Length)
    $parts = $rel.Split([char[]]@('\'), [System.StringSplitOptions]::RemoveEmptyEntries)
    $cursor = "HKLM:\SOFTWARE\Policies"
    foreach ($seg in $parts) {
        $cursor = "$cursor\$seg"
        if (-not (Test-Path -LiteralPath $cursor)) {
            New-Item -Path $cursor -Force | Out-Null
            [void]$CreatedSet.Add($cursor)
        }
    }
}

function Test-RegistryValueExists([string]$RegPath, [string]$ValueName) {
    if (-not (Test-Path -LiteralPath $RegPath)) { return $false }
    $subKeyPath = $RegPath -replace '^HKLM:\\', ''
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subKeyPath, $false)
    if ($null -eq $rk) { return $false }
    try {
        return ($null -ne $rk.GetValue($ValueName, $null))
    } finally {
        $rk.Close()
    }
}

function Sync-BrowserDohPolicies([bool]$ShouldEnforce, [bool]$Silent = $false, [bool]$PersistState = $true) {
    $st = @{ AdultEnabled = $true; RawSha256 = ""; DohManagedValues = [string[]]@(); DohCreatedKeys = [string[]]@() }
    if (Test-Path -LiteralPath $StateFile) {
        try { $st = Load-AdultState } catch {}
    }

    $managedValues = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($mv in @($st.DohManagedValues)) {
        if (-not [string]::IsNullOrWhiteSpace($mv)) { [void]$managedValues.Add($mv) }
    }
    $createdKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ck in @($st.DohCreatedKeys)) {
        if (-not [string]::IsNullOrWhiteSpace($ck)) { [void]$createdKeys.Add($ck) }
    }

    if ($ShouldEnforce) {
        if (-not $Silent) {
            Write-Host "[*] Syncing reversible browser DNS-over-HTTPS (DoH) policies..." -ForegroundColor Cyan
        }
        $chromiumPolPaths = @(
            "HKLM:\SOFTWARE\Policies\Google\Chrome",
            "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave",
            "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
            "HKLM:\SOFTWARE\Policies\Chromium"
        )
        foreach ($regPath in $chromiumPolPaths) {
            try {
                if (Test-RegistryValueExists -RegPath $regPath -ValueName "DnsOverHttpsTemplates") {
                    continue
                }
                $token = "$regPath|DnsOverHttpsMode"
                $valExists = Test-RegistryValueExists -RegPath $regPath -ValueName "DnsOverHttpsMode"
                if ($valExists -and (-not $managedValues.Contains($token))) {
                    continue
                }
                Ensure-TrackedPolicyKey -RegPath $regPath -CreatedSet $createdKeys
                Set-ItemProperty -LiteralPath $regPath -Name "DnsOverHttpsMode" -Value "off" -Type String -Force
                [void]$managedValues.Add($token)
            } catch {}
        }

        try {
            $ffDohPath = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
            $hasEnterpriseFf = (Test-RegistryValueExists -RegPath $ffDohPath -ValueName "ProviderURL") -and (-not $createdKeys.Contains($ffDohPath))
            if (-not $hasEnterpriseFf) {
                $ffSpecs = @(
                    @{ Name = "Enabled"; Val = 0 },
                    @{ Name = "Locked";  Val = 1 }
                )
                foreach ($spec in $ffSpecs) {
                    $tok = "$ffDohPath|$($spec.Name)"
                    $exists = Test-RegistryValueExists -RegPath $ffDohPath -ValueName $spec.Name
                    if (-not $exists -or $managedValues.Contains($tok)) {
                        Ensure-TrackedPolicyKey -RegPath $ffDohPath -CreatedSet $createdKeys
                        Set-ItemProperty -LiteralPath $ffDohPath -Name $spec.Name -Value ([int]$spec.Val) -Type DWord -Force
                        [void]$managedValues.Add($tok)
                    }
                }
            }
        } catch {}
    } else {
        if (-not $Silent -and ($managedValues.Count -gt 0 -or $createdKeys.Count -gt 0)) {
            Write-Host "[*] Removing Exele-managed browser DoH policies..." -ForegroundColor Cyan
        }
        foreach ($tok in @($managedValues)) {
            $sepIdx = $tok.LastIndexOf('|')
            if ($sepIdx -le 0) { continue }
            $rPath = $tok.Substring(0, $sepIdx)
            $vName = $tok.Substring($sepIdx + 1)
            try {
                if (Test-RegistryValueExists -RegPath $rPath -ValueName $vName) {
                    $curVal = (Get-ItemProperty -LiteralPath $rPath -Name $vName -ErrorAction SilentlyContinue).$vName
                    $isExeleVal = (
                        ($vName -eq "DnsOverHttpsMode" -and [string]$curVal -eq "off") -or
                        ($vName -eq "Enabled" -and [int]$curVal -eq 0) -or
                        ($vName -eq "Locked" -and [int]$curVal -eq 1)
                    )
                    if ($isExeleVal) {
                        Remove-ItemProperty -LiteralPath $rPath -Name $vName -Force -ErrorAction SilentlyContinue
                    }
                }
            } catch {}
        }
        $managedValues.Clear()

        $keyList = New-Object System.Collections.Generic.List[string]
        foreach ($k in $createdKeys) { [void]$keyList.Add($k) }
        $keyArr = $keyList.ToArray()
        [System.Array]::Sort($keyArr, [System.Comparison[string]]{ param($a, $b) $b.Length.CompareTo($a.Length) })

        foreach ($kPath in $keyArr) {
            try {
                if (Test-Path -LiteralPath $kPath) {
                    $subPath = $kPath -replace '^HKLM:\\', ''
                    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subPath, $false)
                    $isEmpty = $false
                    if ($null -ne $rk) {
                        try {
                            $isEmpty = ($rk.ValueCount -eq 0 -and $rk.SubKeyCount -eq 0)
                        } finally {
                            $rk.Close()
                        }
                    }
                    if ($isEmpty) {
                        Remove-Item -LiteralPath $kPath -Force -ErrorAction SilentlyContinue
                    }
                }
            } catch {}
        }
        $createdKeys.Clear()
    }

    if ($PersistState -and (Test-Path -LiteralPath $StateDir)) {
        $mvArr = ConvertTo-SortedStringArray -Collection $managedValues
        $ckArr = ConvertTo-SortedStringArray -Collection $createdKeys
        Save-AdultState -AdultEnabled $st.AdultEnabled -RawSha256 $st.RawSha256 -DohManagedValues $mvArr -DohCreatedKeys $ckArr
    }
}

function Apply-AuthorizedHostsState([bool]$AdultEnabled, [hashtable]$SocialCfg, [bool]$Silent = $false) {
    $seal = Get-EntropySealInfo
    if ($seal.Sealed) { $AdultEnabled = $true }
    if ($SocialCfg.Enabled -and (-not (Test-HasSocialPassword))) {
        $SocialCfg = @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
    }

    if (-not $Silent) {
        Write-Host "[*] Applying authorized blocklists to Windows hosts file..." -ForegroundColor Cyan
    }

    $createdSync = $false
    $syncMutex = New-CrossSessionMutex -MutexName $HostsSyncMutexName -InitiallyOwned $false -CreatedNew ([ref]$createdSync)
    $acquiredSync = $false
    try {
        try {
            $acquiredSync = $syncMutex.WaitOne(15000)
        } catch [System.Threading.AbandonedMutexException] {
            $acquiredSync = $true
        }
        if (-not $acquiredSync) {
            throw "Timed out waiting for Global\ExeleHostsSyncMutex."
        }

        Ensure-OriginalHostsBackup

        $adultSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($AdultEnabled) {
            $adultSet = Build-AdultHostSetFromSnapshot
        }
        $socialSet = Build-BlockedSocialHostnames -SocialCfg $SocialCfg

        $protectedUnion = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($null -ne $adultSet -and $adultSet.Count -gt 0) { $protectedUnion.UnionWith($adultSet) }
        if ($null -ne $socialSet -and $socialSet.Count -gt 0) { $protectedUnion.UnionWith($socialSet) }

        $currentHosts = Read-HostsFileSafely
        $cleanBase = Replace-OrRemoveBlock -HostsText $currentHosts -StartM $StartMarker -EndM $EndMarker -NewBlockText $null
        $cleanBase = Replace-OrRemoveBlock -HostsText $cleanBase -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $null
        $cleanBase = Strip-BypassOverrideLines -BaseHostsText $cleanBase -ProtectedHosts $protectedUnion

        $finalHosts = $cleanBase
        if ($AdultEnabled -and $adultSet.Count -gt 0) {
            $adultBlock = Format-HostsMarkerBlock -HostSet $adultSet -StartM $StartMarker -EndM $EndMarker
            $finalHosts = Replace-OrRemoveBlock -HostsText $finalHosts -StartM $StartMarker -EndM $EndMarker -NewBlockText $adultBlock
        }
        if ($SocialCfg.Enabled -and $socialSet.Count -gt 0) {
            $socialBlock = Format-HostsMarkerBlock -HostSet $socialSet -StartM $SocialStartMarker -EndM $SocialEndMarker
            $finalHosts = Replace-OrRemoveBlock -HostsText $finalHosts -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $socialBlock
        }

        Write-HostsFileSafely -Content $finalHosts -Silent $Silent

        $rawSha = ""
        if (Test-Path -LiteralPath $LockedRawFile) {
            $rawSha = Get-StringSha256Hex -Text (Read-ProtectedTextFile -Path $LockedRawFile -ThrowOnContention $false)
        }
        Save-AdultState -AdultEnabled $AdultEnabled -RawSha256 $rawSha
        Sync-BrowserDohPolicies -ShouldEnforce ($AdultEnabled -or $SocialCfg.Enabled) -Silent $Silent -PersistState $true

        return @{ AdultCount = [int]$adultSet.Count; SocialCount = [int]$socialSet.Count }
    } finally {
        if ($acquiredSync) {
            try { $syncMutex.ReleaseMutex() } catch {}
        }
        if ($syncMutex) { $syncMutex.Dispose() }
    }
}

# --- Zero-Allocation Idle Self-Healing Watcher Daemon (-Watcher Mode) ---
function Invoke-CompactGc {
    try {
        [System.Runtime.GCSettings]::LargeObjectHeapCompactionMode = [System.Runtime.GCLargeObjectHeapCompactionMode]::CompactOnce
        [System.GC]::Collect(2, [System.GCCollectionMode]::Forced, $true, $true)
    } catch {
        [System.GC]::Collect()
    }
}

function Start-HostsWatcherDaemon {
    $createdWatcher = $false
    $watcherMutex = $null
    $ownsWatcherMutex = $false
    try {
        $watcherMutex = New-CrossSessionMutex -MutexName $WatcherMutexName -InitiallyOwned $false -CreatedNew ([ref]$createdWatcher)
        try {
            $ownsWatcherMutex = $watcherMutex.WaitOne(0)
        } catch [System.Threading.AbandonedMutexException] {
            $ownsWatcherMutex = $true
        }
        if (-not $ownsWatcherMutex) { return }
    } catch {
        if ($watcherMutex) { $watcherMutex.Dispose() }
        return
    }

    $syncCreated = $false
    $syncMutex = $null
    $fsw = $null

    try {
        Initialize-StateDir
        $syncMutex = New-CrossSessionMutex -MutexName $HostsSyncMutexName -InitiallyOwned $false -CreatedNew ([ref]$syncCreated)

        $sealLatch         = $false
        $sealBackupJson    = ""
        $lastSealLen       = [int64]-1
        $lastSealTicks     = [int64]-1
        $cachedConfigStamp = ""
        $adultEnabled      = $true
        $socialCfg         = @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
        $expectedAdultSha  = ""
        $expectedSocialSha = ""
        $protectedUnion    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        $lastHostsLen      = [int64]-1
        $lastHostsTicks    = [int64]-1
        $lastDbHealthy     = $false

        $fsw = New-Object System.IO.FileSystemWatcher($DefaultEtcDir, "hosts")
        $fsw.Filter = "hosts"
        $fsw.IncludeSubdirectories = $false
        $fsw.NotifyFilter = ([System.IO.NotifyFilters]::FileName -bor [System.IO.NotifyFilters]::LastWrite -bor [System.IO.NotifyFilters]::Size -bor [System.IO.NotifyFilters]::Security)
        $fsw.EnableRaisingEvents = $true

        while ($true) {
            $skipWait = $false
            try {
                $syncHeld = $false
                try {
                    try {
                        $syncHeld = $syncMutex.WaitOne(0)
                    } catch [System.Threading.AbandonedMutexException] {
                        $syncHeld = $true
                    }
                    if (-not $syncHeld) {
                        $skipWait = $true
                    } else {
                        $sealItem = Get-Item -LiteralPath $SealFile -Force -ErrorAction SilentlyContinue
                        if ($null -eq $sealItem) {
                            if ($sealLatch -and (-not [string]::IsNullOrEmpty($sealBackupJson))) {
                                Write-ProtectedTextFile -Path $SealFile -Text $sealBackupJson -ReadOnly $true
                                $sealItem = Get-Item -LiteralPath $SealFile -Force -ErrorAction SilentlyContinue
                                if ($sealItem) {
                                    $lastSealLen   = $sealItem.Length
                                    $lastSealTicks = $sealItem.LastWriteTimeUtc.Ticks
                                }
                            } else {
                                $lastSealLen   = [int64]-1
                                $lastSealTicks = [int64]-1
                            }
                        } elseif ($sealItem.Length -ne $lastSealLen -or $sealItem.LastWriteTimeUtc.Ticks -ne $lastSealTicks) {
                            $diskSeal = Get-EntropySealInfo
                            if ($diskSeal.Sealed) {
                                $sealLatch = $true
                                $sealBackupJson = $diskSeal.RawJson
                                $lastSealLen   = $sealItem.Length
                                $lastSealTicks = $sealItem.LastWriteTimeUtc.Ticks
                            } elseif ($sealLatch -and (-not [string]::IsNullOrEmpty($sealBackupJson))) {
                                Write-ProtectedTextFile -Path $SealFile -Text $sealBackupJson -ReadOnly $true
                                $sealItem = Get-Item -LiteralPath $SealFile -Force -ErrorAction SilentlyContinue
                                if ($sealItem) {
                                    $lastSealLen   = $sealItem.Length
                                    $lastSealTicks = $sealItem.LastWriteTimeUtc.Ticks
                                }
                            } else {
                                $lastSealLen   = $sealItem.Length
                                $lastSealTicks = $sealItem.LastWriteTimeUtc.Ticks
                            }
                        }

                        $sbStamp = New-Object System.Text.StringBuilder 160
                        [void]$sbStamp.Append($sealLatch).Append('|')
                        foreach ($cf in @($SealFile, $LockedRawFile, $LockedSocialFile, $SocialConfigFile, $StateFile)) {
                            if (Test-Path -LiteralPath $cf) {
                                $fi = Get-Item -LiteralPath $cf -Force -ErrorAction SilentlyContinue
                                if ($fi) {
                                    [void]$sbStamp.Append($fi.Length).Append(':').Append($fi.LastWriteTimeUtc.Ticks).Append('|')
                                } else {
                                    [void]$sbStamp.Append("err|")
                                }
                            } else {
                                [void]$sbStamp.Append("none|")
                            }
                        }
                        $nowStamp = $sbStamp.ToString()

                        if ($nowStamp -ne $cachedConfigStamp) {
                            $loadedSt  = Load-AdultState
                            $loadedSoc = Load-SocialConfig
                            $effectiveAdult = $(if ($sealLatch) { $true } else { [bool]$loadedSt.AdultEnabled })

                            if ($sealLatch -and (-not $loadedSt.AdultEnabled)) {
                                Save-AdultState -AdultEnabled $true -RawSha256 $loadedSt.RawSha256
                            }
                            if ($effectiveAdult -and (-not (Test-Path -LiteralPath $LockedRawFile))) {
                                Sync-LockedDomainSnapshots -Silent $true -Force $true
                            }

                            $adultEnabled = $effectiveAdult
                            $socialCfg    = $loadedSoc

                            $newProtected = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                            if ($adultEnabled) {
                                $tmpAdultSet = Build-AdultHostSetFromSnapshot
                                $tmpAdultBlk = Format-HostsMarkerBlock -HostSet $tmpAdultSet -StartM $StartMarker -EndM $EndMarker
                                $expectedAdultSha = Get-StringSha256Hex -Text $tmpAdultBlk
                                if ($tmpAdultSet.Count -gt 0) { $newProtected.UnionWith($tmpAdultSet) }
                                $tmpAdultSet = $null
                                $tmpAdultBlk = $null
                            } else {
                                $expectedAdultSha = ""
                            }

                            if ($socialCfg.Enabled) {
                                $tmpSocSet = Build-BlockedSocialHostnames -SocialCfg $socialCfg
                                if ($tmpSocSet.Count -gt 0) {
                                    $tmpSocBlk = Format-HostsMarkerBlock -HostSet $tmpSocSet -StartM $SocialStartMarker -EndM $SocialEndMarker
                                    $expectedSocialSha = Get-StringSha256Hex -Text $tmpSocBlk
                                    $newProtected.UnionWith($tmpSocSet)
                                    $tmpSocBlk = $null
                                } else {
                                    $expectedSocialSha = ""
                                }
                                $tmpSocSet = $null
                            } else {
                                $expectedSocialSha = ""
                            }

                            $protectedUnion    = $newProtected
                            $cachedConfigStamp = $nowStamp
                            $lastHostsLen      = [int64]-1
                            $lastHostsTicks    = [int64]-1
                            Invoke-CompactGc
                        }

                        if ($adultEnabled -or $socialCfg.Enabled) {
                            $dbOk = Test-IsDataBasePathHealthy
                            $hostsItem = Get-Item -LiteralPath $HostsPath -Force -ErrorAction SilentlyContinue

                            $metadataUnchanged = (
                                $dbOk -and
                                $lastDbHealthy -and
                                ($null -ne $hostsItem) -and
                                ($hostsItem.Length -eq $lastHostsLen) -and
                                ($hostsItem.LastWriteTimeUtc.Ticks -eq $lastHostsTicks)
                            )

                            if (-not $metadataUnchanged) {
                                $needsHeal = (-not $dbOk) -or ($null -eq $hostsItem)
                                $liveHosts = $null

                                if ($null -ne $hostsItem) {
                                    $liveHosts = Read-HostsFileSafely

                                    $liveAdultSha = [ExeleInternal.ExeleFastEngine]::ComputeMarkerSectionSha256($liveHosts, $StartMarker, $EndMarker)
                                    if ($adultEnabled -and (-not [string]::IsNullOrEmpty($expectedAdultSha))) {
                                        if ($liveAdultSha -ne $expectedAdultSha) { $needsHeal = $true }
                                    } elseif (-not [string]::IsNullOrEmpty($liveAdultSha)) {
                                        $needsHeal = $true
                                    }

                                    if (-not $needsHeal) {
                                        $liveSocSha = [ExeleInternal.ExeleFastEngine]::ComputeMarkerSectionSha256($liveHosts, $SocialStartMarker, $SocialEndMarker)
                                        if ($socialCfg.Enabled -and (-not [string]::IsNullOrEmpty($expectedSocialSha))) {
                                            if ($liveSocSha -ne $expectedSocialSha) { $needsHeal = $true }
                                        } elseif (-not [string]::IsNullOrEmpty($liveSocSha)) {
                                            $needsHeal = $true
                                        }
                                    }

                                    if (-not $needsHeal -and (Test-HasBypassOverrideLines -HostsText $liveHosts -ProtectedHosts $protectedUnion)) {
                                        $needsHeal = $true
                                    }
                                }

                                if ($needsHeal) {
                                    if ($null -eq $liveHosts) {
                                        $liveHosts = Read-HostsFileSafely
                                    }
                                    $cleanBase = Replace-OrRemoveBlock -HostsText $liveHosts -StartM $StartMarker -EndM $EndMarker -NewBlockText $null
                                    $cleanBase = Replace-OrRemoveBlock -HostsText $cleanBase -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $null
                                    $cleanBase = Strip-BypassOverrideLines -BaseHostsText $cleanBase -ProtectedHosts $protectedUnion

                                    $rebuilt = $cleanBase
                                    if ($adultEnabled -and (-not [string]::IsNullOrEmpty($expectedAdultSha))) {
                                        $healAdultSet = Build-AdultHostSetFromSnapshot
                                        $healAdultBlk = Format-HostsMarkerBlock -HostSet $healAdultSet -StartM $StartMarker -EndM $EndMarker
                                        $rebuilt = Replace-OrRemoveBlock -HostsText $rebuilt -StartM $StartMarker -EndM $EndMarker -NewBlockText $healAdultBlk
                                        $healAdultSet = $null
                                        $healAdultBlk = $null
                                    }
                                    if ($socialCfg.Enabled -and (-not [string]::IsNullOrEmpty($expectedSocialSha))) {
                                        $healSocSet = Build-BlockedSocialHostnames -SocialCfg $socialCfg
                                        $healSocBlk = Format-HostsMarkerBlock -HostSet $healSocSet -StartM $SocialStartMarker -EndM $SocialEndMarker
                                        $rebuilt = Replace-OrRemoveBlock -HostsText $rebuilt -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $healSocBlk
                                        $healSocSet = $null
                                        $healSocBlk = $null
                                    }

                                    Write-HostsFileSafely -Content $rebuilt -Silent $true
                                    Sync-BrowserDohPolicies -ShouldEnforce $true -Silent $true -PersistState $true
                                    $rebuilt = $null
                                    $liveHosts = $null
                                    Invoke-CompactGc

                                    $hostsItem = Get-Item -LiteralPath $HostsPath -Force -ErrorAction SilentlyContinue
                                    $dbOk = Test-IsDataBasePathHealthy
                                }

                                if ($null -ne $hostsItem -and $dbOk) {
                                    $lastHostsLen   = $hostsItem.Length
                                    $lastHostsTicks = $hostsItem.LastWriteTimeUtc.Ticks
                                    $lastDbHealthy  = $true
                                } else {
                                    $lastHostsLen   = [int64]-1
                                    $lastHostsTicks = [int64]-1
                                    $lastDbHealthy  = $false
                                }
                            }
                        }
                    }
                } finally {
                    if ($syncHeld) {
                        try { $syncMutex.ReleaseMutex() } catch {}
                    }
                }

                if ($skipWait) {
                    Start-Sleep -Milliseconds 350
                    continue
                }

                $waitRes = $fsw.WaitForChanged([System.IO.WatcherChangeTypes]::All, 4000)
                if (-not $waitRes.TimedOut) {
                    Start-Sleep -Milliseconds 400
                }
            } catch {
                Start-Sleep -Seconds 2
            }
        }
    } finally {
        if ($fsw) { $fsw.Dispose() }
        if ($syncMutex) { $syncMutex.Dispose() }
        if ($watcherMutex) {
            if ($ownsWatcherMutex) {
                try { $watcherMutex.ReleaseMutex() } catch {}
            }
            $watcherMutex.Dispose()
        }
    }
}

# --- Launcher Registration, Background Services & Clean Uninstall ---
function Update-MachinePathDirectory([string]$TargetDir, [bool]$AddEntry) {
    $rk = $null
    try {
        $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($SessionEnvRegSubKey, $true)
        if ($null -eq $rk) { return }
        $rawPath = [string]$rk.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $segments = $rawPath.Split([char[]]@(';'), [System.StringSplitOptions]::RemoveEmptyEntries)
        $kept = New-Object System.Collections.Generic.List[string]
        $found = $false
        $normTarget = $TargetDir.TrimEnd('\')

        foreach ($seg in $segments) {
            $trimmedSeg = $seg.Trim()
            if ([string]::IsNullOrEmpty($trimmedSeg)) { continue }
            if ($trimmedSeg.TrimEnd('\').Equals($normTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
                $found = $true
                if ($AddEntry) { [void]$kept.Add($TargetDir) }
            } else {
                [void]$kept.Add($trimmedSeg)
            }
        }

        $changed = $false
        if ($AddEntry -and (-not $found)) {
            [void]$kept.Add($TargetDir)
            $changed = $true
        } elseif ((-not $AddEntry) -and $found) {
            $changed = $true
        }

        if ($changed) {
            $newPath = [string]::Join(";", $kept.ToArray())
            $rk.SetValue("Path", $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
            [ExeleInternal.ExeleNative]::BroadcastEnvironmentChange()
        }
    } catch {} finally {
        if ($rk) { $rk.Close() }
    }
}

function Register-ExeleCliLauncher {
    Initialize-StateDir
    if (Test-Path -LiteralPath $LegacySystem32Shim) {
        Remove-Item -LiteralPath $LegacySystem32Shim -Force -ErrorAction SilentlyContinue
    }

    $shimBody = "@echo off`r`n`"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -ExecutionPolicy Bypass -File `"%ProgramData%\Exele\exele.ps1`" %*`r`n"
    Write-ProtectedTextFile -Path $CliShimPath -Text $shimBody -ReadOnly $true

    try {
        if (-not (Test-Path -LiteralPath $AppPathsReg)) {
            New-Item -Path $AppPathsReg -Force | Out-Null
        }
        Set-ItemProperty -LiteralPath $AppPathsReg -Name "(Default)" -Value $CliShimPath -Type String -Force
        Set-ItemProperty -LiteralPath $AppPathsReg -Name "Path" -Value $BinDir -Type String -Force
    } catch {}

    Update-MachinePathDirectory -TargetDir $BinDir -AddEntry $true
    if ($env:Path -notlike "*$BinDir*") {
        $env:Path = "$env:Path;$BinDir"
    }
}

function Stop-RunningWatcherProcesses {
    try {
        Stop-ScheduledTask -TaskName $WatcherTaskName -ErrorAction SilentlyContinue
    } catch {}

    try {
        $cimProcs = Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'pwsh.exe'" -ErrorAction SilentlyContinue
        foreach ($p in $cimProcs) {
            if ([int]$p.ProcessId -eq $PID) { continue }
            $cmd = [string]$p.CommandLine
            if (-not [string]::IsNullOrEmpty($cmd) -and
                $cmd.IndexOf("exele.ps1", [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -and
                $cmd.IndexOf("-Watcher", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {}

    for ($i = 0; $i -lt 15; $i++) {
        if (-not (Test-IsWatcherRunning)) { break }
        Start-Sleep -Milliseconds 150
    }
}

function Get-RunningScriptPayload {
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $txt = Read-ProtectedTextFile -Path $PSCommandPath -ThrowOnContention $false
        if (-not [string]::IsNullOrWhiteSpace($txt)) { return $txt }
    }
    if (-not [string]::IsNullOrWhiteSpace($script:CurrentScriptSource)) {
        return $script:CurrentScriptSource
    }
    if (Test-Path -LiteralPath $LocalScript) {
        return (Read-ProtectedTextFile -Path $LocalScript -ThrowOnContention $false)
    }
    return $null
}

function Install-BackgroundServices([bool]$Silent = $false) {
    Initialize-StateDir
    try {
        $scriptUpdated = $false
        $srcPayload = Get-RunningScriptPayload
        if (-not [string]::IsNullOrWhiteSpace($srcPayload) -and ($srcPayload.IndexOf("Start-HostsWatcherDaemon", [System.StringComparison]::Ordinal) -ge 0)) {
            $newHash = Get-StringSha256Hex -Text $srcPayload
            $oldHash = ""
            if (Test-Path -LiteralPath $LocalScript) {
                $existingTxt = Read-ProtectedTextFile -Path $LocalScript -ThrowOnContention $false
                $oldHash = Get-StringSha256Hex -Text $existingTxt
            }
            if ($newHash -ne $oldHash) {
                Write-ProtectedTextFile -Path $LocalScript -Text $srcPayload -ReadOnly $true
                $scriptUpdated = $true
            }
        }

        Register-ExeleCliLauncher

        $winPsExe  = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest

        # 1. Exele-AutoUpdate (Hardened Startup + Weekly Sunday 03:00 AM GitHub Sync)
        $syncAction   = New-ScheduledTaskAction -Execute $winPsExe -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$LocalScript`" -NonInteractive"
        $trigWeekly   = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 3am
        $trigStartup  = New-ScheduledTaskTrigger -AtStartup
        $syncSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RunOnlyIfNetworkAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
        Register-ScheduledTask -TaskName $TaskName -Action $syncAction -Trigger @($trigWeekly, $trigStartup) -Principal $principal -Settings $syncSettings -Force | Out-Null

        # 2. Exele-Watcher (Continuous Zero-Alloc Self-Healing Daemon + 5-Min Watchdog)
        $watchAction   = New-ScheduledTaskAction -Execute $winPsExe -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$LocalScript`" -Watcher"
        $trigBootWatch = New-ScheduledTaskTrigger -AtStartup
        $trigWatchdog  = $null
        try {
            $trigWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
        } catch {
            $trigWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 9999)
        }
        $watchSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $WatcherTaskName -Action $watchAction -Trigger @($trigBootWatch, $trigWatchdog) -Principal $principal -Settings $watchSettings -Force | Out-Null

        if ($scriptUpdated -and (Test-IsWatcherRunning)) {
            Stop-RunningWatcherProcesses
        }

        if (-not (Test-IsWatcherRunning)) {
            Start-ScheduledTask -TaskName $WatcherTaskName -ErrorAction SilentlyContinue
            for ($w = 0; $w -lt 15; $w++) {
                if (Test-IsWatcherRunning) { break }
                Start-Sleep -Milliseconds 200
            }
        }

        if (-not $Silent) {
            Write-Host "[+] Registered & started self-healing daemon ($WatcherTaskName) + weekly sync ($TaskName)." -ForegroundColor Green
        }
    } catch {
        if (-not $Silent) {
            Write-Host "[!] Could not register Scheduled Tasks: $_" -ForegroundColor Yellow
        }
    }
}

function Invoke-ExeleUninstall {
    $seal = Get-EntropySealInfo
    if ($seal.Sealed) {
        Write-Host "[-] Behavioral Adult Entropy Seal ($($seal.Fingerprint)) is forged. Exele Uninstall is permanently locked." -ForegroundColor Red
        return $false
    }

    if (Test-HasSocialPassword) {
        Write-Host "[*] Social Media Lock password is active. Verify password to authorize Uninstall:" -ForegroundColor Yellow
        if (-not (Confirm-SocialPassword -VerifyOnly $true)) {
            Write-Host "[-] Authorization failed. Uninstall aborted." -ForegroundColor Red
            return $false
        }
    }

    if (-not $NonInteractive -and [Environment]::UserInteractive -and (-not $Force)) {
        $ans = ([string](Read-Host "Type UNINSTALL in all caps to completely remove Exele and restore hosts/policies")).Trim()
        if ($ans -cne "UNINSTALL") {
            Write-Host "[*] Uninstall cancelled." -ForegroundColor Yellow
            return $false
        }
    }

    Write-Host "`n[*] Uninstalling Exele and restoring system defaults..." -ForegroundColor Cyan

    Stop-RunningWatcherProcesses
    foreach ($tn in @($WatcherTaskName, $TaskName)) {
        try {
            Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
        } catch {}
    }

    $createdSync = $false
    $syncMutex = New-CrossSessionMutex -MutexName $HostsSyncMutexName -InitiallyOwned $false -CreatedNew ([ref]$createdSync)
    $heldSync = $false
    try {
        try {
            $heldSync = $syncMutex.WaitOne(10000)
        } catch [System.Threading.AbandonedMutexException] {
            $heldSync = $true
        }

        Restore-DefaultDataBasePath

        if (Test-Path -LiteralPath $HostsPath) {
            $liveHosts = Read-HostsFileSafely
            $cleaned = Replace-OrRemoveBlock -HostsText $liveHosts -StartM $StartMarker -EndM $EndMarker -NewBlockText $null
            $cleaned = Replace-OrRemoveBlock -HostsText $cleaned -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $null
            $emptySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $cleaned = Strip-BypassOverrideLines -BaseHostsText $cleaned -ProtectedHosts $emptySet
            Write-HostsFileSafely -Content $cleaned -Silent $true
        }

        Sync-BrowserDohPolicies -ShouldEnforce $false -Silent $false -PersistState $false
    } finally {
        if ($heldSync) {
            try { $syncMutex.ReleaseMutex() } catch {}
        }
        if ($syncMutex) { $syncMutex.Dispose() }
    }

    try {
        if (Test-Path -LiteralPath $AppPathsReg) {
            Remove-Item -LiteralPath $AppPathsReg -Force -ErrorAction SilentlyContinue
        }
    } catch {}
    Update-MachinePathDirectory -TargetDir $BinDir -AddEntry $false
    if (Test-Path -LiteralPath $LegacySystem32Shim) {
        Remove-Item -LiteralPath $LegacySystem32Shim -Force -ErrorAction SilentlyContinue
    }

    try {
        $mpPref = Get-MpPreference -ErrorAction SilentlyContinue
        if ($mpPref -and $mpPref.ExclusionPath) {
            foreach ($exPath in @($LegacyAltEtcDir, $StateDir, $HostsPath)) {
                if ($mpPref.ExclusionPath -contains $exPath) {
                    Remove-MpPreference -ExclusionPath $exPath -ErrorAction SilentlyContinue
                }
            }
        }
    } catch {}

    if (Test-Path -LiteralPath $StateDir) {
        try {
            Get-ChildItem -LiteralPath $StateDir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
                try { if ($_.IsReadOnly) { $_.IsReadOnly = $false } } catch {}
            }
            Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction Stop
        } catch {
            $cmdExe = Join-Path $env:SystemRoot "System32\cmd.exe"
            Start-Process -FilePath $cmdExe -WindowStyle Hidden -ArgumentList @("/c", "ping 127.0.0.1 -n 3 >nul & attrib -r -s -h `"$StateDir\*`" /s /d >nul 2>&1 & rmdir /s /q `"$StateDir`" >nul 2>&1") -ErrorAction SilentlyContinue
        }
    }

    Write-Host "[+] Exele has been cleanly uninstalled. Hosts, browser policies, tasks, and App Paths restored." -ForegroundColor Green
    return $true
}

function Invoke-ExeleApplyPipeline([bool]$AdultEnabled, [hashtable]$SocialCfg, [bool]$ForceSync = $false) {
    if (-not (Test-Path -LiteralPath $SocialConfigFile)) {
        Save-SocialConfig -Enabled $SocialCfg.Enabled -AllowedNums $SocialCfg.AllowedNums
    }

    Sync-LockedDomainSnapshots -Silent $false -Force $ForceSync
    $counts = Apply-AuthorizedHostsState -AdultEnabled $AdultEnabled -SocialCfg $SocialCfg -Silent $false
    Install-BackgroundServices -Silent $false

    $sealNow   = Get-EntropySealInfo
    $stateNow  = Load-AdultState
    $watchNow  = Test-IsWatcherRunning
    $blockedCt = $(if ($SocialCfg.Enabled) { 18 - @($SocialCfg.AllowedNums).Count } else { 0 })
    $dohActive = ($stateNow.AdultEnabled -or $SocialCfg.Enabled)

    $adultSummary = $(if ($stateNow.AdultEnabled) { ("{0:N0} verified hostnames BLOCKED" -f $counts.AdultCount) } else { "OFF (Unsealed Switch)" })
    $sealSummary  = $(if ($sealNow.Sealed) { "PERMANENTLY SEALED ($($sealNow.Fingerprint))" } else { "Unsealed (Switchable)" })
    $watchSummary = $(if ($watchNow) { "ACTIVE (Exele-Watcher zero-alloc daemon)" } else { "SCHEDULED (Exele-Watcher starting in background)" })
    $socSummary   = $(if ($SocialCfg.Enabled) { ("{0} / 18 categories BLOCKED ({1:N0} social hostnames)" -f $blockedCt, $counts.SocialCount) } else { "0 / 18 categories BLOCKED (Adult-Only)" })
    $dohSummary   = $(if ($dohActive) { "ENFORCED (Tracked & Reversible)" } else { "RELEASED (Browser Organization Policies Cleared)" })

    Write-Host "`n[+] Exele Windows v$ExeleVersion Configuration Applied!" -ForegroundColor Green
    Write-Host "    Adult Content : $adultSummary"
    Write-Host "    Entropy Seal  : $sealSummary"
    Write-Host "    Hosts Watcher : $watchSummary"
    Write-Host "    Social Media  : $socSummary"
    Write-Host "    Browser DoH   : $dohSummary"
    Write-Host "    Quick Reopen  : Press Win+R and type 'exele' anytime"
}

function Wait-ReturnToMenu {
    if ($NonInteractive -or (-not [Environment]::UserInteractive)) { return $false }
    Write-Host ""
    $nav = ([string](Read-Host "Press Enter to return to main menu (or type 0 to exit)")).Trim()
    if ($nav -eq "0" -or $nav.Equals("q", [System.StringComparison]::OrdinalIgnoreCase) -or $nav.Equals("exit", [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    return $true
}

function Test-CliSwitchValidation {
    if ($EnableAdult -and $DisableAdult) {
        Write-Host "[-] Conflicting CLI switches: -EnableAdult and -DisableAdult cannot be used together." -ForegroundColor Red
        return $false
    }
    $wantsDisableSoc = ($AdultOnly -or $RemoveSocial -or $Mode -eq 3)
    $wantsEnableSoc  = ($WithSocial -or $PSBoundParameters.ContainsKey("AllowSocial") -or $Mode -eq 2)
    if ($wantsDisableSoc -and $wantsEnableSoc) {
        Write-Host "[-] Conflicting CLI switches: cannot combine -AdultOnly/-RemoveSocial/-Mode 3 with -WithSocial/-AllowSocial/-Mode 2." -ForegroundColor Red
        return $false
    }
    if ($Uninstall -and ($Mode -gt 0 -or $AdultOnly -or $WithSocial -or $RemoveSocial -or $PSBoundParameters.ContainsKey("AllowSocial") -or $SealAdult -or $EnableAdult -or $DisableAdult)) {
        Write-Host "[-] Conflicting CLI switches: -Uninstall cannot be combined with configuration/blocking switches." -ForegroundColor Red
        return $false
    }
    if ($PSBoundParameters.ContainsKey("AllowSocial")) {
        if ([string]::IsNullOrWhiteSpace($AllowSocial)) {
            Write-Host "[-] -AllowSocial requires one or more category numbers between 1 and 18 (e.g. -AllowSocial '1,5')." -ForegroundColor Red
            return $false
        }
        $checkAllow = Parse-SocialCategoryInput -RawText $AllowSocial
        if ($checkAllow.Nums.Length -eq 0 -or $checkAllow.HasInvalid) {
            Write-Host "[-] Invalid -AllowSocial value '$AllowSocial'. Specify valid category numbers 1..18 separated by commas." -ForegroundColor Red
            return $false
        }
    }
    return $true
}

# ==============================================================================
# MAIN EXECUTION ROUTER
# ==============================================================================
if ($Watcher) {
    Start-HostsWatcherDaemon
    exit 0
}

try {
    if (-not (Test-CliSwitchValidation)) {
        exit 1
    }

    if ($Uninstall) {
        if (Invoke-ExeleUninstall) {
            $global:ExeleCleanInteractiveExit = $true
            exit 0
        }
        exit 1
    }

    Initialize-StateDir

    $adultState = Load-AdultState
    $sealInfo   = Get-EntropySealInfo
    $socialCfg  = Load-SocialConfig

    $hasExplicitCliFlags = (
        $Mode -gt 0 -or
        $AdultOnly -or
        $WithSocial -or
        $RemoveSocial -or
        $PSBoundParameters.ContainsKey("AllowSocial") -or
        $SealAdult -or
        $DisableAdult -or
        $EnableAdult -or
        $Force
    )

    if ($NonInteractive -and (-not $hasExplicitCliFlags)) {
        Sync-LockedDomainSnapshots -Silent $true -Force $true
        [void](Apply-AuthorizedHostsState -AdultEnabled $adultState.AdultEnabled -SocialCfg $socialCfg -Silent $true)
        Install-BackgroundServices -Silent $true
        exit 0
    }

    if ($hasExplicitCliFlags) {
        if ($DisableAdult) {
            if ($sealInfo.Sealed) {
                Write-Host "[-] Behavioral Adult Entropy Seal ($($sealInfo.Fingerprint)) is active. Adult blocking cannot be turned off." -ForegroundColor Red
                exit 1
            }
            $adultState.AdultEnabled = $false
            Write-Host "[*] Unsealed Adult Content switch flipped to OFF." -ForegroundColor Yellow
        } elseif ($EnableAdult) {
            $adultState.AdultEnabled = $true
            Write-Host "[*] Adult Content switch flipped to ON." -ForegroundColor Green
        }

        if ($SealAdult) {
            if (-not (Invoke-CryptographicEntropySeal)) { exit 1 }
            $sealInfo = Get-EntropySealInfo
            $adultState.AdultEnabled = $true
        }

        if ($AdultOnly -or $RemoveSocial -or $Mode -eq 3) {
            if (-not (Confirm-SocialPassword -VerifyOnly $true)) {
                Write-Host "[-] Authorization failed. Social Media Lock settings were not changed." -ForegroundColor Red
                exit 1
            }
            $socialCfg = @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
            Save-SocialConfig -Enabled $false -AllowedNums ([int[]]@(1..18))
        } elseif ($WithSocial -or $PSBoundParameters.ContainsKey("AllowSocial") -or $Mode -eq 2) {
            if (-not (Confirm-SocialPassword -VerifyOnly $false)) {
                Write-Host "[-] Authorization failed. Social Media Lock settings were not changed." -ForegroundColor Red
                exit 1
            }
            $parsedAllow = [int[]]@()
            if ($PSBoundParameters.ContainsKey("AllowSocial")) {
                $parsedAllow = (Parse-SocialCategoryInput -RawText $AllowSocial).Nums
            }
            $enableFlag = ($parsedAllow.Length -lt 18)
            $socialCfg = @{ Enabled = $enableFlag; AllowedNums = $(if ($enableFlag) { $parsedAllow } else { [int[]]@(1..18) }) }
            Save-SocialConfig -Enabled $socialCfg.Enabled -AllowedNums $socialCfg.AllowedNums
        }

        $forceDownload = ($Force -or $Mode -eq 1 -or (-not (Test-Path -LiteralPath $LockedRawFile)))
        Invoke-ExeleApplyPipeline -AdultEnabled $adultState.AdultEnabled -SocialCfg $socialCfg -ForceSync $forceDownload
        exit 0
    }

    # Interactive Persistent Controller Menu [0-6]
    while ($true) {
        $adultState = Load-AdultState
        $sealInfo   = Get-EntropySealInfo
        $socialCfg  = Load-SocialConfig

        $adultBadge = $(if ($adultState.AdultEnabled) { "ACTIVE (Verified raw_domains.txt)" } else { "OFF (Unsealed Switch)" })
        $sealBadge  = $(if ($sealInfo.Sealed) { "PERMANENTLY SEALED ($($sealInfo.Fingerprint))" } else { "UNSEALED (Switchable)" })
        $watchBadge = $(if (Test-IsWatcherRunning) { "RUNNING (Exele-Watcher)" } else { "READY TO START" })
        $blockedNow = $(if ($socialCfg.Enabled) { 18 - @($socialCfg.AllowedNums).Count } else { 0 })
        $pwdBadge   = $(if (Test-HasSocialPassword) { "PASSWORD LOCKED" } else { "SET PASSWORD ON FIRST ENABLE" })

        Write-Host "`n==========================================================================" -ForegroundColor Cyan
        Write-Host "  Exele Windows Self-Healing Blocker & Atomic Social Locker (v$ExeleVersion)" -ForegroundColor White
        Write-Host "  Adult Content Blocklist : $adultBadge" -ForegroundColor $(if ($adultState.AdultEnabled) { "Green" } else { "Yellow" })
        Write-Host "  Adult Behavioral Seal   : $sealBadge" -ForegroundColor $(if ($sealInfo.Sealed) { "Cyan" } else { "Yellow" })
        Write-Host "  Hosts Self-Healing Watch: $watchBadge" -ForegroundColor $(if ($watchBadge.StartsWith("RUNNING", [System.StringComparison]::Ordinal)) { "Green" } else { "Yellow" })
        Write-Host "  Social Media (1-18)     : $blockedNow / 18 Blocked [$pwdBadge]" -ForegroundColor Yellow
        Write-Host "==========================================================================" -ForegroundColor Cyan
        Write-Host "  [1] Sync Latest Blocklists from GitHub & Apply Now"
        Write-Host "  [2] Configure Social Media & Video Atomization [1-18] (Password Locked)"
        Write-Host "  [3] Turn OFF All Social Media Blocking - Adult-Only (Password Locked)"
        if ($sealInfo.Sealed) {
            Write-Host "  [4] Adult On/Off Switch [LOCKED PERMANENTLY BY ENTROPY SEAL]" -ForegroundColor DarkGray
            Write-Host "  [5] Behavioral Entropy Seal [ALREADY FORGED]" -ForegroundColor DarkGray
            Write-Host "  [6] Uninstall Exele [LOCKED PERMANENTLY BY ENTROPY SEAL]" -ForegroundColor DarkGray
        } else {
            $nextToggle = $(if ($adultState.AdultEnabled) { "Turn OFF" } else { "Turn ON" })
            Write-Host "  [4] Flip Unsealed Adult Blocklist Switch ($nextToggle)"
            Write-Host "  [5] Forge Permanent Behavioral Entropy Seal (Locks Adult Switch & Uninstall)"
            Write-Host "  [6] Clean Uninstall Exele (Restore Hosts, Browser Policies & Remove Tasks)"
        }
        Write-Host "  [0] Exit"
        Write-Host "==========================================================================" -ForegroundColor Cyan

        $choice = ([string](Read-Host "Select an option [0-6]")).Trim()
        if ([string]::IsNullOrEmpty($choice)) { continue }

        if ($choice -eq "0" -or $choice.Equals("q", [System.StringComparison]::OrdinalIgnoreCase) -or $choice.Equals("exit", [System.StringComparison]::OrdinalIgnoreCase)) {
            $global:ExeleCleanInteractiveExit = $true
            Write-Host "[+] Exiting Exele. Background configuration remains in place." -ForegroundColor Cyan
            break
        }
        elseif ($choice -eq "1") {
            Invoke-ExeleApplyPipeline -AdultEnabled $adultState.AdultEnabled -SocialCfg $socialCfg -ForceSync $true
            if (-not (Wait-ReturnToMenu)) {
                $global:ExeleCleanInteractiveExit = $true
                break
            }
        }
        elseif ($choice -eq "2") {
            if (-not (Confirm-SocialPassword -VerifyOnly $false)) {
                Write-Host "[-] Authorization failed. Social Media Lock settings were not changed." -ForegroundColor Red
                if (-not (Wait-ReturnToMenu)) {
                    $global:ExeleCleanInteractiveExit = $true
                    break
                }
                continue
            }
            $menuResult = Show-AtomicSocialMenu -CurrentCfg $socialCfg
            if (-not $menuResult.Cancelled) {
                $socialCfg = @{
                    Enabled     = [bool]$menuResult.Enabled
                    AllowedNums = [int[]]@($menuResult.AllowedNums)
                }
                Save-SocialConfig -Enabled $socialCfg.Enabled -AllowedNums $socialCfg.AllowedNums
                Invoke-ExeleApplyPipeline -AdultEnabled $adultState.AdultEnabled -SocialCfg $socialCfg -ForceSync $false
                if (-not (Wait-ReturnToMenu)) {
                    $global:ExeleCleanInteractiveExit = $true
                    break
                }
            }
        }
        elseif ($choice -eq "3") {
            if (-not (Confirm-SocialPassword -VerifyOnly $true)) {
                Write-Host "[-] Authorization failed. Social Media Lock settings were not changed." -ForegroundColor Red
                if (-not (Wait-ReturnToMenu)) {
                    $global:ExeleCleanInteractiveExit = $true
                    break
                }
                continue
            }
            $socialCfg = @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
            Save-SocialConfig -Enabled $false -AllowedNums ([int[]]@(1..18))
            Invoke-ExeleApplyPipeline -AdultEnabled $adultState.AdultEnabled -SocialCfg $socialCfg -ForceSync $false
            if (-not (Wait-ReturnToMenu)) {
                $global:ExeleCleanInteractiveExit = $true
                break
            }
        }
        elseif ($choice -eq "4") {
            if ($sealInfo.Sealed) {
                Write-Host "[-] Behavioral Adult Entropy Seal ($($sealInfo.Fingerprint)) is active. Adult blocking cannot be turned off." -ForegroundColor Red
                if (-not (Wait-ReturnToMenu)) {
                    $global:ExeleCleanInteractiveExit = $true
                    break
                }
                continue
            }
            $newAdult = (-not $adultState.AdultEnabled)
            $stateWord = $(if ($newAdult) { "ON" } else { "OFF" })
            Write-Host "[*] Unsealed Adult Content switch flipped to $stateWord." -ForegroundColor Yellow
            Invoke-ExeleApplyPipeline -AdultEnabled $newAdult -SocialCfg $socialCfg -ForceSync $false
            if (-not (Wait-ReturnToMenu)) {
                $global:ExeleCleanInteractiveExit = $true
                break
            }
        }
        elseif ($choice -eq "5") {
            if ($sealInfo.Sealed) {
                Write-Host "[*] Behavioral Adult Entropy Seal is already active ($($sealInfo.Fingerprint))." -ForegroundColor Cyan
                if (-not (Wait-ReturnToMenu)) {
                    $global:ExeleCleanInteractiveExit = $true
                    break
                }
                continue
            }
            if (Invoke-CryptographicEntropySeal) {
                Invoke-ExeleApplyPipeline -AdultEnabled $true -SocialCfg $socialCfg -ForceSync $false
            }
            if (-not (Wait-ReturnToMenu)) {
                $global:ExeleCleanInteractiveExit = $true
                break
            }
        }
        elseif ($choice -eq "6") {
            if (Invoke-ExeleUninstall) {
                if ($env:EXELE_ELEVATED_WRAPPER -and (-not $NonInteractive)) {
                    Invoke-InteractivePause "Press Enter to close"
                }
                $global:ExeleCleanInteractiveExit = $true
                break
            }
            if (-not (Wait-ReturnToMenu)) {
                $global:ExeleCleanInteractiveExit = $true
                break
            }
        }
        else {
            Write-Host "[-] Invalid selection '$choice'. Enter a number from 0 to 6." -ForegroundColor Yellow
        }
    }
} catch {
    Write-Host "`n[-] Exele encountered an error: $_" -ForegroundColor Red
    if ($_.InvocationInfo -and $_.InvocationInfo.PositionMessage) {
        Write-Host $_.InvocationInfo.PositionMessage -ForegroundColor Yellow
    }
    if (-not $env:EXELE_ELEVATED_WRAPPER) {
        Invoke-InteractivePause "Press Enter to close"
    }
}
