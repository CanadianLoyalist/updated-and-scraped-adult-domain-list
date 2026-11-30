<#
.SYNOPSIS
  FamilyShield Standalone Windows Client (v7 - Raw Domains Only + Zero-Lag Windows DNS)
  Repository: https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list
#>
param(
    [int]$Mode = 0,
    [switch]$AdultOnly,
    [switch]$WithSocial,
    [switch]$RemoveSocial,
    [switch]$Uninstall,
    [switch]$Force,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# 1. Self-Elevate to Administrator if not already running as Admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[*] Requesting Administrator privileges..." -ForegroundColor Yellow
    $argStr = ""
    if ($Mode -gt 0) { $argStr += " -Mode $Mode" }
    if ($AdultOnly) { $argStr += " -AdultOnly" }
    if ($WithSocial) { $argStr += " -WithSocial" }
    if ($RemoveSocial) { $argStr += " -RemoveSocial" }
    if ($Uninstall) { $argStr += " -Uninstall" }
    if ($Force) { $argStr += " -Force" }

    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        $cmd = "& `"$PSCommandPath`"$argStr; Read-Host `"`nPress Enter to close`""
    } else {
        $scriptUrl = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/familyshield.ps1"
        $cmd = "irm '$scriptUrl' | Out-File `"$env:TEMP\familyshield.ps1`" -Encoding UTF8; & `"$env:TEMP\familyshield.ps1`"$argStr; Read-Host `"`nPress Enter to close`""
    }
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"$cmd`""
    exit
}

# Constants & Paths
$GitHubRawBase     = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main"
$RawDomainsUrl     = "$GitHubRawBase/raw_domains.txt"
$SocialDomainsUrl  = "$GitHubRawBase/social_media_domains.txt"
$ScriptSelfUrl     = "$GitHubRawBase/familyshield.ps1"

$DefaultEtcDir = "$env:SystemRoot\System32\drivers\etc"
$HostsPath     = "$DefaultEtcDir\hosts"
$StateDir      = "$env:ProgramData\FamilyShield"
$AltEtcDir     = "$StateDir\etc"
$StateFile     = "$StateDir\state.json"
$LocalScript   = "$StateDir\familyshield.ps1"
$TaskName      = "FamilyShield-AutoUpdate"
$TcpParamsReg  = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"

$StartMarker       = "# >>> ADULT BLOCKLIST START >>>"
$EndMarker         = "# <<< ADULT BLOCKLIST END <<<"
$SocialStartMarker = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
$SocialEndMarker   = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

$FallbackSocialDomains = @(
    "facebook.com","m.facebook.com","web.facebook.com","fb.com","fb.me","fb.watch","fbcdn.net",
    "instagram.com","i.instagram.com","cdninstagram.com","ig.me","instagr.am","threads.net","threads.com",
    "messenger.com","m.me","whatsapp.com","web.whatsapp.com","wa.me","meta.com",
    "x.com","mobile.x.com","twitter.com","mobile.twitter.com","t.co","twimg.com","tweetdeck.com","nitter.net","xcancel.com",
    "tiktok.com","m.tiktok.com","vt.tiktok.com","vm.tiktok.com","tiktokv.com","tiktokcdn.com","musical.ly","lemon8-app.com","capcut.com",
    "youtube.com","m.youtube.com","music.youtube.com","youtu.be","ytimg.com","googlevideo.com","youtube-nocookie.com","youtubekids.com","invidious.io","yewtu.be","piped.video",
    "reddit.com","old.reddit.com","new.reddit.com","sh.reddit.com","m.reddit.com","redd.it","i.redd.it","v.redd.it","redditmedia.com","teddit.net",
    "snapchat.com","web.snapchat.com","snap.com","sc-cdn.net","bitmoji.com",
    "discord.com","discordapp.com","cdn.discordapp.com","media.discordapp.net","discord.gg","discord.new",
    "twitch.tv","m.twitch.tv","clips.twitch.tv","ttvnw.net","jtvnw.net","kick.com",
    "vimeo.com","dailymotion.com","dai.ly","rumble.com","bitchute.com","odysee.com","bilibili.com","streamable.com",
    "pinterest.com","pin.it","pinimg.com","pinterest.ca","pinterest.co.uk","tumblr.com","tmblr.co","imgur.com","i.imgur.com","giphy.com","tenor.com","9gag.com","ifunny.co","flickr.com","deviantart.com",
    "bsky.app","bsky.social","mastodon.social","lemmy.world","truthsocial.com","gab.com","gettr.com","parler.com","minds.com","warpcast.com",
    "linkedin.com","quora.com","medium.com","substack.com","patreon.com","wattpad.com","archiveofourown.org","ao3.org",
    "telegram.org","web.telegram.org","t.me","signal.org","wechat.com","line.me","kakao.com","viber.com","kik.com","skype.com","guilded.gg","element.io",
    "vk.com","ok.ru","weibo.com","xiaohongshu.com","bereal.com","nextdoor.com","4chan.org","4channel.org","pixiv.net",
    "tinder.com","bumble.com","badoo.com","hinge.co","match.com","okcupid.com","pof.com","eharmony.com","grindr.com"
)

function Write-HostsFileSafely([string]$Content) {
    try {
        Add-MpPreference -ExclusionPath $DefaultEtcDir -ErrorAction SilentlyContinue
        Add-MpPreference -ExclusionPath $AltEtcDir -ErrorAction SilentlyContinue
    } catch {}

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    # Step 1: Try direct shared FileStream write first
    try {
        $bytes = $utf8NoBom.GetBytes($Content)
        $fs = New-Object System.IO.FileStream($HostsPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::Write, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $fs.SetLength(0)
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
        $fs.Close()
        Set-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -Value "%SystemRoot%\System32\drivers\etc" -Type ExpandString -Force -ErrorAction SilentlyContinue
        return
    } catch {
        Write-Host "[*] Breaking active Windows DNS lock via Registry DataBasePath redirect..." -ForegroundColor Yellow
    }

    # Step 2: Redirect Windows TCP/IP DataBasePath in Registry to force svchost/Dnscache to release the lock
    if (-not (Test-Path $AltEtcDir)) {
        New-Item -Path $AltEtcDir -ItemType Directory -Force | Out-Null
    }
    foreach ($sysFile in @("protocol", "services", "networks", "lmhosts.sam")) {
        if ((Test-Path "$DefaultEtcDir\$sysFile") -and -not (Test-Path "$AltEtcDir\$sysFile")) {
            Copy-Item -Path "$DefaultEtcDir\$sysFile" -Destination "$AltEtcDir\$sysFile" -Force -ErrorAction SilentlyContinue
        }
    }

    [System.IO.File]::WriteAllText("$AltEtcDir\hosts", $Content, $utf8NoBom)
    Set-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -Value $AltEtcDir -Type ExpandString -Force
    ipconfig /flushdns | Out-Null

    for ($i = 0; $i -lt 6; $i++) {
        Start-Sleep -Milliseconds 350
        try {
            [System.IO.File]::WriteAllText($HostsPath, $Content, $utf8NoBom)
            Set-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -Value "%SystemRoot%\System32\drivers\etc" -Type ExpandString -Force
            ipconfig /flushdns | Out-Null
            Write-Host "[+] Default hosts file unlocked and updated cleanly." -ForegroundColor Green
            return
        } catch {}
    }

    Write-Host "[+] Active Windows DNS redirected to clean hosts file at $AltEtcDir\hosts (zero lock contention)." -ForegroundColor Green
}

function Read-HostsFileSafely {
    $activeDir = (Get-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -ErrorAction SilentlyContinue).DataBasePath
    $targetHosts = $(if ($activeDir -and (Test-Path "$activeDir\hosts")) { "$activeDir\hosts" } else { $HostsPath })
    if (-not (Test-Path $targetHosts)) {
        return "# Windows Hosts File`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
    }
    try {
        $fs = New-Object System.IO.FileStream($targetHosts, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        $txt = $sr.ReadToEnd()
        $sr.Close()
        $fs.Close()
        return $txt
    } catch {
        return "# Windows Hosts File`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
    }
}

function Repair-And-Optimize-WindowsDns {
    Write-Host "[*] Optimizing Windows DNS Client (Dnscache) and Browser Registry Policies..." -ForegroundColor Cyan

    # 1. Ensure Dnscache is ENABLED (Start = 2 / Automatic)
    $dnsCacheSvc = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache"
    if (Test-Path $dnsCacheSvc) {
        Set-ItemProperty -Path $dnsCacheSvc -Name "Start" -Value 2 -Type DWord -Force
    }

    $winDnsParams = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"
    if (-not (Test-Path $winDnsParams)) { New-Item -Path $winDnsParams -Force | Out-Null }
    Set-ItemProperty -Path $winDnsParams -Name "EnableAutoDoh" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $winDnsParams -Name "MaxCacheTtl" -Value 86400 -Type DWord -Force -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $winDnsParams -Name "MaxNegativeCacheTtl" -Value 5 -Type DWord -Force -ErrorAction SilentlyContinue

    try {
        $svc = Get-Service -Name "Dnscache" -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            Start-Service -Name "Dnscache" -ErrorAction SilentlyContinue
        }
    } catch {}

    # 2. Disable Browser DNS-over-HTTPS (DoH) & remove BuiltInDnsClientEnabled=0 bottleneck
    $chromiumPolicies = @(
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave",
        "HKLM:\SOFTWARE\Policies\Chromium"
    )
    foreach ($regPath in $chromiumPolicies) {
        if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
        Set-ItemProperty -Path $regPath -Name "DnsOverHttpsMode" -Value "off" -Type String -Force
        Remove-ItemProperty -Path $regPath -Name "BuiltInDnsClientEnabled" -ErrorAction SilentlyContinue
    }

    # 3. Disable Firefox DNS-over-HTTPS (DoH) via Windows Registry Policy
    $ffPolicyPath = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
    if (-not (Test-Path $ffPolicyPath)) { New-Item -Path $ffPolicyPath -Force | Out-Null }
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox" -Name "DisableAppUpdate" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $ffPolicyPath -Name "Enabled" -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $ffPolicyPath -Name "Locked" -Value 1 -Type DWord -Force
}

function Fetch-UrlText([string]$Url, [bool]$Optional = $false) {
    try {
        $wc = New-Object System.Net.WebClient
        $wc.Encoding = [System.Text.Encoding]::UTF8
        $wc.Headers.Add("User-Agent", "FamilyShield-Windows-Client/7.0")
        return $wc.DownloadString($Url)
    } catch {
        if (-not $Optional) {
            Write-Host "[-] Could not fetch $Url : $_" -ForegroundColor Red
        }
        return $null
    }
}

function Replace-OrRemoveBlock([string]$HostsText, [string]$StartM, [string]$EndM, [string]$NewBlockText) {
    $sIdx = $HostsText.IndexOf($StartM)
    $eIdx = $HostsText.IndexOf($EndM)
    if ($sIdx -ge 0 -and $eIdx -gt $sIdx) {
        $before = $HostsText.Substring(0, $sIdx).TrimEnd()
        $after  = $HostsText.Substring($eIdx + $EndM.Length).TrimStart("`r", "`n")
        if (-not [string]::IsNullOrEmpty($NewBlockText)) {
            return $before + "`r`n`r`n" + $NewBlockText + ($(if ($after) { "`r`n" + $after } else { "" }))
        } else {
            return $before + ($(if ($after) { "`r`n" + $after } else { "`r`n" }))
        }
    } else {
        if (-not [string]::IsNullOrEmpty($NewBlockText)) {
            return $HostsText.TrimEnd() + "`r`n`r`n" + $NewBlockText + "`r`n"
        }
        return $HostsText
    }
}

function Install-WeeklyAutoUpdate([int]$SelectedMode) {
    if (-not (Test-Path $StateDir)) { New-Item -Path $StateDir -ItemType Directory -Force | Out-Null }
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Copy-Item -Path $PSCommandPath -Destination $LocalScript -Force
    } else {
        $latestScript = Fetch-UrlText -Url $ScriptSelfUrl -Optional $true
        if ($latestScript) {
            [System.IO.File]::WriteAllText($LocalScript, $latestScript, [System.Text.Encoding]::UTF8)
        }
    }

    $modeNum = $(if ($SelectedMode -eq 2) { 2 } else { 1 })
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$LocalScript`" -Mode $modeNum -NonInteractive"
    $triggerWeekly = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 3am
    $triggerBoot   = New-ScheduledTaskTrigger -AtStartup
    $principal     = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings      = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($triggerWeekly, $triggerBoot) -Principal $principal -Settings $settings -Force | Out-Null
    Write-Host "[+] Weekly automatic updates configured in Task Scheduler ($TaskName, Mode: $modeNum)." -ForegroundColor Green
}

$hostsContent = Read-HostsFileSafely
$socialCurrentlyActive = ($hostsContent.Contains($SocialStartMarker) -and $hostsContent.Contains($SocialEndMarker))
$adultCurrentlyActive  = ($hostsContent.Contains($StartMarker) -and $hostsContent.Contains($EndMarker))

# Determine mode
$selectedMode = 0
if ($Uninstall -or $Mode -eq 4) { $selectedMode = 4 }
elseif ($WithSocial -or $Mode -eq 2) { $selectedMode = 2 }
elseif ($RemoveSocial -or $Mode -eq 3) { $selectedMode = 3 }
elseif ($AdultOnly -or $Mode -eq 1) { $selectedMode = 1 }
elseif ($NonInteractive) { $selectedMode = $(if ($socialCurrentlyActive) { 2 } else { 1 }) }
else {
    $statusStr = $(if ($socialCurrentlyActive) { "ACTIVE (Social Media is currently BLOCKED)" } else { "INACTIVE (Adult-Only mode)" })
    Write-Host "`n====================================================================" -ForegroundColor Cyan
    Write-Host "  FamilyShield Windows Blocklist Configuration Menu (v7)" -ForegroundColor White
    Write-Host "  Current Social Media Block Status: $statusStr" -ForegroundColor Yellow
    Write-Host "====================================================================" -ForegroundColor Cyan
    Write-Host "  [1] Block Adult Content ONLY (Verified raw_domains.txt Blocklist)"
    Write-Host "  [2] Block Adult Content + Social Media & Video Sites"
    Write-Host "      (Meta/FB/IG/Threads/WhatsApp, X/Twitter, TikTok, YouTube,"
    Write-Host "       Reddit, Snapchat, Discord, Twitch, Kick, Pinterest, etc.)"
    Write-Host "  [3] Remove Social Media Block (Keep Adult Content Blocked)"
    Write-Host "  [4] Emergency Repair / Reset Windows Hosts & Restore Default DNS"
    Write-Host "====================================================================" -ForegroundColor Cyan
    $choice = Read-Host "Select an option [1-4] (Press Enter to keep current setting)"
    switch ($choice.Trim()) {
        "1" { $selectedMode = 1 }
        "2" { $selectedMode = 2 }
        "3" { $selectedMode = 3 }
        "4" { $selectedMode = 4 }
        default { $selectedMode = $(if ($socialCurrentlyActive) { 2 } else { 1 }) }
    }
}

Repair-And-Optimize-WindowsDns

# Option 4: Emergency Reset / Uninstall
if ($selectedMode -eq 4) {
    Write-Host "[*] Redirecting and resetting Windows hosts file..." -ForegroundColor Yellow
    $cleanDefault = "# Windows Hosts File`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
    Write-HostsFileSafely -Content $cleanDefault
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    ipconfig /flushdns | Out-Null
    Write-Host "[+] Windows hosts file unlocked and restored to clean defaults! Webpages will load instantly now." -ForegroundColor Green
    exit
}

# Fast Path: Mode 3 (Remove Social Media Block while keeping Adult Content blocked)
if ($selectedMode -eq 3 -and $adultCurrentlyActive -and -not $Force) {
    Write-Host "[*] Removing Social Media & Video blocklist from Windows hosts file..." -ForegroundColor Cyan
    $newHosts = Replace-OrRemoveBlock -HostsText $hostsContent -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $null
    Write-HostsFileSafely -Content $newHosts
    Install-WeeklyAutoUpdate -SelectedMode 1
    ipconfig /flushdns | Out-Null
    Write-Host "[+] Social Media block removed! Adult Content remains blocked." -ForegroundColor Green
    exit
}

Write-Host "[*] Downloading verified active adult domains (raw_domains.txt) from GitHub..." -ForegroundColor Cyan
$rawText = Fetch-UrlText -Url $RawDomainsUrl

if (-not $rawText) {
    Write-Host "[-] Could not reach GitHub to download raw_domains.txt. Check your internet connection." -ForegroundColor Red
    exit 1
}

# Use ONLY raw_domains.txt (verified real adult domains) so Windows Dnscache runs with 0% CPU overhead
$baseDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($line in $rawText.Split([char[]]@("`r", "`n"), [System.StringSplitOptions]::RemoveEmptyEntries)) {
    $d = $line.Trim().ToLowerInvariant()
    if (-not $d -or $d.StartsWith("#")) { continue }
    if ($d.StartsWith("http://")) { $d = $d.Substring(7) }
    elseif ($d.StartsWith("https://")) { $d = $d.Substring(8) }
    $slashIdx = $d.IndexOfAny([char[]]@('/', '?', '#', ':'))
    if ($slashIdx -ge 0) { $d = $d.Substring(0, $slashIdx) }
    $d = $d.Trim('.',' ','!','	',',',';')
    if ($d.StartsWith("www.")) { $d = $d.Substring(4) }
    if ($d.Length -gt 3 -and $d.Contains(".")) {
        [void]$baseDomains.Add($d)
    }
}

$uniqueHostnames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($d in $baseDomains) {
    [void]$uniqueHostnames.Add($d)
    [void]$uniqueHostnames.Add("www.$d")
}

Write-Host "[*] Loaded $($baseDomains.Count.ToString('N0')) verified base domains ($($uniqueHostnames.Count.ToString('N0')) total hostnames with www)." -ForegroundColor Green

# Build Adult block text using direct C# array offset (9 domains per line)
$sortedAdult = [string[]]::new($uniqueHostnames.Count)
$uniqueHostnames.CopyTo($sortedAdult)
[System.Array]::Sort($sortedAdult, [System.StringComparer]::Ordinal)

$sbAdult = [System.Text.StringBuilder]::new($uniqueHostnames.Count * 22)
[void]$sbAdult.AppendLine($StartMarker)
$totalAdult = $sortedAdult.Length
for ($i = 0; $i -lt $totalAdult; $i += 9) {
    $count = [Math]::Min(9, $totalAdult - $i)
    $chunk = [string]::Join(" ", $sortedAdult, $i, $count)
    [void]$sbAdult.Append("0.0.0.0`t").AppendLine($chunk)
}
[void]$sbAdult.Append($EndMarker)

$cleanBaseHosts = Replace-OrRemoveBlock -HostsText $hostsContent -StartM $StartMarker -EndM $EndMarker -NewBlockText $null
$cleanBaseHosts = Replace-OrRemoveBlock -HostsText $cleanBaseHosts -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $null

$newHostsContent = Replace-OrRemoveBlock -HostsText $cleanBaseHosts -StartM $StartMarker -EndM $EndMarker -NewBlockText $sbAdult.ToString()

# Handle Social Media Mode
if ($selectedMode -eq 2) {
    $socialSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $FallbackSocialDomains) { [void]$socialSet.Add($d.ToLowerInvariant()) }
    $remoteSocial = Fetch-UrlText -Url $SocialDomainsUrl -Optional $true
    if ($remoteSocial) {
        foreach ($sLine in $remoteSocial.Split([char[]]@("`r", "`n"), [System.StringSplitOptions]::RemoveEmptyEntries)) {
            $sd = $sLine.Trim().ToLowerInvariant()
            if ($sd -and -not $sd.StartsWith("#") -and $sd.Contains(".")) {
                [void]$socialSet.Add($sd)
            }
        }
    }
    $expandedSocial = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $socialSet) {
        [void]$expandedSocial.Add($d)
        if (-not $d.StartsWith("www.")) { [void]$expandedSocial.Add("www.$d") }
        if (($d.Split('.').Length -eq 2) -and -not ($d.StartsWith("m.") -or $d.StartsWith("api.") -or $d.StartsWith("cdn."))) {
            [void]$expandedSocial.Add("m.$d")
        }
    }

    Write-Host "[*] Applying Social Media & Video blocklist ($($expandedSocial.Count.ToString('N0')) hostnames)..." -ForegroundColor Cyan
    $sortedSocial = [string[]]::new($expandedSocial.Count)
    $expandedSocial.CopyTo($sortedSocial)
    [System.Array]::Sort($sortedSocial, [System.StringComparer]::Ordinal)

    $sbSocial = [System.Text.StringBuilder]::new()
    [void]$sbSocial.AppendLine($SocialStartMarker)
    $totalSocial = $sortedSocial.Length
    for ($i = 0; $i -lt $totalSocial; $i += 9) {
        $count = [Math]::Min(9, $totalSocial - $i)
        $chunk = [string]::Join(" ", $sortedSocial, $i, $count)
        [void]$sbSocial.Append("0.0.0.0`t").AppendLine($chunk)
    }
    [void]$sbSocial.Append($SocialEndMarker)

    $newHostsContent = Replace-OrRemoveBlock -HostsText $newHostsContent -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $sbSocial.ToString()
}

Write-Host "[*] Writing blocklist to Windows hosts file..." -ForegroundColor Cyan
Write-HostsFileSafely -Content $newHostsContent

Install-WeeklyAutoUpdate -SelectedMode $selectedMode
ipconfig /flushdns | Out-Null

Write-Host "`n[+] FamilyShield Windows Setup Complete!" -ForegroundColor Green
if ($selectedMode -eq 2) {
    Write-Host "    Both ADULT CONTENT ($($uniqueHostnames.Count.ToString('N0')) verified hostnames) and SOCIAL MEDIA / VIDEO sites are now blocked." -ForegroundColor Green
} else {
    Write-Host "    ADULT CONTENT ($($uniqueHostnames.Count.ToString('N0')) verified hostnames) is now blocked (Social Media is unblocked)." -ForegroundColor Green
}
