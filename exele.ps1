<#
.SYNOPSIS
    Exele Standalone Windows Client (v9.2 - Self-Healing Hosts Watcher, Entropy Seal & 1-18 Social Locker)
    Repository: https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list
#>
param(
    [int]$Mode = 0,
    [switch]$AdultOnly,
    [switch]$WithSocial,
    [switch]$RemoveSocial,
    [string]$AllowSocial = "",
    [switch]$SealAdult,
    [switch]$DisableAdult,
    [switch]$EnableAdult,
    [switch]$Watcher,
    [switch]$Force,
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# 1. Self-Elevate to Administrator using Base64 -EncodedCommand (immune to spaces, parentheses & MotW)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[*] Requesting Administrator privileges..." -ForegroundColor Yellow
    $argList = New-Object System.Collections.Generic.List[string]
    if ($Mode -gt 0)      { $argList.Add("-Mode $Mode") }
    if ($AdultOnly)      { $argList.Add("-AdultOnly") }
    if ($WithSocial)     { $argList.Add("-WithSocial") }
    if ($RemoveSocial)   { $argList.Add("-RemoveSocial") }
    if ($AllowSocial)    {
        $safeAllow = $AllowSocial.Replace("'", "''")
        $argList.Add("-AllowSocial '$safeAllow'")
    }
    if ($SealAdult)      { $argList.Add("-SealAdult") }
    if ($DisableAdult)   { $argList.Add("-DisableAdult") }
    if ($EnableAdult)    { $argList.Add("-EnableAdult") }
    if ($Watcher)        { $argList.Add("-Watcher") }
    if ($Force)          { $argList.Add("-Force") }
    if ($NonInteractive) { $argList.Add("-NonInteractive") }
    $argStr = $(if ($argList.Count -gt 0) { " " + ($argList -join " ") } else { "" })

    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $escapedPath = $PSCommandPath.Replace("'", "''")
        $bootstrap = @"
`$env:EXELE_ELEVATED_WRAPPER = '1'
try {
    Unblock-File -LiteralPath '$escapedPath' -ErrorAction SilentlyContinue
    & '$escapedPath'$argStr
} catch {
    Write-Host "`n[-] Exele encountered an error: `$_" -ForegroundColor Red
    if (`$_.InvocationInfo -and `$_.InvocationInfo.PositionMessage) {
        Write-Host `$_.InvocationInfo.PositionMessage -ForegroundColor Yellow
    }
}
Write-Host ''
[void](Read-Host 'Press Enter to close this window')
"@
    } else {
        $scriptUrl = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1"
        $bootstrap = @"
`$env:EXELE_ELEVATED_WRAPPER = '1'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    `$tmpScript = Join-Path `$env:TEMP 'exele_run.ps1'
    `$wc = New-Object System.Net.WebClient
    `$wc.Encoding = [System.Text.Encoding]::UTF8
    `$wc.Headers.Add('Cache-Control', 'no-cache')
    `$code = `$wc.DownloadString('$scriptUrl?t=' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    [System.IO.File]::WriteAllText(`$tmpScript, `$code, (New-Object System.Text.UTF8Encoding(`$false)))
    & `$tmpScript$argStr
} catch {
    Write-Host "`n[-] Exele encountered an error: `$_" -ForegroundColor Red
    if (`$_.InvocationInfo -and `$_.InvocationInfo.PositionMessage) {
        Write-Host `$_.InvocationInfo.PositionMessage -ForegroundColor Yellow
    }
}
Write-Host ''
[void](Read-Host 'Press Enter to close this window')
"@
    }

    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($bootstrap))
    try {
        Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded)
    } catch {
        Write-Host "[-] Administrator UAC prompt was cancelled or blocked: $_" -ForegroundColor Red
        [void](Read-Host "Press Enter to close")
    }
    exit
}

# Constants & Protected Paths
$GitHubRawBase     = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main"
$RawDomainsUrl     = "$GitHubRawBase/raw_domains.txt"
$SocialDomainsUrl  = "$GitHubRawBase/social_media_domains.txt"
$ScriptSelfUrl     = "$GitHubRawBase/exele.ps1"

$DefaultEtcDir     = "$env:SystemRoot\System32\drivers\etc"
$HostsPath         = "$DefaultEtcDir\hosts"
$StateDir          = "$env:ProgramData\Exele"
$AltEtcDir         = "$StateDir\etc"
$StateFile         = "$StateDir\state.json"
$SealFile          = "$StateDir\entropy_seal.json"
$LockedRawFile     = "$StateDir\raw_domains.txt"
$LockedSocialFile  = "$StateDir\social_media_domains.txt"
$SocialAuthFile    = "$StateDir\social_auth.json"
$SocialConfigFile  = "$StateDir\social_config.json"
$LocalScript       = "$StateDir\exele.ps1"

$TaskName          = "Exele-AutoUpdate"
$WatcherTaskName   = "Exele-Watcher"
$WatcherMutexName  = "Global\ExeleWindowsHostsWatcherMutex"
$TcpParamsReg      = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"

$StartMarker       = "# >>> ADULT BLOCKLIST START >>>"
$EndMarker         = "# <<< ADULT BLOCKLIST END <<<"
$SocialStartMarker = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
$SocialEndMarker   = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

$Utf8NoBom         = New-Object System.Text.UTF8Encoding($false)
$DomainRegex       = [regex]::new('^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$', [System.Text.RegularExpressions.RegexOptions]::Compiled)

$SafeWhitelist = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    "google.com","googleapis.com","gstatic.com","googletagmanager.com",
    "google-analytics.com","googlesyndication.com","googlecode.com",
    "brave.com","duckduckgo.com","bing.com","yahoo.com","yandex.com",
    "mojeek.com","cloudflare.com","cloudflareinsights.com","jsdelivr.net",
    "jquery.com","bootstrapcdn.com","fontawesome.com","rocketcdn.me",
    "w3.org","schema.org","creativecommons.org","osano.com","gtranslate.net",
    "github.com","githubusercontent.com","github.io","gitlab.com",
    "stackoverflow.com","wikipedia.org","wiktionary.org","archive.org",
    "web.archive.org","wordpress.org","wp.com","w.org","pastebin.com",
    "greasyfork.org","openuserjs.org","mozilla.org","firefox.com",
    "getfirefox.com","torproject.org","videolan.org","python.org",
    "apple.com","microsoft.com","live.com","msn.com","proton.me",
    "protonmail.com","nordvpn.com","nordvpn.net","nordcdn.com",
    "expressvpn.com","keepersecurity.com","ccleaner.com","apivoid.com",
    "urlvoid.com","ip2location.com","scamadviser.com",
    "amazon.com","amazon.ca","amzn.to","primevideo.com","walmart.com",
    "homedepot.ca","etsy.com","nytimes.com","theguardian.com","bbc.com",
    "cnn.com","forbes.com","wired.com","theverge.com","techcrunch.com",
    "npr.org","abcnews.com","nypost.com","businessinsider.com","mashable.com",
    "lifehacker.com","pcmag.com","cnet.com","imdb.com","rottentomatoes.com",
    "goodreads.com","steamcommunity.com","soundcloud.com","viki.com",
    "commonsensemedia.org","urbandictionary.com","dictionary.com",
    "merriam-webster.com","cambridge.org","collinsdictionary.com",
    "virgingalactic.ca","virginiadiocese.org","cosmopolitan.com",
    "menshealth.com","glamour.com","askmen.com","rtalabel.org",
    "asacp.org","icra.org","addthis.com","sharethis.com","statcounter.com",
    "alexametrics.com","usefathom.com",
    "youtube.com","youtu.be","ytimg.com","reddit.com","twitter.com",
    "x.com","facebook.com","instagram.com","tiktok.com","linkedin.com",
    "pinterest.com","tumblr.com","imgur.com","medium.com","quora.com",
    "discord.com","discord.gg","discordapp.com","telegram.org","t.me",
    "twitch.tv","vk.com","badoo.com","tinder.com","hinge.co","match.com",
    "zoosk.com","localhost"
), [System.StringComparer]::OrdinalIgnoreCase)

# 18 Atomic Social Media & Video Categories (1-to-1 parity with Exele APK & Linux)
$SocialPlatforms = @(
    @{ Num = 1;  Id = "youtube";             Title = "YouTube (YT, YT Music, YT Kids, Invidious & Piped)";
       Seeds = @("youtube.com","youtu.be","yt.be","ytimg.com","googlevideo.com","youtube-nocookie.com","youtubekids.com","youtubeeducation.com","withyoutube.com","youtubei.googleapis.com","invidious.io","yewtu.be","inv.nadeko.net","invidious.nerdvpn.de","invidious.flokinet.to","invidious.privacyredirect.com","piped.video","pipedapi.kavin.rocks","piped.kavin.rocks") },
    @{ Num = 2;  Id = "instagram";           Title = "Instagram (instagram.com, cdninstagram.com & ig.me)";
       Seeds = @("instagram.com","cdninstagram.com","ig.me","instagr.am","igsonar.com") },
    @{ Num = 3;  Id = "facebook";            Title = "Facebook (facebook.com, fb.watch, fbcdn.net & Meta)";
       Seeds = @("facebook.com","fb.com","fb.me","fb.gg","fb.watch","fbcdn.net","fbsbx.com","fbinfra.net","fbpigeon.com","facebook-hardware.com","connect.facebook.net","meta.com","oculus.com","workplace.com") },
    @{ Num = 4;  Id = "threads";             Title = "Threads (threads.net & threads.com)";
       Seeds = @("threads.net","threads.com") },
    @{ Num = 5;  Id = "whatsapp_messenger";  Title = "WhatsApp & Messenger (whatsapp.com, messenger.com, wa.me & m.me)";
       Seeds = @("whatsapp.com","whatsapp.net","wa.me","messenger.com","m.me","nbabot.net") },
    @{ Num = 6;  Id = "tiktok";              Title = "TikTok, Lemon8 & CapCut (tiktok.com, Douyin, Lemon8 & CapCut)";
       Seeds = @("tiktok.com","tiktokv.com","tiktokcdn.com","tiktokcdn-us.com","tiktokcdn-eu.com","tiktokw.us","ttwstatic.com","musical.ly","muscdn.com","musemuse.cn","byteoversea.com","ibytedtos.com","ibyteimg.com","ipstatp.com","sgsnssdk.com","snssdk.com","amemv.com","toutiao.com","douyin.com","iesdouyin.com","lemon8-app.com","capcut.com") },
    @{ Num = 7;  Id = "twitter_x";           Title = "X / Twitter (x.com, twitter.com, t.co & Nitter mirrors)";
       Seeds = @("x.com","twitter.com","t.co","x.co","twimg.com","twttr.com","twttr.net","tweetdeck.com","periscope.tv","pscp.tv","vine.co","nitter.net","nitter.poast.org","nitter.privacydev.net","nitter.cz","nitter.unixfox.eu","nitter.1d4.us","nitter.kavin.rocks","xcancel.com") },
    @{ Num = 8;  Id = "reddit";              Title = "Reddit (reddit.com, redd.it, Redlib & Teddit)";
       Seeds = @("reddit.com","redd.it","redditmedia.com","redditstatic.com","redditinc.com","redditblog.com","teddit.net","libreddit.it","redlib.catsarch.com","redlib.perennialte.ch") },
    @{ Num = 9;  Id = "snapchat";            Title = "Snapchat (snapchat.com, sc-cdn.net & Bitmoji)";
       Seeds = @("snapchat.com","snap.com","sc-cdn.net","sc-gw.com","sc-jpl.com","sc-prod.net","sc-static.net","snap-dev.net","snapkit.com","bitmoji.com","addlive.io") },
    @{ Num = 10; Id = "discord";             Title = "Discord (discord.com, discordapp.com & discord.gg)";
       Seeds = @("discord.com","discordapp.com","discordapp.net","discord.gg","discord.new","discord.gift","discord.gifts","discord.media","discord.co","discordcdn.com","discordstatus.com") },
    @{ Num = 11; Id = "twitch_kick";         Title = "Twitch, Kick & Live Streams (Twitch, Kick, Bigo, Trovo & DLive)";
       Seeds = @("twitch.tv","ttvnw.net","jtvnw.net","twitchcdn.net","twitchsvc.net","justin.tv","ext-twitch.tv","kick.com","streamlabs.com","streamelements.com","trovo.live","dlive.tv","bigo.tv","bigolive.tv","likee.video","younow.com","afreecatv.com","sooplive.co.kr","chzzk.naver.com","nimo.tv","huya.com","douyu.com","twitcasting.tv","picarto.tv") },
    @{ Num = 12; Id = "video_platforms";     Title = "Other Video Sites (Rumble, Vimeo, Dailymotion, Odysee & Bitchute)";
       Seeds = @("vimeo.com","vimeocdn.com","dailymotion.com","dai.ly","dmcdn.net","dmxleo.com","rumble.com","rmbl.ws","1a-1791.com","bitchute.com","odysee.com","lbry.tv","peertube.tv","joinpeertube.org","metacafe.com","veoh.com","brighteon.com","banned.video","rokfin.com","nebula.tv","curiositystream.com","floatplane.com","bilibili.com","bilibili.tv","b23.tv","hdslb.com","nicovideo.jp","nico.ms","nimg.jp","iqiyi.com","iq.com","youku.com","tudou.com","wetv.vip","rutube.ru","coub.com","streamable.com") },
    @{ Num = 13; Id = "pinterest";           Title = "Pinterest (pinterest.com, pinterest.ca & pin.it)";
       Seeds = @("pinterest.com","pin.it","pinimg.com","pinterest.ca","pinterest.co.uk","pinterest.de","pinterest.fr","pinterest.es","pinterest.it","pinterest.jp","pinterest.com.au","pinterest.com.mx","pinterest.br","pinterest.ru") },
    @{ Num = 14; Id = "tumblr_imgur";        Title = "Tumblr, Imgur, 9GAG & Image Boards (DeviantArt, VSCO, Pixiv & 4chan)";
       Seeds = @("tumblr.com","tmblr.co","tumblr.co","imgur.com","imgurinc.com","giphy.com","gph.is","tenor.com","9gag.com","9cache.com","ifunny.co","imgflip.com","flickr.com","flic.kr","staticflickr.com","500px.com","deviantart.com","wixmp.com","sta.sh","artstation.com","weheartit.com","vsco.co","pixiv.net","pximg.net","booth.pm","fanbox.cc","skeb.jp","4chan.org","4channel.org","4cdn.org","8kun.top") },
    @{ Num = 15; Id = "decentralized";       Title = "Bluesky, Mastodon & Fediverse (Lemmy, Truth Social, Gab & Parler)";
       Seeds = @("bsky.app","bsky.social","bsky.network","plc.directory","mastodon.social","mastodon.online","mastodon.world","mstdn.social","mstdn.jp","fosstodon.org","infosec.exchange","hachyderm.io","joinmastodon.org","pawoo.net","baraag.net","misskey.io","lemmy.world","lemmy.ml","beehaw.org","kbin.social","pixelfed.social","truthsocial.com","truthsocial.tv","tmtgcorp.com","gab.com","gab.ai","dissenter.com","gettr.com","parler.com","minds.com","mewe.com","clouthub.com","poast.org","nostr.com","primal.net","damus.io","snort.social","iris.to","farcaster.xyz","warpcast.com") },
    @{ Num = 16; Id = "telegram_messengers"; Title = "Telegram, Signal & Chat Apps (Telegram, Signal, Kik, Viber & WeChat)";
       Seeds = @("telegram.org","t.me","telegram.me","telegram.dog","telegra.ph","telesco.pe","cdn-telegram.org","signal.org","signal.art","signal.group","signal.link","signal.me","wechat.com","line.me","line-apps.com","line-scdn.net","kakaocorp.com","kakao.com","daum.net","viber.com","kik.com","skype.com","guilded.gg","matrix.org","element.io","revolt.chat","zulip.com","groupme.com","band.us","zalo.me") },
    @{ Num = 17; Id = "blogs_forums";        Title = "LinkedIn, Quora, Medium & Fanfic (Substack, Patreon, Wattpad & AO3)";
       Seeds = @("linkedin.com","lnkd.in","licdn.com","slideshare.net","quora.com","quoracdn.net","qr.ae","medium.com","substack.com","substackcdn.com","patreon.com","patreonusercontent.com","livejournal.com","wattpad.com","wattpad.co","archiveofourown.org","ao3.org","fanfiction.net") },
    @{ Num = 18; Id = "dating_regional";     Title = "Dating & Regional Social Apps (Tinder, Bumble, Hinge, VK & Nextdoor)";
       Seeds = @("tinder.com","gotinder.com","tindersparks.com","bumble.com","badoo.com","hinge.co","match.com","okcupid.com","pof.com","eharmony.com","zoosk.com","coffee-meets-bagel.com","grindr.com","her.app","feeld.co","raya.app","tantanapp.com","vk.com","vk.ru","vkontakte.ru","userapi.com","ok.ru","odnoklassniki.ru","weibo.com","weibo.cn","xiaohongshu.com","xhscdn.com","xhslink.com","kuaishou.com","kwai.com","zhihu.com","douban.com","bereal.com","bere.al","clubhouse.com","joinclubhouse.com","nextdoor.com","nextdoor.ca","nextdoor.co.uk","meetup.com","yikyak.com","whisper.sh","ask.fm","aminoapps.com","tagged.com","myspace.com") }
)

function Initialize-StateDir {
    if (-not (Test-Path -LiteralPath $StateDir)) {
        New-Item -Path $StateDir -ItemType Directory -Force | Out-Null
    }
    try {
        $dirItem = Get-Item -LiteralPath $StateDir -Force -ErrorAction SilentlyContinue
        if ($dirItem) {
            $dirItem.Attributes = $dirItem.Attributes -bor [System.IO.FileAttributes]::Hidden
        }
        & icacls $StateDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    } catch {}
}

function Read-ProtectedTextFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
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
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
            return $sr.ReadToEnd()
        } catch {
            Start-Sleep -Milliseconds 60
        } finally {
            if ($sr) { $sr.Close() }
            if ($fs) { $fs.Close() }
        }
    }
    return $null
}

function Write-ProtectedTextFile([string]$Path, [string]$Text, [bool]$ReadOnly = $false) {
    Initialize-StateDir
    if (Test-Path -LiteralPath $Path) {
        try {
            $existing = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
            if ($existing -and $existing.IsReadOnly) {
                $existing.IsReadOnly = $false
            }
        } catch {}
    }

    $bytes = $Utf8NoBom.GetBytes($Text)
    $wrote = $false
    for ($attempt = 0; $attempt -lt 6; $attempt++) {
        $fs = $null
        try {
            $fs = New-Object System.IO.FileStream(
                $Path,
                [System.IO.FileMode]::Create,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::Read
            )
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush()
            $wrote = $true
            break
        } catch {
            Start-Sleep -Milliseconds 80
        } finally {
            if ($fs) { $fs.Close() }
        }
    }
    if (-not $wrote) {
        [System.IO.File]::WriteAllText($Path, $Text, $Utf8NoBom)
    }

    if ($ReadOnly) {
        try {
            $written = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
            if ($written) { $written.IsReadOnly = $true }
        } catch {}
    }
}

function Convert-BytesToHex([byte[]]$Bytes) {
    return ([System.BitConverter]::ToString($Bytes)).Replace("-", "").ToLowerInvariant()
}

function Convert-HexToBytes([string]$Hex) {
    $clean = $Hex.Trim()
    $len = [int]($clean.Length / 2)
    $out = New-Object byte[] $len
    for ($i = 0; $i -lt $clean.Length; $i += 2) {
        $idx = [int]($i / 2)
        $out[$idx] = [Convert]::ToByte($clean.Substring($i, 2), 16)
    }
    return ,$out
}

function Get-StringSha256Hex([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $norm = $Text.Replace("`r`n", "`n").Trim()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($norm)
        return (Convert-BytesToHex -Bytes ($sha.ComputeHash($bytes)))
    } finally {
        $sha.Dispose()
    }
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
    $kdf = $null
    try {
        if ($Algo -eq "SHA256") {
            $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
                $Password,
                $SaltBytes,
                $Iterations,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256
            )
        } else {
            $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $SaltBytes, $Iterations)
        }
        return (Convert-BytesToHex -Bytes ($kdf.GetBytes(32)))
    } finally {
        if ($kdf) { $kdf.Dispose() }
    }
}

# --- Cryptographic Entropy Seal & Adult Switch State ---
function Get-EntropySealInfo {
    if (-not (Test-Path -LiteralPath $SealFile)) {
        return @{ Sealed = $false; Fingerprint = ""; RawJson = "" }
    }
    try {
        $raw = Read-ProtectedTextFile -Path $SealFile
        if ($raw) {
            $json = $raw | ConvertFrom-Json
            if ($json.sealed -eq $true -and -not [string]::IsNullOrWhiteSpace($json.commitment_sha256)) {
                $fp = $(if ($json.fingerprint) { [string]$json.fingerprint } else { ([string]$json.commitment_sha256).Substring(0, 16) })
                return @{ Sealed = $true; Fingerprint = $fp; RawJson = $raw }
            }
        }
    } catch {}
    return @{ Sealed = $false; Fingerprint = ""; RawJson = "" }
}

function Invoke-CryptographicEntropySeal {
    $existing = Get-EntropySealInfo
    if ($existing.Sealed) {
        Write-Host "[*] Permanent Cryptographic Entropy Seal is already active ($($existing.Fingerprint))." -ForegroundColor Cyan
        return $true
    }

    Write-Host "`n==========================================================================" -ForegroundColor Red
    Write-Host "  WARNING: PERMANENT CRYPTOGRAPHIC ENTROPY SEAL (ADULT CONTENT LOCK)" -ForegroundColor Yellow
    Write-Host "==========================================================================" -ForegroundColor Red
    Write-Host "  Forging this seal mimics the Exele APK one-way cryptographic lock:"
    Write-Host "    1. Generates chaotic hardware + keystroke timing jitter entropy."
    Write-Host "    2. Permanently destroys the raw key in RAM, saving only a SHA-256 seal."
    Write-Host "    3. Locks the Adult Content On/Off switch to ON permanently."
    Write-Host "    4. Exele-Watcher will immediately overwrite C:\Windows\System32\drivers\etc\hosts"
    Write-Host "       if anyone (even Administrator) alters or removes the adult blocklist."
    Write-Host "    5. Social Media [1-18] remains adjustable via your separate password."
    Write-Host "==========================================================================" -ForegroundColor Red

    $confirm = ([string](Read-Host "Type SEAL in all caps to forge the permanent lock (or press Enter to cancel)")).Trim()
    if ($confirm -cne "SEAL") {
        Write-Host "[*] Entropy Seal cancelled. Adult blocklist remains in unsealed switchable mode." -ForegroundColor Yellow
        return $false
    }

    $entropyPool = New-Object System.Collections.Generic.List[byte]
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $csprngBytes = New-Object byte[] 64
    $rng.GetBytes($csprngBytes)
    $rng.Dispose()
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
    $rng2.GetBytes($salt)
    $rng2.Dispose()

    $rawPoolArray = $entropyPool.ToArray()
    $entropyPool.Clear()

    $ephemeralSecretHex = Get-BytesSha256Hex -Bytes $rawPoolArray
    [Array]::Clear($rawPoolArray, 0, $rawPoolArray.Length)

    try {
        $derivedHex = Get-Pbkdf2HashHex -Password $ephemeralSecretHex -SaltBytes $salt -Iterations 200000 -Algo "SHA256"
    } catch {
        $derivedHex = Get-Pbkdf2HashHex -Password $ephemeralSecretHex -SaltBytes $salt -Iterations 200000 -Algo "SHA1"
    }
    $ephemeralSecretHex = $null
    [Array]::Clear($salt, 0, $salt.Length)

    $commitmentHex = Get-StringSha256Hex -Text ("exele-windows-adult-seal-v1:" + $derivedHex)
    $derivedHex = $null

    $fpRaw = $commitmentHex.Substring(0, 16).ToUpperInvariant()
    $fingerprint = "$($fpRaw.Substring(0,4))-$($fpRaw.Substring(4,4))-$($fpRaw.Substring(8,4))-$($fpRaw.Substring(12,4))"

    $sealPayload = @{
        sealed            = $true
        version           = 1
        commitment_sha256 = $commitmentHex
        fingerprint       = $fingerprint
        sealed_at_utc     = ([DateTime]::UtcNow.ToString("o"))
    } | ConvertTo-Json

    Write-ProtectedTextFile -Path $SealFile -Text $sealPayload -ReadOnly $true
    Write-Host "[+] Permanent Cryptographic Entropy Seal forged! Fingerprint: $fingerprint" -ForegroundColor Green
    return $true
}

function Load-AdultState {
    $seal = Get-EntropySealInfo
    $state = @{
        AdultEnabled       = $true
        RawSha256          = ""
        UpdatingUntilTicks = [int64]0
    }
    if (Test-Path -LiteralPath $StateFile) {
        try {
            $raw = Read-ProtectedTextFile -Path $StateFile
            if ($raw) {
                $json = $raw | ConvertFrom-Json
                if ($null -ne $json.adult_enabled) {
                    $state.AdultEnabled = [bool]$json.adult_enabled
                }
                if ($json.raw_sha256) {
                    $state.RawSha256 = [string]$json.raw_sha256
                }
                if ($json.updating_until_ticks) {
                    $state.UpdatingUntilTicks = [int64]$json.updating_until_ticks
                }
            }
        } catch {}
    }
    if ($seal.Sealed) {
        $state.AdultEnabled = $true
    }
    return $state
}

function Save-AdultState([bool]$AdultEnabled, [string]$RawSha256 = "", [int64]$UpdatingUntilTicks = 0) {
    $seal = Get-EntropySealInfo
    if ($seal.Sealed) { $AdultEnabled = $true }
    $payload = @{
        adult_enabled        = $AdultEnabled
        raw_sha256           = $RawSha256
        updating_until_ticks = $UpdatingUntilTicks
        updated_at_utc       = ([DateTime]::UtcNow.ToString("o"))
    } | ConvertTo-Json
    Write-ProtectedTextFile -Path $StateFile -Text $payload -ReadOnly $false
}

# --- Social Media PBKDF2 Password & 1-18 Config ---
function Test-HasSocialPassword {
    if (-not (Test-Path -LiteralPath $SocialAuthFile)) { return $false }
    try {
        $raw = Read-ProtectedTextFile -Path $SocialAuthFile
        if (-not $raw) { return $false }
        $json = $raw | ConvertFrom-Json
        return (-not [string]::IsNullOrEmpty($json.hash_hex))
    } catch { return $false }
}

function Set-SocialPasswordFlow {
    Initialize-StateDir
    while ($true) {
        $p1 = Read-MaskedPassword "Create Social Media Lock Password (min 6 characters)"
        if ($p1.Length -lt 6) {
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
        $rng.GetBytes($salt)
        $rng.Dispose()

        $algo = "SHA256"
        $iters = 120000
        try {
            $hashHex = Get-Pbkdf2HashHex -Password $p1 -SaltBytes $salt -Iterations $iters -Algo "SHA256"
        } catch {
            $algo = "SHA1"
            $hashHex = Get-Pbkdf2HashHex -Password $p1 -SaltBytes $salt -Iterations $iters -Algo "SHA1"
        }

        $authObj = @{
            salt_hex   = (Convert-BytesToHex -Bytes $salt)
            hash_hex   = $hashHex
            iterations = $iters
            algo       = $algo
        } | ConvertTo-Json
        Write-ProtectedTextFile -Path $SocialAuthFile -Text $authObj -ReadOnly $true
        Write-Host "[+] Social Media Password saved." -ForegroundColor Green
        return $true
    }
}

function Confirm-SocialPassword {
    if (-not (Test-HasSocialPassword)) {
        Write-Host "`n[*] First-time Social Media Lock setup: create a regular password to protect your 1-18 Social settings." -ForegroundColor Cyan
        return (Set-SocialPasswordFlow)
    }
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $cand = Read-MaskedPassword "Enter Social Media Lock Password"
        if (-not [string]::IsNullOrEmpty($cand)) {
            try {
                $raw = Read-ProtectedTextFile -Path $SocialAuthFile
                $json = $raw | ConvertFrom-Json
                $salt = Convert-HexToBytes -Hex $json.salt_hex
                $algo = $(if ($json.algo) { [string]$json.algo } else { "SHA256" })
                $iters = [int]$json.iterations
                $expected = ([string]$json.hash_hex).ToLowerInvariant()
                $actual = Get-Pbkdf2HashHex -Password $cand -SaltBytes $salt -Iterations $iters -Algo $algo

                if ($actual.Length -eq $expected.Length) {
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

function Load-SocialConfig {
    if (Test-Path -LiteralPath $SocialConfigFile) {
        try {
            $raw = Read-ProtectedTextFile -Path $SocialConfigFile
            if ($raw) {
                $cfg = $raw | ConvertFrom-Json
                $allowed = @()
                if ($null -ne $cfg.allowed_nums) {
                    foreach ($n in @($cfg.allowed_nums)) {
                        $ni = [int]$n
                        if ($ni -ge 1 -and $ni -le 18) { $allowed += $ni }
                    }
                }
                return @{
                    Enabled     = [bool]$cfg.enabled
                    AllowedNums = @($allowed | Select-Object -Unique | Sort-Object)
                }
            }
        } catch {}
    }
    return @{ Enabled = $true; AllowedNums = @() }
}

function Save-SocialConfig([bool]$Enabled, [int[]]$AllowedNums = @()) {
    $cleanAllowed = @()
    if ($null -ne $AllowedNums) {
        $cleanAllowed = @($AllowedNums | Where-Object { $_ -ge 1 -and $_ -le 18 } | Select-Object -Unique | Sort-Object)
    }
    $obj = @{
        enabled      = $Enabled
        allowed_nums = $cleanAllowed
    } | ConvertTo-Json
    Write-ProtectedTextFile -Path $SocialConfigFile -Text $obj -ReadOnly $false
}

function Parse-AllowedNumbersString([string]$RawText) {
    $nums = @()
    foreach ($tok in ($RawText -split "[,\s]+")) {
        $t = $tok.Trim()
        if ($t -match '^\d+$') {
            $v = [int]$t
            if ($v -ge 1 -and $v -le 18) { $nums += $v }
        }
    }
    return ,([int[]]@($nums | Select-Object -Unique | Sort-Object))
}

function Show-AtomicSocialMenu([hashtable]$CurrentCfg) {
    $enabled = [bool]$CurrentCfg.Enabled
    $allowedSet = [System.Collections.Generic.HashSet[int]]::new()
    if (-not $enabled) {
        foreach ($n in 1..18) { [void]$allowedSet.Add([int]$n) }
    } else {
        foreach ($n in @($CurrentCfg.AllowedNums)) { [void]$allowedSet.Add([int]$n) }
    }

    while ($true) {
        $blockedCount = 18 - $allowedSet.Count
        Write-Host "`n==========================================================================" -ForegroundColor Cyan
        Write-Host "  EXELE ATOMIC SOCIAL MEDIA & VIDEO LOCKER (1-18) — UNLOCKED" -ForegroundColor White
        Write-Host "  Active Status: $blockedCount / 18 Categories BLOCKED (All Blocked by Default)" -ForegroundColor Yellow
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
        Write-Host "  * Type numbers with commas (e.g. 1, 5, 10) to turn ONLY those OFF (Allowed)"
        Write-Host "    (All other categories automatically stay BLOCKED by default)"
        Write-Host "  * Type ALL  to block all 1-18 categories (0 allowed)"
        Write-Host "  * Type NONE to turn off all 1-18 categories (Adult-Only)"
        Write-Host "  * Type PASS to change your Social Media Lock password"
        Write-Host "  * Press [Enter] to save and apply the view shown above"
        Write-Host "==========================================================================" -ForegroundColor Cyan

        $inp = ([string](Read-Host "Selection")).Trim()
        if ([string]::IsNullOrEmpty($inp)) {
            if ($allowedSet.Count -eq 18) {
                return @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
            }
            $arr = @()
            foreach ($item in $allowedSet) { $arr += [int]$item }
            return @{ Enabled = $true; AllowedNums = [int[]]@($arr | Sort-Object) }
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
            [void](Set-SocialPasswordFlow)
            continue
        }

        $parsed = Parse-AllowedNumbersString -RawText $inp
        if ($parsed.Count -gt 0) {
            $allowedSet.Clear()
            foreach ($n in $parsed) { [void]$allowedSet.Add([int]$n) }
        } else {
            Write-Host "[-] Enter numbers 1-18 separated by commas, ALL, NONE, PASS, or press Enter." -ForegroundColor Yellow
        }
    }
}

# --- Domain Parsing & Block Builders ---
function Classify-SocialDomain([string]$Domain, [string]$SectionHeader) {
    foreach ($p in $SocialPlatforms) {
        foreach ($seed in $p.Seeds) {
            if ($Domain -eq $seed -or $Domain.EndsWith(".$seed")) {
                return [string]$p.Id
            }
        }
    }
    $h = $SectionHeader.ToLowerInvariant()
    if ($h.Contains("youtube")) { return "youtube" }
    if ($h.Contains("meta")) {
        if ($Domain.Contains("insta") -or $Domain.StartsWith("ig")) { return "instagram" }
        if ($Domain.Contains("threads")) { return "threads" }
        if ($Domain.Contains("whatsapp") -or $Domain -eq "wa.me" -or $Domain.Contains("messenger") -or $Domain -eq "m.me") { return "whatsapp_messenger" }
        return "facebook"
    }
    if ($h.Contains("twitter") -or $h.Contains("nitter")) { return "twitter_x" }
    if ($h.Contains("tiktok") -or $h.Contains("bytedance")) { return "tiktok" }
    if ($h.Contains("reddit")) { return "reddit" }
    if ($h.Contains("snapchat")) { return "snapchat" }
    if ($h.Contains("discord")) { return "discord" }
    if ($h.Contains("twitch") -or $h.Contains("kick")) { return "twitch_kick" }
    if ($h.Contains("video hosting") -or $h.Contains("dailymotion")) { return "video_platforms" }
    if ($h.Contains("pinterest")) {
        if ($Domain.Contains("pin")) { return "pinterest" }
        return "tumblr_imgur"
    }
    if ($h.Contains("bluesky") -or $h.Contains("mastodon")) { return "decentralized" }
    if ($h.Contains("linkedin") -or $h.Contains("quora")) { return "blogs_forums" }
    if ($h.Contains("telegram") -or $h.Contains("signal")) { return "telegram_messengers" }
    return "dating_regional"
}

function Clean-Domain([string]$RawLine, [bool]$EnforceWhitelist = $true) {
    if ([string]::IsNullOrWhiteSpace($RawLine)) { return $null }
    $s = $RawLine.Trim().ToLowerInvariant()
    if ($s.StartsWith("#")) { return $null }
    if ($s.StartsWith("https://")) { $s = $s.Substring(8) }
    elseif ($s.StartsWith("http://")) { $s = $s.Substring(7) }
    $s = $s.TrimStart('/', "`t", ' ')
    $slashIdx = $s.IndexOfAny([char[]]@('/', '?', '#', ':'))
    if ($slashIdx -ge 0) { $s = $s.Substring(0, $slashIdx) }
    $s = $s.TrimEnd('!', '.', ',', ';', ':')
    if ($s.StartsWith("www.")) { $s = $s.Substring(4) }
    if (-not $DomainRegex.IsMatch($s)) { return $null }

    if ($EnforceWhitelist) {
        $parts = $s.Split('.')
        $rootDom = $(if ($parts.Length -ge 2) { "$($parts[$parts.Length - 2]).$($parts[$parts.Length - 1])" } else { $s })
        if ($SafeWhitelist.Contains($s) -or $SafeWhitelist.Contains($rootDom)) { return $null }
    }
    return $s
}

function Fetch-UrlText([string]$Url, [bool]$Silent = $false) {
    $wc = $null
    try {
        $wc = New-Object System.Net.WebClient
        $wc.Encoding = [System.Text.Encoding]::UTF8
        $wc.Headers.Add("User-Agent", "Exele-Windows-Client/9.2")
        $wc.Headers.Add("Cache-Control", "no-cache")
        $sep = $(if ($Url.Contains("?")) { "&" } else { "?" })
        $bustUrl = "$Url$($sep)t=$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
        return $wc.DownloadString($bustUrl)
    } catch {
        if (-not $Silent) {
            Write-Host "[-] Could not fetch $Url : $_" -ForegroundColor Yellow
        }
        return $null
    } finally {
        if ($wc) { $wc.Dispose() }
    }
}

function Sync-LockedDomainSnapshots([bool]$Silent = $false) {
    Initialize-StateDir
    $remoteRaw = Fetch-UrlText -Url $RawDomainsUrl -Silent $Silent
    if ($remoteRaw) {
        $validCheck = 0
        foreach ($ln in $remoteRaw.Split([char[]]@("`r", "`n"), [System.StringSplitOptions]::RemoveEmptyEntries)) {
            if (Clean-Domain -RawLine $ln -EnforceWhitelist $true) {
                $validCheck++
                if ($validCheck -ge 500) { break }
            }
        }
        if ($validCheck -ge 500) {
            Write-ProtectedTextFile -Path $LockedRawFile -Text $remoteRaw -ReadOnly $true
        }
    }

    $remoteSocial = Fetch-UrlText -Url $SocialDomainsUrl -Silent $true
    if ($remoteSocial -and $remoteSocial.Length -gt 200) {
        Write-ProtectedTextFile -Path $LockedSocialFile -Text $remoteSocial -ReadOnly $true
    }
}

function Format-HostsMarkerBlock($HostSet, [string]$StartM, [string]$EndM) {
    if ($null -eq $HostSet -or $HostSet.Count -eq 0) { return "" }
    $sorted = New-Object string[] ([int]$HostSet.Count)
    $idx = 0
    foreach ($item in $HostSet) {
        $sorted[$idx] = [string]$item
        $idx++
    }
    [System.Array]::Sort($sorted, [System.StringComparer]::Ordinal)

    $sb = New-Object System.Text.StringBuilder ([int]($sorted.Length * 22))
    [void]$sb.AppendLine($StartM)
    $total = $sorted.Length
    for ($i = 0; $i -lt $total; $i += 9) {
        $count = [Math]::Min(9, $total - $i)
        $chunk = [string]::Join(" ", $sorted, $i, $count)
        [void]$sb.Append("0.0.0.0`t").AppendLine($chunk)
    }
    [void]$sb.Append($EndM)
    return $sb.ToString()
}

function Build-AdultHostSetFromSnapshot {
    $hostSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if (-not (Test-Path -LiteralPath $LockedRawFile)) {
        Sync-LockedDomainSnapshots -Silent $true
    }
    if (-not (Test-Path -LiteralPath $LockedRawFile)) { return ,$hostSet }

    $rawText = Read-ProtectedTextFile -Path $LockedRawFile
    if ([string]::IsNullOrWhiteSpace($rawText)) { return ,$hostSet }

    foreach ($line in $rawText.Split([char[]]@("`r", "`n"), [System.StringSplitOptions]::RemoveEmptyEntries)) {
        $d = Clean-Domain -RawLine $line -EnforceWhitelist $true
        if ($d) {
            [void]$hostSet.Add($d)
            [void]$hostSet.Add("www.$d")
        }
    }
    return ,$hostSet
}

function Build-BlockedSocialHostnames([hashtable]$SocialCfg) {
    $outSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if (-not $SocialCfg.Enabled) { return ,$outSet }

    $allowedLookup = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($n in @($SocialCfg.AllowedNums)) { [void]$allowedLookup.Add([int]$n) }

    $grouped = @{}
    foreach ($p in $SocialPlatforms) {
        $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($sd in $p.Seeds) { [void]$set.Add($sd.ToLowerInvariant()) }
        $grouped[$p.Id] = $set
    }

    if (Test-Path -LiteralPath $LockedSocialFile) {
        $socialText = Read-ProtectedTextFile -Path $LockedSocialFile
        if ($socialText) {
            $currentSection = ""
            foreach ($sLine in $socialText.Split([char[]]@("`r", "`n"), [System.StringSplitOptions]::RemoveEmptyEntries)) {
                $trimmed = $sLine.Trim()
                if ($trimmed.StartsWith("#") -and $trimmed.Contains("---")) {
                    $currentSection = $trimmed
                } else {
                    $dom = Clean-Domain -RawLine $trimmed -EnforceWhitelist $false
                    if ($dom) {
                        $platId = Classify-SocialDomain -Domain $dom -SectionHeader $currentSection
                        if ($grouped.ContainsKey($platId)) {
                            [void]$grouped[$platId].Add($dom)
                        }
                    }
                }
            }
        }
    }

    $baseBlocked = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $SocialPlatforms) {
        if (-not $allowedLookup.Contains([int]$p.Num)) {
            foreach ($d in $grouped[$p.Id]) {
                [void]$baseBlocked.Add($d)
            }
        }
    }

    foreach ($d in $baseBlocked) {
        [void]$outSet.Add($d)
        if (-not $d.StartsWith("www.")) { [void]$outSet.Add("www.$d") }
        if (($d.Split('.').Length -eq 2) -and -not ($d.StartsWith("m.") -or $d.StartsWith("api.") -or $d.StartsWith("cdn."))) {
            [void]$outSet.Add("m.$d")
        }
    }
    return ,$outSet
}

# --- Hosts File I/O, Override Stripping & Integrity Checks ---
function Extract-MarkedSection([string]$HostsText, [string]$StartM, [string]$EndM) {
    if ([string]::IsNullOrEmpty($HostsText)) { return "" }
    $sIdx = $HostsText.IndexOf($StartM)
    $eIdx = $HostsText.IndexOf($EndM)
    if ($sIdx -ge 0 -and $eIdx -gt $sIdx) {
        return $HostsText.Substring($sIdx, ($eIdx + $EndM.Length) - $sIdx)
    }
    return ""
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

function Strip-BypassOverrideLines([string]$BaseHostsText, $ProtectedHosts) {
    if ($null -eq $ProtectedHosts -or $ProtectedHosts.Count -eq 0) { return $BaseHostsText }
    $keptLines = New-Object System.Collections.Generic.List[string]
    foreach ($rawLine in ($BaseHostsText -split "`r?`n")) {
        $codePart = ($rawLine -split "#", 2)[0].Trim()
        if ([string]::IsNullOrWhiteSpace($codePart)) {
            $keptLines.Add($rawLine)
            continue
        }
        $tokens = $codePart -split "\s+"
        $hasBypass = $false
        if ($tokens.Length -ge 2) {
            for ($t = 1; $t -lt $tokens.Length; $t++) {
                $tok = $tokens[$t].ToLowerInvariant()
                if ($ProtectedHosts.Contains($tok)) {
                    $hasBypass = $true
                    break
                }
            }
        }
        if (-not $hasBypass) {
            $keptLines.Add($rawLine)
        }
    }
    return ($keptLines -join "`r`n")
}

function Test-HasBypassOverrideLines([string]$HostsText, $ProtectedHosts) {
    if ($null -eq $ProtectedHosts -or $ProtectedHosts.Count -eq 0) { return $false }
    $stripped = Replace-OrRemoveBlock -HostsText $HostsText -StartM $StartMarker -EndM $EndMarker -NewBlockText $null
    $stripped = Replace-OrRemoveBlock -HostsText $stripped -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $null
    foreach ($rawLine in ($stripped -split "`r?`n")) {
        $codePart = ($rawLine -split "#", 2)[0].Trim()
        if ([string]::IsNullOrWhiteSpace($codePart)) { continue }
        $tokens = $codePart -split "\s+"
        if ($tokens.Length -ge 2) {
            for ($t = 1; $t -lt $tokens.Length; $t++) {
                if ($ProtectedHosts.Contains($tokens[$t].ToLowerInvariant())) {
                    return $true
                }
            }
        }
    }
    return $false
}

function Read-HostsFileSafely {
    $activeDir = (Get-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -ErrorAction SilentlyContinue).DataBasePath
    $targetHosts = $(if ($activeDir -and (Test-Path "$activeDir\hosts")) { "$activeDir\hosts" } else { $HostsPath })
    if (-not (Test-Path -LiteralPath $targetHosts)) {
        return "# Windows Hosts File`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
    }
    $fs = $null
    $sr = $null
    try {
        $fs = New-Object System.IO.FileStream($targetHosts, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        return $sr.ReadToEnd()
    } catch {
        return "# Windows Hosts File`r`n127.0.0.1 localhost`r`n::1 localhost`r`n"
    } finally {
        if ($sr) { $sr.Close() }
        if ($fs) { $fs.Close() }
    }
}

function Write-HostsFileSafely([string]$Content, [bool]$Silent = $false) {
    try {
        Add-MpPreference -ExclusionPath $DefaultEtcDir -ErrorAction SilentlyContinue
        Add-MpPreference -ExclusionPath $AltEtcDir -ErrorAction SilentlyContinue
    } catch {}

    if (Test-Path -LiteralPath $HostsPath) {
        try {
            $hItem = Get-Item -LiteralPath $HostsPath -Force -ErrorAction SilentlyContinue
            if ($hItem -and $hItem.IsReadOnly) { $hItem.IsReadOnly = $false }
        } catch {}
    }

    $fs = $null
    try {
        $bytes = $Utf8NoBom.GetBytes($Content)
        $fs = New-Object System.IO.FileStream($HostsPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::Write, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $fs.SetLength(0)
        $fs.Write($bytes, 0, $bytes.Length)
        $fs.Flush()
        $fs.Close()
        $fs = $null
        Set-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -Value "%SystemRoot%\System32\drivers\etc" -Type ExpandString -Force -ErrorAction SilentlyContinue
        ipconfig /flushdns | Out-Null
        return
    } catch {
        if ($fs) { $fs.Close(); $fs = $null }
        if (-not $Silent) {
            Write-Host "[*] Breaking active Windows DNS lock via Registry DataBasePath redirect..." -ForegroundColor Yellow
        }
    }

    if (-not (Test-Path -LiteralPath $AltEtcDir)) {
        New-Item -Path $AltEtcDir -ItemType Directory -Force | Out-Null
    }
    foreach ($sysFile in @("protocol", "services", "networks", "lmhosts.sam")) {
        if ((Test-Path "$DefaultEtcDir\$sysFile") -and -not (Test-Path "$AltEtcDir\$sysFile")) {
            Copy-Item -Path "$DefaultEtcDir\$sysFile" -Destination "$AltEtcDir\$sysFile" -Force -ErrorAction SilentlyContinue
        }
    }

    [System.IO.File]::WriteAllText("$AltEtcDir\hosts", $Content, $Utf8NoBom)
    Set-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -Value $AltEtcDir -Type ExpandString -Force
    ipconfig /flushdns | Out-Null

    for ($i = 0; $i -lt 6; $i++) {
        Start-Sleep -Milliseconds 300
        try {
            [System.IO.File]::WriteAllText($HostsPath, $Content, $Utf8NoBom)
            Set-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -Value "%SystemRoot%\System32\drivers\etc" -Type ExpandString -Force
            ipconfig /flushdns | Out-Null
            return
        } catch {}
    }
}

function Repair-And-Optimize-WindowsDns {
    try {
        $dnsCacheSvc = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache"
        if (Test-Path $dnsCacheSvc) {
            Set-ItemProperty -Path $dnsCacheSvc -Name "Start" -Value 2 -Type DWord -Force -ErrorAction SilentlyContinue
        }
        $winDnsParams = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"
        if (-not (Test-Path $winDnsParams)) {
            New-Item -Path $winDnsParams -Force | Out-Null
        }
        Set-ItemProperty -Path $winDnsParams -Name "EnableAutoDoh" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $winDnsParams -Name "MaxCacheTtl" -Value 86400 -Type DWord -Force -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $winDnsParams -Name "MaxNegativeCacheTtl" -Value 5 -Type DWord -Force -ErrorAction SilentlyContinue
    } catch {}
}

function Enforce-BrowserDohLockdown([bool]$Silent = $false) {
    if (-not $Silent) {
        Write-Host "[*] Enforcing browser DNS-over-HTTPS (DoH) Registry policies..." -ForegroundColor Cyan
    }
    $chromiumPolPaths = @(
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave",
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\Chromium"
    )
    foreach ($regPath in $chromiumPolPaths) {
        try {
            if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
            Set-ItemProperty -Path $regPath -Name "DnsOverHttpsMode" -Value "off" -Type String -Force
            Remove-ItemProperty -Path $regPath -Name "BuiltInDnsClientEnabled" -ErrorAction SilentlyContinue
        } catch {}
    }
    try {
        $ffDohPath = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
        if (-not (Test-Path $ffDohPath)) { New-Item -Path $ffDohPath -Force | Out-Null }
        Set-ItemProperty -Path $ffDohPath -Name "Enabled" -Value 0 -Type DWord -Force
        Set-ItemProperty -Path $ffDohPath -Name "Locked" -Value 1 -Type DWord -Force
    } catch {}
}

function Apply-AuthorizedHostsState([bool]$AdultEnabled, [hashtable]$SocialCfg, [bool]$Silent = $false) {
    $seal = Get-EntropySealInfo
    if ($seal.Sealed) { $AdultEnabled = $true }

    $rawSha = $(if (Test-Path -LiteralPath $LockedRawFile) { Get-StringSha256Hex -Text (Read-ProtectedTextFile -Path $LockedRawFile) } else { "" })
    Save-AdultState -AdultEnabled $AdultEnabled -RawSha256 $rawSha -UpdatingUntilTicks ([DateTime]::UtcNow.AddSeconds(12).Ticks)

    try {
        $adultSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($AdultEnabled) {
            $adultSet = Build-AdultHostSetFromSnapshot
        }
        $socialSet = Build-BlockedSocialHostnames -SocialCfg $SocialCfg

        $protectedUnion = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($null -ne $adultSet) {
            foreach ($ah in $adultSet) { [void]$protectedUnion.Add([string]$ah) }
        }
        if ($null -ne $socialSet) {
            foreach ($sh in $socialSet) { [void]$protectedUnion.Add([string]$sh) }
        }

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
        return @{ AdultCount = [int]$adultSet.Count; SocialCount = [int]$socialSet.Count }
    } finally {
        Save-AdultState -AdultEnabled $AdultEnabled -RawSha256 $rawSha -UpdatingUntilTicks 0
    }
}

# --- Real-Time Self-Healing Watcher Daemon (-Watcher Mode) ---
function Start-HostsWatcherDaemon {
    $createdNew = $false
    $mutex = $null
    try {
        $mutex = New-Object System.Threading.Mutex($true, $WatcherMutexName, [ref]$createdNew)
    } catch {
        return
    }
    if (-not $createdNew) {
        $mutex.Dispose()
        return
    }

    $fsw = $null
    try {
        Initialize-StateDir
        $sealLatch = $false
        $sealBackupJson = ""

        $cachedConfigStamp = ""
        $adultEnabled = $true
        $socialCfg = @{ Enabled = $true; AllowedNums = @() }
        $adultSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $protectedUnion = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $expectedAdultBlock = ""
        $expectedAdultSha = ""
        $expectedSocialBlock = ""
        $expectedSocialSha = ""
        $rawBackupText = ""

        $fsw = New-Object System.IO.FileSystemWatcher($DefaultEtcDir)
        $fsw.IncludeSubdirectories = $false
        $fsw.NotifyFilter = ([System.IO.NotifyFilters]::FileName -bor [System.IO.NotifyFilters]::LastWrite -bor [System.IO.NotifyFilters]::Size -bor [System.IO.NotifyFilters]::Security)
        $fsw.EnableRaisingEvents = $true

        while ($true) {
            try {
                $diskSeal = Get-EntropySealInfo
                if ($diskSeal.Sealed) {
                    $sealLatch = $true
                    $sealBackupJson = $diskSeal.RawJson
                } elseif ($sealLatch -and -not [string]::IsNullOrEmpty($sealBackupJson)) {
                    Write-ProtectedTextFile -Path $SealFile -Text $sealBackupJson -ReadOnly $true
                }

                $st = Load-AdultState
                if ($st.UpdatingUntilTicks -gt [DateTime]::UtcNow.Ticks) {
                    Start-Sleep -Milliseconds 400
                    continue
                }

                $effectiveAdult = $(if ($sealLatch) { $true } else { $st.AdultEnabled })
                if ($effectiveAdult -and -not (Test-Path -LiteralPath $LockedRawFile)) {
                    if (-not [string]::IsNullOrEmpty($rawBackupText)) {
                        Write-ProtectedTextFile -Path $LockedRawFile -Text $rawBackupText -ReadOnly $true
                    } else {
                        Sync-LockedDomainSnapshots -Silent $true
                    }
                }

                $stampParts = @($sealLatch.ToString(), $effectiveAdult.ToString())
                foreach ($cf in @($LockedRawFile, $LockedSocialFile, $SocialConfigFile, $StateFile)) {
                    if (Test-Path -LiteralPath $cf) {
                        $fi = Get-Item -LiteralPath $cf -Force -ErrorAction SilentlyContinue
                        if ($fi) { $stampParts += "$($fi.Length):$($fi.LastWriteTimeUtc.Ticks)" }
                    } else {
                        $stampParts += "missing"
                    }
                }
                $nowStamp = ($stampParts -join "|")

                if ($nowStamp -ne $cachedConfigStamp) {
                    $adultEnabled = $effectiveAdult
                    if ($sealLatch -and -not $st.AdultEnabled) {
                        Save-AdultState -AdultEnabled $true -RawSha256 $st.RawSha256 -UpdatingUntilTicks 0
                    }
                    $socialCfg = Load-SocialConfig

                    if ($adultEnabled) {
                        if (Test-Path -LiteralPath $LockedRawFile) {
                            $rawBackupText = Read-ProtectedTextFile -Path $LockedRawFile
                        }
                        $adultSet = Build-AdultHostSetFromSnapshot
                        $expectedAdultBlock = Format-HostsMarkerBlock -HostSet $adultSet -StartM $StartMarker -EndM $EndMarker
                        $expectedAdultSha = Get-StringSha256Hex -Text $expectedAdultBlock
                    } else {
                        $adultSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                        $expectedAdultBlock = ""
                        $expectedAdultSha = ""
                    }

                    $socialSet = Build-BlockedSocialHostnames -SocialCfg $socialCfg
                    if ($socialCfg.Enabled -and $socialSet.Count -gt 0) {
                        $expectedSocialBlock = Format-HostsMarkerBlock -HostSet $socialSet -StartM $SocialStartMarker -EndM $SocialEndMarker
                        $expectedSocialSha = Get-StringSha256Hex -Text $expectedSocialBlock
                    } else {
                        $expectedSocialBlock = ""
                        $expectedSocialSha = ""
                    }

                    $protectedUnion = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    if ($null -ne $adultSet) {
                        foreach ($ah in $adultSet) { [void]$protectedUnion.Add([string]$ah) }
                    }
                    if ($null -ne $socialSet) {
                        foreach ($sh in $socialSet) { [void]$protectedUnion.Add([string]$sh) }
                    }

                    $cachedConfigStamp = $nowStamp
                    [System.GC]::Collect()
                }

                if ($adultEnabled -or $socialCfg.Enabled) {
                    $needsHeal = $false

                    $regDbPath = (Get-ItemProperty -Path $TcpParamsReg -Name "DataBasePath" -ErrorAction SilentlyContinue).DataBasePath
                    if ($regDbPath -and ($regDbPath -ne "%SystemRoot%\System32\drivers\etc") -and ($regDbPath -ne $DefaultEtcDir) -and ($regDbPath -ne $AltEtcDir)) {
                        $needsHeal = $true
                    }

                    if (-not (Test-Path -LiteralPath $HostsPath)) {
                        $needsHeal = $true
                    } else {
                        $liveHosts = Read-HostsFileSafely

                        if ($adultEnabled -and -not [string]::IsNullOrEmpty($expectedAdultSha)) {
                            $liveAdultSec = Extract-MarkedSection -HostsText $liveHosts -StartM $StartMarker -EndM $EndMarker
                            if ((Get-StringSha256Hex -Text $liveAdultSec) -ne $expectedAdultSha) {
                                $needsHeal = $true
                            }
                        }

                        if (-not $needsHeal -and $socialCfg.Enabled -and -not [string]::IsNullOrEmpty($expectedSocialSha)) {
                            $liveSocialSec = Extract-MarkedSection -HostsText $liveHosts -StartM $SocialStartMarker -EndM $SocialEndMarker
                            if ((Get-StringSha256Hex -Text $liveSocialSec) -ne $expectedSocialSha) {
                                $needsHeal = $true
                            }
                        }

                        if (-not $needsHeal -and (Test-HasBypassOverrideLines -HostsText $liveHosts -ProtectedHosts $protectedUnion)) {
                            $needsHeal = $true
                        }
                    }

                    if ($needsHeal) {
                        $recheck = Load-AdultState
                        if ($recheck.UpdatingUntilTicks -le [DateTime]::UtcNow.Ticks) {
                            $baseHosts = $(if (Test-Path -LiteralPath $HostsPath) { Read-HostsFileSafely } else { "# Windows Hosts File`r`n127.0.0.1 localhost`r`n::1 localhost`r`n" })
                            $cleanBase = Replace-OrRemoveBlock -HostsText $baseHosts -StartM $StartMarker -EndM $EndMarker -NewBlockText $null
                            $cleanBase = Replace-OrRemoveBlock -HostsText $cleanBase -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $null
                            $cleanBase = Strip-BypassOverrideLines -BaseHostsText $cleanBase -ProtectedHosts $protectedUnion

                            $rebuilt = $cleanBase
                            if ($adultEnabled -and -not [string]::IsNullOrEmpty($expectedAdultBlock)) {
                                $rebuilt = Replace-OrRemoveBlock -HostsText $rebuilt -StartM $StartMarker -EndM $EndMarker -NewBlockText $expectedAdultBlock
                            }
                            if ($socialCfg.Enabled -and -not [string]::IsNullOrEmpty($expectedSocialBlock)) {
                                $rebuilt = Replace-OrRemoveBlock -HostsText $rebuilt -StartM $SocialStartMarker -EndM $SocialEndMarker -NewBlockText $expectedSocialBlock
                            }

                            Write-HostsFileSafely -Content $rebuilt -Silent $true
                            Enforce-BrowserDohLockdown -Silent $true
                        }
                    }
                }

                [void]$fsw.WaitForChanged([System.IO.WatcherChangeTypes]::All, 4000)
            } catch {
                Start-Sleep -Seconds 2
            }
        }
    } finally {
        if ($fsw) { $fsw.Dispose() }
        if ($mutex) {
            try { $mutex.ReleaseMutex() } catch {}
            $mutex.Dispose()
        }
    }
}

# --- Install Scheduled Tasks (Weekly GitHub Sync + Real-Time Exele-Watcher) ---
function Test-IsWatcherRunning {
    $createdNew = $false
    $m = $null
    try {
        $m = New-Object System.Threading.Mutex($false, $WatcherMutexName, [ref]$createdNew)
        return (-not $createdNew)
    } catch {
        return $true
    } finally {
        if ($m) { $m.Dispose() }
    }
}

function Install-BackgroundServices([bool]$Silent = $false) {
    Initialize-StateDir
    try {
        if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
            if ($PSCommandPath -ne $LocalScript) {
                $srcTxt = Read-ProtectedTextFile -Path $PSCommandPath
                if ($srcTxt) {
                    Write-ProtectedTextFile -Path $LocalScript -Text $srcTxt -ReadOnly $true
                }
            }
        } else {
            $selfTxt = Fetch-UrlText -Url $ScriptSelfUrl -Silent $true
            if (-not $selfTxt -and $MyInvocation.MyCommand.ScriptBlock) {
                $selfTxt = $MyInvocation.MyCommand.ScriptBlock.ToString()
            }
            if ($selfTxt) {
                Write-ProtectedTextFile -Path $LocalScript -Text $selfTxt -ReadOnly $true
            }
        }

        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest

        # 1. Exele-AutoUpdate (Startup + Weekly Sunday 03:00 AM GitHub Sync)
        $syncAction   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$LocalScript`" -NonInteractive"
        $trigWeekly   = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 3am
        $trigStartup  = New-ScheduledTaskTrigger -AtStartup
        $syncSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName $TaskName -Action $syncAction -Trigger @($trigWeekly, $trigStartup) -Principal $principal -Settings $syncSettings -Force | Out-Null

        # 2. Exele-Watcher (Continuous Real-Time Self-Healing Daemon + 5-Min Watchdog Respawn)
        $watchAction   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$LocalScript`" -Watcher"
        $trigBootWatch = New-ScheduledTaskTrigger -AtStartup
        $trigWatchdog  = $null
        try {
            $trigWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
        } catch {
            $trigWatchdog = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 30)
        }
        $watchSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $WatcherTaskName -Action $watchAction -Trigger @($trigBootWatch, $trigWatchdog) -Principal $principal -Settings $watchSettings -Force | Out-Null

        Start-ScheduledTask -TaskName $WatcherTaskName -ErrorAction SilentlyContinue

        if (-not $Silent) {
            Write-Host "[+] Registered & started real-time self-healing daemon ($WatcherTaskName) + weekly sync ($TaskName)." -ForegroundColor Green
        }
    } catch {
        if (-not $Silent) {
            Write-Host "[!] Could not register Scheduled Tasks: $_" -ForegroundColor Yellow
        }
    }
}

# ==============================================================================
# MAIN EXECUTION ROUTER
# ==============================================================================
if ($Watcher) {
    Start-HostsWatcherDaemon
    exit 0
}

try {
    Initialize-StateDir
    Repair-And-Optimize-WindowsDns

    $adultState = Load-AdultState
    $sealInfo   = Get-EntropySealInfo
    $socialCfg  = Load-SocialConfig

    if ($NonInteractive) {
        Sync-LockedDomainSnapshots -Silent $true
        [void](Apply-AuthorizedHostsState -AdultEnabled $adultState.AdultEnabled -SocialCfg $socialCfg -Silent $true)
        Enforce-BrowserDohLockdown -Silent $true
        Install-BackgroundServices -Silent $true
        exit 0
    }

    if ($DisableAdult) {
        if ($sealInfo.Sealed) {
            Write-Host "[-] Permanent Cryptographic Entropy Seal ($($sealInfo.Fingerprint)) is active. Adult blocking cannot be turned off." -ForegroundColor Red
            return
        }
        $adultState.AdultEnabled = $false
        Write-Host "[*] Unsealed Adult Content switch flipped to OFF." -ForegroundColor Yellow
    } elseif ($EnableAdult) {
        $adultState.AdultEnabled = $true
        Write-Host "[*] Adult Content switch flipped to ON." -ForegroundColor Green
    }

    if ($SealAdult) {
        if (Invoke-CryptographicEntropySeal) {
            $sealInfo = Get-EntropySealInfo
            $adultState.AdultEnabled = $true
        }
    }

    if ($AdultOnly -or $RemoveSocial -or $Mode -eq 3) {
        if (-not (Confirm-SocialPassword)) {
            Write-Host "[-] Authorization failed. Social Media Lock settings were not changed." -ForegroundColor Red
            return
        }
        $socialCfg = @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
        Save-SocialConfig -Enabled $false -AllowedNums ([int[]]@(1..18))
    } elseif ($WithSocial -or $AllowSocial -or $Mode -eq 2) {
        if (-not (Confirm-SocialPassword)) {
            Write-Host "[-] Authorization failed. Social Media Lock settings were not changed." -ForegroundColor Red
            return
        }
        $parsedAllow = $(if ($AllowSocial) { Parse-AllowedNumbersString -RawText $AllowSocial } else { [int[]]@() })
        $socialCfg = @{ Enabled = $true; AllowedNums = $parsedAllow }
        Save-SocialConfig -Enabled $true -AllowedNums $parsedAllow
    } elseif ($Mode -eq 1 -or $SealAdult -or $DisableAdult -or $EnableAdult) {
        if (-not (Test-Path -LiteralPath $SocialConfigFile)) {
            Save-SocialConfig -Enabled $socialCfg.Enabled -AllowedNums $socialCfg.AllowedNums
        }
    } else {
        while ($true) {
            $sealInfo   = Get-EntropySealInfo
            $adultBadge = $(if ($adultState.AdultEnabled) { "ACTIVE (Verified raw_domains.txt)" } else { "OFF (Unsealed Switch)" })
            $sealBadge  = $(if ($sealInfo.Sealed) { "PERMANENTLY SEALED ($($sealInfo.Fingerprint))" } else { "UNSEALED (Switchable)" })
            $watchBadge = $(if (Test-IsWatcherRunning) { "RUNNING (Exele-Watcher)" } else { "READY TO START" })
            $blockedNow = $(if ($socialCfg.Enabled) { 18 - $socialCfg.AllowedNums.Count } else { 0 })
            $pwdBadge   = $(if (Test-HasSocialPassword) { "PASSWORD LOCKED" } else { "SET PASSWORD ON FIRST EDIT" })

            Write-Host "`n==========================================================================" -ForegroundColor Cyan
            Write-Host "  Exele Windows Self-Healing Blocker & Atomic Social Locker (v9.2)" -ForegroundColor White
            Write-Host "  Adult Content Blocklist : $adultBadge" -ForegroundColor $(if ($adultState.AdultEnabled) { "Green" } else { "Yellow" })
            Write-Host "  Adult Cryptographic Seal: $sealBadge" -ForegroundColor $(if ($sealInfo.Sealed) { "Cyan" } else { "Yellow" })
            Write-Host "  Hosts Self-Healing Watch: $watchBadge" -ForegroundColor Green
            Write-Host "  Social Media (1-18)     : $blockedNow / 18 Blocked [$pwdBadge]" -ForegroundColor Yellow
            Write-Host "==========================================================================" -ForegroundColor Cyan
            Write-Host "  [1] Sync Latest Blocklists from GitHub & Apply Now (Default)"
            Write-Host "  [2] Configure Social Media & Video Atomization [1-18] (Password Locked)"
            Write-Host "  [3] Turn OFF All Social Media Blocking — Adult-Only (Password Locked)"
            if ($sealInfo.Sealed) {
                Write-Host "  [4] Adult On/Off Switch [LOCKED PERMANENTLY BY ENTROPY SEAL]" -ForegroundColor DarkGray
                Write-Host "  [5] Cryptographic Entropy Seal [ALREADY FORGED]" -ForegroundColor DarkGray
            } else {
                $nextToggle = $(if ($adultState.AdultEnabled) { "Turn OFF" } else { "Turn ON" })
                Write-Host "  [4] Flip Unsealed Adult Blocklist Switch ($nextToggle)"
                Write-Host "  [5] Forge Permanent Cryptographic Entropy Seal (Irreversible Adult Lock)"
            }
            Write-Host "==========================================================================" -ForegroundColor Cyan

            $choice = ([string](Read-Host "Select an option [1-5] (Press Enter for [1])")).Trim()
            if ([string]::IsNullOrEmpty($choice) -or $choice -eq "1") {
                if (-not (Test-Path -LiteralPath $SocialConfigFile)) {
                    Save-SocialConfig -Enabled $socialCfg.Enabled -AllowedNums $socialCfg.AllowedNums
                }
                break
            } elseif ($choice -eq "2") {
                if (Confirm-SocialPassword) {
                    if (-not (Test-Path -LiteralPath $SocialConfigFile)) {
                        $socialCfg = @{ Enabled = $true; AllowedNums = [int[]]@() }
                    }
                    $socialCfg = Show-AtomicSocialMenu -CurrentCfg $socialCfg
                    Save-SocialConfig -Enabled $socialCfg.Enabled -AllowedNums $socialCfg.AllowedNums
                    break
                }
            } elseif ($choice -eq "3") {
                if (Confirm-SocialPassword) {
                    $socialCfg = @{ Enabled = $false; AllowedNums = [int[]]@(1..18) }
                    Save-SocialConfig -Enabled $false -AllowedNums ([int[]]@(1..18))
                    break
                }
            } elseif ($choice -eq "4") {
                if ($sealInfo.Sealed) {
                    Write-Host "[-] Permanent Cryptographic Entropy Seal is active. Adult blocking cannot be disabled." -ForegroundColor Red
                } else {
                    $adultState.AdultEnabled = (-not $adultState.AdultEnabled)
                    $statusWord = $(if ($adultState.AdultEnabled) { "ON" } else { "OFF" })
                    Write-Host "[+] Adult Content switch set to $statusWord." -ForegroundColor Green
                    break
                }
            } elseif ($choice -eq "5") {
                if (Invoke-CryptographicEntropySeal) {
                    $adultState.AdultEnabled = $true
                    break
                }
            }
        }
    }

    Write-Host "[*] Syncing verified domain snapshots from GitHub into locked C:\ProgramData\Exele..." -ForegroundColor Cyan
    Sync-LockedDomainSnapshots -Silent $false
    if (-not (Test-Path -LiteralPath $LockedRawFile)) {
        Write-Host "[-] Could not reach GitHub and no local raw_domains.txt snapshot exists yet. Check internet connection." -ForegroundColor Red
        return
    }

    Write-Host "[*] Applying authorized blocklists to Windows hosts file..." -ForegroundColor Cyan
    $counts = Apply-AuthorizedHostsState -AdultEnabled $adultState.AdultEnabled -SocialCfg $socialCfg -Silent $false
    Enforce-BrowserDohLockdown -Silent $false
    Install-BackgroundServices -Silent $false

    $sealFinal = Get-EntropySealInfo
    $blockedCategories = $(if ($socialCfg.Enabled) { 18 - $socialCfg.AllowedNums.Count } else { 0 })

    Write-Host "`n[+] Exele Windows v9.2 Setup Complete!" -ForegroundColor Green
    if ($adultState.AdultEnabled) {
        Write-Host "    Adult Content : $($counts.AdultCount.ToString('N0')) verified hostnames BLOCKED" -ForegroundColor Green
    } else {
        Write-Host "    Adult Content : OFF (Unsealed Switch)" -ForegroundColor Yellow
    }
    Write-Host "    Entropy Seal  : $(if ($sealFinal.Sealed) { "SEALED ($($sealFinal.Fingerprint))" } else { 'Unsealed (Switchable)' })" -ForegroundColor Cyan
    Write-Host "    Hosts Watcher : ACTIVE ($WatcherTaskName real-time self-healing daemon)" -ForegroundColor Green
    Write-Host "    Social Media  : $blockedCategories / 18 categories BLOCKED ($($counts.SocialCount.ToString('N0')) social hostnames)" -ForegroundColor Green
} catch {
    if (-not $NonInteractive -and -not $Watcher) {
        Write-Host "`n[-] Exele encountered an unexpected error: $_" -ForegroundColor Red
        if ($_.InvocationInfo -and $_.InvocationInfo.PositionMessage) {
            Write-Host $_.InvocationInfo.PositionMessage -ForegroundColor Yellow
        }
    } else {
        throw
    }
} finally {
    if (-not $NonInteractive -and -not $Watcher -and -not $env:EXELE_ELEVATED_WRAPPER) {
        Write-Host ""
        [void](Read-Host "Press Enter to close")
    }
}
