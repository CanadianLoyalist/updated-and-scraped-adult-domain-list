# Exele — Self-Healing Adult Content Blocker & Atomic Social Media Locker

Exele comes from the greek, "to pluck out", it's the word used by Jesus in Matthew 5:29. "If your right eye causes you to sin, ἔξελε (pronounced exele)"

Exele is an open-source domain blocklist repository and standalone desktop protection suite for **Windows 10 / 11** and **Linux**. It combines continuously scraped and DNS-verified adult blocklists with an **18-category Atomic Social Media & Video Locker**, browser DNS-over-HTTPS (DoH) policy enforcement, real-time hosts self-healing, and an optional one-way **Cryptographic Entropy Seal**.

---

## Key Capabilities

* **Continuously Pruned Adult Blocklists:** Aggregates and sanitizes adult domains while enforcing a canonical safe whitelist so mainstream search engines, CDNs, developer tools, shopping sites, and operating system services remain accessible.
* **Zero-Lag OS Tuning:**
  * **Windows (`exele.ps1`):** Uses the active DNS-verified snapshot (`raw_domains.txt`) packed 9 hostnames per `0.0.0.0` entry and tunes the Windows `Dnscache` service for fast local lookups.
  * **Linux (`exele_client.py` / `exele`):** Merges `raw_domains.txt` and `cleaned_domains.txt` (520,000+ root domains, 9 hostnames per `0.0.0.0` line) directly into `/etc/hosts`.
* **Atomic Social Media & Video Locker (`[1-18]`):** Granularly block or allow 18 distinct social media, video, live-streaming, messaging, forum, and dating categories protected by a separate PBKDF2-SHA256 password.
* **Browser DoH Lockdown:** Configures enterprise policies across Chrome, Brave, Edge, Chromium, and Firefox (`DnsOverHttpsMode = off`) so browsers respect the system `hosts` file instead of bypassing local DNS.
* **Real-Time Self-Healing (`Exele-Watcher` on Windows / Cron Sync on Linux):** Monitors the system `hosts` file and Registry `DataBasePath` to automatically restore authorized blocklists if entries are deleted or overridden, paired with automatic weekly GitHub updates.
* **Optional Cryptographic Entropy Seal:** Generates chaotic hardware + keystroke timing-jitter entropy, derives a one-way SHA-256 commitment, discards the raw secret in RAM, and locks the Adult Content blocklist permanently ON while keeping Social Media `[1-18]` adjustable via your separate password.

---

## Windows 10 / 11 Setup (`exele.ps1` v9.7)

### Option A — 1-Step Launch (Recommended for Most Users)

Running Exele directly in memory bypasses Windows default script restrictions (`Restricted` execution policy and browser file-unblocking prompts) automatically:

1. Press **`Win + R`** on your keyboard to open the Windows **Run** box (or open **PowerShell** / **Command Prompt**).
2. Paste the command below, press **Enter**, and click **Yes** on the Administrator User Account Control prompt:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm ('https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1?t='+(Get-Random))|iex"
```

### Option B — Running a Downloaded `exele.ps1` File

Fresh Windows installations block downloaded `.ps1` scripts by default (`Restricted` ExecutionPolicy + browser Mark-of-the-Web). If you manually downloaded `exele.ps1` to your `Downloads` folder, run this single command in **PowerShell** or **Command Prompt** to bypass both restrictions and launch the menu:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$HOME\Downloads\exele.ps1"
```

*(If you already have an interactive PowerShell session open in your `Downloads` folder and prefer session-scoped commands, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` followed by `Unblock-File .\exele.ps1` and `.\exele.ps1`.)*

### Using the Persistent Windows Menu & Reopening Exele

Inside the interactive controller (`[0-5]`):

* **`[1]` Sync Latest Blocklists from GitHub & Apply Now** — Downloads the latest verified `raw_domains.txt` and `social_media_domains.txt` into `C:\ProgramData\Exele`, writes the Windows `hosts` file, enforces browser DoH Registry policies, registers the `Exele-Watcher` + `Exele-AutoUpdate` Scheduled Tasks, and installs the `exele` system command.
* **`[2]` Configure Social Media & Video Atomization `[1-18]`** — Prompts for your Social Media password (created on first edit) and lets you toggle specific categories OFF/Allowed (e.g., `1, 5, 10`), `ALL`, `NONE`, `PASS`, or `BACK`.
* **`[3]` Turn OFF All Social Media Blocking (Adult-Only)** — Password-protected shortcut to allow all 18 social categories while keeping Adult Content blocked.
* **`[4]` Flip Unsealed Adult Blocklist Switch** — Toggles Adult blocking ON/OFF while unsealed (permanently disabled once the Entropy Seal is forged).
* **`[5]` Forge Permanent Cryptographic Entropy Seal** — Performs the irreversible 32-keystroke timing-jitter lock so Adult blocking cannot be switched off.
* **`[0]` Exit** — Closes the controller window while background protection stays active.

**Quick Reopen Anytime:** Once `[1]` has run at least once, press **`Win + R`**, type **`exele`**, and press **Enter** to reopen the controller menu without pasting the GitHub URL again.

### Windows CLI Flags (Unattended / Sysadmin Use)

```powershell
# Force-sync latest snapshots from GitHub and apply current configuration
exele -Force

# Apply Adult-Only blocking (prompts for Social password if already set)
exele -AdultOnly

# Block all social categories except YouTube (1), WhatsApp/Messenger (5), and Discord (10)
exele -AllowSocial "1,5,10"

# Forge the permanent Adult Entropy Seal directly from CLI
exele -SealAdult
```

---

## Linux Setup (Mint, Ubuntu, Debian, Fedora, Arch)

### Option A — Standalone x64 Binary (`AdultBlocker` Release)

Download and install the self-contained PyInstaller binary into `/usr/local/bin/exele`:

```bash
curl -fsSL https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/releases/download/AdultBlocker/exele-linux-x64.tar.gz -o /tmp/exele-linux-x64.tar.gz
sudo tar -xzf /tmp/exele-linux-x64.tar.gz -C /usr/local/bin
sudo chmod +x /usr/local/bin/exele
sudo exele
```

### Option B — Standalone Python 3 Script (`exele_client.py`)

Runs on standard Python 3 using only the standard library:

```bash
sudo curl -fsSL https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele_client.py -o /usr/local/bin/exele
sudo chmod +x /usr/local/bin/exele
sudo python3 /usr/local/bin/exele
```

Linux installations merge `raw_domains.txt` and `cleaned_domains.txt` into `/etc/hosts`, lock browser DoH via Firefox `policies.json` and Chromium `exele_doh.json`, store SHA-256 state in `/var/lib/exele/state.json`, and configure automatic weekly Sunday `03:00` + `@reboot` updates in `/etc/cron.d/exele-autoupdate`.

---

## 18 Atomic Social Media & Video Categories

All 18 categories are mapped consistently across Exele clients:

| # | Category ID | Platforms & Mirrors Covered |
|---|---|---|
| `1` | `youtube` | YouTube, YouTube Music, YouTube Kids, `youtu.be`, Invidious & Piped mirrors |
| `2` | `instagram` | Instagram (`instagram.com`, `cdninstagram.com`, `ig.me`) |
| `3` | `facebook` | Facebook (`facebook.com`, `fb.com`, `fb.watch`, `fbcdn.net`, `meta.com`) |
| `4` | `threads` | Threads (`threads.net`, `threads.com`) |
| `5` | `whatsapp_messenger` | WhatsApp & Messenger (`whatsapp.com`, `wa.me`, `messenger.com`, `m.me`) |
| `6` | `tiktok` | TikTok, Douyin, Lemon8 & CapCut |
| `7` | `twitter_x` | X / Twitter (`x.com`, `twitter.com`, `t.co`) & Nitter/FxTwitter mirrors |
| `8` | `reddit` | Reddit (`reddit.com`, `redd.it`) & Redlib/Teddit mirrors |
| `9` | `snapchat` | Snapchat (`snapchat.com`, `sc-cdn.net`) & Bitmoji |
| `10` | `discord` | Discord (`discord.com`, `discordapp.com`, `discord.gg`) |
| `11` | `twitch_kick` | Twitch, Kick, Bigo, Likee, Trovo, DLive & live-streaming platforms |
| `12` | `video_platforms` | Rumble, Vimeo, Dailymotion, Odysee, Bitchute, Bilibili & video portals |
| `13` | `pinterest` | Pinterest regional domains (`pinterest.com`, `pinterest.ca`, `pin.it`) |
| `14` | `tumblr_imgur` | Tumblr, Imgur, 9GAG, DeviantArt, VSCO, Pixiv, GIPHY & image boards |
| `15` | `decentralized` | Bluesky, Mastodon, Lemmy, Nostr, Minds, Truth Social, Gab & Parler |
| `16` | `telegram_messengers` | Telegram, Signal, Kik, Viber, LINE, WeChat, Matrix/Element & chat apps |
| `17` | `blogs_forums` | LinkedIn, Quora, Medium, Substack, Patreon, Wattpad, AO3 & forums |
| `18` | `dating_regional` | Tinder, Bumble, Hinge, Match, OkCupid, Badoo, VK, Weibo & Nextdoor |

---

## Raw Blocklist Files (Pi-hole, AdGuard Home, pfSense & Routers)

Network administrators can subscribe directly to the raw blocklist files in this repository. Exact domain counts vary slightly as newly discovered domains are added and dead `NXDOMAIN` entries are pruned:

| File | Format | Description & Typical Scope | Raw Subscription URL |
|---|---|---|---|
| `raw_domains.txt` | Plain root domains (`1` per line) | Active, DNS-verified adult domains (~44,000+ root domains / ~88,000+ hostnames with `www.`) | `[https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/raw_domains.txt](https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/raw_domains.txt)` |
| `cleaned_domains.txt` | Plain root domains (`1` per line) | Extended scraped & whitelist-sanitized adult domain archive (520,000+ combined with `raw_domains.txt`) | `[https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/cleaned_domains.txt](https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/cleaned_domains.txt)` |
| `host_names.txt` | Standard `0.0.0.0` hosts format | Ready-to-import adult hosts list for Pi-hole, AdGuard Home, routers, and firewalls | `[https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/host_names.txt](https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/host_names.txt)` |
| `social_media_domains.txt` | Categorized root domains | Social media, video, streaming, messaging, forum, and dating domains | `[https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/social_media_domains.txt](https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/social_media_domains.txt)` |
| `social_host_names.txt` | Standard `0.0.0.0` hosts format | Ready-to-import social media & video hosts blocklist | `[https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/social_host_names.txt](https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/social_host_names.txt)` |

---

## Verifying Protection After Setup

1. **Restart Open Web Browsers:** Fully close and reopen Chrome, Brave, Edge, or Firefox once after initial setup so the browser reloads enterprise DoH Registry/JSON policies and clears active socket pools.
2. **Test DNS Resolution (Windows PowerShell):**

```powershell
Resolve-DnsName exampleadultdomain.com
```

Blocked domains resolve immediately to `0.0.0.0`.
3. **Check Background Services (Windows PowerShell):**

```powershell
Get-ScheduledTask -TaskName "Exele-*" | Select-Object TaskName, State
```

---

## License

See `LICENSE` in this repository for licensing terms.

Love the Lord your God with your whole heart, mind, and soul. Go and sin no more.
