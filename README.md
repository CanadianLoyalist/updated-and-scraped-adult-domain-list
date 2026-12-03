# Exele: Permanent Adult Site & Atomic Social Media Blocker

Named from the Greek command *ἔξελε* (*"tear it out"* — Matthew 5:29), **Exele** is an actively scraped, self-updating, and self-healing adult content and atomic social media blocker for **Linux**, **Windows 10/11**, and **Android DNS filters**.

Unlike cloud or screenshot-based filters, Exele runs **100% locally** at the OS hosts, kernel file-watcher, and browser-policy layers with zero cloud telemetry, zero idle CPU drain, and built-in **DNS-over-HTTPS (DoH) lockdowns** so browsers cannot bypass system filtering.

---

## Key Capabilities

- **Verified-Only Adult Blocklists (Zero DNS Bloat):** Exclusively uses **DNS-verified active adult base domains (`raw_domains.txt`)** across Linux, Windows, and Android—retiring synthetic mirror bloat for instant DNS resolution and zero `Dnscache` lag while blocking tens of thousands of active adult websites, tube mirrors, and directory aggregators.
- **Cryptographic Entropy Seal & Self-Healing `hosts` Watcher (Linux & Windows):** Runs a 0%-idle-CPU real-time watcher daemon (`exele-watcher.service` on Linux; `Exele-Watcher` `SYSTEM` daemon on Windows) against a locked local snapshot of `raw_domains.txt` synced from GitHub. Any unauthorized edit, IP-override line, or `sudo`/Administrator overwrite of `hosts` without flipping the unsealed switch—or at any time after forging the one-way **Cryptographic Entropy Seal**—triggers an immediate `hosts` rebuild and DNS cache flush.
- **Password-Locked 1–18 Atomic Social Media & Video Blocker (900+ Hostnames):** Protected behind a separate `PBKDF2-HMAC-SHA256` password on both Linux and Windows so you can customize social access without touching adult protection. All **18 categories default to BLOCKED**; enter comma-separated numbers (`1–18`, e.g., `1, 5, 10`) to turn specific platforms **OFF (Allowed)**.
- **Browser DoH Bypass Lockdown:** Automatically disables built-in encrypted DNS bypasses across **Firefox, Chrome, Brave, Edge, and Chromium** via managed enterprise policies (`policies.json`, `exele_doh.json`, and Windows Registry policies).
- **Zero-Maintenance Weekly Auto-Updates:** Configures a lightweight SHA-256 change-checked updater (`/etc/cron.d/exele-autoupdate` on Linux; `Exele-AutoUpdate` Scheduled Task on Windows) that refreshes blocklists every Sunday at 03:00 and at boot while preserving your exact 1–18 social configuration.
- **False-Positive Whitelist Protection:** Curated `SAFE_WHITELIST` ensures search engines, CDNs, developer infrastructure, news outlets, and everyday retail sites are never inadvertently blocked.

---

## Atomic Social Media & Video Categories (1–18)

When Social Media Locking is enabled, **all 18 sections are BLOCKED by default**. Unlock with your Social Media Password and type numbers separated by commas (for example `1, 5, 10`) to turn those specific sections **OFF (Allowed)**:

1. **YouTube** (YouTube, YT Music, YT Kids, Invidious & Piped)
2. **Instagram** (instagram.com, cdninstagram.com & ig.me)
3. **Facebook** (facebook.com, fb.watch, fbcdn.net & Meta)
4. **Threads** (threads.net & threads.com)
5. **WhatsApp & Messenger** (whatsapp.com, messenger.com, wa.me & m.me)
6. **TikTok, Lemon8 & CapCut** (tiktok.com, Douyin, Lemon8 & CapCut)
7. **X / Twitter** (x.com, twitter.com, t.co & Nitter mirrors)
8. **Reddit** (reddit.com, redd.it, Redlib & Teddit)
9. **Snapchat** (snapchat.com, sc-cdn.net & Bitmoji)
10. **Discord** (discord.com, discordapp.com & discord.gg)
11. **Twitch, Kick & Live Streams** (Twitch, Kick, Bigo Live, Trovo & DLive)
12. **Other Video Sites** (Rumble, Vimeo, Dailymotion, Odysee, Bitchute & Bilibili)
13. **Pinterest** (pinterest.com, pinterest.ca & pin.it)
14. **Tumblr, Imgur, 9GAG & Image Boards** (DeviantArt, VSCO, Pixiv & 4chan)
15. **Bluesky, Mastodon & Fediverse** (Lemmy, Truth Social, Gab & Parler)
16. **Telegram, Signal & Chat Apps** (Telegram, Signal, Kik, Viber, Line & WeChat)
17. **LinkedIn, Quora, Medium & Fanfic** (Substack, Patreon, Wattpad & AO3)
18. **Dating & Regional Social Apps** (Tinder, Bumble, Hinge, Badoo, VK & Nextdoor)

---

## Linux Mint / Ubuntu / Debian (1-Command Install)

**Option 1: Install & Open the Interactive Configuration Menu (Entropy Seal + Watcher + 1–18 Social Locker)**

    curl -fLo exele.tar.gz "https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/releases/download/AdultBlocker/exele-linux-x64.tar.gz" && tar -xzf exele.tar.gz && rm -f exele.tar.gz && sudo ./exele --install-auto-update

**Option 2: Block Verified Adult Content ONLY + Install Self-Healing Watcher**

    curl -fLo exele.tar.gz "https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/releases/download/AdultBlocker/exele-linux-x64.tar.gz" && tar -xzf exele.tar.gz && rm -f exele.tar.gz && sudo ./exele --adult-only --install-auto-update

**Option 3: Block Adult Content + All 1–18 Social Media & Video Categories**

    curl -fLo exele.tar.gz "https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/releases/download/AdultBlocker/exele-linux-x64.tar.gz" && tar -xzf exele.tar.gz && rm -f exele.tar.gz && sudo ./exele --with-social --install-auto-update

**Manage Social Categories, Seal Adult Blocking, or Force an Update Anytime After Installing (Linux):**

    sudo exele
    sudo exele --with-social
    sudo exele --allow-social "1,5,10"
    sudo exele --remove-social
    sudo exele --force

---

## Windows 10 / 11 (1-Command PowerShell Install)

**Option 1: Install & Open the Interactive Menu [1–5] (Entropy Seal + Self-Healing Watcher + 1–18 Social Locker)** — Open **PowerShell** and paste:

    powershell -NoProfile -ExecutionPolicy Bypass -Command "irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1' | iex"

**Option 2: Block Verified Adult Content ONLY + Install Self-Healing Watcher**

    powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -AdultOnly"

**Option 3: Block Adult Content + All 1–18 Social Media & Video Sites (Direct Install)**

    powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -WithSocial"

**Forge Permanent Adult Entropy Seal or Adjust 1–18 Social Categories Anytime (Windows PowerShell):**

    powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -SealAdult"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -AllowSocial '1,5,10'"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -RemoveSocial"

---

## Android Custom DNS Lists (RethinkDNS / Blokada / AdAway)

Add either (or both) raw hosts files to your Android DNS/VPN filter:

- **Adult Content Blocklist (Required — Verified Active Domains Only):**

    https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/host_names.txt

- **Social Media & Video Blocklist (Optional):**

    https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/social_host_names.txt

---

## Release Asset Details

- `exele-linux-x64.tar.gz` — Standalone 64-bit Linux x86_64 archive containing `exele` and `exele-watcher` compiled from `exele_client.py` and `exele_watcher.py` (installs to `/usr/local/bin/exele` and `/usr/local/bin/exele-watcher`, configures the self-healing `exele-watcher.service` daemon, stores sealed/password state in `/var/lib/exele`, and schedules `/etc/cron.d/exele-autoupdate`).
- `exele.ps1` — Standalone Windows 10/11 PowerShell v9 installer, self-healing `FileSystemWatcher` daemon (`Exele-Watcher`), Cryptographic Entropy Seal generator, and atomic `1–18` social configurator (runs under `NT AUTHORITY\SYSTEM` ACLs in `C:\ProgramData\Exele`, locks browser DoH policies via Registry, writes verified `raw_domains.txt` to Windows `hosts` with zero `Dnscache` lag, and registers the weekly `Exele-AutoUpdate` Scheduled Task).

Love the Lord your God, with all your heart mind and soul. Go and sin no more.
