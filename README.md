# Exele - Adult & Social Media Blocker

Blocks **520,000+ adult websites, mirror domains, and directory aggregators** on Linux (and **verified active adult domains** on Windows with zero DNS lag), plus an optional **900+ domain Social Media & Video Blocker**, locks down browser DNS-over-HTTPS (DoH) bypasses, and automatically checks this repository weekly for updates.

---

## Linux Mint / Ubuntu / Debian (1-Command Install)

**Option 1: Install & Open the Interactive Configuration Menu [1 / 2 / 3]** — Copy and paste into your terminal:

```bash
curl -fLo exele.tar.gz "https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/releases/download/AdultBlocker/exele-linux-x64.tar.gz" && tar -xzf exele.tar.gz && rm -f exele.tar.gz && sudo ./exele --install-auto-update
```

**Option 2: Block Adult Content ONLY (520,000+ adult & mirror domains):**

```bash
curl -fLo exele.tar.gz "https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/releases/download/AdultBlocker/exele-linux-x64.tar.gz" && tar -xzf exele.tar.gz && rm -f exele.tar.gz && sudo ./exele --adult-only --install-auto-update
```

**Option 3: Block Adult Content + Social Media & Video Sites:**

```bash
curl -fLo exele.tar.gz "https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/releases/download/AdultBlocker/exele-linux-x64.tar.gz" && tar -xzf exele.tar.gz && rm -f exele.tar.gz && sudo ./exele --with-social --install-auto-update
```

**Switch Modes or Force an Update Anytime After Installing (Linux):**

```bash
sudo exele
sudo exele --with-social
sudo exele --remove-social
sudo exele --force
```

---

## Windows 10 / 11 (1-Command PowerShell Install)

**Option 1: Install & Open the Interactive Configuration Menu [1 / 2 / 3 / 4]** — Open **PowerShell** and copy/paste:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1' | iex"
```

**Option 2: Block Adult Content ONLY (1-Command Direct Install):**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -AdultOnly"
```

**Option 3: Block Adult Content + Social Media & Video Sites (1-Command Direct Install):**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -WithSocial"
```

**Remove Social Media Block or Reset Anytime (Windows PowerShell):**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -RemoveSocial"
powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/exele.ps1'))) -Uninstall"
```

---

## Android Custom DNS Lists (RethinkDNS / Blokada / AdAway)

* **Adult Content Blocklist:**

```text
https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/host_names.txt
```

* **Social Media & Video Blocklist (Optional):**

```text
https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main/social_host_names.txt
```

Love the Lord your God, with all your heart mind and soul. Go and sin no more.
