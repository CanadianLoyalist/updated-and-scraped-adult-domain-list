#!/usr/bin/env python3
"""
Exele Standalone Linux Client (v3.1 - VPN-Safe Self-Healing & NSS RAM Cache)
Repository: https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list

Features:
1. Verified Adult Content Blocklist (raw_domains.txt only — zero mirror bloat).
2. Cryptographic Entropy Vault Seal + Self-Healing /etc/hosts Watcher Daemon (exele-watcher.service).
3. Password-Protected Atomic Social Media & Video Blocker (Categories 1-18, all blocked by default;
   type comma-separated numbers to turn sections off/toggle).
4. Browser DNS-over-HTTPS (DoH) Policy Lockdown (Firefox, Chrome, Chromium, Brave, Edge).
5. Automatic systemd-resolved NSS RAM cache wiring so large /etc/hosts lists resolve in memory.
"""

import argparse
import getpass
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import termios
import time
import tty
import urllib.request

GITHUB_RAW_BASE = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main"
RAW_DOMAINS_URL = f"{GITHUB_RAW_BASE}/raw_domains.txt"
SOCIAL_DOMAINS_URL = f"{GITHUB_RAW_BASE}/social_media_domains.txt"
WATCHER_URL = f"{GITHUB_RAW_BASE}/exele_watcher.py"

HOSTS_PATH = "/etc/hosts"
NSSWITCH_PATH = "/etc/nsswitch.conf"
INSTALL_BIN_PATH = "/usr/local/bin/exele"
INSTALLED_WATCHER_BIN = "/usr/local/bin/exele-watcher"
INSTALLED_WATCHER_PATH = "/usr/local/lib/exele/exele_watcher.py"
SERVICE_FILE = "/etc/systemd/system/exele-watcher.service"
STATE_DIR = "/var/lib/exele"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LOCKED_RAW_FILE = os.path.join(STATE_DIR, "raw_domains.locked")
LOCKED_SOCIAL_FILE = os.path.join(STATE_DIR, "social_media_domains.locked")
SEAL_FILE = os.path.join(STATE_DIR, "entropy_seal.json")
SETTINGS_AUTH_FILE = os.path.join(STATE_DIR, "settings_auth.json")
CRON_FILE = "/etc/cron.d/exele-autoupdate"
LOCAL_REPO_DIR = "/home/jeremy/domainlist"

START_MARKER = "# >>> ADULT BLOCKLIST START >>>"
END_MARKER = "# <<< ADULT BLOCKLIST END <<<"
SOCIAL_START_MARKER = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
SOCIAL_END_MARKER = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

REQUIRED_ENTROPY_SAMPLES = 120
SEAL_PBKDF2_ITERATIONS = 150_000
PASSWORD_PBKDF2_ITERATIONS = 120_000
MIN_VALID_ADULT_DOMAINS = 5000

SINKHOLE_IPS = {"0.0.0.0", "::", "::0"}
DOMAIN_REGEX = re.compile(r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"

SAFE_WHITELIST = {
    "google.com", "googleapis.com", "gstatic.com", "googletagmanager.com",
    "google-analytics.com", "googlesyndication.com", "googlecode.com",
    "brave.com", "duckduckgo.com", "bing.com", "yahoo.com", "yandex.com",
    "mojeek.com", "cloudflare.com", "cloudflareinsights.com", "jsdelivr.net",
    "jquery.com", "bootstrapcdn.com", "fontawesome.com", "rocketcdn.me",
    "w3.org", "schema.org", "creativecommons.org", "osano.com", "gtranslate.net",
    "github.com", "githubusercontent.com", "github.io", "gitlab.com",
    "stackoverflow.com", "wikipedia.org", "wiktionary.org", "archive.org",
    "web.archive.org", "wordpress.org", "wp.com", "w.org", "pastebin.com",
    "greasyfork.org", "openuserjs.org", "mozilla.org", "firefox.com",
    "getfirefox.com", "torproject.org", "videolan.org", "python.org",
    "apple.com", "microsoft.com", "live.com", "msn.com", "proton.me",
    "protonmail.com", "nordvpn.com", "nordvpn.net", "nordcdn.com",
    "expressvpn.com", "keepersecurity.com", "ccleaner.com", "apivoid.com",
    "urlvoid.com", "ip2location.com", "scamadviser.com",
    "amazon.com", "amazon.ca", "amzn.to", "primevideo.com", "walmart.com",
    "homedepot.ca", "etsy.com", "nytimes.com", "theguardian.com", "bbc.com",
    "cnn.com", "forbes.com", "wired.com", "theverge.com", "techcrunch.com",
    "npr.org", "abcnews.com", "nypost.com", "businessinsider.com", "mashable.com",
    "lifehacker.com", "pcmag.com", "cnet.com", "imdb.com", "rottentomatoes.com",
    "goodreads.com", "steamcommunity.com", "soundcloud.com", "viki.com",
    "commonsensemedia.org", "urbandictionary.com", "dictionary.com",
    "merriam-webster.com", "cambridge.org", "collinsdictionary.com",
    "virgingalactic.ca", "virginiadiocese.org", "cosmopolitan.com",
    "menshealth.com", "glamour.com", "askmen.com", "rtalabel.org",
    "asacp.org", "icra.org", "addthis.com", "sharethis.com", "statcounter.com",
    "alexametrics.com", "usefathom.com",
    "youtube.com", "youtu.be", "ytimg.com", "reddit.com", "twitter.com",
    "x.com", "facebook.com", "instagram.com", "tiktok.com", "linkedin.com",
    "pinterest.com", "tumblr.com", "imgur.com", "medium.com", "quora.com",
    "discord.com", "discord.gg", "discordapp.com", "telegram.org", "t.me",
    "twitch.tv", "vk.com", "badoo.com", "tinder.com", "hinge.co", "match.com",
    "zoosk.com", "localhost",
}

# 18 Atomic Social Media & Video Categories (1-to-1 parity with Android & Windows)
SOCIAL_PLATFORMS = [
    {
        "num": 1,
        "id": "youtube",
        "title": "YouTube",
        "subtitle": "YouTube, YT Music, YT Kids, Invidious & Piped",
        "domains": [
            "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
            "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com",
            "music.youtube.com", "kids.youtube.com", "studio.youtube.com",
            "tv.youtube.com", "youtubekids.com", "withyoutube.com",
            "invidious.io", "yewtu.be", "inv.nadeko.net", "invidious.nerdvpn.de",
            "piped.video", "pipedapi.kavin.rocks", "piped.kavin.rocks",
        ],
    },
    {
        "num": 2,
        "id": "instagram",
        "title": "Instagram",
        "subtitle": "instagram.com, cdninstagram.com & ig.me",
        "domains": [
            "instagram.com", "cdninstagram.com", "ig.me", "instagr.am",
            "i.instagram.com", "graph.instagram.com", "accountscenter.instagram.com",
        ],
    },
    {
        "num": 3,
        "id": "facebook",
        "title": "Facebook",
        "subtitle": "facebook.com, fb.watch, fbcdn.net & Meta",
        "domains": [
            "facebook.com", "fb.com", "fb.watch", "fb.me", "fbcdn.net",
            "fbsbx.com", "facebook.net", "connect.facebook.net",
            "graph.facebook.com", "web.facebook.com", "mbasic.facebook.com",
        ],
    },
    {
        "num": 4,
        "id": "threads",
        "title": "Threads",
        "subtitle": "threads.net & threads.com",
        "domains": [
            "threads.net", "threads.com",
        ],
    },
    {
        "num": 5,
        "id": "whatsapp_messenger",
        "title": "WhatsApp & Messenger",
        "subtitle": "whatsapp.com, messenger.com, wa.me & m.me",
        "domains": [
            "whatsapp.com", "web.whatsapp.com", "whatsapp.net", "wa.me",
            "messenger.com", "m.me",
        ],
    },
    {
        "num": 6,
        "id": "tiktok",
        "title": "TikTok, Lemon8 & CapCut",
        "subtitle": "tiktok.com, Douyin, Lemon8 & CapCut",
        "domains": [
            "tiktok.com", "vm.tiktok.com", "vt.tiktok.com", "tiktokcdn.com",
            "tiktokv.com", "tiktokcdn-us.com", "musical.ly", "douyin.com",
            "lemon8-app.com", "capcut.com", "byteoversea.com", "ibytedtos.com",
        ],
    },
    {
        "num": 7,
        "id": "twitter_x",
        "title": "X / Twitter",
        "subtitle": "x.com, twitter.com, t.co & Nitter mirrors",
        "domains": [
            "x.com", "twitter.com", "t.co", "twimg.com", "twttr.com",
            "mobile.twitter.com", "mobile.x.com", "api.twitter.com", "api.x.com",
            "tweetdeck.twitter.com", "pro.x.com", "periscope.tv", "pscp.tv",
            "nitter.net", "nitter.poast.org", "nitter.privacydev.net", "xcancel.com",
        ],
    },
    {
        "num": 8,
        "id": "reddit",
        "title": "Reddit",
        "subtitle": "reddit.com, redd.it, Redlib & Teddit",
        "domains": [
            "reddit.com", "old.reddit.com", "new.reddit.com", "sh.reddit.com",
            "redd.it", "redditmedia.com", "redditstatic.com", "redd.tube",
            "v.redd.it", "i.redd.it", "out.reddit.com", "gateway.reddit.com",
            "redlib.catsarch.com", "redlib.perennialte.ch", "teddit.net", "libreddit.de",
        ],
    },
    {
        "num": 9,
        "id": "snapchat",
        "title": "Snapchat",
        "subtitle": "snapchat.com, sc-cdn.net & Bitmoji",
        "domains": [
            "snapchat.com", "web.snapchat.com", "sc-cdn.net", "snap.com",
            "snapkit.com", "bitmoji.com", "t.snapchat.com",
        ],
    },
    {
        "num": 10,
        "id": "discord",
        "title": "Discord",
        "subtitle": "discord.com, discordapp.com & discord.gg",
        "domains": [
            "discord.com", "discordapp.com", "discordapp.net", "discord.gg",
            "discord.media", "discordcdn.com", "discordstatus.com",
            "ptb.discord.com", "canary.discord.com",
        ],
    },
    {
        "num": 11,
        "id": "twitch_kick",
        "title": "Twitch, Kick & Live Streams",
        "subtitle": "Twitch, Kick, Bigo Live, Trovo & DLive",
        "domains": [
            "twitch.tv", "jtvnw.net", "ttvnw.net", "twitchcdn.net",
            "clips.twitch.tv", "gql.twitch.tv", "kick.com", "bigo.tv",
            "trovo.live", "dlive.tv", "afreecatv.com", "sooplive.co.kr",
            "younow.com", "streamlabs.com",
        ],
    },
    {
        "num": 12,
        "id": "video_platforms",
        "title": "Other Video Sites",
        "subtitle": "Rumble, Vimeo, Dailymotion, Odysee, Bitchute & Bilibili",
        "domains": [
            "rumble.com", "vimeo.com", "player.vimeo.com", "vimeocdn.com",
            "dailymotion.com", "dai.ly", "dmcdn.net", "odysee.com", "lbry.tv",
            "bitchute.com", "bilibili.com", "bilibili.tv", "nicovideo.jp",
            "peertube.tv", "veoh.com", "metacafe.com", "coub.com", "streamable.com",
        ],
    },
    {
        "num": 13,
        "id": "pinterest",
        "title": "Pinterest",
        "subtitle": "pinterest.com, pinterest.ca & pin.it",
        "domains": [
            "pinterest.com", "pinterest.ca", "pinterest.co.uk", "pinterest.de",
            "pinterest.fr", "pinterest.es", "pinterest.it", "pinterest.jp",
            "pinterest.com.au", "pinterest.com.mx", "pinimg.com", "pin.it",
        ],
    },
    {
        "num": 14,
        "id": "tumblr_imgur",
        "title": "Tumblr, Imgur, 9GAG & Image Boards",
        "subtitle": "DeviantArt, VSCO, Pixiv & 4chan",
        "domains": [
            "tumblr.com", "tmblr.co", "imgur.com", "i.imgur.com", "9gag.com",
            "ifunny.co", "knowyourmeme.com", "deviantart.com", "sta.sh",
            "artstation.com", "pixiv.net", "pximg.net", "vsco.co", "flickr.com",
            "weheartit.com", "4chan.org", "4channel.org", "4cdn.org", "8kun.top",
        ],
    },
    {
        "num": 15,
        "id": "decentralized",
        "title": "Bluesky, Mastodon & Fediverse",
        "subtitle": "Lemmy, Truth Social, Gab & Parler",
        "domains": [
            "bsky.app", "bsky.social", "bsky.network", "mastodon.social",
            "mastodon.online", "mastodon.world", "mstdn.social", "fosstodon.org",
            "hachyderm.io", "pixelfed.social", "lemmy.world", "lemmy.ml",
            "sh.itjust.works", "nostr.com", "primal.net", "damus.io",
            "truthsocial.com", "gab.com", "gettr.com", "parler.com", "minds.com",
        ],
    },
    {
        "num": 16,
        "id": "telegram_messengers",
        "title": "Telegram, Signal & Chat Apps",
        "subtitle": "Telegram, Signal, Kik, Viber, Line & WeChat",
        "domains": [
            "telegram.org", "web.telegram.org", "t.me", "telegram.me",
            "telegra.ph", "telesco.pe", "signal.org", "kik.com", "viber.com",
            "line.me", "wechat.com", "weixin.qq.com", "kakao.com",
            "threema.ch", "session.org", "matrix.org", "element.io",
        ],
    },
    {
        "num": 17,
        "id": "blogs_forums",
        "title": "LinkedIn, Quora, Medium & Substack",
        "subtitle": "LinkedIn, Quora, Medium, Substack & Wattpad",
        "domains": [
            "linkedin.com", "licdn.com", "lnkd.in", "quora.com", "qr.ae",
            "medium.com", "substack.com", "patreon.com", "ko-fi.com",
            "buymeacoffee.com", "wattpad.com", "archiveofourown.org",
            "fanfiction.net", "livejournal.com", "blogger.com", "blogspot.com",
            "wordpress.com", "nextdoor.com",
        ],
    },
    {
        "num": 18,
        "id": "dating_regional",
        "title": "Dating & Regional Social",
        "subtitle": "Tinder, Bumble, Hinge, Badoo, VK & Weibo",
        "domains": [
            "tinder.com", "gotinder.com", "bumble.com", "hinge.co", "match.com",
            "okcupid.com", "pof.com", "badoo.com", "zoosk.com", "eharmony.com",
            "coffee-meets-bagel.com", "grindr.com", "scruff.com", "feeld.co",
            "ashleymadison.com", "seeking.com", "tagged.com", "meetme.com",
            "skout.com", "yubo.live", "wink.app", "omegle.com", "ometv.chat",
            "monkey.app", "chatroulette.com", "emeraldchat.com", "chitchat.gg",
            "vk.com", "vk.ru", "userapi.com", "ok.ru", "weibo.com", "weibo.cn",
            "xiaohongshu.com", "rednote.com", "qq.com", "qzone.qq.com",
            "bereal.com", "clubhouse.com", "aminoapps.com", "myspace.com",
        ],
    },
]

ALL_SOCIAL_IDS = [p["id"] for p in SOCIAL_PLATFORMS]
NUM_TO_PLATFORM = {p["num"]: p for p in SOCIAL_PLATFORMS}


# ---------------- LOW-LEVEL FILE, DNS & NSS HELPERS ---------------- #

def get_machine_hostname() -> str:
    try:
        h = socket.gethostname().strip()
        if h and h != "localhost":
            return h
    except Exception:
        pass
    return ""


def set_immutable(filepath: str, immutable: bool):
    if not os.path.exists(filepath):
        return
    flag = "+i" if immutable else "-i"
    try:
        subprocess.run(
            ["chattr", flag, filepath],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def atomic_write_protected(filepath: str, content: str, mode: int = 0o600, keep_immutable: bool = True):
    parent = os.path.dirname(filepath)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{filepath}.exele.tmp"
    set_immutable(filepath, False)
    set_immutable(tmp_path, False)
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.chown(tmp_path, 0, 0)
    os.chmod(tmp_path, mode)
    os.replace(tmp_path, filepath)
    if keep_immutable:
        set_immutable(filepath, True)


def flush_dns():
    for cmd in (
        ["resolvectl", "flush-caches"],
        ["systemd-resolve", "--flush-caches"],
        ["nscd", "-i", "hosts"],
    ):
        try:
            subprocess.run(
                cmd,
                check=False,
                timeout=3,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass


def _has_shared_lib(lib_filename: str) -> bool:
    search_patterns = [
        f"/lib/*/{lib_filename}",
        f"/usr/lib/*/{lib_filename}",
        f"/lib64/{lib_filename}",
        f"/usr/lib64/{lib_filename}",
        f"/lib/{lib_filename}",
        f"/usr/lib/{lib_filename}",
    ]
    for pat in search_patterns:
        if glob.glob(pat):
            return True
    return False


def ensure_nss_resolve_caching():
    """
    When systemd-resolved is active and libnss_resolve.so.2 is installed, places
    'resolve [!UNAVAIL=return]' ahead of 'files' in /etc/nsswitch.conf so /etc/hosts
    is served from systemd-resolved's in-memory hashmap instead of scanning 1.85 MB per process.
    """
    if not os.path.exists(NSSWITCH_PATH):
        return
    if not _has_shared_lib("libnss_resolve.so.2"):
        return
    res = subprocess.run(
        ["systemctl", "is-active", "--quiet", "systemd-resolved"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if res.returncode != 0:
        return

    try:
        with open(NSSWITCH_PATH, "r", encoding="utf-8") as f:
            lines = f.splitlines()
    except Exception:
        return

    has_myhostname = _has_shared_lib("libnss_myhostname.so.2")
    changed = False
    new_lines = []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("hosts:"):
            # Skip if 'resolve' is already configured before 'files'
            pos_resolve = stripped.find("resolve")
            pos_files = stripped.find("files")
            if pos_resolve != -1 and (pos_files == -1 or pos_resolve < pos_files):
                new_lines.append(line)
                continue

            parts = []
            if has_myhostname:
                parts.append("myhostname")
            if "mdns4_minimal" in stripped:
                parts.append("mdns4_minimal [NOTFOUND=return]")
            parts.append("resolve [!UNAVAIL=return]")
            parts.append("files")
            parts.append("dns")
            new_lines.append("hosts:          " + " ".join(parts))
            changed = True
        else:
            new_lines.append(line)

    if changed:
        try:
            atomic_write_protected(NSSWITCH_PATH, "\n".join(new_lines) + "\n", mode=0o644, keep_immutable=False)
            subprocess.run(
                ["systemctl", "reload-or-restart", "systemd-resolved"],
                check=False,
                timeout=5,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            print(f"{GREEN}[+] Enabled systemd-resolved NSS RAM caching in /etc/nsswitch.conf.{RESET}")
        except Exception:
            pass


# ---------------- DOMAIN PARSING & SOCIAL CATEGORIZATION ---------------- #

def clean_domain(raw_line: str, enforce_whitelist: bool = True) -> str | None:
    if not raw_line:
        return None
    s = raw_line.strip().lower()
    if not s or s.startswith("#"):
        return None
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    s = s.lstrip("/ \t")
    s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    s = s.rstrip("!. ,;:")
    if s.startswith("www."):
        s = s[4:]
    if not DOMAIN_REGEX.match(s):
        return None
    if enforce_whitelist:
        parts = s.split(".")
        root_dom = f"{parts[-2]}.{parts[-1]}" if len(parts) >= 2 else s
        if s in SAFE_WHITELIST or root_dom in SAFE_WHITELIST:
            return None
    return s


def fetch_url_text(url: str, optional: bool = False) -> str | None:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Exele-Linux-Client/3.1",
            "Cache-Control": "no-cache",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8", errors="ignore")
    except Exception as e:
        if not optional:
            print(f"{YELLOW}[!] Network fetch warning ({url}): {e}{RESET}")
    return None


def classify_social_domain(domain: str, section_header: str) -> str:
    bare = domain[4:] if domain.startswith("www.") else domain
    for p in SOCIAL_PLATFORMS:
        for seed in p["domains"]:
            if bare == seed or bare.endswith("." + seed):
                return p["id"]
    h = section_header.lower()
    if "youtube" in h:
        return "youtube"
    if "meta" in h:
        if "insta" in bare or bare.startswith("ig"):
            return "instagram"
        if "threads" in bare:
            return "threads"
        if "whatsapp" in bare or bare == "wa.me" or "messenger" in bare or bare == "m.me":
            return "whatsapp_messenger"
        return "facebook"
    if "twitter" in h or "nitter" in h:
        return "twitter_x"
    if "tiktok" in h or "bytedance" in h:
        return "tiktok"
    if "reddit" in h:
        return "reddit"
    if "snapchat" in h:
        return "snapchat"
    if "discord" in h:
        return "discord"
    if "twitch" in h or "kick" in h:
        return "twitch_kick"
    if "video hosting" in h or "dailymotion" in h:
        return "video_platforms"
    if "pinterest" in h:
        return "pinterest" if "pin" in bare else "tumblr_imgur"
    if "bluesky" in h or "mastodon" in h:
        return "decentralized"
    if "linkedin" in h or "quora" in h:
        return "blogs_forums"
    if "telegram" in h or "signal" in h:
        return "telegram_messengers"
    return "dating_regional"


def build_categorized_social_map(remote_social_text: str | None = None) -> dict[str, set[str]]:
    grouped: dict[str, set[str]] = {p["id"]: set() for p in SOCIAL_PLATFORMS}
    for p in SOCIAL_PLATFORMS:
        for d in p["domains"]:
            c = clean_domain(d, enforce_whitelist=False)
            if c:
                grouped[p["id"]].add(c)

    if remote_social_text:
        current_section = ""
        for line in remote_social_text.splitlines():
            trimmed = line.strip()
            if trimmed.startswith("#") and "---" in trimmed:
                current_section = trimmed
            else:
                c = clean_domain(trimmed, enforce_whitelist=False)
                if c:
                    pid = classify_social_domain(c, current_section)
                    grouped.setdefault(pid, set()).add(c)

    expanded_map: dict[str, set[str]] = {}
    for pid, dom_set in grouped.items():
        expanded = set()
        for d in dom_set:
            expanded.add(d)
            if not d.startswith("www."):
                expanded.add(f"www.{d}")
            if d.count(".") == 1 and not d.startswith(("m.", "api.", "cdn.", "web.")):
                expanded.add(f"m.{d}")
        expanded_map[pid] = expanded
    return expanded_map


def build_active_social_hostnames(blocked_ids: list[str], remote_social_text: str | None = None) -> set[str]:
    if not blocked_ids:
        return set()
    cat_map = build_categorized_social_map(remote_social_text)
    out = set()
    for pid in blocked_ids:
        out.update(cat_map.get(pid, set()))
    return out


# ---------------- STATE, SEAL & PASSWORD SECURITY ---------------- #

def load_state() -> dict:
    default_state = {
        "sha256": "",
        "social_initialized": True,
        "blocked_social_ids": list(ALL_SOCIAL_IDS),  # All 1-18 blocked by default!
    }
    if not os.path.exists(STATE_FILE):
        return default_state
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not data.get("social_initialized", False):
            data["social_initialized"] = True
            data["blocked_social_ids"] = list(ALL_SOCIAL_IDS)
        else:
            valid = [pid for pid in data.get("blocked_social_ids", []) if pid in ALL_SOCIAL_IDS]
            data["blocked_social_ids"] = valid
        return data
    except Exception:
        return default_state


def save_state(state_data: dict):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    atomic_write_protected(STATE_FILE, json.dumps(state_data, indent=2), mode=0o600, keep_immutable=True)


def load_seal() -> dict:
    default_seal = {
        "sealed": False,
        "adult_enabled": True,
        "commitment_sha256": "",
        "salt_hex": "",
        "sealed_at": 0,
    }
    if not os.path.exists(SEAL_FILE):
        return default_seal
    try:
        with open(SEAL_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            if data.get("sealed", False):
                data["adult_enabled"] = True
            return data
    except Exception:
        pass
    return default_seal


def save_seal(seal_data: dict):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    if seal_data.get("sealed", False):
        seal_data["adult_enabled"] = True
    atomic_write_protected(SEAL_FILE, json.dumps(seal_data, indent=2), mode=0o600, keep_immutable=True)


def has_settings_password() -> bool:
    if not os.path.exists(SETTINGS_AUTH_FILE):
        return False
    try:
        with open(SETTINGS_AUTH_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return bool(data.get("hash_hex") and data.get("salt_hex"))
    except Exception:
        return False


def set_settings_password_interactive(is_changing: bool = False) -> bool:
    if is_changing and has_settings_password():
        if not verify_settings_password_interactive("Enter CURRENT Settings Password: "):
            return False

    print(f"\n{CYAN}[*] Configure PBKDF2-HMAC-SHA256 Settings Password (protects Social Media 1-18){RESET}")
    while True:
        try:
            p1 = getpass.getpass("New Settings Password (min 6 chars): ")
            if len(p1) < 6:
                print(f"{RED}[-] Password must be at least 6 characters.{RESET}")
                continue
            p2 = getpass.getpass("Confirm Settings Password: ")
            if p1 != p2:
                print(f"{RED}[-] Passwords did not match. Try again.{RESET}")
                continue
            salt = secrets.token_bytes(16)
            dk = hashlib.pbkdf2_hmac(
                "sha256",
                p1.encode("utf-8"),
                salt,
                PASSWORD_PBKDF2_ITERATIONS,
            ).hex()
            payload = {
                "hash_hex": dk,
                "salt_hex": salt.hex(),
                "iterations": PASSWORD_PBKDF2_ITERATIONS,
                "updated_at": int(time.time()),
            }
            os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
            atomic_write_protected(SETTINGS_AUTH_FILE, json.dumps(payload, indent=2), mode=0o600, keep_immutable=True)
            print(f"{GREEN}[+] Settings Password saved and locked.{RESET}")
            return True
        except (EOFError, KeyboardInterrupt):
            print()
            return False


def verify_settings_password_interactive(prompt_text: str = "Enter Settings Password: ") -> bool:
    if not has_settings_password():
        print(f"{YELLOW}[*] First-time Social/Settings setup: create a Settings Password first.{RESET}")
        return set_settings_password_interactive(is_changing=False)

    try:
        with open(SETTINGS_AUTH_FILE, "r", encoding="utf-8") as f:
            auth = json.load(f)
        salt = bytes.fromhex(auth["salt_hex"])
        iters = int(auth.get("iterations", PASSWORD_PBKDF2_ITERATIONS))
        expected_hex = auth["hash_hex"]
    except Exception:
        print(f"{RED}[-] Corrupted Settings Password state.{RESET}")
        return False

    for attempt in range(1, 4):
        try:
            pw = getpass.getpass(prompt_text)
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iters).hex()
        if hmac.compare_digest(dk, expected_hex):
            return True
        print(f"{RED}[-] Incorrect password (attempt {attempt}/3).{RESET}")
    return False


def forge_permanent_entropy_seal_interactive() -> bool:
    seal = load_seal()
    if seal.get("sealed", False):
        fp = seal.get("commitment_sha256", "")
        print(f"{CYAN}[*] Adult Blocker is already permanently sealed ({fp[:8]}...{fp[-8:]}).{RESET}")
        return False

    print(f"\n{BOLD}{RED}======================================================================{RESET}")
    print(f"{BOLD}{RED}  WARNING: PERMANENT CRYPTOGRAPHIC ENTROPY SEAL (ONE-WAY){RESET}")
    print(f"{BOLD}{RED}======================================================================{RESET}")
    print("  Once forged, NO password, switch, or unlock key exists to turn off")
    print("  Adult Content Blocking on this machine.")
    try:
        confirm = input(f"\n  Type {BOLD}SEAL FOREVER{RESET} to continue (or press Enter to cancel): ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return False

    if confirm != "SEAL FOREVER":
        print(f"{YELLOW}[*] Seal cancelled.{RESET}")
        return False

    print(f"\n{CYAN}[*] Mash random keys chaotically until {REQUIRED_ENTROPY_SAMPLES} timing jitter samples are collected...{RESET}")
    fd = sys.stdin.fileno()
    old_tty = termios.tcgetattr(fd)
    entropy_pool = bytearray(secrets.token_bytes(64))
    samples = 0
    try:
        tty.setraw(fd)
        while samples < REQUIRED_ENTROPY_SAMPLES:
            ch = os.read(fd, 1)
            if ch in (b"\x03", b"\x04"):  # Ctrl+C / Ctrl+D
                raise KeyboardInterrupt()
            jitter_ns = time.perf_counter_ns().to_bytes(8, "little")
            entropy_pool.extend(ch + jitter_ns)
            samples += 1
            preview = hashlib.sha256(entropy_pool).hexdigest()
            sys.stdout.write(
                f"\r  Entropy [{samples:>3}/{REQUIRED_ENTROPY_SAMPLES}] {preview[:10]}...{preview[-10:]} "
            )
            sys.stdout.flush()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[*] Entropy collection aborted.{RESET}")
        return False
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_tty)

    print(f"\n{CYAN}[*] Stretching ephemeral entropy via {SEAL_PBKDF2_ITERATIONS:,} PBKDF2-HMAC-SHA256 rounds...{RESET}")
    salt = secrets.token_bytes(32)
    derived = hashlib.pbkdf2_hmac("sha256", bytes(entropy_pool), salt, SEAL_PBKDF2_ITERATIONS)
    for i in range(len(entropy_pool)):
        entropy_pool[i] = 0
    commitment_hex = hashlib.sha256(b"exele-linux-adult-seal-v3:" + derived).hexdigest()
    del derived

    seal_payload = {
        "sealed": True,
        "adult_enabled": True,
        "commitment_sha256": commitment_hex,
        "salt_hex": secrets.token_hex(16),
        "sealed_at": int(time.time()),
    }
    save_seal(seal_payload)
    print(f"{GREEN}[+] PERMANENT ADULT ENTROPY SEAL FORGED: {commitment_hex[:8]}...{commitment_hex[-8:]}{RESET}")
    return True


# ---------------- HOSTS RENDERING, SANITIZATION & APPLICATION ---------------- #

def render_hosts_section(start_marker: str, end_marker: str, hostnames: set[str]) -> str:
    if not hostnames:
        return ""
    sorted_hosts = sorted(hostnames)
    lines = [start_marker]
    chunk_size = 9
    for i in range(0, len(sorted_hosts), chunk_size):
        chunk = " ".join(sorted_hosts[i:i + chunk_size])
        lines.append(f"0.0.0.0\t{chunk}")
    lines.append(end_marker)
    return "\n".join(lines)


def replace_or_remove_section(
    hosts_text: str,
    start_marker: str,
    end_marker: str,
    new_section: str | None,
) -> str:
    s_idx = hosts_text.find(start_marker)
    e_idx = hosts_text.find(end_marker)
    if s_idx != -1 and e_idx != -1 and e_idx > s_idx:
        before = hosts_text[:s_idx].rstrip()
        after = hosts_text[e_idx + len(end_marker):].lstrip("\r\n")
        parts = [p for p in (before, new_section, after.rstrip()) if p]
        return "\n\n".join(parts) + "\n" if parts else ""
    cleaned = hosts_text.rstrip()
    if new_section:
        if cleaned:
            return f"{cleaned}\n\n{new_section}\n"
        return f"{new_section}\n"
    return f"{cleaned}\n" if cleaned else ""


def sanitize_base_hosts(
    outside_text: str,
    protected_hosts: set[str],
    machine_host: str | None = None,
) -> str:
    """
    Preserves custom non-blocked lines while stripping unauthorized non-0.0.0.0 bypass overrides
    and ensuring 127.0.0.1 localhost + 127.0.1.1 <hostname> remain at the top of /etc/hosts.
    """
    if machine_host is None:
        machine_host = get_machine_hostname()
    machine_lower = machine_host.lower() if machine_host else ""

    cleaned_lines = []
    has_localhost = False
    has_machine = (not machine_lower)

    for raw_line in outside_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            cleaned_lines.append(raw_line)
            continue

        code_part, *comment_part = raw_line.split("#", 1)
        tokens = code_part.split()
        if len(tokens) < 2:
            cleaned_lines.append(raw_line)
            continue

        ip_tok = tokens[0]
        host_toks = tokens[1:]

        if ip_tok not in SINKHOLE_IPS and protected_hosts:
            kept_toks = [t for t in host_toks if t.lower() not in protected_hosts]
            if not kept_toks:
                continue
            if len(kept_toks) != len(host_toks):
                suffix = f" #{comment_part[0]}" if comment_part else ""
                raw_line = f"{ip_tok}\t{' '.join(kept_toks)}{suffix}"
                host_toks = kept_toks

        lower_toks = [t.lower() for t in host_toks]
        if ip_tok == "127.0.0.1" and "localhost" in lower_toks:
            has_localhost = True
        if machine_lower and ip_tok in ("127.0.1.1", "127.0.0.1") and machine_lower in lower_toks:
            has_machine = True

        cleaned_lines.append(raw_line)

    prepend = []
    if not has_localhost:
        prepend.append("127.0.0.1\tlocalhost")
    if not has_machine and machine_host:
        prepend.append(f"127.0.1.1\t{machine_host}")

    if not cleaned_lines and prepend:
        prepend.extend([
            "",
            "# The following lines are desirable for IPv6 capable hosts",
            "::1\tip6-localhost ip6-loopback",
            "fe00::0\tip6-localnet",
            "ff00::0\tip6-mcastprefix",
            "ff02::1\tip6-allnodes",
            "ff02::2\tip6-allrouters",
        ])

    merged = (prepend + cleaned_lines) if prepend else cleaned_lines
    return "\n".join(merged).strip()


def load_or_sync_adult_domains(force_download: bool = False, sealed: bool = False) -> set[str]:
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    existing_locked: set[str] = set()
    if os.path.exists(LOCKED_RAW_FILE):
        try:
            with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    c = clean_domain(line)
                    if c:
                        existing_locked.add(c)
        except Exception:
            pass

    fetched_domains: set[str] = set()
    if force_download or not existing_locked:
        raw_txt = fetch_url_text(RAW_DOMAINS_URL, optional=bool(existing_locked))
        if raw_txt:
            parsed = {c for line in raw_txt.splitlines() if (c := clean_domain(line))}
            if len(parsed) >= MIN_VALID_ADULT_DOMAINS:
                fetched_domains = parsed

    if not existing_locked and not fetched_domains:
        local_repo_raw = os.path.join(LOCAL_REPO_DIR, "raw_domains.txt")
        if os.path.exists(local_repo_raw):
            with open(local_repo_raw, "r", encoding="utf-8", errors="ignore") as f:
                fetched_domains = {c for line in f if (c := clean_domain(line))}

    if fetched_domains:
        final_domains = (existing_locked | fetched_domains) if sealed else fetched_domains
        serialized = "\n".join(sorted(final_domains)) + "\n"
        atomic_write_protected(LOCKED_RAW_FILE, serialized, mode=0o600, keep_immutable=True)
        return final_domains

    if existing_locked:
        set_immutable(LOCKED_RAW_FILE, True)
    return existing_locked


def load_or_sync_social_text(force_download: bool = False) -> str | None:
    if force_download or not os.path.exists(LOCKED_SOCIAL_FILE):
        remote_txt = fetch_url_text(SOCIAL_DOMAINS_URL, optional=True)
        if remote_txt and len(remote_txt.splitlines()) >= 20:
            atomic_write_protected(LOCKED_SOCIAL_FILE, remote_txt, mode=0o600, keep_immutable=True)
            return remote_txt

    if os.path.exists(LOCKED_SOCIAL_FILE):
        try:
            with open(LOCKED_SOCIAL_FILE, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except Exception:
            pass

    local_repo_social = os.path.join(LOCAL_REPO_DIR, "social_media_domains.txt")
    if os.path.exists(local_repo_social):
        try:
            with open(local_repo_social, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            atomic_write_protected(LOCKED_SOCIAL_FILE, txt, mode=0o600, keep_immutable=True)
            return txt
        except Exception:
            pass
    return None


def apply_hosts_configuration(force_download: bool = False):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    seal = load_seal()
    sealed = bool(seal.get("sealed", False))
    adult_enabled = True if sealed else bool(seal.get("adult_enabled", True))

    state = load_state()
    blocked_social_ids = state.get("blocked_social_ids", list(ALL_SOCIAL_IDS))

    adult_base = load_or_sync_adult_domains(force_download=force_download, sealed=sealed)
    adult_hostnames: set[str] = set()
    if adult_enabled:
        for d in adult_base:
            adult_hostnames.add(d)
            adult_hostnames.add(f"www.{d}")

    social_txt = load_or_sync_social_text(force_download=force_download)
    social_hostnames = build_active_social_hostnames(blocked_social_ids, social_txt)
    social_hostnames -= adult_hostnames

    adult_section = render_hosts_section(START_MARKER, END_MARKER, adult_hostnames) if adult_hostnames else None
    social_section = (
        render_hosts_section(SOCIAL_START_MARKER, SOCIAL_END_MARKER, social_hostnames)
        if social_hostnames
        else None
    )

    current_hosts = ""
    if os.path.exists(HOSTS_PATH):
        try:
            with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                current_hosts = f.read()
        except Exception:
            current_hosts = ""

    base_only = replace_or_remove_section(current_hosts, START_MARKER, END_MARKER, None)
    base_only = replace_or_remove_section(base_only, SOCIAL_START_MARKER, SOCIAL_END_MARKER, None)

    protected_union = adult_hostnames | social_hostnames
    clean_base = sanitize_base_hosts(base_only, protected_union)

    sections = [s for s in (clean_base, adult_section, social_section) if s]
    final_hosts = "\n\n".join(sections).rstrip() + "\n"

    # Keep /etc/hosts 0644 root:root WITHOUT chattr +i so nordvpnd and system daemons never fail
    atomic_write_protected(HOSTS_PATH, final_hosts, mode=0o644, keep_immutable=False)

    combined_hash = hashlib.sha256(final_hosts.encode("utf-8")).hexdigest()
    state["sha256"] = combined_hash
    save_state(state)

    enforce_browser_doh_lockdown()
    ensure_nss_resolve_caching()
    flush_dns()

    print(
        f"{GREEN}[+] Applied to /etc/hosts | Adult: "
        f"{f'{len(adult_base):,} base ({len(adult_hostnames):,} hosts)' if adult_enabled else 'OFF (Unsealed)'} | "
        f"Social Categories Blocked: {len(blocked_social_ids)}/18 ({len(social_hostnames):,} hosts){RESET}"
    )


def enforce_browser_doh_lockdown():
    ff_dirs = ["/etc/firefox/policies"] + glob.glob("/usr/lib/firefox*/distribution")
    ff_policy = {"policies": {"DNSOverHTTPS": {"Enabled": False, "Locked": True}}}
    for d in ff_dirs:
        try:
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "policies.json"), "w", encoding="utf-8") as f:
                json.dump(ff_policy, f, indent=2)
        except Exception:
            pass

    chromium_dirs = [
        "/etc/opt/chrome/policies/managed",
        "/etc/chromium/policies/managed",
        "/etc/chromium-browser/policies/managed",
        "/etc/brave/policies/managed",
        "/etc/opt/edge/policies/managed",
    ]
    for extra in glob.glob("/etc/chromium*/policies/managed"):
        if extra not in chromium_dirs:
            chromium_dirs.append(extra)

    chromium_policy = {"DnsOverHttpsMode": "off"}
    for d in chromium_dirs:
        try:
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "exele_doh.json"), "w", encoding="utf-8") as f:
                json.dump(chromium_policy, f, indent=2)
        except Exception:
            pass


def install_system_services():
    ensure_nss_resolve_caching()

    # 1. Install client executable to /usr/local/bin/exele
    self_path = os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)
    if self_path != INSTALL_BIN_PATH and os.path.exists(self_path):
        set_immutable(INSTALL_BIN_PATH, False)
        shutil.copy2(self_path, INSTALL_BIN_PATH)
        os.chmod(INSTALL_BIN_PATH, 0o755)

    # 2. Install exele-watcher binary & exele_watcher.py + systemd service
    script_dir = os.path.dirname(self_path)
    sibling_watcher_bin = os.path.join(script_dir, "exele-watcher")
    sibling_watcher_py = os.path.join(script_dir, "exele_watcher.py")
    repo_watcher_py = os.path.join(LOCAL_REPO_DIR, "exele_watcher.py")
    os.makedirs(os.path.dirname(INSTALLED_WATCHER_PATH), exist_ok=True)

    if os.path.exists(sibling_watcher_bin) and os.path.abspath(sibling_watcher_bin) != INSTALLED_WATCHER_BIN:
        set_immutable(INSTALLED_WATCHER_BIN, False)
        shutil.copy2(sibling_watcher_bin, INSTALLED_WATCHER_BIN)
        os.chmod(INSTALLED_WATCHER_BIN, 0o755)

    copied_py = False
    for candidate in (sibling_watcher_py, repo_watcher_py):
        if os.path.exists(candidate):
            with open(candidate, "r", encoding="utf-8") as f:
                atomic_write_protected(INSTALLED_WATCHER_PATH, f.read(), mode=0o700, keep_immutable=True)
            copied_py = True
            break

    if not copied_py and not os.path.exists(INSTALLED_WATCHER_PATH):
        dl_watcher = fetch_url_text(WATCHER_URL, optional=True)
        if dl_watcher and "run_watcher_loop" in dl_watcher:
            atomic_write_protected(INSTALLED_WATCHER_PATH, dl_watcher, mode=0o700, keep_immutable=True)

    if os.path.exists(INSTALLED_WATCHER_BIN) and getattr(sys, "frozen", False):
        watcher_exec = INSTALLED_WATCHER_BIN
    elif os.path.exists(INSTALLED_WATCHER_PATH):
        watcher_exec = f"/usr/bin/python3 {INSTALLED_WATCHER_PATH}"
    elif os.path.exists(INSTALLED_WATCHER_BIN):
        watcher_exec = INSTALLED_WATCHER_BIN
    else:
        watcher_exec = f"{INSTALL_BIN_PATH} --watch-daemon"

    unit_text = (
        "[Unit]\n"
        "Description=Exele Cryptographic Entropy Seal & /etc/hosts Watcher\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={watcher_exec}\n"
        "Restart=always\n"
        "RestartSec=1\n"
        "User=root\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    atomic_write_protected(SERVICE_FILE, unit_text, mode=0o644, keep_immutable=False)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    subprocess.run(["systemctl", "enable", "--now", "exele-watcher.service"], check=False)
    subprocess.run(["systemctl", "restart", "exele-watcher.service"], check=False)

    # 3. Install weekly & @reboot auto-update cron
    cron_body = (
        "# Exele Automatic Weekly & Boot Blocklist Sync\n"
        "SHELL=/bin/sh\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
        f"0 3 * * 0 root {INSTALL_BIN_PATH} --sync >/dev/null 2>&1\n"
        f"@reboot root {INSTALL_BIN_PATH} --sync >/dev/null 2>&1\n"
    )
    atomic_write_protected(CRON_FILE, cron_body, mode=0o644, keep_immutable=False)
    print(f"{GREEN}[+] Installed /usr/local/bin/exele, exele-watcher.service, and weekly auto-sync.{RESET}")


def run_embedded_watcher_fallback():
    """Fallback daemon entrypoint if running from a standalone single-file PyInstaller binary."""
    if os.path.exists(INSTALLED_WATCHER_PATH):
        os.execv("/usr/bin/python3", ["/usr/bin/python3", INSTALLED_WATCHER_PATH])

    set_immutable(HOSTS_PATH, False)
    machine_host = get_machine_hostname()

    while True:
        seal = load_seal()
        adult_on = True if seal.get("sealed", False) else bool(seal.get("adult_enabled", True))
        if adult_on and os.path.exists(LOCKED_RAW_FILE):
            with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
                doms = {clean_domain(line) for line in f}
                doms.discard(None)
            hosts = set()
            for d in doms:
                hosts.add(d)
                hosts.add(f"www.{d}")
            expected_sec = render_hosts_section(START_MARKER, END_MARKER, hosts)
            cur = ""
            if os.path.exists(HOSTS_PATH):
                with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                    cur = f.read()
            s_i = cur.find(START_MARKER)
            e_i = cur.find(END_MARKER)
            actual = cur[s_i:e_i + len(END_MARKER)] if (s_i != -1 and e_i > s_i) else ""
            if actual != expected_sec:
                social_sec = None
                ss_i = cur.find(SOCIAL_START_MARKER)
                se_i = cur.find(SOCIAL_END_MARKER)
                if ss_i != -1 and se_i > ss_i:
                    social_sec = cur[ss_i:se_i + len(SOCIAL_END_MARKER)]
                outside = replace_or_remove_section(cur, START_MARKER, END_MARKER, None)
                outside = replace_or_remove_section(outside, SOCIAL_START_MARKER, SOCIAL_END_MARKER, None)
                clean_base = sanitize_base_hosts(outside, hosts, machine_host)
                parts = [p for p in (clean_base, expected_sec, social_sec) if p]
                repaired = "\n\n".join(parts).rstrip() + "\n"
                atomic_write_protected(HOSTS_PATH, repaired, mode=0o644, keep_immutable=False)
                flush_dns()
        time.sleep(1.0)


# ---------------- INTERACTIVE MENUS ---------------- #

def configure_social_atomization_interactive():
    if not verify_settings_password_interactive("Enter Settings Password to configure Social Media (1-18): "):
        return

    state = load_state()
    blocked_set = set(state.get("blocked_social_ids", ALL_SOCIAL_IDS))

    while True:
        print(f"\n{BOLD}{CYAN}=========================================================================={RESET}")
        print(f"{BOLD}  ATOMIC SOCIAL MEDIA & VIDEO BLOCKER (1-18) — {len(blocked_set)}/18 BLOCKED{RESET}")
        print(f"{BOLD}{CYAN}=========================================================================={RESET}")
        for p in SOCIAL_PLATFORMS:
            is_blocked = p["id"] in blocked_set
            badge = f"{RED}[BLOCKED]      {RESET}" if is_blocked else f"{GREEN}[OFF - ALLOWED]{RESET}"
            print(f"  [{p['num']:>2}] {badge} {BOLD}{p['title']}{RESET} — {p['subtitle']}")
        print(f"{CYAN}--------------------------------------------------------------------------{RESET}")
        print("  * Type numbers with commas (e.g. 1, 5, 10) to turn OFF (or toggle back ON)")
        print("  * Type 'all' to BLOCK all 1-18  |  Type 'none' to turn ALL 1-18 OFF")
        print("  * Press [Enter] to SAVE & APPLY to /etc/hosts")
        print(f"{CYAN}=========================================================================={RESET}")

        try:
            raw = input("Selection: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if raw == "":
            state["social_initialized"] = True
            state["blocked_social_ids"] = [pid for pid in ALL_SOCIAL_IDS if pid in blocked_set]
            save_state(state)
            apply_hosts_configuration(force_download=False)
            return

        if raw == "all":
            blocked_set = set(ALL_SOCIAL_IDS)
            continue
        if raw in ("none", "off"):
            blocked_set.clear()
            continue

        tokens = [t.strip() for t in raw.split(",") if t.strip()]
        invalid = False
        for tok in tokens:
            if tok.isdigit() and int(tok) in NUM_TO_PLATFORM:
                pid = NUM_TO_PLATFORM[int(tok)]["id"]
                if pid in blocked_set:
                    blocked_set.remove(pid)
                else:
                    blocked_set.add(pid)
            else:
                print(f"{RED}[-] Invalid number '{tok}'. Enter numbers 1-18 separated by commas.{RESET}")
                invalid = True
        if invalid:
            time.sleep(1.0)


def toggle_unsealed_adult_switch_interactive():
    seal = load_seal()
    if seal.get("sealed", False):
        fp = seal.get("commitment_sha256", "")
        print(
            f"\n{RED}[LOCKED] Adult Blocker is PERMANENTLY SEALED ({fp[:8]}...{fp[-8:]}).\n"
            f"No password or switch exists to turn off Adult Content.{RESET}"
        )
        return

    if has_settings_password():
        if not verify_settings_password_interactive("Enter Settings Password to flip Adult On/Off switch: "):
            return

    cur_on = bool(seal.get("adult_enabled", True))
    new_on = not cur_on
    # Flip the switch in entropy_seal.json FIRST so exele-watcher.service permits the change!
    seal["adult_enabled"] = new_on
    save_seal(seal)
    time.sleep(1.1)
    apply_hosts_configuration(force_download=False)
    state_label = "ACTIVE (ON)" if new_on else "PAUSED (OFF - Unsealed)"
    print(f"{YELLOW}[*] Adult Blocker switch flipped to: {state_label}{RESET}")


def watcher_service_status() -> str:
    res = subprocess.run(
        ["systemctl", "is-active", "exele-watcher.service"],
        capture_output=True,
        text=True,
        check=False,
    )
    st = res.stdout.strip()
    return f"{GREEN}ACTIVE{RESET}" if st == "active" else f"{YELLOW}{st or 'inactive'}{RESET}"


def run_interactive_menu():
    while True:
        seal = load_seal()
        state = load_state()
        sealed = bool(seal.get("sealed", False))
        adult_on = True if sealed else bool(seal.get("adult_enabled", True))
        blocked_count = len(state.get("blocked_social_ids", ALL_SOCIAL_IDS))
        pw_set = has_settings_password()

        if sealed:
            fp = seal.get("commitment_sha256", "")
            adult_str = f"{CYAN}PERMANENTLY SEALED ({fp[:8]}...{fp[-8:]}){RESET}"
        elif adult_on:
            adult_str = f"{GREEN}ON (Unsealed Setup Mode){RESET}"
        else:
            adult_str = f"{RED}OFF (Unsealed){RESET}"

        pw_str = f"{GREEN}Password Set{RESET}" if pw_set else f"{YELLOW}Set on First Use{RESET}"

        print(f"\n{BOLD}{CYAN}======================================================================{RESET}")
        print(f"{BOLD}  Exele Linux Control Menu{RESET}")
        print(f"  Adult Content Shield : {adult_str}")
        print(f"  Hosts Watcher Daemon : {watcher_service_status()} (exele-watcher.service)")
        print(f"  Social Media Blocker : {BOLD}{blocked_count} / 18 Categories BLOCKED{RESET} [{pw_str}]")
        print(f"{BOLD}{CYAN}======================================================================{RESET}")
        print("  [1] Configure Social Media & Video Atomization (1-18) [Password Lock]")
        print("  [2] Sync / Force Update Verified Domain Lists from GitHub Now")
        if sealed:
            print(f"  [3] Adult On/Off Switch {RED}[DISABLED — Permanently Entropy Sealed]{RESET}")
            print(f"  [4] Cryptographic Entropy Seal {CYAN}[ALREADY SEALED FOREVER]{RESET}")
        else:
            print("  [3] Flip Adult Content Switch ON / OFF (Unsealed Mode Only)")
            print("  [4] Permanently Seal Adult Blocker (Cryptographic Entropy Pad)")
        print("  [5] Set or Change Settings Password")
        print("  [0] Exit")
        print(f"{BOLD}{CYAN}======================================================================{RESET}")

        try:
            choice = input("Select an option [0-5]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if choice == "0":
            return
        elif choice == "1":
            configure_social_atomization_interactive()
        elif choice == "2":
            apply_hosts_configuration(force_download=True)
            subprocess.run(["systemctl", "restart", "exele-watcher.service"], check=False)
        elif choice == "3":
            toggle_unsealed_adult_switch_interactive()
        elif choice == "4":
            if forge_permanent_entropy_seal_interactive():
                apply_hosts_configuration(force_download=False)
                install_system_services()
        elif choice == "5":
            set_settings_password_interactive(is_changing=pw_set)


def main():
    parser = argparse.ArgumentParser(
        description="Exele Linux Client - Entropy-Locked Adult Blocker + Atomic 1-18 Social Blocker."
    )
    parser.add_argument("--install-auto-update", action="store_true", help="Install Exele, Watcher daemon, and weekly sync.")
    parser.add_argument("--sync", action="store_true", help="Non-interactive sync from GitHub preserving current settings.")
    parser.add_argument("--force", action="store_true", help="Force re-download raw_domains.txt and social_media_domains.txt.")
    parser.add_argument("--adult-only", action="store_true", help="Initial setup helper: turn all 1-18 social sections off (if unpassworded).")
    parser.add_argument("--with-social", action="store_true", help="Block Adult + all 1-18 Social Media & Video categories.")
    parser.add_argument("--remove-social", action="store_true", help="Turn off Social Media categories (requires password if set).")
    parser.add_argument("--watch-daemon", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if os.geteuid() != 0:
        print(f"{RED}[-] Error: Exele must be run with sudo privileges.{RESET}")
        print(f"    Run: sudo {sys.argv[0]}")
        sys.exit(1)

    if args.watch_daemon:
        run_embedded_watcher_fallback()
        return

    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    set_immutable(HOSTS_PATH, False)
    if not os.path.exists(SEAL_FILE):
        save_seal({"sealed": False, "adult_enabled": True, "commitment_sha256": "", "salt_hex": "", "sealed_at": 0})

    # Handle explicit CLI flags
    if args.with_social:
        state = load_state()
        state["social_initialized"] = True
        state["blocked_social_ids"] = list(ALL_SOCIAL_IDS)
        save_state(state)
    elif args.adult_only or args.remove_social:
        if has_settings_password():
            if not sys.stdin.isatty() or not verify_settings_password_interactive():
                print(f"{RED}[-] Settings Password required to turn off Social Media blocking.{RESET}")
                sys.exit(1)
        state = load_state()
        state["social_initialized"] = True
        state["blocked_social_ids"] = []
        save_state(state)

    if args.sync:
        apply_hosts_configuration(force_download=True)
        return

    if args.install_auto_update or not os.path.exists(LOCKED_RAW_FILE):
        apply_hosts_configuration(force_download=True)
        install_system_services()
        if args.adult_only or args.with_social or args.remove_social or not sys.stdin.isatty():
            return

    if args.force:
        apply_hosts_configuration(force_download=True)
        if not sys.stdin.isatty():
            return

    if sys.stdin.isatty() and not (args.adult_only or args.with_social or args.remove_social):
        run_interactive_menu()
    elif args.adult_only or args.with_social or args.remove_social:
        apply_hosts_configuration(force_download=args.force)


if __name__ == "__main__":
    main()
