#!/usr/bin/env python3
"""
Exele Standalone Linux Client (v3.1)
Repository: https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list

Features:
1. Verified Adult Content Blocklist (raw_domains.txt only — zero mirror bloat).
2. Cryptographic Entropy Vault Seal + Tamper-Proof /etc/hosts Watcher Daemon (exele-watcher.service).
3. Password-Protected Atomic Social Media & Video Blocker (Categories 1-18, all blocked by default;
   type comma-separated numbers to turn sections off/toggle).
4. Browser DNS-over-HTTPS (DoH) Policy Lockdown (Firefox, Chrome, Chromium, Brave, Edge).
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
INSTALL_BIN_PATH = "/usr/local/bin/exele"
INSTALLED_WATCHER_PATH = "/usr/local/lib/exele/exele_watcher.py"
SERVICE_FILE = "/etc/systemd/system/exele-watcher.service"
STATE_DIR = "/var/lib/exele"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LOCKED_RAW_FILE = os.path.join(STATE_DIR, "raw_domains.locked")
SEAL_FILE = os.path.join(STATE_DIR, "entropy_seal.json")
SETTINGS_AUTH_FILE = os.path.join(STATE_DIR, "settings_auth.json")
CRON_FILE = "/etc/cron.d/exele-autoupdate"

START_MARKER = "# >>> ADULT BLOCKLIST START >>>"
END_MARKER = "# <<< ADULT BLOCKLIST END <<<"
SOCIAL_START_MARKER = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
SOCIAL_END_MARKER = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

REQUIRED_ENTROPY_SAMPLES = 120
SEAL_PBKDF2_ITERATIONS = 150_000
PASSWORD_PBKDF2_ITERATIONS = 120_000
MIN_VALID_ADULT_DOMAINS = 5000
MIN_VALID_SOCIAL_DOMAINS = 50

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

# Exact 1-18 Atomic Social Media & Video Categories (100% parity with Exele APK)
SOCIAL_PLATFORMS = [
    {
        "num": 1,
        "id": "youtube",
        "title": "YouTube",
        "subtitle": "YouTube, YT Music, YT Kids, youtu.be, Invidious & Piped",
        "domains": [
            "youtube.com", "m.youtube.com", "music.youtube.com", "gaming.youtube.com",
            "tv.youtube.com", "kids.youtube.com", "studio.youtube.com", "accounts.youtube.com",
            "youtu.be", "yt.be", "ytimg.com", "i.ytimg.com", "s.ytimg.com", "googlevideo.com",
            "youtube-nocookie.com", "youtubei.googleapis.com", "youtubekids.com",
            "youtubeeducation.com", "withyoutube.com", "invidious.io", "yewtu.be",
            "inv.nadeko.net", "invidious.nerdvpn.de", "invidious.flokinet.to",
            "invidious.privacyredirect.com", "piped.video", "pipedapi.kavin.rocks",
            "piped.kavin.rocks",
        ],
    },
    {
        "num": 2,
        "id": "instagram",
        "title": "Instagram",
        "subtitle": "instagram.com, cdninstagram.com & ig.me",
        "domains": [
            "instagram.com", "i.instagram.com", "m.instagram.com", "graph.instagram.com",
            "cdninstagram.com", "ig.me", "instagr.am", "igsonar.com",
        ],
    },
    {
        "num": 3,
        "id": "facebook",
        "title": "Facebook",
        "subtitle": "facebook.com, fb.com, fb.watch & Meta",
        "domains": [
            "facebook.com", "m.facebook.com", "web.facebook.com", "touch.facebook.com",
            "mbasic.facebook.com", "upload.facebook.com", "graph.facebook.com",
            "connect.facebook.net", "fb.com", "fb.me", "fb.gg", "fb.watch", "fbcdn.net",
            "fbsbx.com", "fbinfra.net", "fbpigeon.com", "facebook-hardware.com",
            "meta.com", "oculus.com", "workplace.com",
        ],
    },
    {
        "num": 4,
        "id": "threads",
        "title": "Threads",
        "subtitle": "threads.net & threads.com",
        "domains": ["threads.net", "threads.com"],
    },
    {
        "num": 5,
        "id": "whatsapp_messenger",
        "title": "WhatsApp & Messenger",
        "subtitle": "WhatsApp, FB Messenger, wa.me & m.me",
        "domains": [
            "whatsapp.com", "web.whatsapp.com", "api.whatsapp.com", "chat.whatsapp.com",
            "whatsapp.net", "wa.me", "messenger.com", "m.me", "nbabot.net",
        ],
    },
    {
        "num": 6,
        "id": "tiktok",
        "title": "TikTok, Lemon8 & CapCut",
        "subtitle": "tiktok.com, Douyin, Lemon8 & CapCut",
        "domains": [
            "tiktok.com", "m.tiktok.com", "vt.tiktok.com", "vm.tiktok.com",
            "ads.tiktok.com", "analytics.tiktok.com", "live.tiktok.com", "tiktokv.com",
            "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokw.us",
            "ttwstatic.com", "musical.ly", "muscdn.com", "musemuse.cn", "byteoversea.com",
            "ibytedtos.com", "ibyteimg.com", "ipstatp.com", "sgsnssdk.com", "snssdk.com",
            "amemv.com", "toutiao.com", "douyin.com", "iesdouyin.com",
            "lemon8-app.com", "capcut.com",
        ],
    },
    {
        "num": 7,
        "id": "twitter_x",
        "title": "X (Twitter)",
        "subtitle": "x.com, twitter.com, t.co & Nitter mirrors",
        "domains": [
            "x.com", "api.x.com", "mobile.x.com", "pro.x.com", "twitter.com",
            "mobile.twitter.com", "api.twitter.com", "upload.twitter.com",
            "tweetdeck.twitter.com", "ads.twitter.com", "analytics.twitter.com",
            "t.co", "x.co", "twimg.com", "pbs.twimg.com", "video.twimg.com",
            "abs.twimg.com", "twttr.com", "twttr.net", "tweetdeck.com",
            "periscope.tv", "pscp.tv", "vine.co", "nitter.net", "nitter.poast.org",
            "nitter.privacydev.net", "nitter.cz", "nitter.unixfox.eu",
            "nitter.1d4.us", "nitter.kavin.rocks", "xcancel.com",
        ],
    },
    {
        "num": 8,
        "id": "reddit",
        "title": "Reddit",
        "subtitle": "reddit.com, redd.it, Redlib & Teddit",
        "domains": [
            "reddit.com", "old.reddit.com", "new.reddit.com", "np.reddit.com",
            "sh.reddit.com", "i.reddit.com", "m.reddit.com", "gateway.reddit.com",
            "oauth.reddit.com", "gql.reddit.com", "redd.it", "i.redd.it", "v.redd.it",
            "preview.redd.it", "external-preview.redd.it", "redditmedia.com",
            "redditstatic.com", "redditinc.com", "redditblog.com", "teddit.net",
            "libreddit.it", "redlib.catsarch.com", "redlib.perennialte.ch",
        ],
    },
    {
        "num": 9,
        "id": "snapchat",
        "title": "Snapchat",
        "subtitle": "snapchat.com & Bitmoji",
        "domains": [
            "snapchat.com", "web.snapchat.com", "accounts.snapchat.com",
            "map.snapchat.com", "story.snapchat.com", "spotlight.snapchat.com",
            "forbusiness.snapchat.com", "snap.com", "sc-cdn.net", "sc-gw.com",
            "sc-jpl.com", "sc-prod.net", "sc-static.net", "snap-dev.net",
            "snapkit.com", "bitmoji.com", "addlive.io",
        ],
    },
    {
        "num": 10,
        "id": "discord",
        "title": "Discord",
        "subtitle": "discord.com, discordapp.com & discord.gg",
        "domains": [
            "discord.com", "ptb.discord.com", "canary.discord.com", "status.discord.com",
            "support.discord.com", "blog.discord.com", "discordapp.com",
            "cdn.discordapp.com", "media.discordapp.net", "images-ext-1.discordapp.net",
            "images-ext-2.discordapp.net", "discordapp.net", "discord.gg", "discord.new",
            "discord.gift", "discord.gifts", "discord.media", "discord.co",
            "discordcdn.com", "discordstatus.com", "hammerandchisel.ssl.fastly.net",
        ],
    },
    {
        "num": 11,
        "id": "twitch_kick",
        "title": "Twitch, Kick & Live Streams",
        "subtitle": "Twitch, Kick, Bigo Live, Trovo & DLive",
        "domains": [
            "twitch.tv", "m.twitch.tv", "clips.twitch.tv", "player.twitch.tv",
            "dashboard.twitch.tv", "gql.twitch.tv", "passport.twitch.tv", "ttvnw.net",
            "static-cdn.jtvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net",
            "justin.tv", "ext-twitch.tv", "kick.com", "streamlabs.com",
            "streamelements.com", "trovo.live", "dlive.tv", "bigo.tv", "bigolive.tv",
            "likee.video", "younow.com", "afreecatv.com", "sooplive.co.kr",
            "chzzk.naver.com", "nimo.tv", "huya.com", "douyu.com",
            "twitcasting.tv", "picarto.tv",
        ],
    },
    {
        "num": 12,
        "id": "video_platforms",
        "title": "Other Video Sites",
        "subtitle": "Rumble, Vimeo, Dailymotion, Odysee, Bitchute & Bilibili",
        "domains": [
            "vimeo.com", "player.vimeo.com", "vimeocdn.com", "f.vimeocdn.com",
            "i.vimeocdn.com", "dailymotion.com", "dai.ly", "dmcdn.net", "dmxleo.com",
            "rumble.com", "rmbl.ws", "1a-1791.com", "bitchute.com", "old.bitchute.com",
            "odysee.com", "lbry.tv", "librarian.lbry.tv", "peertube.tv",
            "joinpeertube.org", "metacafe.com", "veoh.com", "brighteon.com",
            "banned.video", "rokfin.com", "nebula.tv", "curiositystream.com",
            "floatplane.com", "bilibili.com", "bilibili.tv", "b23.tv", "hdslb.com",
            "nicovideo.jp", "nico.ms", "nimg.jp", "iqiyi.com", "iq.com", "youku.com",
            "tudou.com", "v.qq.com", "wetv.vip", "rutube.ru", "coub.com",
            "streamable.com", "veed.io", "wistia.com", "wistia.net",
            "jwplayer.com", "jwpcdn.com",
        ],
    },
    {
        "num": 13,
        "id": "pinterest",
        "title": "Pinterest",
        "subtitle": "pinterest.com, pinterest.ca & pin.it",
        "domains": [
            "pinterest.com", "pin.it", "pinimg.com", "i.pinimg.com", "s.pinimg.com",
            "pinterest.ca", "pinterest.co.uk", "pinterest.de", "pinterest.fr",
            "pinterest.es", "pinterest.it", "pinterest.jp", "pinterest.com.au",
            "pinterest.com.mx", "pinterest.br", "pinterest.ru",
        ],
    },
    {
        "num": 14,
        "id": "tumblr_imgur",
        "title": "Tumblr, Imgur, 9GAG & Image Boards",
        "subtitle": "Tumblr, Imgur, 9GAG, DeviantArt, VSCO, Pixiv & 4chan",
        "domains": [
            "tumblr.com", "api.tumblr.com", "assets.tumblr.com", "64.media.tumblr.com",
            "media.tumblr.com", "tmblr.co", "tumblr.co", "imgur.com", "i.imgur.com",
            "m.imgur.com", "s.imgur.com", "imgurinc.com", "giphy.com", "gph.is",
            "tenor.com", "9gag.com", "9cache.com", "ifunny.co", "imgflip.com",
            "flickr.com", "flic.kr", "staticflickr.com", "500px.com", "deviantart.com",
            "wixmp.com", "sta.sh", "artstation.com", "weheartit.com", "vsco.co",
            "pixiv.net", "pximg.net", "booth.pm", "fanbox.cc", "skeb.jp",
            "4chan.org", "4channel.org", "4cdn.org", "8kun.top",
        ],
    },
    {
        "num": 15,
        "id": "decentralized",
        "title": "Bluesky, Mastodon & Fediverse",
        "subtitle": "Bluesky, Mastodon, Lemmy, Truth Social, Gab & Parler",
        "domains": [
            "bsky.app", "bsky.social", "bsky.network", "plc.directory",
            "mastodon.social", "mastodon.online", "mastodon.world", "mstdn.social",
            "mstdn.jp", "fosstodon.org", "infosec.exchange", "hachyderm.io",
            "joinmastodon.org", "pawoo.net", "baraag.net", "misskey.io",
            "lemmy.world", "lemmy.ml", "beehaw.org", "kbin.social", "pixelfed.social",
            "truthsocial.com", "truthsocial.tv", "tmtgcorp.com", "gab.com", "gab.ai",
            "dissenter.com", "gettr.com", "parler.com", "minds.com", "mewe.com",
            "clouthub.com", "poast.org", "nostr.com", "primal.net", "damus.io",
            "snort.social", "iris.to", "farcaster.xyz", "warpcast.com",
        ],
    },
    {
        "num": 16,
        "id": "telegram_messengers",
        "title": "Telegram, Signal & Chat Apps",
        "subtitle": "Telegram, Signal, Kik, Viber, Line, WeChat & Element",
        "domains": [
            "telegram.org", "web.telegram.org", "desktop.telegram.org",
            "core.telegram.org", "t.me", "telegram.me", "telegram.dog", "telegra.ph",
            "telesco.pe", "cdn-telegram.org", "signal.org", "signal.art",
            "signal.group", "signal.link", "signal.me", "wechat.com", "web.wechat.com",
            "weixin.qq.com", "line.me", "line-apps.com", "line-scdn.net",
            "kakaocorp.com", "kakao.com", "daum.net", "viber.com", "kik.com",
            "skype.com", "web.skype.com", "join.skype.com", "guilded.gg",
            "matrix.org", "element.io", "revolt.chat", "zulip.com",
            "groupme.com", "band.us", "zalo.me", "chat.zalo.me",
        ],
    },
    {
        "num": 17,
        "id": "blogs_forums",
        "title": "LinkedIn, Quora, Medium & Fanfic",
        "subtitle": "LinkedIn, Quora, Medium, Substack, Patreon, Wattpad & AO3",
        "domains": [
            "linkedin.com", "lnkd.in", "licdn.com", "static.licdn.com",
            "media.licdn.com", "slideshare.net", "quora.com", "quoracdn.net",
            "qsf.fs.quoracdn.net", "qr.ae", "medium.com", "link.medium.com",
            "miro.medium.com", "substack.com", "substackcdn.com", "patreon.com",
            "patreonusercontent.com", "livejournal.com", "wattpad.com", "wattpad.co",
            "archiveofourown.org", "ao3.org", "fanfiction.net", "goodreads.com",
            "letterboxd.com", "last.fm", "rateyourmusic.com", "ko-fi.com",
            "buymeacoffee.com", "gumroad.com",
        ],
    },
    {
        "num": 18,
        "id": "dating_regional",
        "title": "Dating & Regional Social Apps",
        "subtitle": "Tinder, Bumble, Hinge, Badoo, Grindr, VK, BeReal & Nextdoor",
        "domains": [
            "tinder.com", "gotinder.com", "tindersparks.com", "bumble.com",
            "badoo.com", "hinge.co", "match.com", "okcupid.com", "pof.com",
            "eharmony.com", "zoosk.com", "coffee-meets-bagel.com", "grindr.com",
            "her.app", "feeld.co", "raya.app", "tantanapp.com", "vk.com", "m.vk.com",
            "vk.ru", "vkontakte.ru", "vkuseraudio.net", "vkuservideo.net",
            "vk-cdn.net", "userapi.com", "ok.ru", "odnoklassniki.ru", "mycdn.me",
            "weibo.com", "m.weibo.cn", "weibo.cn", "sinaimg.cn", "t.cn",
            "xiaohongshu.com", "xhscdn.com", "xhslink.com", "kuaishou.com",
            "kwai.com", "zhihu.com", "zhimg.com", "douban.com", "tieba.baidu.com",
            "qzone.qq.com", "bereal.com", "bere.al", "clubhouse.com",
            "joinclubhouse.com", "nextdoor.com", "nextdoor.ca", "nextdoor.co.uk",
            "meetup.com", "yikyak.com", "whisper.sh", "ask.fm", "curiouscat.live",
            "tellonym.me", "ngl.link", "sendit.lol", "aminoapps.com", "tagged.com",
            "hi5.com", "myspace.com", "xing.com", "plurk.com", "mixi.jp",
            "ameblo.jp", "hatena.ne.jp",
        ],
    },
]

ALL_SOCIAL_IDS = [p["id"] for p in SOCIAL_PLATFORMS]
NUM_TO_PLATFORM = {p["num"]: p for p in SOCIAL_PLATFORMS}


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
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, filepath)
        if keep_immutable:
            set_immutable(filepath, True)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def flush_dns():
    subprocess.run(
        ["resolvectl", "flush-caches"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def clean_domain(domain_str: str, enforce_whitelist: bool = True) -> str | None:
    if not domain_str:
        return None
    s = domain_str.strip().lower()
    if not s or s.startswith("#"):
        return None
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    s = s.lstrip("/ \t")
    s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    s = s.rstrip("!. ,;:")
    if enforce_whitelist and s.startswith("www."):
        s = s[4:]
    if not DOMAIN_REGEX.match(s):
        return None
    if enforce_whitelist:
        parts = s.split(".")
        root_dom = f"{parts[-2]}.{parts[-1]}" if len(parts) >= 2 else s
        if s in SAFE_WHITELIST or root_dom in SAFE_WHITELIST:
            return None
    return s


def fetch_url_text(url: str, optional: bool = False, timeout: float = 15.0) -> str | None:
    req = urllib.request.Request(url, headers={"User-Agent": "Exele-Linux-Client/3.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) == 200:
                return resp.read().decode("utf-8", errors="ignore")
    except Exception as e:
        if not optional:
            print(f"{RED}[-] Could not fetch {url}: {e}{RESET}")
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
        remote_domains = set()
        current_section = ""
        for line in remote_social_text.splitlines():
            trimmed = line.strip()
            if trimmed.startswith("#") and "---" in trimmed:
                current_section = trimmed
            else:
                c = clean_domain(trimmed, enforce_whitelist=False)
                if c:
                    remote_domains.add(c)
                    pid = classify_social_domain(c, current_section)
                    grouped.setdefault(pid, set()).add(c)
        if len(remote_domains) < MIN_VALID_SOCIAL_DOMAINS:
            grouped = {p["id"]: set() for p in SOCIAL_PLATFORMS}
            for p in SOCIAL_PLATFORMS:
                for d in p["domains"]:
                    c = clean_domain(d, enforce_whitelist=False)
                    if c:
                        grouped[p["id"]].add(c)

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
        "blocked_social_ids": list(ALL_SOCIAL_IDS),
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
    if not os.path.exists(SEAL_FILE):
        return {
            "sealed": False,
            "adult_enabled": True,
            "commitment_sha256": "",
            "salt_hex": "",
            "sealed_at": 0,
        }
    try:
        with open(SEAL_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("sealed", False):
            data["adult_enabled"] = True
        return data
    except Exception:
        return {"sealed": False, "adult_enabled": True, "commitment_sha256": "", "salt_hex": "", "sealed_at": 0}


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
        return bool(data.get("hash_hex")) and bool(data.get("salt_hex"))
    except Exception:
        return False


def set_settings_password_interactive(is_changing: bool = False) -> bool:
    if is_changing and has_settings_password():
        if not verify_settings_password_interactive("Enter CURRENT Settings Password: "):
            return False

    print(f"\n{BOLD}{CYAN}--- {'Change' if is_changing else 'Create'} Settings Password ---{RESET}")
    print("Minimum 6 characters. Unlocks Social Media Atomization (1-18).")
    print("(Note: This password can NEVER unlock Adult Content once Entropy Sealed.)")
    try:
        pw1 = getpass.getpass("New Settings Password: ")
        if len(pw1) < 6:
            print(f"{RED}[-] Password must be at least 6 characters.{RESET}")
            return False
        pw2 = getpass.getpass("Confirm Settings Password: ")
        if pw1 != pw2:
            print(f"{RED}[-] Passwords do not match.{RESET}")
            return False
    except (EOFError, KeyboardInterrupt):
        print()
        return False

    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw1.encode("utf-8"), salt, PASSWORD_PBKDF2_ITERATIONS)
    payload = {
        "salt_hex": salt.hex(),
        "hash_hex": dk.hex(),
        "iterations": PASSWORD_PBKDF2_ITERATIONS,
    }
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    atomic_write_protected(SETTINGS_AUTH_FILE, json.dumps(payload, indent=2), mode=0o600, keep_immutable=True)
    print(f"{GREEN}[+] Settings Password saved securely (PBKDF2-HMAC-SHA256).{RESET}")
    return True


def verify_settings_password_interactive(prompt_msg: str = "Enter Settings Password to unlock: ") -> bool:
    if not has_settings_password():
        print(f"{YELLOW}[*] No Settings Password is set yet. Let's set one now:{RESET}")
        return set_settings_password_interactive(is_changing=False)

    try:
        candidate = getpass.getpass(prompt_msg)
    except (EOFError, KeyboardInterrupt):
        print()
        return False

    if not candidate:
        print(f"{RED}[-] Password cannot be empty.{RESET}")
        return False

    try:
        with open(SETTINGS_AUTH_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        salt = bytes.fromhex(data["salt_hex"])
        expected = bytes.fromhex(data["hash_hex"])
        iters = int(data.get("iterations", PASSWORD_PBKDF2_ITERATIONS))
        actual = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt, iters)
        if hmac.compare_digest(expected, actual):
            return True
    except Exception:
        pass

    print(f"{RED}[-] Incorrect password. Access denied.{RESET}")
    return False


def forge_permanent_entropy_seal_interactive() -> bool:
    seal = load_seal()
    if seal.get("sealed", False):
        fp = seal.get("commitment_sha256", "")
        print(f"{CYAN}[*] Adult Blocker is ALREADY permanently sealed ({fp[:8]}...{fp[-8:]}).{RESET}")
        return False

    print(f"\n{BOLD}{CYAN}======================================================================{RESET}")
    print(f"{BOLD}  PERMANENT CRYPTOGRAPHIC ENTROPY VAULT SEAL (ADULT CONTENT){RESET}")
    print(f"{BOLD}{CYAN}======================================================================{RESET}")
    print("  Mash random keys chaotically across your keyboard until the bar hits 100%.")
    print("  Nanosecond keystroke timing jitter + 64 bytes of hardware CSPRNG noise")
    print("  forge a 150,000-round PBKDF2-HMAC-SHA256 one-way commitment.")
    print(f"  {YELLOW}WARNING: Once sealed, NO password or switch can turn off Adult Blocking!{RESET}")
    print("  (Press Ctrl+C now to cancel before sealing.)\n")

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    samples: list[int] = []
    last_ns = time.perf_counter_ns()

    try:
        tty.setraw(fd)
        while len(samples) < REQUIRED_ENTROPY_SAMPLES:
            ch = sys.stdin.read(1)
            if not ch or ord(ch) == 3:
                raise KeyboardInterrupt()
            now_ns = time.perf_counter_ns()
            delta_ns = now_ns - last_ns
            last_ns = now_ns
            mixed = (now_ns ^ (delta_ns << 13) ^ (ord(ch) << 29)) & 0xFFFFFFFFFFFFFFFF
            samples.append(mixed)

            pct = int((len(samples) * 100) / REQUIRED_ENTROPY_SAMPLES)
            filled = (pct * 24) // 100
            bar = "#" * filled + "-" * (24 - filled)
            preview = hashlib.sha256(
                b"".join(x.to_bytes(8, "big") for x in samples)
            ).hexdigest()
            sys.stdout.write(
                f"\r  [{bar}] {pct:>3}% | Entropy Digest: {preview[:10]}...{preview[-10:]}"
            )
            sys.stdout.flush()
    except KeyboardInterrupt:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        print(f"\n\n{YELLOW}[*] Entropy Seal cancelled.{RESET}")
        return False
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)

    print("\n")
    try:
        confirm = input("Type 'SEAL FOREVER' to permanently lock Adult Content blocking: ").strip()
    except (EOFError, KeyboardInterrupt):
        confirm = ""

    if confirm != "SEAL FOREVER":
        print(f"{YELLOW}[*] Seal not confirmed. Returning to menu.{RESET}")
        return False

    hw_noise = bytearray(os.urandom(64))
    salt = os.urandom(32)
    pool = bytearray()
    for s in samples:
        pool.extend(s.to_bytes(8, "big"))
    pool.extend(hw_noise)

    derived_key = bytearray(hashlib.pbkdf2_hmac("sha256", bytes(pool), salt, SEAL_PBKDF2_ITERATIONS))
    commitment_hex = hashlib.sha256(bytes(derived_key)).hexdigest()

    for i in range(len(hw_noise)):
        hw_noise[i] = 0
    for i in range(len(pool)):
        pool[i] = 0
    for i in range(len(derived_key)):
        derived_key[i] = 0
    samples.clear()

    new_seal = {
        "sealed": True,
        "adult_enabled": True,
        "commitment_sha256": commitment_hex,
        "salt_hex": salt.hex(),
        "sealed_at": int(time.time()),
    }
    save_seal(new_seal)
    short_fp = f"{commitment_hex[:8]}...{commitment_hex[-8:]}"
    print(f"{GREEN}[+] PERMANENT ENTROPY SEAL COMMITTED ({short_fp})!{RESET}")
    return True


# ---------------- HOSTS RENDERING, DoH & WATCHER INSTALL ---------------- #

def render_hosts_section(start_m: str, end_m: str, hostnames: set[str]) -> str:
    sorted_h = sorted(hostnames)
    lines = [start_m]
    for i in range(0, len(sorted_h), 9):
        lines.append("0.0.0.0\t" + " ".join(sorted_h[i:i + 9]))
    lines.append(end_m)
    return "\n".join(lines)


def strip_marker_block(hosts_text: str, start_m: str, end_m: str) -> str:
    text = hosts_text
    while True:
        s_idx = text.find(start_m)
        if s_idx == -1:
            break
        e_idx = text.find(end_m, s_idx + len(start_m))
        if e_idx == -1:
            text = text[:s_idx]
            break
        after_end = e_idx + len(end_m)
        while after_end < len(text) and text[after_end] in ("\r", "\n"):
            after_end += 1
        text = text[:s_idx] + text[after_end:]
    return text


def sanitize_outside_hosts(hosts_text: str, protected_hosts: set[str]) -> tuple[str, bool]:
    outside = strip_marker_block(hosts_text, START_MARKER, END_MARKER)
    outside = strip_marker_block(outside, SOCIAL_START_MARKER, SOCIAL_END_MARKER)

    cleaned_lines: list[str] = []
    changed = False
    has_loopback = False
    has_host_loopback = False
    hostname_short = socket.gethostname().split(".")[0].strip()

    for line in outside.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            cleaned_lines.append(line)
            continue
        parts = raw.split()
        if len(parts) >= 2:
            ip_tok = parts[0]
            tokens = [t.lower().rstrip(".") for t in parts[1:] if not t.startswith("#")]
            if ip_tok == "127.0.0.1" and "localhost" in tokens:
                has_loopback = True
            if hostname_short and ip_tok in ("127.0.1.1", "127.0.0.1") and hostname_short.lower() in tokens:
                has_host_loopback = True
            if any(t in protected_hosts for t in tokens):
                if ip_tok == "0.0.0.0":
                    changed = True
                    continue
                remaining = [t for t in tokens if t not in protected_hosts]
                changed = True
                if not remaining:
                    continue
                cleaned_lines.append(f"{ip_tok}\t" + " ".join(remaining))
                continue
        cleaned_lines.append(line)

    if not has_loopback:
        cleaned_lines.insert(0, "127.0.0.1\tlocalhost")
        changed = True
    if hostname_short and not has_host_loopback:
        insert_idx = 1 if cleaned_lines and "127.0.0.1" in cleaned_lines[0] else 0
        cleaned_lines.insert(insert_idx, f"127.0.1.1\t{hostname_short}")
        changed = True

    result = "\n".join(cleaned_lines).strip()
    return (f"{result}\n" if result else ""), changed


def replace_or_remove_section(hosts_text: str, start_m: str, end_m: str, new_section: str | None) -> str:
    s_idx = hosts_text.find(start_m)
    e_idx = hosts_text.find(end_m)
    if s_idx != -1 and e_idx != -1 and e_idx > s_idx:
        before = hosts_text[:s_idx].rstrip()
        after = hosts_text[e_idx + len(end_m):].lstrip("\r\n")
        if new_section:
            res = (f"{before}\n\n{new_section}\n" if before else f"{new_section}\n")
            if after:
                res += f"\n{after.rstrip()}\n"
            return res
        else:
            if before and after:
                return f"{before}\n\n{after.rstrip()}\n"
            if before:
                return f"{before}\n"
            return f"{after.rstrip()}\n" if after else ""
    else:
        if not new_section:
            return hosts_text
        cleaned = hosts_text.rstrip()
        return f"{cleaned}\n\n{new_section}\n" if cleaned else f"{new_section}\n"


def load_adult_domains(force_download: bool = False) -> set[str]:
    raw_text = None
    if force_download or not os.path.exists(LOCKED_RAW_FILE):
        print("[*] Downloading verified adult domains (raw_domains.txt) from GitHub...")
        raw_text = fetch_url_text(RAW_DOMAINS_URL, optional=False)

    domains = set()
    if raw_text:
        for line in raw_text.splitlines():
            d = clean_domain(line, enforce_whitelist=True)
            if d:
                domains.add(d)
        if len(domains) >= MIN_VALID_ADULT_DOMAINS:
            os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
            seal = load_seal()
            if seal.get("sealed", False) and os.path.exists(LOCKED_RAW_FILE):
                with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        d = clean_domain(line, enforce_whitelist=True)
                        if d:
                            domains.add(d)
            locked_txt = "\n".join(sorted(domains)) + "\n"
            atomic_write_protected(LOCKED_RAW_FILE, locked_txt, mode=0o600, keep_immutable=True)
            return domains
        print(f"{YELLOW}[!] Remote adult domain list below minimum threshold ({len(domains)} < {MIN_VALID_ADULT_DOMAINS}); falling back to local snapshot.{RESET}")
        domains.clear()

    if os.path.exists(LOCKED_RAW_FILE):
        with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = clean_domain(line, enforce_whitelist=True)
                if d:
                    domains.add(d)
    return domains


def apply_hosts_configuration(force_download: bool = False):
    seal = load_seal()
    state = load_state()
    adult_enabled = True if seal.get("sealed", False) else bool(seal.get("adult_enabled", True))
    blocked_social_ids = state.get("blocked_social_ids", list(ALL_SOCIAL_IDS))

    adult_base = load_adult_domains(force_download=force_download) if adult_enabled else set()
    if adult_enabled and not adult_base:
        print(f"{RED}[-] Error: Could not load adult domains from GitHub or local cache.{RESET}")
        sys.exit(1)

    remote_social = fetch_url_text(SOCIAL_DOMAINS_URL, optional=True) if force_download else None
    social_hostnames = build_active_social_hostnames(blocked_social_ids, remote_social)

    adult_hostnames = set()
    for d in adult_base:
        adult_hostnames.add(d)
        adult_hostnames.add(f"www.{d}")

    protected_hosts = set()
    if adult_enabled:
        protected_hosts.update(adult_hostnames)
    protected_hosts.update(social_hostnames)

    current_hosts = "127.0.0.1\tlocalhost\n"
    if os.path.exists(HOSTS_PATH):
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
            current_hosts = f.read()

    sanitized_base, _ = sanitize_outside_hosts(current_hosts, protected_hosts)
    adult_section = render_hosts_section(START_MARKER, END_MARKER, adult_hostnames) if adult_enabled else None
    social_section = (
        render_hosts_section(SOCIAL_START_MARKER, SOCIAL_END_MARKER, social_hostnames)
        if social_hostnames
        else None
    )

    updated = replace_or_remove_section(sanitized_base, START_MARKER, END_MARKER, adult_section)
    updated = replace_or_remove_section(updated, SOCIAL_START_MARKER, SOCIAL_END_MARKER, social_section)

    atomic_write_protected(HOSTS_PATH, updated, mode=0o644, keep_immutable=False)

    combined_hash = hashlib.sha256(
        f"adult={len(adult_hostnames)}|on={adult_enabled}|social={','.join(sorted(blocked_social_ids))}".encode("utf-8")
    ).hexdigest()
    state["sha256"] = combined_hash
    save_state(state)

    enforce_browser_doh_lockdown()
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
    self_path = os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__)
    if self_path != INSTALL_BIN_PATH and os.path.exists(self_path):
        set_immutable(INSTALL_BIN_PATH, False)
        shutil.copy2(self_path, INSTALL_BIN_PATH)
        os.chmod(INSTALL_BIN_PATH, 0o755)

    script_dir = os.path.dirname(self_path)
    sibling_watcher = os.path.join(script_dir, "exele_watcher.py")
    repo_watcher = "/home/jeremy/domainlist/exele_watcher.py"
    os.makedirs(os.path.dirname(INSTALLED_WATCHER_PATH), exist_ok=True)

    watcher_exec = None
    for candidate in (sibling_watcher, repo_watcher):
        if os.path.exists(candidate):
            with open(candidate, "r", encoding="utf-8") as f:
                atomic_write_protected(INSTALLED_WATCHER_PATH, f.read(), mode=0o700, keep_immutable=True)
            watcher_exec = f"/usr/bin/python3 {INSTALLED_WATCHER_PATH}"
            break

    if watcher_exec is None and not os.path.exists(INSTALLED_WATCHER_PATH):
        dl_watcher = fetch_url_text(WATCHER_URL, optional=True)
        if dl_watcher and "run_watcher_loop" in dl_watcher:
            atomic_write_protected(INSTALLED_WATCHER_PATH, dl_watcher, mode=0o700, keep_immutable=True)
            watcher_exec = f"/usr/bin/python3 {INSTALLED_WATCHER_PATH}"

    if watcher_exec is None:
        if os.path.exists(INSTALLED_WATCHER_PATH):
            watcher_exec = f"/usr/bin/python3 {INSTALLED_WATCHER_PATH}"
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
    cached_adult_hosts: set[str] = set()
    cached_mtime: float = -1.0
    while True:
        seal = load_seal()
        state = load_state()
        adult_on = True if seal.get("sealed", False) else bool(seal.get("adult_enabled", True))
        blocked_ids = state.get("blocked_social_ids", list(ALL_SOCIAL_IDS))
        social_hosts = build_active_social_hostnames(blocked_ids, None)

        if adult_on and os.path.exists(LOCKED_RAW_FILE):
            try:
                st_mtime = os.path.getmtime(LOCKED_RAW_FILE)
            except OSError:
                st_mtime = -1.0
            if st_mtime != cached_mtime:
                doms = set()
                with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        d = clean_domain(line, enforce_whitelist=True)
                        if d:
                            doms.add(d)
                hosts = set()
                for d in doms:
                    hosts.add(d)
                    hosts.add(f"www.{d}")
                cached_adult_hosts = hosts
                cached_mtime = st_mtime
        else:
            cached_adult_hosts = set()
            cached_mtime = -1.0

        protected_hosts = set(social_hosts)
        if adult_on:
            protected_hosts.update(cached_adult_hosts)

        expected_adult_sec = render_hosts_section(START_MARKER, END_MARKER, cached_adult_hosts) if adult_on else None
        expected_social_sec = (
            render_hosts_section(SOCIAL_START_MARKER, SOCIAL_END_MARKER, social_hosts)
            if social_hosts
            else None
        )

        cur = ""
        if os.path.exists(HOSTS_PATH):
            with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                cur = f.read()

        sanitized_base, outside_changed = sanitize_outside_hosts(cur, protected_hosts)
        desired = replace_or_remove_section(sanitized_base, START_MARKER, END_MARKER, expected_adult_sec)
        desired = replace_or_remove_section(desired, SOCIAL_START_MARKER, SOCIAL_END_MARKER, expected_social_sec)

        if outside_changed or desired != cur:
            atomic_write_protected(HOSTS_PATH, desired, mode=0o644, keep_immutable=False)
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
    if not os.path.exists(SEAL_FILE):
        save_seal({"sealed": False, "adult_enabled": True, "commitment_sha256": "", "salt_hex": "", "sealed_at": 0})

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
