#!/usr/bin/env python3
# Exele Standalone Linux Client (Adult + Optional Social Media & Video Blocker)
# Repository: https://github.com/CanadianLoyalist/updated-and-scraped-adult-domain-list

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

GITHUB_RAW_BASE = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main"
RAW_DOMAINS_URL = f"{GITHUB_RAW_BASE}/raw_domains.txt"
CLEANED_DOMAINS_URL = f"{GITHUB_RAW_BASE}/cleaned_domains.txt"
SOCIAL_DOMAINS_URL = f"{GITHUB_RAW_BASE}/social_media_domains.txt"

HOSTS_PATH = "/etc/hosts"
INSTALL_BIN_PATH = "/usr/local/bin/exele"
STATE_DIR = "/var/lib/exele"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
CRON_FILE = "/etc/cron.d/exele-autoupdate"

START_MARKER = "# >>> ADULT BLOCKLIST START >>>"
END_MARKER = "# <<< ADULT BLOCKLIST END <<<"
SOCIAL_START_MARKER = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
SOCIAL_END_MARKER = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

DOMAIN_REGEX = re.compile(r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")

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
    "zoosk.com",
}

SOCIAL_MEDIA_ECOSYSTEMS = {
    "Meta": [
        "facebook.com", "m.facebook.com", "web.facebook.com", "touch.facebook.com",
        "mbasic.facebook.com", "upload.facebook.com", "graph.facebook.com",
        "connect.facebook.net", "fb.com", "fb.me", "fb.gg", "fb.watch", "fbcdn.net",
        "fbsbx.com", "fbinfra.net", "fbpigeon.com", "facebook-hardware.com",
        "instagram.com", "i.instagram.com", "graph.instagram.com", "cdninstagram.com",
        "ig.me", "instagr.am", "igsonar.com", "threads.net", "threads.com",
        "messenger.com", "m.me", "nbabot.net", "whatsapp.com", "web.whatsapp.com",
        "api.whatsapp.com", "chat.whatsapp.com", "wa.me", "whatsapp.net",
        "meta.com", "oculus.com", "workplace.com",
    ],
    "X / Twitter": [
        "x.com", "api.x.com", "mobile.x.com", "pro.x.com", "twitter.com",
        "mobile.twitter.com", "api.twitter.com", "upload.twitter.com",
        "tweetdeck.twitter.com", "ads.twitter.com", "analytics.twitter.com",
        "t.co", "x.co", "twimg.com", "pbs.twimg.com", "video.twimg.com",
        "abs.twimg.com", "twttr.com", "twttr.net", "tweetdeck.com", "periscope.tv",
        "pscp.tv", "vine.co", "nitter.net", "nitter.poast.org",
        "nitter.privacydev.net", "nitter.cz", "nitter.unixfox.eu", "nitter.1d4.us",
        "nitter.kavin.rocks", "xcancel.com",
    ],
    "TikTok / ByteDance": [
        "tiktok.com", "m.tiktok.com", "vt.tiktok.com", "vm.tiktok.com",
        "ads.tiktok.com", "analytics.tiktok.com", "live.tiktok.com", "tiktokv.com",
        "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokw.us",
        "ttwstatic.com", "musical.ly", "muscdn.com", "musemuse.cn",
        "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "ipstatp.com",
        "sgsnssdk.com", "snssdk.com", "amemv.com", "toutiao.com", "douyin.com",
        "iesdouyin.com", "lemon8-app.com", "capcut.com",
    ],
    "YouTube & Frontends": [
        "youtube.com", "m.youtube.com", "music.youtube.com", "gaming.youtube.com",
        "tv.youtube.com", "kids.youtube.com", "studio.youtube.com",
        "accounts.youtube.com", "youtu.be", "yt.be", "ytimg.com", "i.ytimg.com",
        "s.ytimg.com", "googlevideo.com", "youtube-nocookie.com",
        "youtubei.googleapis.com", "youtubekids.com", "youtubeeducation.com",
        "withyoutube.com", "invidious.io", "yewtu.be", "inv.nadeko.net",
        "invidious.nerdvpn.de", "invidious.flokinet.to",
        "invidious.privacyredirect.com", "piped.video", "pipedapi.kavin.rocks",
        "piped.kavin.rocks",
    ],
    "Reddit": [
        "reddit.com", "old.reddit.com", "new.reddit.com", "np.reddit.com",
        "sh.reddit.com", "i.reddit.com", "m.reddit.com", "gateway.reddit.com",
        "oauth.reddit.com", "gql.reddit.com", "redd.it", "i.redd.it", "v.redd.it",
        "preview.redd.it", "external-preview.redd.it", "redditmedia.com",
        "redditstatic.com", "redditinc.com", "redditblog.com", "teddit.net",
        "libreddit.it", "redlib.catsarch.com", "redlib.perennialte.ch",
    ],
    "Snapchat & Discord": [
        "snapchat.com", "web.snapchat.com", "accounts.snapchat.com",
        "map.snapchat.com", "story.snapchat.com", "spotlight.snapchat.com",
        "forbusiness.snapchat.com", "snap.com", "sc-cdn.net", "sc-gw.com",
        "sc-jpl.com", "sc-prod.net", "sc-static.net", "snap-dev.net",
        "snapkit.com", "bitmoji.com", "addlive.io",
        "discord.com", "ptb.discord.com", "canary.discord.com",
        "status.discord.com", "support.discord.com", "blog.discord.com",
        "discordapp.com", "cdn.discordapp.com", "media.discordapp.net",
        "images-ext-1.discordapp.net", "images-ext-2.discordapp.net",
        "discordapp.net", "discord.gg", "discord.new", "discord.gift",
        "discord.gifts", "discord.media", "discord.co", "discordcdn.com",
        "discordstatus.com", "hammerandchisel.ssl.fastly.net",
    ],
    "Streaming & Video": [
        "twitch.tv", "m.twitch.tv", "clips.twitch.tv", "player.twitch.tv",
        "dashboard.twitch.tv", "gql.twitch.tv", "passport.twitch.tv", "ttvnw.net",
        "static-cdn.jtvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net",
        "justin.tv", "ext-twitch.tv", "kick.com", "streamlabs.com",
        "streamelements.com", "trovo.live", "dlive.tv", "bigo.tv", "bigolive.tv",
        "likee.video", "younow.com", "afreecatv.com", "sooplive.co.kr",
        "chzzk.naver.com", "nimo.tv", "huya.com", "douyu.com", "twitcasting.tv",
        "picarto.tv", "vimeo.com", "player.vimeo.com", "vimeocdn.com",
        "f.vimeocdn.com", "i.vimeocdn.com", "dailymotion.com", "dai.ly",
        "dmcdn.net", "dmxleo.com", "rumble.com", "rmbl.ws", "1a-1791.com",
        "bitchute.com", "old.bitchute.com", "odysee.com", "lbry.tv",
        "librarian.lbry.tv", "peertube.tv", "joinpeertube.org", "metacafe.com",
        "veoh.com", "brighteon.com", "banned.video", "rokfin.com", "nebula.tv",
        "curiositystream.com", "floatplane.com", "bilibili.com", "bilibili.tv",
        "b23.tv", "hdslb.com", "nicovideo.jp", "nico.ms", "nimg.jp", "iqiyi.com",
        "iq.com", "youku.com", "tudou.com", "v.qq.com", "wetv.vip", "rutube.ru",
        "coub.com", "streamable.com", "veed.io", "wistia.com", "wistia.net",
        "jwplayer.com", "jwpcdn.com",
    ],
    "Visual, Decentralized, Messengers & Dating": [
        "pinterest.com", "pin.it", "pinimg.com", "i.pinimg.com", "s.pinimg.com",
        "pinterest.ca", "pinterest.co.uk", "tumblr.com", "api.tumblr.com",
        "assets.tumblr.com", "64.media.tumblr.com", "media.tumblr.com", "tmblr.co",
        "tumblr.co", "imgur.com", "i.imgur.com", "m.imgur.com", "s.imgur.com",
        "imgurinc.com", "giphy.com", "tenor.com", "9gag.com", "9cache.com",
        "ifunny.co", "flickr.com", "deviantart.com", "artstation.com", "vsco.co",
        "bsky.app", "bsky.social", "bsky.network", "mastodon.social",
        "mastodon.online", "mstdn.social", "lemmy.world", "lemmy.ml",
        "truthsocial.com", "gab.com", "gettr.com", "parler.com", "minds.com",
        "warpcast.com", "linkedin.com", "lnkd.in", "licdn.com", "quora.com",
        "medium.com", "substack.com", "patreon.com", "wattpad.com",
        "archiveofourown.org", "ao3.org", "fanfiction.net", "telegram.org",
        "web.telegram.org", "t.me", "telegram.me", "telegra.ph", "signal.org",
        "wechat.com", "line.me", "kakao.com", "viber.com", "kik.com", "skype.com",
        "guilded.gg", "element.io", "vk.com", "ok.ru", "weibo.com",
        "xiaohongshu.com", "bereal.com", "nextdoor.com", "nextdoor.ca",
        "pixiv.net", "4chan.org", "4channel.org", "4cdn.org", "8kun.top",
        "tinder.com", "gotinder.com", "bumble.com", "badoo.com", "hinge.co",
        "match.com", "okcupid.com", "pof.com", "eharmony.com", "zoosk.com",
        "grindr.com",
    ],
}


def clean_domain(domain_str: str, enforce_whitelist: bool = True) -> str | None:
    domain = domain_str.strip().lower()
    if not domain or domain.startswith("#"):
        return None
    for prefix in ("http://", "https://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    domain = domain.lstrip("/ \t")
    domain = domain.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    domain = domain.rstrip("!. ,;:")
    if domain.startswith("www."):
        domain = domain[4:]
    if not DOMAIN_REGEX.match(domain):
        return None
    if enforce_whitelist:
        parts = domain.split(".")
        root_dom = f"{parts[-2]}.{parts[-1]}" if len(parts) >= 2 else domain
        if domain in SAFE_WHITELIST or root_dom in SAFE_WHITELIST:
            return None
    return domain


def fetch_url_text(url: str, optional: bool = False) -> str | None:
    req = urllib.request.Request(url, headers={"User-Agent": "Exele-Linux-Client/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8", errors="ignore")
    except Exception as e:
        if not optional:
            print(f"[-] Could not fetch {url}: {e}")
    return None


def build_social_hostnames() -> set[str]:
    base_social = set()
    for _, dom_list in SOCIAL_MEDIA_ECOSYSTEMS.items():
        for d in dom_list:
            c = clean_domain(d, enforce_whitelist=False)
            if c:
                base_social.add(c)

    remote_social = fetch_url_text(SOCIAL_DOMAINS_URL, optional=True)
    if remote_social:
        for line in remote_social.splitlines():
            c = clean_domain(line, enforce_whitelist=False)
            if c:
                base_social.add(c)

    expanded = set()
    for d in base_social:
        expanded.add(d)
        if not d.startswith("www."):
            expanded.add(f"www.{d}")
        if d.count(".") == 1 and not d.startswith(("m.", "api.", "cdn.", "i.", "v.")):
            expanded.add(f"m.{d}")
    return expanded


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_state(state_data: dict):
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state_data, f, indent=2)
    except Exception:
        pass


def enforce_browser_doh_lockdown():
    print("[*] Locking down browser DNS-over-HTTPS (DoH) bypasses...")

    ff_dirs = ["/etc/firefox/policies"] + glob.glob("/usr/lib/firefox*/distribution")
    ff_policy = {
        "policies": {
            "DNSOverHTTPS": {
                "Enabled": False,
                "Locked": True,
            }
        }
    }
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
            legacy_file = os.path.join(d, "exele_doh.json")
            if os.path.exists(legacy_file):
                os.remove(legacy_file)
            with open(os.path.join(d, "exele_doh.json"), "w", encoding="utf-8") as f:
                json.dump(chromium_policy, f, indent=2)
        except Exception:
            pass


def replace_or_remove_block(
    hosts_text: str,
    start_marker: str,
    end_marker: str,
    new_block_lines: list[str] | None,
) -> str:
    if start_marker in hosts_text and end_marker in hosts_text:
        before = hosts_text.split(start_marker, 1)[0].rstrip()
        after = hosts_text.split(end_marker, 1)[1].lstrip("\r\n")
        if new_block_lines:
            return before + "\n\n" + "".join(new_block_lines) + ("\n" + after if after else "")
        return before + ("\n" + after if after else "\n")
    if new_block_lines:
        return hosts_text.rstrip() + "\n\n" + "".join(new_block_lines)
    return hosts_text


def prompt_blocking_mode(cli_args, social_currently_active: bool) -> int:
    if cli_args.with_social or cli_args.mode == 2:
        return 2
    if cli_args.remove_social or cli_args.mode == 3:
        return 3
    if cli_args.adult_only or cli_args.mode == 1:
        return 1

    if not sys.stdin.isatty():
        return 2 if social_currently_active else 1

    status_str = "ACTIVE (Social Media is currently BLOCKED)" if social_currently_active else "INACTIVE (Adult-Only mode)"
    print("\n" + "=" * 68)
    print("  Exele Blocklist Configuration Menu")
    print(f"  Current Social Media Block Status: {status_str}")
    print("=" * 68)
    print("  [1] Block Adult Content ONLY (520,000+ adult & mirror domains)")
    print("  [2] Block Adult Content + Social Media & Video Sites")
    print("      (Meta/FB/IG/Threads/WhatsApp, X/Twitter, TikTok, YouTube,")
    print("       Reddit, Snapchat, Discord, Twitch, Kick, Pinterest, etc.)")
    print("  [3] Remove Social Media Block (Keep Adult Content Blocked)")
    print("=" * 68)
    try:
        choice = input("Select an option [1-3] (Press Enter to keep current setting): ").strip()
    except EOFError:
        choice = ""

    if choice == "1":
        return 1
    if choice == "2":
        return 2
    if choice == "3":
        return 3
    return 2 if social_currently_active else 1


def install_auto_update(selected_mode: int):
    current_exe = os.path.realpath(sys.executable if getattr(sys, "frozen", False) else __file__)
    try:
        if current_exe != os.path.realpath(INSTALL_BIN_PATH):
            shutil.copy2(current_exe, INSTALL_BIN_PATH)
            os.chmod(INSTALL_BIN_PATH, 0o755)
            print(f"[+] Installed standalone app to {INSTALL_BIN_PATH}")
    except Exception as e:
        print(f"[!] Note: Could not copy executable to {INSTALL_BIN_PATH}: {e}")

    legacy_cron = "/etc/cron.d/exele-autoupdate"
    if os.path.exists(legacy_cron):
        try:
            os.remove(legacy_cron)
        except Exception:
            pass

    mode_flag = "--with-social" if selected_mode == 2 else "--adult-only"
    cron_content = (
        "# Exele Weekly Auto-Updater (Runs every Sunday at 03:00 AM and on reboot)\n"
        "SHELL=/bin/bash\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
        f"0 3 * * 0 root {INSTALL_BIN_PATH} {mode_flag} >> /var/log/exele.log 2>&1\n"
        f"@reboot root sleep 45 && {INSTALL_BIN_PATH} {mode_flag} >> /var/log/exele.log 2>&1\n"
    )
    try:
        with open(CRON_FILE, "w", encoding="utf-8") as f:
            f.write(cron_content)
        os.chmod(CRON_FILE, 0o644)
        print(f"[+] Automatic weekly updates configured in {CRON_FILE} (Mode: {mode_flag})")
    except Exception as e:
        print(f"[-] Failed to write cron file: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Exele Linux Client - Blocks 520,000+ Adult Domains + Optional Social Media & Video Platforms."
    )
    parser.add_argument(
        "--install-auto-update",
        action="store_true",
        help="Install Exele to /usr/local/bin/exele and enable weekly automatic GitHub updates.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force rebuild /etc/hosts even if GitHub blocklists have not changed.",
    )
    parser.add_argument(
        "--mode",
        type=int,
        choices=[1, 2, 3],
        help="1 = Adult Content Only, 2 = Adult + Social Media & Video Sites, 3 = Remove Social Media Block",
    )
    parser.add_argument("--adult-only", action="store_true", help="Block Adult Content Only (Mode 1).")
    parser.add_argument("--with-social", action="store_true", help="Block Adult + Social Media & Video Sites (Mode 2).")
    parser.add_argument("--remove-social", action="store_true", help="Remove Social Media Block, keep Adult blocked (Mode 3).")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("[-] Error: Exele must be run with sudo privileges.")
        print(f"    Run: sudo {sys.argv[0]} --install-auto-update")
        sys.exit(1)

    with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
        hosts_content = f.read()

    social_currently_active = (SOCIAL_START_MARKER in hosts_content and SOCIAL_END_MARKER in hosts_content)
    adult_currently_active = (START_MARKER in hosts_content and END_MARKER in hosts_content)

    mode = prompt_blocking_mode(args, social_currently_active)

    if mode == 3 and adult_currently_active and not args.force:
        print("[*] Removing Social Media & Video blocklist from /etc/hosts...")
        new_hosts = replace_or_remove_block(hosts_content, SOCIAL_START_MARKER, SOCIAL_END_MARKER, None)
        with open(HOSTS_PATH, "w", encoding="utf-8") as f:
            f.write(new_hosts)
        state = load_state()
        state["social_mode"] = False
        save_state(state)
        if args.install_auto_update or os.path.exists(CRON_FILE):
            install_auto_update(1)
        subprocess.run(["resolvectl", "flush-caches"], check=False, stderr=subprocess.DEVNULL)
        print("[+] Social Media block removed! Adult Content (520,000+ domains) remains blocked.")
        return

    print("[*] Downloading latest adult domain lists from GitHub...")
    raw_text = fetch_url_text(RAW_DOMAINS_URL)
    cleaned_text = fetch_url_text(CLEANED_DOMAINS_URL)

    if not raw_text and not cleaned_text:
        print("[-] Could not reach GitHub to download domain lists. Check your internet connection.")
        sys.exit(1)

    social_hostnames = build_social_hostnames() if mode == 2 else set()

    combined_hash = hashlib.sha256(
        ((raw_text or "") + (cleaned_text or "") + f"|social={mode == 2}|{len(social_hostnames)}").encode("utf-8")
    ).hexdigest()

    state = load_state()
    desired_social_bool = (mode == 2)
    if (
        not args.force
        and adult_currently_active
        and (social_currently_active == desired_social_bool)
        and state.get("sha256") == combined_hash
    ):
        print("[+] Exele is already up to date with GitHub!")
        enforce_browser_doh_lockdown()
        if args.install_auto_update:
            install_auto_update(mode)
        return

    base_domains = set()
    for content in (raw_text, cleaned_text):
        if content:
            for line in content.splitlines():
                d = clean_domain(line, enforce_whitelist=True)
                if d:
                    base_domains.add(d)

    unique_hostnames = set()
    for d in base_domains:
        unique_hostnames.add(d)
        unique_hostnames.add(f"www.{d}")

    print(f"[*] Loaded {len(base_domains):,} base domains ({len(unique_hostnames):,} total adult hostnames with www).")

    chunk_size = 9
    sorted_adult = sorted(unique_hostnames)
    adult_block_lines = [f"{START_MARKER}\n"]
    for i in range(0, len(sorted_adult), chunk_size):
        chunk = " ".join(sorted_adult[i:i + chunk_size])
        adult_block_lines.append(f"0.0.0.0\t{chunk}\n")
    adult_block_lines.append(f"{END_MARKER}\n")

    new_hosts_content = replace_or_remove_block(hosts_content, START_MARKER, END_MARKER, adult_block_lines)

    if mode == 2:
        print(f"[*] Applying Social Media & Video blocklist ({len(social_hostnames):,} hostnames)...")
        sorted_social = sorted(social_hostnames)
        social_block_lines = [f"{SOCIAL_START_MARKER}\n"]
        for i in range(0, len(sorted_social), chunk_size):
            chunk = " ".join(sorted_social[i:i + chunk_size])
            social_block_lines.append(f"0.0.0.0\t{chunk}\n")
        social_block_lines.append(f"{SOCIAL_END_MARKER}\n")
        new_hosts_content = replace_or_remove_block(
            new_hosts_content, SOCIAL_START_MARKER, SOCIAL_END_MARKER, social_block_lines
        )
    else:
        if social_currently_active:
            print("[*] Removing Social Media blocklist (Adult-Only mode selected)...")
        new_hosts_content = replace_or_remove_block(
            new_hosts_content, SOCIAL_START_MARKER, SOCIAL_END_MARKER, None
        )

    print(f"[*] Writing blocklist to {HOSTS_PATH}...")
    with open(HOSTS_PATH, "w", encoding="utf-8") as f:
        f.write(new_hosts_content)

    enforce_browser_doh_lockdown()

    if args.install_auto_update or os.path.exists(CRON_FILE):
        install_auto_update(2 if mode == 2 else 1)

    save_state({"sha256": combined_hash, "social_mode": (mode == 2)})
    subprocess.run(["resolvectl", "flush-caches"], check=False, stderr=subprocess.DEVNULL)

    if mode == 2:
        print("[+] Exele Complete! Both ADULT CONTENT (520,000+ sites) and SOCIAL MEDIA / VIDEO sites are now blocked.")
    else:
        print("[+] Exele Complete! ADULT CONTENT (520,000+ sites) is now blocked (Social Media is unblocked).")


if __name__ == "__main__":
    main()
