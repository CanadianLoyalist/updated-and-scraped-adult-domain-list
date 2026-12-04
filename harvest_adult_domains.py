#!/usr/bin/env python3
"""
harvest_adult_domains.py - Exele Zero-Unlock Adult Domain Crawler & Verifier
Location: /home/jeremy/domainlist/harvest_adult_domains.py (Private maintainer tool)

Crawls seed directories and unfiltered search engines using in-process direct DNS
resolution so /etc/hosts and exele-watcher.service remain locked at all times.
"""

import argparse
import base64
import importlib.util
import ipaddress
import json
import os
import pwd
import random
import re
import resource
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WORK_DIR = "/home/jeremy/domainlist"
RAW_DOMAINS_FILE = os.path.join(WORK_DIR, "raw_domains.txt")
MY_SEARCHES_PY = os.path.join(WORK_DIR, "my_searches.py")
MY_SEARCHES_TXT = os.path.join(WORK_DIR, "my_searches.txt")
UPDATE_HOSTS_SCRIPT = os.path.join(WORK_DIR, "update_hosts.py")
ANDROID_HOSTS_SCRIPT = os.path.join(WORK_DIR, "build_android_hosts.py")

HOSTS_PATH = "/etc/hosts"
STATE_DIR = "/var/lib/exele"
LOCKED_RAW_FILE = os.path.join(STATE_DIR, "raw_domains.locked")
SEAL_FILE = os.path.join(STATE_DIR, "entropy_seal.json")
WATCHER_SERVICE = "exele-watcher.service"

START_MARKER = "# >>> ADULT BLOCKLIST START >>>"
END_MARKER = "# <<< ADULT BLOCKLIST END <<<"
SOCIAL_START_MARKER = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
SOCIAL_END_MARKER = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

PUBLIC_DNS_SERVERS = (
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
)

DOMAIN_REGEX = re.compile(
    r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z"
)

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

EXTRA_SOCIAL_AND_PARKED_SKIP = {
    "snapchat.com", "threads.net", "whatsapp.com", "wa.me", "messenger.com",
    "m.me", "kick.com", "vimeo.com", "dailymotion.com", "rumble.com",
    "bsky.app", "mastodon.social", "signal.org", "substack.com", "bumble.com",
    "sedoparking.com", "parkingcrew.net", "bodis.com", "hugedomains.com",
    "dan.com", "afternic.com", "sav.com", "above.com", "undeveloped.com",
    "parklogic.com",
}

ADULT_DOMAINS_KEYWORDS = (
    "porn", "xxx", "sex", "xnxx", "xvideos", "xhamster", "redtube", "youporn",
    "spankbang", "eporner", "hqporner", "beeg", "tube8", "tnaflix", "hentai",
    "jav", "milf", "boobs", "tits", "pussy", "dick", "cock", "slut", "whore",
    "nsfw", "erotic", "camgirl", "chaturbate", "stripchat", "livejasmin",
    "bongacams", "camsoda", "onlyfans", "fansly", "fapello", "rule34", "nhentai",
    "hanime", "brazzers", "naughtyamerica", "realitykings", "bangbros",
    "fap", "nude", "naked", "fetish", "bdsm", "orgasm", "blowjob", "creampie",
    "escort", "brothel", "porno",
)

ADULT_PAGE_MARKERS = (
    "18 years of age", "older than 18", "adult content", "sexually explicit",
    "porn", "xxx", "nsfw", "sex videos", "free porn", "hd porn", "live sex",
    "cam girls", "nude girls", "blowjob", "anal", "creampie", "milf", "hentai",
    "masturbation", "orgasm", "pussy", "hardcore", "amateur sex", "uncensored",
)

FALLBACK_DIRECTORY_URLS = [
    "https://theporndude.com/",
    "https://www.tblop.com/",
    "https://mrporngeek.com/",
    "https://porngeek.com/",
    "https://badgirlsporn.com/",
    "https://bestporn.net/",
    "https://allpornsites.no/",
]

FALLBACK_SEARCH_QUERIES = [
    "free porn tube sites list",
    "best adult video tube sites",
    "amateur xxx tube sites",
    "hd porn streaming websites",
    "live adult cam sites list",
    "hentai streaming sites list",
    "jav streaming sites",
]

USER_AGENTS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:129.0) Gecko/20100101 Firefox/129.0",
]

OUTLINK_PATH_HINTS = ("/out/", "/go/", "/visit/", "/link/", "/click/", "/exit/", "/redirect/")

_ORIG_GETADDRINFO = socket.getaddrinfo
_DNS_CACHE: dict[str, tuple[str | None, float]] = {}
_DNS_CACHE_LOCK = threading.Lock()
DNS_POSITIVE_TTL = 900.0
DNS_NEGATIVE_TTL = 120.0


# ---------------- IN-PROCESS ZERO-UNLOCK DNS RESOLVER ---------------- #

def _is_ip_literal(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, host)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host.split("%", 1)[0])
        return True
    except OSError:
        return False


def _is_public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
        return addr.is_global and not ip.startswith("0.")
    except Exception:
        return False


def _to_ascii_hostname(hostname: str) -> str | None:
    cleaned = hostname.strip().strip(".").lower()
    if not cleaned:
        return None
    try:
        ace = cleaned.encode("idna").decode("ascii")
    except Exception:
        return None
    labels = ace.split(".")
    if any(not lb or len(lb) > 63 for lb in labels):
        return None
    return ace


def _build_dns_query_packet(ace_hostname: str) -> tuple[int, bytes]:
    txid = random.randint(1, 65534)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        struct.pack("B", len(label)) + label.encode("ascii")
        for label in ace_hostname.split(".")
    ) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return txid, header + question


def _decode_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels = []
    cur = offset
    next_offset = offset
    jumped = False
    jumps = 0

    while cur < len(buf) and jumps < 16:
        length = buf[cur]
        if length == 0:
            if not jumped:
                next_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[cur + 1]
            if not jumped:
                next_offset = cur + 2
                jumped = True
            cur = ptr
            jumps += 1
            continue
        cur += 1
        if cur + length > len(buf):
            break
        labels.append(buf[cur:cur + length].decode("ascii", errors="ignore"))
        cur += length
        if not jumped:
            next_offset = cur

    return ".".join(labels).lower(), next_offset


def _doh_ip_literal_fallback(ace_hostname: str, timeout: float = 3.0) -> str | None:
    """Fallback resolver via direct IP literal 1.1.1.1:443 if raw UDP port 53 is filtered."""
    ctx = ssl.create_default_context()
    raw_sock = None
    tls_sock = None
    try:
        addr_info = _ORIG_GETADDRINFO("1.1.1.1", 443, socket.AF_INET, socket.SOCK_STREAM)
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        raw_sock.connect(addr_info[0][4])
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname="cloudflare-dns.com")
        q = urllib.parse.quote(ace_hostname, safe="")
        req = (
            f"GET /dns-query?name={q}&type=A HTTP/1.1\r\n"
            "Host: cloudflare-dns.com\r\n"
            "Accept: application/dns-json\r\n"
            "Connection: close\r\n\r\n"
        )
        tls_sock.sendall(req.encode("ascii"))
        chunks = []
        while True:
            buf = tls_sock.recv(4096)
            if not buf:
                break
            chunks.append(buf)
        raw_resp = b"".join(chunks).decode("utf-8", errors="ignore")
        if "\r\n\r\n" not in raw_resp:
            return None
        body = raw_resp.split("\r\n\r\n", 1)[1]
        # Handle simple chunked transfer or plain JSON object
        start_brace = body.find("{")
        end_brace = body.rfind("}")
        if start_brace == -1 or end_brace == -1:
            return None
        payload = json.loads(body[start_brace:end_brace + 1])
        for ans in payload.get("Answer", []):
            if ans.get("type") == 1:
                ip = str(ans.get("data", "")).strip()
                if _is_public_ipv4(ip):
                    return ip
    except Exception:
        return None
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except Exception:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass
    return None


def direct_dns_resolve(hostname: str, depth: int = 0) -> str | None:
    ace = _to_ascii_hostname(hostname)
    if not ace:
        return None

    now = time.monotonic()
    with _DNS_CACHE_LOCK:
        cached = _DNS_CACHE.get(ace)
        if cached is not None:
            ip_val, ts = cached
            ttl = DNS_POSITIVE_TTL if ip_val else DNS_NEGATIVE_TTL
            if (now - ts) < ttl:
                return ip_val

    resolvers = random.sample(PUBLIC_DNS_SERVERS, 3)
    saw_timeout_or_trunc = False
    cname_target = None

    for ns in resolvers:
        txid, pkt = _build_dns_query_packet(ace)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1.8)
        try:
            sock.sendto(pkt, (ns, 53))
            data, _ = sock.recvfrom(2048)
            if len(data) < 12:
                continue
            rx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
            if rx_id != txid:
                continue
            if flags & 0x0200:
                saw_timeout_or_trunc = True
                continue

            rcode = flags & 0x000F
            if rcode == 3:
                with _DNS_CACHE_LOCK:
                    _DNS_CACHE[ace] = (None, now)
                return None

            if rcode == 0 and ancount > 0:
                idx = 12
                for _ in range(qdcount):
                    _, idx = _decode_dns_name(data, idx)
                    idx += 4
                for _ in range(ancount):
                    _, idx = _decode_dns_name(data, idx)
                    if idx + 10 > len(data):
                        break
                    rtype, _, _, rdlen = struct.unpack("!HHIH", data[idx:idx + 10])
                    idx += 10
                    if idx + rdlen > len(data):
                        break
                    if rtype == 1 and rdlen == 4:
                        ip = socket.inet_ntoa(data[idx:idx + 4])
                        if _is_public_ipv4(ip):
                            with _DNS_CACHE_LOCK:
                                _DNS_CACHE[ace] = (ip, now)
                            return ip
                    elif rtype == 5 and cname_target is None:
                        cname_target, _ = _decode_dns_name(data, idx)
                    idx += rdlen
        except Exception:
            saw_timeout_or_trunc = True
        finally:
            sock.close()

    if cname_target and depth < 4 and cname_target != ace:
        resolved_cname = direct_dns_resolve(cname_target, depth=depth + 1)
        with _DNS_CACHE_LOCK:
            _DNS_CACHE[ace] = (resolved_cname, now)
        return resolved_cname

    if saw_timeout_or_trunc:
        doh_ip = _doh_ip_literal_fallback(ace)
        if doh_ip:
            with _DNS_CACHE_LOCK:
                _DNS_CACHE[ace] = (doh_ip, now)
            return doh_ip

    with _DNS_CACHE_LOCK:
        _DNS_CACHE[ace] = (None, now)
    return None


def _in_process_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if not host or not isinstance(host, str):
        return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)

    clean_h = host.strip().lower()
    if clean_h == "localhost" or _is_ip_literal(clean_h):
        return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)

    if family not in (0, socket.AF_UNSPEC, socket.AF_INET):
        raise socket.gaierror(socket.EAI_FAMILY, f"IPv4-only direct resolution for {host}")

    ip = direct_dns_resolve(clean_h)
    if not ip:
        raise socket.gaierror(socket.EAI_NONAME, f"Direct DNS could not resolve {host}")

    return _ORIG_GETADDRINFO(ip, port, socket.AF_INET, type, proto, flags)


def install_in_process_dns_hook() -> bool:
    for probe in ("cloudflare.com", "duckduckgo.com", "theporndude.com"):
        if direct_dns_resolve(probe):
            socket.getaddrinfo = _in_process_getaddrinfo
            return True
    return False


# ---------------- SYSTEM, SEAL & OWNERSHIP HELPERS ---------------- #

def ensure_root():
    if os.geteuid() != 0:
        print("[*] Elevating privileges via sudo for sealed-vault / hosts sync...")
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)


def bump_file_descriptor_limit():
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = min(max(soft, 8192), hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except Exception:
        pass


def fix_file_ownership(filepath: str):
    if not os.path.exists(filepath):
        return
    owner = os.environ.get("SUDO_USER")
    if not owner or owner == "root":
        owner = "jeremy"
    try:
        pw = pwd.getpwnam(owner)
        os.chown(filepath, pw.pw_uid, pw.pw_gid)
    except Exception:
        pass


def set_immutable(filepath: str, immutable: bool):
    if not os.path.exists(filepath):
        return
    flag = "+i" if immutable else "-i"
    subprocess.run(
        ["chattr", flag, filepath],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def atomic_write_protected(filepath: str, content: str, mode: int = 0o600, keep_immutable: bool = True):
    parent = os.path.dirname(filepath)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = f"{filepath}.harvester.tmp"
    set_immutable(filepath, False)
    set_immutable(tmp_path, False)
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, mode)
    os.replace(tmp_path, filepath)
    if keep_immutable:
        set_immutable(filepath, True)


def is_entropy_sealed() -> bool:
    if not os.path.exists(SEAL_FILE):
        return False
    try:
        with open(SEAL_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return bool(data.get("sealed", False))
    except Exception:
        return False


def is_watcher_active() -> bool:
    res = subprocess.run(
        ["systemctl", "is-active", "--quiet", WATCHER_SERVICE],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


# ---------------- DOMAIN CLEANING & SEARCH CONFIG ---------------- #

def get_headers(referer: str | None = None) -> dict[str, str]:
    h = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "DNT": "1",
        "Upgrade-Insecure-Requests": "1",
    }
    if referer:
        h["Referer"] = referer
    return h


def is_protected_host(host: str) -> bool:
    parts = host.split(".")
    root_domain = f"{parts[-2]}.{parts[-1]}" if len(parts) >= 2 else host
    return (
        host in SAFE_WHITELIST
        or root_domain in SAFE_WHITELIST
        or host in EXTRA_SOCIAL_AND_PARKED_SKIP
        or root_domain in EXTRA_SOCIAL_AND_PARKED_SKIP
    )


def extract_clean_domain(url_or_host: str) -> str | None:
    if not url_or_host:
        return None
    val = url_or_host.strip().lower()
    if not val or val.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
        return None
    if not val.startswith(("http://", "https://")):
        val = "http://" + val.lstrip("/ \t")
    try:
        parsed = urllib.parse.urlparse(val)
        host = parsed.netloc.split("@")[-1].split(":")[0].rstrip("!. ,;:")
        if host.startswith("www."):
            host = host[4:]
        ace = _to_ascii_hostname(host)
        if not ace or not DOMAIN_REGEX.match(ace):
            return None
        if is_protected_host(ace):
            return None
        return ace
    except Exception:
        return None


def load_my_searches() -> tuple[list[str], list[str]]:
    queries: list[str] = []
    directories: list[str] = []

    if os.path.exists(MY_SEARCHES_PY):
        try:
            spec = importlib.util.spec_from_file_location("my_searches", MY_SEARCHES_PY)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            for attr in ("CUSTOM_SEARCH_QUERIES", "SEARCH_QUERIES", "QUERIES", "searches"):
                if hasattr(mod, attr) and isinstance(getattr(mod, attr), (list, tuple, set)):
                    queries.extend([str(x).strip() for x in getattr(mod, attr) if str(x).strip()])
            for attr in ("CUSTOM_DIRECTORY_URLS", "SEED_DIRECTORY_URLS", "DIRECTORIES"):
                if hasattr(mod, attr) and isinstance(getattr(mod, attr), (list, tuple, set)):
                    directories.extend([str(x).strip() for x in getattr(mod, attr) if str(x).strip()])
            print(f"[*] Loaded {len(queries)} search phrases from {MY_SEARCHES_PY}.")
        except Exception as e:
            print(f"[*] Reading {MY_SEARCHES_PY} as plain-text search lines ({e})...")
            with open(MY_SEARCHES_PY, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip().strip(",'\"[]()")
                    if s and not s.startswith(("#", "CUSTOM_", "SEARCH_")):
                        queries.append(s)

    if os.path.exists(MY_SEARCHES_TXT):
        with open(MY_SEARCHES_TXT, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    queries.append(s)

    dedup_queries = list(dict.fromkeys(queries)) if queries else list(FALLBACK_SEARCH_QUERIES)
    dedup_dirs = list(dict.fromkeys(directories)) if directories else list(FALLBACK_DIRECTORY_URLS)
    return dedup_queries, dedup_dirs


def append_queries_to_my_searches(new_queries: list[str]):
    existing_queries, existing_dirs = load_my_searches()
    existing_lower = {q.lower() for q in existing_queries}
    to_add = [q.strip() for q in new_queries if q.strip() and q.strip().lower() not in existing_lower]
    if not to_add:
        return

    merged_queries = existing_queries + to_add
    lines = [
        '"""Custom search queries and seed directory URLs for Exele maintainer crawler."""\n\n',
        "CUSTOM_DIRECTORY_URLS = [\n",
    ]
    for d in existing_dirs:
        lines.append(f"    {d!r},\n")
    lines.append("]\n\nCUSTOM_SEARCH_QUERIES = [\n")
    for q in merged_queries:
        lines.append(f"    {q!r},\n")
    lines.append("]\n")

    with open(MY_SEARCHES_PY, "w", encoding="utf-8") as f:
        f.writelines(lines)
    fix_file_ownership(MY_SEARCHES_PY)
    print(f"[+] Permanently saved {len(to_add)} new search phrase(s) to {MY_SEARCHES_PY}.")


# ---------------- DIRECTORY & MULTI-ENGINE CRAWLERS ---------------- #

def resolve_outlink_redirect(url: str) -> str | None:
    try:
        resp = requests.get(
            url,
            headers=get_headers(),
            timeout=6,
            verify=False,
            allow_redirects=True,
            stream=True,
        )
        final_url = resp.url
        resp.close()
        return extract_clean_domain(final_url)
    except Exception:
        return None


def crawl_single_directory(dir_url: str) -> set[str]:
    discovered: set[str] = set()
    seed_dom = extract_clean_domain(dir_url)
    if seed_dom:
        discovered.add(seed_dom)

    parsed_seed = urllib.parse.urlparse(dir_url)
    seed_netloc = parsed_seed.netloc.lower().lstrip("www.")
    outlinks_to_unmask: list[str] = []
    subpages_to_visit: list[str] = []

    try:
        resp = requests.get(dir_url, headers=get_headers(), timeout=12, verify=False)
        if resp.status_code >= 400:
            return discovered
        soup = BeautifulSoup(resp.text, "html.parser")
        for a in soup.find_all("a", href=True):
            full_url = urllib.parse.urljoin(dir_url, a["href"].strip())
            if not full_url.startswith(("http://", "https://")):
                continue
            p = urllib.parse.urlparse(full_url)
            link_host = p.netloc.lower().lstrip("www.")
            if link_host == seed_netloc or link_host.endswith("." + seed_netloc):
                path_low = p.path.lower()
                if any(h in path_low for h in OUTLINK_PATH_HINTS):
                    if len(outlinks_to_unmask) < 80:
                        outlinks_to_unmask.append(full_url)
                elif len(subpages_to_visit) < 12 and path_low not in ("", "/"):
                    subpages_to_visit.append(full_url)
            else:
                dom = extract_clean_domain(full_url)
                if dom:
                    discovered.add(dom)
    except Exception:
        return discovered

    for sub_url in list(dict.fromkeys(subpages_to_visit))[:12]:
        try:
            r_sub = requests.get(sub_url, headers=get_headers(referer=dir_url), timeout=8, verify=False)
            if r_sub.status_code >= 400:
                continue
            soup_sub = BeautifulSoup(r_sub.text, "html.parser")
            for a in soup_sub.find_all("a", href=True):
                full_url = urllib.parse.urljoin(sub_url, a["href"].strip())
                if not full_url.startswith(("http://", "https://")):
                    continue
                p = urllib.parse.urlparse(full_url)
                link_host = p.netloc.lower().lstrip("www.")
                if link_host == seed_netloc or link_host.endswith("." + seed_netloc):
                    if any(h in p.path.lower() for h in OUTLINK_PATH_HINTS) and len(outlinks_to_unmask) < 120:
                        outlinks_to_unmask.append(full_url)
                else:
                    dom = extract_clean_domain(full_url)
                    if dom:
                        discovered.add(dom)
        except Exception:
            continue

    unique_outlinks = list(dict.fromkeys(outlinks_to_unmask))
    if unique_outlinks:
        with ThreadPoolExecutor(max_workers=12) as pool:
            for dom in pool.map(resolve_outlink_redirect, unique_outlinks):
                if dom:
                    discovered.add(dom)

    return discovered


def search_duckduckgo_unfiltered(query: str, max_pages: int = 5) -> set[str]:
    found: set[str] = set()
    session = requests.Session()
    headers = get_headers(referer="https://html.duckduckgo.com/")
    headers["Origin"] = "https://html.duckduckgo.com"
    headers["Content-Type"] = "application/x-www-form-urlencoded"

    payload = {"q": query, "kp": "-2", "kl": "us-en"}
    for _ in range(max_pages):
        try:
            resp = session.post(
                "https://html.duckduckgo.com/html/",
                data=payload,
                headers=headers,
                timeout=10,
                verify=False,
            )
            if resp.status_code != 200:
                break
            soup = BeautifulSoup(resp.text, "html.parser")
            page_hits = 0
            for a in soup.find_all("a", href=True):
                href = a["href"]
                dom = None
                if "uddg=" in href:
                    actual = urllib.parse.unquote(href.split("uddg=", 1)[1].split("&", 1)[0])
                    dom = extract_clean_domain(actual)
                elif href.startswith(("http://", "https://")) and "duckduckgo.com" not in href:
                    dom = extract_clean_domain(href)
                if dom:
                    found.add(dom)
                    page_hits += 1

            next_form = None
            for form in soup.find_all("form"):
                inputs = {inp.get("name"): inp.get("value", "") for inp in form.find_all("input") if inp.get("name")}
                if "s" in inputs and "dc" in inputs:
                    next_form = inputs
                    break
            if not next_form or page_hits == 0:
                break
            next_form["kp"] = "-2"
            payload = next_form
            time.sleep(random.uniform(0.35, 0.8))
        except Exception:
            break
    return found


def _unwrap_bing_url(href: str) -> str:
    if "bing.com/ck/a" in href and "u=a1" in href:
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
            u_val = qs.get("u", [""])[0]
            if u_val.startswith("a1"):
                b64 = u_val[2:]
                pad = "=" * ((4 - len(b64) % 4) % 4)
                return base64.urlsafe_b64decode(b64 + pad).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return href


def search_bing_unfiltered(query: str, max_pages: int = 5) -> set[str]:
    found: set[str] = set()
    session = requests.Session()
    session.cookies.set("SRCHHPGUSR", "ADLT=OFF", domain=".bing.com")

    for page in range(max_pages):
        offset = page * 10 + 1
        url = f"https://www.bing.com/search?q={urllib.parse.quote_plus(query)}&first={offset}&safeSearch=Off"
        try:
            resp = session.get(url, headers=get_headers(referer="https://www.bing.com/"), timeout=10, verify=False)
            if resp.status_code != 200:
                break
            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                target = _unwrap_bing_url(a["href"])
                if target.startswith(("http://", "https://")) and "bing.com" not in target and "microsoft.com" not in target:
                    dom = extract_clean_domain(target)
                    if dom:
                        found.add(dom)
            time.sleep(random.uniform(0.35, 0.8))
        except Exception:
            break
    return found


def search_yahoo_unfiltered(query: str, max_pages: int = 5) -> set[str]:
    found: set[str] = set()
    session = requests.Session()
    session.cookies.set("sB", "vm=p", domain=".yahoo.com")

    for page in range(max_pages):
        b_idx = page * 10 + 1
        url = f"https://search.yahoo.com/search?p={urllib.parse.quote_plus(query)}&b={b_idx}&vm=p"
        try:
            resp = session.get(url, headers=get_headers(referer="https://search.yahoo.com/"), timeout=10, verify=False)
            if resp.status_code != 200:
                break
            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a["href"]
                target = href
                if "/RU=" in href:
                    enc = href.split("/RU=", 1)[1].split("/", 1)[0]
                    target = urllib.parse.unquote(enc)
                if target.startswith(("http://", "https://")) and "yahoo.com" not in target:
                    dom = extract_clean_domain(target)
                    if dom:
                        found.add(dom)
            time.sleep(random.uniform(0.35, 0.8))
        except Exception:
            break
    return found


# ---------------- CANDIDATE ADULT VERIFICATION ---------------- #

def is_adult_site(domain: str) -> tuple[str, bool, str]:
    live_ip = direct_dns_resolve(domain) or direct_dns_resolve(f"www.{domain}")
    if not live_ip:
        return domain, False, "Dead DNS / NXDOMAIN"

    if any(k in domain for k in ADULT_DOMAINS_KEYWORDS):
        return domain, True, f"Explicit domain keyword + active DNS ({live_ip})"

    for proto in ("https://", "http://"):
        try:
            resp = requests.get(
                f"{proto}{domain}",
                headers=get_headers(),
                timeout=6,
                verify=False,
                allow_redirects=True,
            )
            final_host = urllib.parse.urlparse(resp.url).netloc.lower().split(":")[0]
            if final_host.startswith("www."):
                final_host = final_host[4:]
            if final_host and is_protected_host(final_host):
                return domain, False, f"Redirected to protected/parked host ({final_host})"
            if resp.status_code >= 400:
                continue

            html_lower = resp.text[:100000].lower()
            if 'content="adult"' in html_lower or 'content="rta-' in html_lower or "rta-5042" in html_lower:
                return domain, True, "Official RTA / Adult meta tag detected"
            matches = [m for m in ADULT_PAGE_MARKERS if m in html_lower]
            if len(matches) >= 2:
                return domain, True, f"Matched {len(matches)} adult markers ({', '.join(matches[:3])})"
            return domain, False, f"Insufficient adult markers ({len(matches)} found)"
        except Exception:
            continue
    return domain, False, "Unreachable or timed out"


# ---------------- SEAL-SAFE SYSTEM SYNC (--rebuild-hosts) ---------------- #

def sync_harvested_domains_to_system(all_domains: set[str]):
    sealed = is_entropy_sealed()
    watcher_up = is_watcher_active()

    if sealed or watcher_up or os.path.exists(LOCKED_RAW_FILE):
        existing_locked: set[str] = set()
        if os.path.exists(LOCKED_RAW_FILE):
            try:
                with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        d = extract_clean_domain(line)
                        if d:
                            existing_locked.add(d)
            except Exception:
                pass

        merged_locked = (existing_locked | all_domains) if sealed else set(all_domains)
        locked_payload = "\n".join(sorted(merged_locked)) + "\n"
        atomic_write_protected(LOCKED_RAW_FILE, locked_payload, mode=0o600, keep_immutable=True)
        print(f"[+] Synced {len(merged_locked):,} verified domains into {LOCKED_RAW_FILE}.")

        if watcher_up:
            print("[*] Waiting briefly for exele-watcher.service to merge additions into /etc/hosts...")
            time.sleep(1.5)

    if not watcher_up and not sealed and os.path.exists(UPDATE_HOSTS_SCRIPT):
        social_on = False
        if os.path.exists(HOSTS_PATH):
            try:
                with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                    social_on = SOCIAL_START_MARKER in f.read()
            except Exception:
                pass
        mode_flag = "--with-social" if social_on else "--adult-only"
        print(f"[*] Updating local /etc/hosts via update_hosts.py ({mode_flag})...")
        subprocess.run([sys.executable, UPDATE_HOSTS_SCRIPT, mode_flag], cwd=WORK_DIR, check=False)

    if os.path.exists(ANDROID_HOSTS_SCRIPT):
        print("[*] Rebuilding Android host_names.txt via build_android_hosts.py...")
        subprocess.run([sys.executable, ANDROID_HOSTS_SCRIPT], cwd=WORK_DIR, check=False)
        fix_file_ownership(os.path.join(WORK_DIR, "host_names.txt"))
        fix_file_ownership(os.path.join(WORK_DIR, "social_host_names.txt"))


# ---------------- MAIN ENTRYPOINT ---------------- #

def main():
    parser = argparse.ArgumentParser(
        description="Exele Zero-Unlock Adult Domain Crawler (runs safely under Permanent Entropy Seal)."
    )
    parser.add_argument("-q", "--queries", nargs="+", help="Custom search phrases to crawl.")
    parser.add_argument("-p", "--pages", type=int, default=5, help="Pages per search engine per query (default: 5).")
    parser.add_argument("--skip-directories", action="store_true", help="Skip crawling seed directory URLs.")
    parser.add_argument("--skip-searches", action="store_true", help="Skip search engine queries (directories only).")
    parser.add_argument(
        "--also-add-to-my-searches",
        action="store_true",
        help="Save custom -q search phrases permanently into my_searches.py.",
    )
    parser.add_argument(
        "--rebuild-hosts",
        action="store_true",
        help="Sync new domains into /var/lib/exele/raw_domains.locked (or /etc/hosts) and rebuild host_names.txt.",
    )
    parser.add_argument("-w", "--workers", type=int, default=32, help="Concurrent verification workers (default: 32).")
    parser.add_argument("--raw-file", default=RAW_DOMAINS_FILE, help=f"Output file (default: {RAW_DOMAINS_FILE}).")
    parser.add_argument("--dry-run", action="store_true", help="Preview discovered domains without writing files.")
    args = parser.parse_args()

    if args.rebuild_hosts and not args.dry_run:
        ensure_root()

    bump_file_descriptor_limit()

    if not install_in_process_dns_hook():
        print("[-] Error: Direct DNS (UDP 53 & DoH 1.1.1.1) is unreachable. Check internet connection.")
        sys.exit(1)

    sealed_status = "SEALED (Zero-Unlock Mode)" if is_entropy_sealed() else "UNSEALED (Zero-Unlock Mode)"
    print(f"[+] In-process direct DNS active | Shield state: {sealed_status} (/etc/hosts untouched)")

    existing_domains: set[str] = set()
    if os.path.exists(args.raw_file):
        with open(args.raw_file, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = extract_clean_domain(line)
                if d:
                    existing_domains.add(d)
    print(f"[*] Loaded {len(existing_domains):,} existing verified domains from {args.raw_file}.")

    saved_queries, seed_directories = load_my_searches()
    active_queries = [q.strip() for q in args.queries if q.strip()] if args.queries else saved_queries

    if args.queries and args.also_add_to_my_searches and not args.dry_run:
        append_queries_to_my_searches(active_queries)

    candidate_domains: set[str] = set()

    if not args.skip_directories and seed_directories:
        print(f"\n[*] Crawling {len(seed_directories)} seed directories via direct DNS...")
        with ThreadPoolExecutor(max_workers=min(8, len(seed_directories))) as pool:
            future_map = {pool.submit(crawl_single_directory, u): u for u in seed_directories}
            for fut in as_completed(future_map):
                u = future_map[fut]
                found = fut.result()
                new_from_dir = found - existing_domains
                candidate_domains.update(new_from_dir)
                print(f"    -> {u:<40} | {len(found):>4} scraped ({len(new_from_dir):>4} new candidates)")

    if not args.skip_searches and active_queries:
        print(f"\n[*] Running {len(active_queries)} search queries across DuckDuckGo, Bing & Yahoo ({args.pages} pages each)...")
        for idx, query in enumerate(active_queries, 1):
            q_found: set[str] = set()
            with ThreadPoolExecutor(max_workers=3) as pool:
                futs = [
                    pool.submit(search_duckduckgo_unfiltered, query, args.pages),
                    pool.submit(search_bing_unfiltered, query, args.pages),
                    pool.submit(search_yahoo_unfiltered, query, args.pages),
                ]
                for fut in as_completed(futs):
                    q_found.update(fut.result())
            q_new = q_found - existing_domains - candidate_domains
            candidate_domains.update(q_found - existing_domains)
            print(f"    [{idx:>3}/{len(active_queries)}] '{query}' -> {len(q_found)} total ({len(q_new)} net-new candidates)")

    net_candidates = sorted(candidate_domains - existing_domains)
    print(f"\n[*] Verifying {len(net_candidates):,} net-new candidate domains with {args.workers} workers...")

    newly_verified: set[str] = set()
    if net_candidates:
        completed = 0
        total_cand = len(net_candidates)
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = {executor.submit(is_adult_site, dom): dom for dom in net_candidates}
            for fut in as_completed(futures):
                dom, confirmed, reason = fut.result()
                completed += 1
                if confirmed:
                    newly_verified.add(dom)
                    print(f"  [+] VERIFIED: {dom:<38} ({reason})")
                if completed % 100 == 0 or completed == total_cand:
                    print(
                        f"    [Progress: {completed:,}/{total_cand:,}] "
                        f"Confirmed new adult domains: {len(newly_verified):,}"
                    )

    merged_all = existing_domains | newly_verified
    print("\n" + "=" * 70)
    print("  EXELE HARVESTER SUMMARY")
    print("=" * 70)
    print(f"  Previously known domains : {len(existing_domains):,}")
    print(f"  Net-new candidates tested: {len(net_candidates):,}")
    print(f"  Newly verified & added   : {len(newly_verified):,}")
    print(f"  Updated total domains    : {len(merged_all):,}")
    print("=" * 70)

    if args.dry_run:
        print("[*] Dry-run complete; no files were modified.")
        return

    if newly_verified or not os.path.exists(args.raw_file):
        tmp_raw = f"{args.raw_file}.tmp"
        with open(tmp_raw, "w", encoding="utf-8") as f:
            for d in sorted(merged_all):
                f.write(f"{d}\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_raw, 0o644)
        os.replace(tmp_raw, args.raw_file)
        fix_file_ownership(args.raw_file)
        print(f"[+] Wrote {len(merged_all):,} sorted verified domains to {args.raw_file}.")
    else:
        fix_file_ownership(args.raw_file)
        print("[*] No new domains needed to be written to raw_domains.txt.")

    if args.rebuild_hosts:
        sync_harvested_domains_to_system(merged_all)


if __name__ == "__main__":
    main()
