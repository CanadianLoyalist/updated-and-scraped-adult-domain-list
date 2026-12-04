#!/usr/bin/env python3
"""
Exele Cryptographic Entropy Seal & /etc/hosts Watcher Daemon
Location: /home/jeremy/domainlist/exele_watcher.py
Installed to: /usr/local/lib/exele/exele_watcher.py (exele-watcher.service)

Watches /etc/hosts, /var/lib/exele/raw_domains.locked, and /var/lib/exele/entropy_seal.json.
1. Holds the verified adult domain set and cryptographic seal state in RAM.
2. Enforces ext4 kernel immutability (chattr +i) on /var/lib/exele/* and the watcher binary/script,
   while keeping /etc/hosts unlocked (0644 root:root) so root VPN daemons (e.g. nordvpnd) never fail.
3. Self-heals /etc/hosts within ~1 second if the Adult Blocklist section is modified, if local
   loopback headers (127.0.0.1 localhost / 127.0.1.1 <hostname>) are missing, or if bypass IP
   override lines are injected outside the blocklist markers.
4. Periodically pulls verified raw_domains.txt updates from GitHub without ever unblocking sealed domains.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request

GITHUB_RAW_BASE = "https://raw.githubusercontent.com/CanadianLoyalist/updated-and-scraped-adult-domain-list/main"
RAW_DOMAINS_URL = f"{GITHUB_RAW_BASE}/raw_domains.txt"

HOSTS_PATH = "/etc/hosts"
STATE_DIR = "/var/lib/exele"
LOCKED_RAW_FILE = os.path.join(STATE_DIR, "raw_domains.locked")
SEAL_FILE = os.path.join(STATE_DIR, "entropy_seal.json")
SERVICE_FILE = "/etc/systemd/system/exele-watcher.service"
INSTALLED_WATCHER_PATH = "/usr/local/lib/exele/exele_watcher.py"
INSTALLED_WATCHER_BIN = "/usr/local/bin/exele-watcher"
LOCAL_REPO_RAW = "/home/jeremy/domainlist/raw_domains.txt"

START_MARKER = "# >>> ADULT BLOCKLIST START >>>"
END_MARKER = "# <<< ADULT BLOCKLIST END <<<"
SOCIAL_START_MARKER = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
SOCIAL_END_MARKER = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

POLL_INTERVAL_SECONDS = 1.0
FULL_HASH_CHECK_SECONDS = 5.0
GITHUB_SYNC_INTERVAL_SECONDS = 6 * 3600  # Every 6 hours
MIN_VALID_GITHUB_DOMAINS = 5000

SINKHOLE_IPS = {"0.0.0.0", "::", "::0"}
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
    "zoosk.com", "localhost",
}

_RUNNING = True


def _handle_stop(signum, frame):
    global _RUNNING
    _RUNNING = False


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
    tmp_path = f"{filepath}.watcher.tmp"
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


def flush_dns_cache():
    try:
        subprocess.run(
            ["resolvectl", "flush-caches"],
            check=False,
            timeout=3,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def clean_domain(raw_line: str) -> str | None:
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
    parts = s.split(".")
    root_dom = f"{parts[-2]}.{parts[-1]}" if len(parts) >= 2 else s
    if s in SAFE_WHITELIST or root_dom in SAFE_WHITELIST:
        return None
    return s


def parse_domain_text(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        d = clean_domain(line)
        if d:
            out.add(d)
    return out


def fetch_github_raw_domains() -> set[str] | None:
    req = urllib.request.Request(
        RAW_DOMAINS_URL,
        headers={"User-Agent": "Exele-Watcher-Daemon/3.1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status == 200:
                raw_text = resp.read().decode("utf-8", errors="ignore")
                parsed = parse_domain_text(raw_text)
                if len(parsed) >= MIN_VALID_GITHUB_DOMAINS:
                    return parsed
    except Exception:
        pass
    return None


def render_adult_hosts_block(base_domains: set[str]) -> tuple[str, str, set[str]]:
    hostnames = set()
    for d in base_domains:
        hostnames.add(d)
        hostnames.add(f"www.{d}")
    sorted_hosts = sorted(hostnames)
    lines = [START_MARKER]
    chunk_size = 9
    for i in range(0, len(sorted_hosts), chunk_size):
        chunk = " ".join(sorted_hosts[i:i + chunk_size])
        lines.append(f"0.0.0.0\t{chunk}")
    lines.append(END_MARKER)
    block_str = "\n".join(lines)
    digest = hashlib.sha256(block_str.encode("utf-8")).hexdigest()
    return block_str, digest, hostnames


def extract_marked_section(hosts_text: str, start_m: str, end_m: str) -> str | None:
    s_idx = hosts_text.find(start_m)
    e_idx = hosts_text.find(end_m)
    if s_idx == -1 or e_idx == -1 or e_idx < s_idx:
        return None
    return hosts_text[s_idx:e_idx + len(end_m)]


def remove_marked_section(hosts_text: str, start_m: str, end_m: str) -> str:
    s_idx = hosts_text.find(start_m)
    e_idx = hosts_text.find(end_m)
    if s_idx != -1 and e_idx != -1 and e_idx > s_idx:
        before = hosts_text[:s_idx].rstrip()
        after = hosts_text[e_idx + len(end_m):].lstrip("\r\n")
        if before and after:
            return f"{before}\n\n{after}"
        return before or after
    return hosts_text


def inspect_outside_lines(hosts_text: str, protected_hosts: set[str], machine_host: str) -> tuple[bool, bool]:
    """
    Scans ONLY the small set of lines outside the Adult and Social blocklist sections.
    Returns (has_loopback_headers, has_bypass_override).
    """
    outside = remove_marked_section(hosts_text, START_MARKER, END_MARKER)
    outside = remove_marked_section(outside, SOCIAL_START_MARKER, SOCIAL_END_MARKER)

    has_localhost = False
    has_machine = (not machine_host)
    has_bypass = False
    machine_lower = machine_host.lower()

    for raw_line in outside.splitlines():
        body = raw_line.split("#", 1)[0].strip()
        if not body:
            continue
        parts = body.split()
        if len(parts) < 2:
            continue
        ip_tok = parts[0]
        names_lower = [tok.lower() for tok in parts[1:]]

        if ip_tok == "127.0.0.1" and "localhost" in names_lower:
            has_localhost = True
        if machine_lower and ip_tok in ("127.0.1.1", "127.0.0.1") and machine_lower in names_lower:
            has_machine = True

        if ip_tok not in SINKHOLE_IPS and protected_hosts:
            for name in names_lower:
                if name in protected_hosts:
                    has_bypass = True
                    break

    return (has_localhost and has_machine), has_bypass


def sanitize_base_hosts(outside_text: str, protected_hosts: set[str], machine_host: str) -> str:
    """
    Strips any unauthorized IP-override lines for protected domains and guarantees
    127.0.0.1 localhost and 127.0.1.1 <machine_host> sit at the top of /etc/hosts.
    """
    cleaned_lines = []
    has_localhost = False
    has_machine = (not machine_host)
    machine_lower = machine_host.lower()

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

    merged_lines = (prepend + cleaned_lines) if prepend else cleaned_lines
    return "\n".join(merged_lines).strip()


def rebuild_hosts_with_adult_block(
    hosts_text: str,
    adult_block_str: str,
    protected_hosts: set[str],
    machine_host: str,
) -> str:
    social_sec = extract_marked_section(hosts_text, SOCIAL_START_MARKER, SOCIAL_END_MARKER)
    outside = remove_marked_section(hosts_text, START_MARKER, END_MARKER)
    outside = remove_marked_section(outside, SOCIAL_START_MARKER, SOCIAL_END_MARKER)
    clean_base = sanitize_base_hosts(outside, protected_hosts, machine_host)

    sections = [s for s in (clean_base, adult_block_str, social_sec) if s]
    return "\n\n".join(sections).rstrip() + "\n"


def read_seal_disk() -> dict:
    if not os.path.exists(SEAL_FILE):
        default_seal = {
            "sealed": False,
            "adult_enabled": True,
            "commitment_sha256": "",
            "salt_hex": "",
            "sealed_at": 0,
        }
        atomic_write_protected(SEAL_FILE, json.dumps(default_seal, indent=2), mode=0o600, keep_immutable=True)
        return default_seal
    try:
        with open(SEAL_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"sealed": False, "adult_enabled": True, "commitment_sha256": "", "salt_hex": "", "sealed_at": 0}


def bootstrap_locked_domains() -> set[str]:
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    if os.path.exists(LOCKED_RAW_FILE):
        try:
            with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
                doms = parse_domain_text(f.read())
                if doms:
                    set_immutable(LOCKED_RAW_FILE, True)
                    return doms
        except Exception:
            pass

    gh_doms = fetch_github_raw_domains()
    if gh_doms:
        content = "\n".join(sorted(gh_doms)) + "\n"
        atomic_write_protected(LOCKED_RAW_FILE, content, mode=0o600, keep_immutable=True)
        return gh_doms

    if os.path.exists(LOCAL_REPO_RAW):
        with open(LOCAL_REPO_RAW, "r", encoding="utf-8", errors="ignore") as f:
            local_doms = parse_domain_text(f.read())
            if local_doms:
                content = "\n".join(sorted(local_doms)) + "\n"
                atomic_write_protected(LOCKED_RAW_FILE, content, mode=0o600, keep_immutable=True)
                return local_doms

    if os.path.exists(HOSTS_PATH):
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
            block = extract_marked_section(f.read(), START_MARKER, END_MARKER)
            if block:
                recovered = set()
                for line in block.splitlines():
                    if line.startswith("0.0.0.0"):
                        for tok in line.split()[1:]:
                            d = clean_domain(tok)
                            if d:
                                recovered.add(d)
                if recovered:
                    content = "\n".join(sorted(recovered)) + "\n"
                    atomic_write_protected(LOCKED_RAW_FILE, content, mode=0o600, keep_immutable=True)
                    return recovered

    return set()


def run_watcher_loop(run_once: bool = False):
    if os.geteuid() != 0:
        print("[-] Error: exele_watcher.py must run as root.")
        sys.exit(1)

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    # Clear any legacy ext4 +i flag on /etc/hosts so nordvpnd and system daemons never error out
    set_immutable(HOSTS_PATH, False)

    machine_host = get_machine_hostname()
    ram_seal = read_seal_disk()
    in_ram_sealed = bool(ram_seal.get("sealed", False))
    if in_ram_sealed:
        ram_seal["adult_enabled"] = True

    in_ram_domains = bootstrap_locked_domains()
    if not in_ram_domains:
        print("[!] Warning: No adult domains available yet; waiting for network sync...")

    adult_block_str, expected_adult_sha256, protected_hosts = (
        render_adult_hosts_block(in_ram_domains) if in_ram_domains else ("", "", set())
    )
    locked_raw_disk_text = "\n".join(sorted(in_ram_domains)) + "\n" if in_ram_domains else ""
    locked_raw_sha256 = hashlib.sha256(locked_raw_disk_text.encode("utf-8")).hexdigest() if locked_raw_disk_text else ""

    last_hosts_stat = None
    last_full_check_ts = 0.0
    last_github_sync_ts = time.monotonic()

    print(
        f"[*] Exele Watcher active | Domains in RAM: {len(in_ram_domains):,} | "
        f"Sealed: {in_ram_sealed} | /etc/hosts mode: 0644 self-healing (VPN-safe)"
    )

    while _RUNNING:
        now_mono = time.monotonic()

        # 1. Verify / enforce Entropy Seal state
        disk_seal = read_seal_disk()
        if in_ram_sealed:
            if (
                not disk_seal.get("sealed", False)
                or not disk_seal.get("adult_enabled", True)
                or disk_seal.get("commitment_sha256") != ram_seal.get("commitment_sha256")
            ):
                ram_seal["sealed"] = True
                ram_seal["adult_enabled"] = True
                atomic_write_protected(SEAL_FILE, json.dumps(ram_seal, indent=2), mode=0o600, keep_immutable=True)
            else:
                set_immutable(SEAL_FILE, True)
            adult_enabled = True
        else:
            if disk_seal.get("sealed", False):
                in_ram_sealed = True
                ram_seal = dict(disk_seal)
                ram_seal["adult_enabled"] = True
                atomic_write_protected(SEAL_FILE, json.dumps(ram_seal, indent=2), mode=0o600, keep_immutable=True)
                adult_enabled = True
            else:
                ram_seal = dict(disk_seal)
                adult_enabled = bool(disk_seal.get("adult_enabled", True))
                set_immutable(SEAL_FILE, True)

        # 2. Periodic GitHub raw_domains.txt refresh
        retry_empty = (not in_ram_domains) and (now_mono - last_github_sync_ts >= 60.0)
        due_sync = (now_mono - last_github_sync_ts >= GITHUB_SYNC_INTERVAL_SECONDS)
        if retry_empty or due_sync:
            last_github_sync_ts = now_mono
            gh_doms = fetch_github_raw_domains()
            if gh_doms:
                merged = (in_ram_domains | gh_doms) if in_ram_sealed else gh_doms
                if merged != in_ram_domains:
                    in_ram_domains = merged
                    adult_block_str, expected_adult_sha256, protected_hosts = render_adult_hosts_block(in_ram_domains)
                    locked_raw_disk_text = "\n".join(sorted(in_ram_domains)) + "\n"
                    locked_raw_sha256 = hashlib.sha256(locked_raw_disk_text.encode("utf-8")).hexdigest()
                    atomic_write_protected(LOCKED_RAW_FILE, locked_raw_disk_text, mode=0o600, keep_immutable=True)
                    last_hosts_stat = None

        # 3. Guard /var/lib/exele/raw_domains.locked against tampering or sync updates
        if locked_raw_sha256:
            if not os.path.exists(LOCKED_RAW_FILE):
                atomic_write_protected(LOCKED_RAW_FILE, locked_raw_disk_text, mode=0o600, keep_immutable=True)
            else:
                try:
                    with open(LOCKED_RAW_FILE, "r", encoding="utf-8", errors="ignore") as f:
                        disk_raw_text = f.read()
                    disk_sha = hashlib.sha256(disk_raw_text.encode("utf-8")).hexdigest()
                    if disk_sha != locked_raw_sha256:
                        disk_doms = parse_domain_text(disk_raw_text)
                        if in_ram_sealed:
                            merged = in_ram_domains | disk_doms
                            if merged != in_ram_domains:
                                in_ram_domains = merged
                                adult_block_str, expected_adult_sha256, protected_hosts = render_adult_hosts_block(in_ram_domains)
                                locked_raw_disk_text = "\n".join(sorted(in_ram_domains)) + "\n"
                                locked_raw_sha256 = hashlib.sha256(locked_raw_disk_text.encode("utf-8")).hexdigest()
                                last_hosts_stat = None
                            atomic_write_protected(LOCKED_RAW_FILE, locked_raw_disk_text, mode=0o600, keep_immutable=True)
                        else:
                            # Unsealed mode (e.g., Maintainer Worker pruning dead domains)
                            if disk_doms:
                                in_ram_domains = disk_doms
                                adult_block_str, expected_adult_sha256, protected_hosts = render_adult_hosts_block(in_ram_domains)
                                locked_raw_disk_text = "\n".join(sorted(in_ram_domains)) + "\n"
                                locked_raw_sha256 = hashlib.sha256(locked_raw_disk_text.encode("utf-8")).hexdigest()
                                atomic_write_protected(LOCKED_RAW_FILE, locked_raw_disk_text, mode=0o600, keep_immutable=True)
                                last_hosts_stat = None
                            else:
                                atomic_write_protected(LOCKED_RAW_FILE, locked_raw_disk_text, mode=0o600, keep_immutable=True)
                except Exception:
                    pass

        # 4. Enforce Adult Blocklist, Loopback Headers & Anti-Bypass Rules in /etc/hosts
        if adult_enabled and expected_adult_sha256:
            need_verify = (now_mono - last_full_check_ts >= FULL_HASH_CHECK_SECONDS)
            try:
                st = os.stat(HOSTS_PATH)
                cur_stat = (st.st_ino, st.st_size, st.st_mtime_ns)
                if cur_stat != last_hosts_stat:
                    need_verify = True
            except FileNotFoundError:
                cur_stat = None
                need_verify = True

            if need_verify:
                last_full_check_ts = now_mono
                current_hosts = ""
                if os.path.exists(HOSTS_PATH):
                    try:
                        with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                            current_hosts = f.read()
                    except Exception:
                        current_hosts = ""

                extracted = extract_marked_section(current_hosts, START_MARKER, END_MARKER)
                actual_sha = (
                    hashlib.sha256(extracted.encode("utf-8")).hexdigest()
                    if extracted is not None
                    else ""
                )
                has_headers, has_bypass = inspect_outside_lines(current_hosts, protected_hosts, machine_host)

                if actual_sha != expected_adult_sha256 or not has_headers or has_bypass:
                    print("[!] /etc/hosts drift or bypass detected! Rebuilding self-healing Adult Blocklist...")
                    restored_hosts = rebuild_hosts_with_adult_block(
                        current_hosts,
                        adult_block_str,
                        protected_hosts,
                        machine_host,
                    )
                    atomic_write_protected(HOSTS_PATH, restored_hosts, mode=0o644, keep_immutable=False)
                    flush_dns_cache()
                    try:
                        st2 = os.stat(HOSTS_PATH)
                        last_hosts_stat = (st2.st_ino, st2.st_size, st2.st_mtime_ns)
                    except Exception:
                        last_hosts_stat = None
                else:
                    last_hosts_stat = cur_stat

        if run_once:
            break

        time.sleep(POLL_INTERVAL_SECONDS)


def install_systemd_service(exec_command: str | None = None):
    if os.geteuid() != 0:
        print("[-] Error: Installing exele-watcher.service requires root.")
        sys.exit(1)

    if exec_command is None:
        if getattr(sys, "frozen", False):
            src_bin = os.path.abspath(sys.executable)
            if src_bin != INSTALLED_WATCHER_BIN and os.path.exists(src_bin):
                set_immutable(INSTALLED_WATCHER_BIN, False)
                shutil.copy2(src_bin, INSTALLED_WATCHER_BIN)
                os.chmod(INSTALLED_WATCHER_BIN, 0o755)
                set_immutable(INSTALLED_WATCHER_BIN, True)
            exec_command = INSTALLED_WATCHER_BIN
        else:
            os.makedirs(os.path.dirname(INSTALLED_WATCHER_PATH), exist_ok=True)
            src = os.path.abspath(__file__)
            if src != INSTALLED_WATCHER_PATH and os.path.exists(src):
                set_immutable(INSTALLED_WATCHER_PATH, False)
                with open(src, "r", encoding="utf-8") as fin:
                    body = fin.read()
                atomic_write_protected(INSTALLED_WATCHER_PATH, body, mode=0o700, keep_immutable=True)
            exec_command = f"/usr/bin/python3 {INSTALLED_WATCHER_PATH}"

    unit_text = (
        "[Unit]\n"
        "Description=Exele Cryptographic Entropy Seal & /etc/hosts Watcher\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={exec_command}\n"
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
    print("[+] exele-watcher.service installed and active.")


def print_status():
    seal = read_seal_disk()
    sealed = seal.get("sealed", False)
    adult_on = True if sealed else seal.get("adult_enabled", True)
    fp = seal.get("commitment_sha256", "")
    short_fp = f"{fp[:8]}...{fp[-8:]}" if len(fp) >= 16 else "unsealed"
    res = subprocess.run(
        ["systemctl", "is-active", "exele-watcher.service"],
        capture_output=True,
        text=True,
        check=False,
    )
    svc_state = res.stdout.strip() or "inactive"
    print(f"Watcher Service : {svc_state}")
    print(f"Adult Blocker   : {'ON' if adult_on else 'OFF'}")
    print(f"Entropy Seal    : {'SEALED FOREVER (' + short_fp + ')' if sealed else 'Unsealed'}")


def main():
    parser = argparse.ArgumentParser(description="Exele /etc/hosts Entropy Watcher Daemon")
    parser.add_argument("--once", action="store_true", help="Run a single verification & self-heal pass.")
    parser.add_argument("--install-service", action="store_true", help="Install & start exele-watcher.service.")
    parser.add_argument("--status", action="store_true", help="Show watcher & seal status.")
    args = parser.parse_args()

    if args.status:
        print_status()
        return
    if args.install_service:
        install_systemd_service()
        return
    run_watcher_loop(run_once=args.once)


if __name__ == "__main__":
    main()
