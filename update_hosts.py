#!/usr/bin/env python3
"""
Exele Maintainer Hosts & Social Blocklist Builder (Known Domains Only - VPN & Seal Safe)
Location: /home/jeremy/domainlist/update_hosts.py

1. Uses verified raw_domains.txt (synthetic mirror/modifier generation removed).
2. Generates categorized social_media_domains.txt & social_host_names.txt for GitHub/Android.
3. Syncs /var/lib/exele/raw_domains.locked (chattr +i) monotonically when sealed, coordinates
   with exele-watcher.service without stopping it under seal, and updates /etc/hosts cleanly
   as 0644 root:root (without chattr +i) alongside systemd-resolved NSS RAM caching.
"""

import argparse
import hashlib
import os
import pwd
import subprocess
import sys
import time

WORK_DIR = "/home/jeremy/domainlist"
if WORK_DIR not in sys.path:
    sys.path.insert(0, WORK_DIR)

from exele_client import (  # noqa: E402
    ALL_SOCIAL_IDS,
    END_MARKER,
    HOSTS_PATH,
    LOCKED_RAW_FILE,
    SOCIAL_END_MARKER,
    SOCIAL_PLATFORMS,
    SOCIAL_START_MARKER,
    START_MARKER,
    STATE_DIR,
    atomic_write_protected,
    build_active_social_hostnames,
    clean_domain,
    configure_social_atomization_interactive,
    enforce_browser_doh_lockdown,
    ensure_nss_resolve_caching,
    flush_dns,
    has_settings_password,
    load_seal,
    load_state,
    render_hosts_section,
    replace_or_remove_section,
    sanitize_base_hosts,
    save_state,
    set_immutable,
    verify_settings_password_interactive,
)

RAW_DOMAINS_FILE = os.path.join(WORK_DIR, "raw_domains.txt")
SOCIAL_DOMAINS_FILE = os.path.join(WORK_DIR, "social_media_domains.txt")
SOCIAL_ANDROID_HOSTS_FILE = os.path.join(WORK_DIR, "social_host_names.txt")
WATCHER_SERVICE = "exele-watcher.service"

# Section headers keep classification compatibility with Android DomainRepository.kt
ANDROID_COMPAT_HEADERS = {
    "youtube": "# --- [1] YouTube & Alternative Frontends (Invidious / Piped) ---",
    "instagram": "# --- [2] Meta: Instagram ---",
    "facebook": "# --- [3] Meta: Facebook ---",
    "threads": "# --- [4] Meta: Threads ---",
    "whatsapp_messenger": "# --- [5] Meta: WhatsApp & Messenger ---",
    "tiktok": "# --- [6] TikTok / ByteDance (CapCut & Lemon8) ---",
    "twitter_x": "# --- [7] X / Twitter & Nitter Mirrors ---",
    "reddit": "# --- [8] Reddit & Alternative Frontends ---",
    "snapchat": "# --- [9] Snapchat & Bitmoji ---",
    "discord": "# --- [10] Discord ---",
    "twitch_kick": "# --- [11] Twitch, Kick & Live Streaming ---",
    "video_platforms": "# --- [12] Video Hosting & Dailymotion / Rumble / Vimeo ---",
    "pinterest": "# --- [13] Pinterest ---",
    "tumblr_imgur": "# --- [14] Pinterest / Tumblr, Imgur, 9GAG & Image Boards ---",
    "decentralized": "# --- [15] Bluesky, Mastodon & Fediverse ---",
    "telegram_messengers": "# --- [16] Telegram, Signal & Chat Apps ---",
    "blogs_forums": "# --- [17] LinkedIn, Quora, Medium, Substack & Blogging ---",
    "dating_regional": "# --- [18] Dating & Regional Social Networks ---",
}


def fix_file_ownership(filepath: str):
    if not os.path.exists(filepath):
        return
    sudo_user = os.environ.get("SUDO_USER")
    if not sudo_user or sudo_user == "root":
        sudo_user = "jeremy"
    try:
        pw = pwd.getpwnam(sudo_user)
        os.chown(filepath, pw.pw_uid, pw.pw_gid)
    except Exception:
        pass


def is_watcher_active() -> bool:
    res = subprocess.run(
        ["systemctl", "is-active", "--quiet", WATCHER_SERVICE],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def extract_adult_section(hosts_text: str) -> str | None:
    start_idx = hosts_text.find(START_MARKER)
    if start_idx == -1:
        return None
    end_idx = hosts_text.find(END_MARKER, start_idx)
    if end_idx == -1:
        return None
    return hosts_text[start_idx:end_idx + len(END_MARKER)]


def wait_for_watcher_adult_sync(expected_adult_sec: str, timeout_sec: float = 7.0) -> bool:
    target = expected_adult_sec.strip()
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if os.path.exists(HOSTS_PATH):
            try:
                with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                    current_sec = extract_adult_section(f.read())
                if current_sec == target:
                    return True
            except Exception:
                pass
        time.sleep(0.25)
    return False


def load_domain_set(filepath: str) -> set[str]:
    domains: set[str] = set()
    if not os.path.exists(filepath):
        return domains
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                d = clean_domain(line, enforce_whitelist=True)
                if d:
                    domains.add(d)
    except Exception:
        pass
    return domains


def export_social_repo_files():
    lines_plain = [
        "# Exele - Social Media & Video Platforms Blocklist (Categories 1-18)",
        "# Includes primary domains, shortlinks, CDNs, APIs, mobile subdomains, and mirrors",
        "",
    ]
    all_social_hosts = set()

    for p in SOCIAL_PLATFORMS:
        header = ANDROID_COMPAT_HEADERS.get(p["id"], f"# --- [{p['num']}] {p['title']} ---")
        lines_plain.append(header)
        cleaned = sorted(
            {c for d in p["domains"] if (c := clean_domain(d, enforce_whitelist=False))}
        )
        for dom in cleaned:
            lines_plain.append(dom)
            all_social_hosts.add(dom)
        lines_plain.append("")

    with open(SOCIAL_DOMAINS_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(lines_plain).rstrip() + "\n")
    fix_file_ownership(SOCIAL_DOMAINS_FILE)

    with open(SOCIAL_ANDROID_HOSTS_FILE, "w", encoding="utf-8") as f:
        f.write("# Exele Social Media & Video Hosts List\n")
        for dom in sorted(all_social_hosts):
            f.write(f"0.0.0.0 {dom}\n")
    fix_file_ownership(SOCIAL_ANDROID_HOSTS_FILE)
    print(f"[+] Exported {len(all_social_hosts):,} social domains to social_media_domains.txt & social_host_names.txt.")


def main():
    parser = argparse.ArgumentParser(
        description="Rebuild /etc/hosts and social blocklist files using verified raw_domains.txt only."
    )
    parser.add_argument("--mode", type=int, choices=[1, 2, 3], help="1=Adult Only, 2=Adult+All Social, 3=Remove Social")
    parser.add_argument("--adult-only", action="store_true", help="Adult Content Only")
    parser.add_argument("--with-social", action="store_true", help="Adult + Current/All Social Media")
    parser.add_argument("--remove-social", action="store_true", help="Remove Social Media Block")
    parser.add_argument("--preserve-social", action="store_true", help="Keep active 1-18 Social Media selections")
    parser.add_argument("--configure-social", action="store_true", help="Open 1-18 Social Atomization Menu")
    args = parser.parse_args()

    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)

    if not os.path.exists(RAW_DOMAINS_FILE):
        print(f"[-] Error: {RAW_DOMAINS_FILE} not found.")
        sys.exit(1)

    state = load_state()
    current_blocked_ids = list(state.get("blocked_social_ids", []))
    wants_clear_social = bool(args.remove_social or args.mode == 3 or args.adult_only or args.mode == 1)

    if wants_clear_social and current_blocked_ids and has_settings_password():
        if sys.stdin.isatty():
            if not verify_settings_password_interactive():
                sys.exit(1)
        else:
            print("[!] Active Social Media blocks are password-protected; preserving current social selections.")
            wants_clear_social = False

    export_social_repo_files()

    repo_domains = load_domain_set(RAW_DOMAINS_FILE)
    prev_locked_domains = load_domain_set(LOCKED_RAW_FILE)

    seal = load_seal()
    sealed = bool(seal.get("sealed", False))
    adult_enabled = True if sealed else bool(seal.get("adult_enabled", True))

    base_domains = (repo_domains | prev_locked_domains) if sealed else set(repo_domains)

    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    locked_existed = os.path.exists(LOCKED_RAW_FILE)
    locked_changed = (not locked_existed) or (base_domains != prev_locked_domains)

    if locked_changed:
        locked_txt = "\n".join(sorted(base_domains)) + "\n"
        atomic_write_protected(LOCKED_RAW_FILE, locked_txt, mode=0o600, keep_immutable=True)
    else:
        set_immutable(LOCKED_RAW_FILE, True)

    adult_hostnames = set()
    if adult_enabled:
        for d in base_domains:
            adult_hostnames.add(d)
            adult_hostnames.add(f"www.{d}")

    adult_sec = render_hosts_section(START_MARKER, END_MARKER, adult_hostnames) if adult_hostnames else None
    watcher_up = is_watcher_active()

    if locked_changed and watcher_up and sealed and adult_sec:
        print("[*] Waiting for sealed exele-watcher.service to ingest updated raw_domains.locked...")
        wait_for_watcher_adult_sync(adult_sec, timeout_sec=7.0)

    if args.configure_social:
        configure_social_atomization_interactive()
        if locked_changed and watcher_up and not sealed:
            subprocess.run(["systemctl", "restart", WATCHER_SERVICE], check=False)
        return

    if wants_clear_social:
        blocked_ids = []
        if current_blocked_ids:
            state["blocked_social_ids"] = []
            save_state(state)
    elif args.with_social or args.mode == 2:
        blocked_ids = current_blocked_ids if current_blocked_ids else list(ALL_SOCIAL_IDS)
        if not current_blocked_ids:
            state["blocked_social_ids"] = list(blocked_ids)
            save_state(state)
    else:
        blocked_ids = current_blocked_ids

    social_txt = None
    if os.path.exists(SOCIAL_DOMAINS_FILE):
        with open(SOCIAL_DOMAINS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            social_txt = f.read()
    social_hostnames = build_active_social_hostnames(blocked_ids, social_txt)
    social_hostnames -= adult_hostnames

    current_hosts = ""
    if os.path.exists(HOSTS_PATH):
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
            current_hosts = f.read()

    base_only = replace_or_remove_section(current_hosts, START_MARKER, END_MARKER, None)
    base_only = replace_or_remove_section(base_only, SOCIAL_START_MARKER, SOCIAL_END_MARKER, None)

    protected_union = adult_hostnames | social_hostnames
    clean_base = sanitize_base_hosts(base_only, protected_union)

    social_sec = render_hosts_section(SOCIAL_START_MARKER, SOCIAL_END_MARKER, social_hostnames) if social_hostnames else None

    sections = [s for s in (clean_base, adult_sec, social_sec) if s]
    final_hosts = "\n\n".join(sections).rstrip() + "\n"

    # Keep /etc/hosts 0644 root:root WITHOUT chattr +i so nordvpnd and system daemons stay unobstructed
    atomic_write_protected(HOSTS_PATH, final_hosts, mode=0o644, keep_immutable=False)

    state["sha256"] = hashlib.sha256(final_hosts.encode("utf-8")).hexdigest()
    save_state(state)

    enforce_browser_doh_lockdown()
    ensure_nss_resolve_caching()
    flush_dns()

    if locked_changed and watcher_up and not sealed:
        subprocess.run(["systemctl", "restart", WATCHER_SERVICE], check=False)

    seal_note = "SEALED" if sealed else "UNSEALED"
    print(
        f"[+] Rebuilt /etc/hosts ({seal_note}) from verified raw_domains.txt "
        f"({len(base_domains):,} base domains -> {len(adult_hostnames):,} hostnames; "
        f"Social: {len(blocked_ids)}/18 categories)."
    )


if __name__ == "__main__":
    main()
