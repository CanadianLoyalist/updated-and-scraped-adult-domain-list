#!/usr/bin/env python3
"""
Exele Control Center - Maintainer Dashboard & Desktop App (Seal-Safe Zero-Unlock Edition)
Location: /home/jeremy/domainlist/exele_manager.py (Private untracked worker tool)
"""

import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import urllib.parse

WORK_DIR = "/home/jeremy/domainlist"
ANDROID_PROJECT_DIR = "/home/jeremy/exele-android"

RAW_DOMAINS_FILE = os.path.join(WORK_DIR, "raw_domains.txt")
HOST_NAMES_FILE = os.path.join(WORK_DIR, "host_names.txt")
SOCIAL_DOMAINS_FILE = os.path.join(WORK_DIR, "social_media_domains.txt")
SOCIAL_HOSTS_FILE = os.path.join(WORK_DIR, "social_host_names.txt")
MY_SEARCHES_PY = os.path.join(WORK_DIR, "my_searches.py")

HARVEST_SCRIPT = os.path.join(WORK_DIR, "harvest_adult_domains.py")
PRUNE_SCRIPT = os.path.join(WORK_DIR, "prune_dead_domains.py")
UPDATE_HOSTS_SCRIPT = os.path.join(WORK_DIR, "update_hosts.py")
ANDROID_HOSTS_SCRIPT = os.path.join(WORK_DIR, "build_android_hosts.py")
CLIENT_SCRIPT = os.path.join(WORK_DIR, "exele_client.py")
WATCHER_SCRIPT = os.path.join(WORK_DIR, "exele_watcher.py")

INSTALLED_LINUX_BIN = "/usr/local/bin/exele"
INSTALLED_WATCHER_BIN = "/usr/local/bin/exele-watcher"
WATCHER_SERVICE = "exele-watcher.service"
STATE_DIR = "/var/lib/exele"
SEAL_FILE = os.path.join(STATE_DIR, "entropy_seal.json")
CRON_FILE = "/etc/cron.d/exele-autoupdate"
HOSTS_PATH = "/etc/hosts"

START_MARKER = "# >>> ADULT BLOCKLIST START >>>"
END_MARKER = "# <<< ADULT BLOCKLIST END <<<"
SOCIAL_START_MARKER = "# >>> SOCIAL MEDIA BLOCKLIST START >>>"
SOCIAL_END_MARKER = "# <<< SOCIAL MEDIA BLOCKLIST END <<<"

TXT_REPO_FILES = [
    "raw_domains.txt",
    "host_names.txt",
    "social_media_domains.txt",
    "social_host_names.txt",
]

PUBLIC_CODE_FILES = [
    "README.md",
    "exele_client.py",
    "exele_watcher.py",
    "exele.ps1",
    ".gitignore",
    "LICENSE",
]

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


# ---------------- HELPERS & SEAL-AWARE WATCHER GUARD ---------------- #

def current_desktop_user() -> str:
    for env_key in ("SUDO_USER", "USER", "LOGNAME"):
        val = os.environ.get(env_key)
        if val and val != "root":
            return val
    return "jeremy"


def fix_repo_ownership():
    user = current_desktop_user()
    try:
        pw = pwd.getpwnam(user)
    except Exception:
        return

    candidates = (
        TXT_REPO_FILES
        + PUBLIC_CODE_FILES
        + [
            "my_searches.py",
            "my_searches.txt",
            "scrubbed_dead_domains.txt",
            "raw_domains.txt.bak",
        ]
    )
    need_sudo_chown = []
    for rel in candidates:
        full_p = os.path.join(WORK_DIR, rel)
        if not os.path.exists(full_p):
            continue
        try:
            st = os.stat(full_p)
            if st.st_uid != pw.pw_uid or st.st_gid != pw.pw_gid:
                if os.geteuid() == 0:
                    os.chown(full_p, pw.pw_uid, pw.pw_gid)
                else:
                    need_sudo_chown.append(full_p)
        except Exception:
            pass

    if need_sudo_chown:
        subprocess.run(
            ["sudo", "chown", f"{user}:{user}"] + need_sudo_chown,
            cwd=WORK_DIR,
            check=False,
        )


def clean_domain(raw_val: str) -> str | None:
    if not raw_val:
        return None
    val = raw_val.strip().lower()
    if not val or val.startswith("#"):
        return None
    if not val.startswith(("http://", "https://")):
        val = "http://" + val.lstrip("/ \t")
    try:
        parsed = urllib.parse.urlparse(val)
        host = parsed.netloc.split("@")[-1].split(":")[0].rstrip("!. ,;:")
        if host.startswith("www."):
            host = host[4:]
        ace = host.encode("idna").decode("ascii")
        if not DOMAIN_REGEX.match(ace):
            return None
        return ace
    except Exception:
        return None


def is_whitelisted(dom: str) -> bool:
    parts = dom.split(".")
    root_dom = f"{parts[-2]}.{parts[-1]}" if len(parts) >= 2 else dom
    return dom in SAFE_WHITELIST or root_dom in SAFE_WHITELIST


def count_lines(filepath: str) -> int:
    if not os.path.exists(filepath):
        return 0
    count = 0
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    count += 1
    except Exception:
        pass
    return count


def get_local_lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        sock.close()


def is_watcher_active() -> bool:
    res = subprocess.run(
        ["systemctl", "is-active", "--quiet", WATCHER_SERVICE],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def is_entropy_sealed() -> tuple[bool, str]:
    if not os.path.exists(SEAL_FILE):
        return False, "UNSEALED"
    try:
        with open(SEAL_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        sealed = bool(data.get("sealed", False))
        fp = str(data.get("commitment_sha256", ""))[:12] or "SEALED"
        return sealed, (fp if sealed else "UNSEALED")
    except Exception:
        # /var/lib/exele is 0700 root:root; check via sudo test/jq-free python one-liner if unreadable as user
        res = subprocess.run(
            [
                "sudo",
                "-n",
                sys.executable,
                "-c",
                (
                    "import json,os; p='/var/lib/exele/entropy_seal.json'; "
                    "d=json.load(open(p)) if os.path.exists(p) else {}; "
                    "print('1|' + str(d.get('commitment_sha256',''))[:12] if d.get('sealed') else '0|')"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        out = res.stdout.strip()
        if out.startswith("1|"):
            fp = out.split("|", 1)[1] or "SEALED"
            return True, fp
        return False, "UNSEALED"


def pause_watcher_for_maintainer(require_pause: bool = False) -> bool:
    """
    Never stops exele-watcher.service when the Cryptographic Entropy Seal is active,
    and keeps exele-watcher.service running during Zero-Unlock crawls.
    """
    sealed, _ = is_entropy_sealed()
    active = is_watcher_active()

    if sealed:
        if active:
            print(
                f"{CYAN}[*] Cryptographic Entropy Seal active — keeping {WATCHER_SERVICE} "
                f"running (Zero-Unlock Mode).{RESET}"
            )
        return False

    if not require_pause:
        if active:
            print(f"{CYAN}[*] Running in Zero-Unlock Mode ({WATCHER_SERVICE} stays active).{RESET}")
        return False

    if active:
        print(f"{YELLOW}[*] Temporarily pausing unsealed {WATCHER_SERVICE} for maintainer task...{RESET}")
        subprocess.run(["sudo", "systemctl", "stop", WATCHER_SERVICE], check=False)
        return True
    return False


def resume_watcher_for_maintainer(was_watching: bool):
    if was_watching:
        print(f"{CYAN}[*] Restarting {WATCHER_SERVICE}...{RESET}")
        subprocess.run(["sudo", "systemctl", "start", WATCHER_SERVICE], check=False)


def get_system_status() -> dict:
    adult_active = False
    social_active = False
    if os.path.exists(HOSTS_PATH):
        try:
            with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            adult_active = (START_MARKER in content and END_MARKER in content)
            social_active = (SOCIAL_START_MARKER in content and SOCIAL_END_MARKER in content)
        except Exception:
            pass

    git_dirty = False
    try:
        res = subprocess.run(
            ["git", "status", "--porcelain"] + TXT_REPO_FILES + PUBLIC_CODE_FILES,
            cwd=WORK_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        git_dirty = bool(res.stdout.strip())
    except Exception:
        pass

    apk_path = os.path.join(ANDROID_PROJECT_DIR, "exele-android.apk")
    apk_info = "Not built yet"
    if os.path.exists(apk_path):
        size_mb = os.path.getsize(apk_path) / (1024 * 1024)
        apk_info = f"Ready ({size_mb:.1f} MB)"

    client_installed = os.path.exists(INSTALLED_LINUX_BIN) and os.path.exists(CRON_FILE)
    sealed, seal_fp = is_entropy_sealed()

    return {
        "raw_count": count_lines(RAW_DOMAINS_FILE),
        "social_count": count_lines(SOCIAL_DOMAINS_FILE),
        "adult_active": adult_active,
        "social_active": social_active,
        "watcher_active": is_watcher_active(),
        "sealed": sealed,
        "seal_fp": seal_fp,
        "client_installed": client_installed,
        "apk_info": apk_info,
        "git_dirty": git_dirty,
    }


def pause():
    try:
        input(f"\n{CYAN}Press [Enter] to return to the Exele Control Center...{RESET}")
    except EOFError:
        pass


# ---------------- DASHBOARD ACTIONS [1 - 11] ---------------- #

def action_1_full_scraper():
    print(f"\n{BOLD}{CYAN}[1] Running Full Zero-Unlock Domain Scraper (Directories + my_searches.py)...{RESET}")
    if not os.path.exists(HARVEST_SCRIPT):
        print(f"{RED}[-] Missing script: {HARVEST_SCRIPT}{RESET}")
        return
    rebuild = input(
        "Also sync new domains into raw_domains.locked / /etc/hosts and Android host_names.txt? [Y/n]: "
    ).strip().lower()
    cmd = ["sudo", sys.executable, HARVEST_SCRIPT]
    if rebuild in ("", "y", "yes"):
        cmd.append("--rebuild-hosts")

    was_watching = pause_watcher_for_maintainer(require_pause=False)
    try:
        subprocess.run(cmd, cwd=WORK_DIR, check=False)
    finally:
        resume_watcher_for_maintainer(was_watching)
    fix_repo_ownership()


def action_2_push_github():
    print(f"\n{BOLD}{CYAN}[2] Updating & Pushing Public Files to GitHub...{RESET}")
    if os.path.exists(ANDROID_HOSTS_SCRIPT):
        print("[*] Refreshing Android host_names.txt (raw_domains.txt only) before upload...")
        subprocess.run(["sudo", sys.executable, ANDROID_HOSTS_SCRIPT], cwd=WORK_DIR, check=False)

    legacy_cleaned = os.path.join(WORK_DIR, "cleaned_domains.txt")
    if os.path.exists(legacy_cleaned):
        try:
            os.remove(legacy_cleaned)
        except Exception:
            pass
    subprocess.run(
        ["git", "rm", "-f", "--ignore-unmatch", "cleaned_domains.txt"],
        cwd=WORK_DIR,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )

    fix_repo_ownership()

    existing_txts = [f for f in TXT_REPO_FILES if os.path.exists(os.path.join(WORK_DIR, f))]

    dirty_code = []
    res = subprocess.run(
        ["git", "status", "--porcelain"] + PUBLIC_CODE_FILES,
        cwd=WORK_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.stdout.strip():
        dirty_code = [f for f in PUBLIC_CODE_FILES if os.path.exists(os.path.join(WORK_DIR, f))]
        print(f"{YELLOW}[*] Detected local changes in public code/docs:\n{res.stdout.strip()}{RESET}")
        inc = input("Include public client/watcher/README updates in this GitHub push too? [Y/n]: ").strip().lower()
        if inc not in ("", "y", "yes"):
            dirty_code = []

    stage_list = existing_txts + dirty_code
    if stage_list:
        print("[*] Staging public files...")
        subprocess.run(["git", "add"] + stage_list, cwd=WORK_DIR, check=False)

    raw_total = count_lines(RAW_DOMAINS_FILE)
    commit_msg = f"Updated Exele verified domain blocklists ({raw_total:,} raw base domains)"
    subprocess.run(["git", "commit", "-m", commit_msg], cwd=WORK_DIR, check=False)

    print("[*] Syncing latest remote changes from GitHub (git pull --rebase --autostash)...")
    subprocess.run(
        ["git", "pull", "--rebase", "--autostash", "-X", "ours", "origin", "main"],
        cwd=WORK_DIR,
        check=False,
    )

    print("[*] Pushing to GitHub origin/main...")
    push_res = subprocess.run(["git", "push", "origin", "main"], cwd=WORK_DIR, check=False)
    if push_res.returncode == 0:
        print(f"{GREEN}[+] Successfully pushed updates to GitHub!{RESET}")
    else:
        print(f"{RED}[-] Git push encountered an issue. Check SSH key or network connection.{RESET}")


def action_3_run_blocker():
    print(f"\n{BOLD}{CYAN}[3] Run Exele on This Linux Machine (/etc/hosts, Entropy Watcher, 1-18 Social & DoH){RESET}")
    print("  [1] Run Local Maintainer Updater (update_hosts.py — syncs local raw_domains.txt, preserves Social)")
    print("  [2] Run Standalone Exele Client (pulls from GitHub, Entropy Seal, Watcher Daemon & 1-18 Social)")
    print("  [3] Configure 1-18 Atomic Social Media Categories (password-protected)")
    sub = input("Select [1, 2, or 3] (default: 1): ").strip()

    if sub == "2":
        target_cmd = [INSTALLED_LINUX_BIN] if os.path.exists(INSTALLED_LINUX_BIN) else [sys.executable, CLIENT_SCRIPT]
        subprocess.run(["sudo"] + target_cmd + ["--install-auto-update"], cwd=WORK_DIR, check=False)
    elif sub == "3":
        subprocess.run(["sudo", sys.executable, UPDATE_HOSTS_SCRIPT, "--configure-social"], cwd=WORK_DIR, check=False)
        fix_repo_ownership()
    else:
        subprocess.run(["sudo", sys.executable, UPDATE_HOSTS_SCRIPT, "--preserve-social"], cwd=WORK_DIR, check=False)
        if os.path.exists(ANDROID_HOSTS_SCRIPT):
            print("[*] Syncing Android host_names.txt...")
            subprocess.run(["sudo", sys.executable, ANDROID_HOSTS_SCRIPT], cwd=WORK_DIR, check=False)
        fix_repo_ownership()


def action_4_custom_search():
    print(f"\n{BOLD}{CYAN}[4] Run Targeted Custom Search Crawl (Zero-Unlock Direct DNS){RESET}")
    if not os.path.exists(HARVEST_SCRIPT):
        print(f"{RED}[-] Missing script: {HARVEST_SCRIPT}{RESET}")
        return
    raw_q = input("Enter search phrase(s) separated by commas: ").strip()
    if not raw_q:
        return
    queries = [q.strip() for q in raw_q.split(",") if q.strip()]
    if not queries:
        return
    p_str = input("Pages to crawl per search engine (default: 5): ").strip()
    pages = int(p_str) if p_str.isdigit() and int(p_str) >= 1 else 5
    save_perm = input("Also save these search phrases permanently into my_searches.py? [Y/n]: ").strip().lower()

    cmd = ["sudo", sys.executable, HARVEST_SCRIPT, "--skip-directories", "-p", str(pages), "-q"] + queries
    if save_perm in ("", "y", "yes"):
        cmd.append("--also-add-to-my-searches")
    cmd.append("--rebuild-hosts")

    was_watching = pause_watcher_for_maintainer(require_pause=False)
    try:
        subprocess.run(cmd, cwd=WORK_DIR, check=False)
    finally:
        resume_watcher_for_maintainer(was_watching)
    fix_repo_ownership()


def action_5_full_pipeline():
    print(
        f"\n{BOLD}{CYAN}[5] Running Full Auto-Pipeline "
        f"(Zero-Unlock Scrape -> Sync Vault/Hosts -> Rebuild Android -> Push to GitHub)...{RESET}"
    )
    was_watching = pause_watcher_for_maintainer(require_pause=False)
    try:
        subprocess.run(["sudo", sys.executable, HARVEST_SCRIPT, "--rebuild-hosts"], cwd=WORK_DIR, check=False)
    finally:
        resume_watcher_for_maintainer(was_watching)
    fix_repo_ownership()
    action_2_push_github()


def action_6_quick_add_domains():
    print(f"\n{BOLD}{CYAN}[6] Quick-Add Specific Website(s) to raw_domains.txt{RESET}")
    user_inp = input("Paste one or more URLs/domains separated by spaces or commas: ").strip()
    if not user_inp:
        return

    existing = set()
    if os.path.exists(RAW_DOMAINS_FILE):
        with open(RAW_DOMAINS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                c = clean_domain(line)
                if c:
                    existing.add(c)

    tokens = re.split(r"[\s,]+", user_inp)
    added = []
    for tok in tokens:
        dom = clean_domain(tok)
        if not dom:
            continue
        if is_whitelisted(dom):
            print(f"    {YELLOW}[!] Skipped '{dom}' (protected in SAFE_WHITELIST / managed via Social Mode).{RESET}")
            continue
        if dom in existing:
            print(f"    {YELLOW}[*] Already in raw_domains.txt: {dom}{RESET}")
        else:
            existing.add(dom)
            added.append(dom)

    if added:
        with open(RAW_DOMAINS_FILE, "a", encoding="utf-8") as f:
            for d in added:
                f.write(f"{d}\n")
        fix_repo_ownership()
        print(f"{GREEN}[+] Added {len(added)} new domain(s): {', '.join(added)}{RESET}")
        apply_now = input("Sync into local blocklist vault and push to GitHub right now? [Y/n]: ").strip().lower()
        if apply_now in ("", "y", "yes"):
            subprocess.run(
                ["sudo", sys.executable, UPDATE_HOSTS_SCRIPT, "--preserve-social"],
                cwd=WORK_DIR,
                check=False,
            )
            fix_repo_ownership()
            action_2_push_github()
    else:
        print(f"{YELLOW}[*] No new domains were added.{RESET}")


def action_7_check_or_unblock_domain():
    print(f"\n{BOLD}{CYAN}[7] Check if a Website is Blocked (or Remove a False-Positive from raw_domains.txt){RESET}")
    dom = clean_domain(input("Enter domain or URL to inspect: ").strip())
    if not dom:
        print(f"{RED}[-] Invalid domain.{RESET}")
        return

    in_whitelist = is_whitelisted(dom)
    in_raw = False
    raw_lines = []
    if os.path.exists(RAW_DOMAINS_FILE):
        with open(RAW_DOMAINS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            raw_lines = f.readlines()
        for line in raw_lines:
            if clean_domain(line) == dom:
                in_raw = True
                break

    in_hosts = False
    if os.path.exists(HOSTS_PATH):
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
            in_hosts = bool(re.search(rf"\b{re.escape(dom)}\b", f.read()))

    print(f"\n  Domain           : {BOLD}{dom}{RESET}")
    print(f"  SAFE_WHITELIST   : {'YES (Protected)' if in_whitelist else 'No'}")
    print(f"  raw_domains.txt  : {f'{RED}BLOCKED{RESET}' if in_raw else f'{GREEN}Not listed{RESET}'}")
    print(f"  Active /etc/hosts: {f'{RED}BLOCKED{RESET}' if in_hosts else f'{GREEN}Unblocked{RESET}'}")

    if in_raw:
        rem = input(f"\nRemove '{dom}' from raw_domains.txt? [y/N]: ").strip().lower()
        if rem in ("y", "yes"):
            kept = [ln for ln in raw_lines if clean_domain(ln) != dom]
            with open(RAW_DOMAINS_FILE, "w", encoding="utf-8") as f:
                f.writelines(kept)
            fix_repo_ownership()
            print(f"{GREEN}[+] Removed '{dom}' from raw_domains.txt.{RESET}")
            sealed, _ = is_entropy_sealed()
            if sealed:
                print(
                    f"{YELLOW}[!] Local Entropy Seal is locked (monotonic vault). "
                    f"Use Option [2] to push raw_domains.txt to GitHub for watcher sync.{RESET}"
                )
            else:
                reb = input("Rebuild local /etc/hosts now? [Y/n]: ").strip().lower()
                if reb in ("", "y", "yes"):
                    subprocess.run(
                        ["sudo", sys.executable, UPDATE_HOSTS_SCRIPT, "--preserve-social"],
                        cwd=WORK_DIR,
                        check=False,
                    )
                    fix_repo_ownership()


def action_8_prune_dead_domains():
    print(f"\n{BOLD}{CYAN}[8] Scrub Dead / NXDOMAIN Entries from raw_domains.txt (Multi-Resolver UDP DNS){RESET}")
    if not os.path.exists(PRUNE_SCRIPT):
        print(f"{RED}[-] Missing script: {PRUNE_SCRIPT}{RESET}")
        return

    sealed, _ = is_entropy_sealed()
    dry = input("Run in Dry-Run test mode first without modifying raw_domains.txt? [y/N]: ").strip().lower()
    cmd = ["sudo", sys.executable, PRUNE_SCRIPT]
    rebuild_requested = False

    if dry in ("y", "yes"):
        cmd.append("--dry-run")
    else:
        if sealed:
            rebuild = input(
                "Refresh Android host_names.txt after scrubbing (sealed local /etc/hosts stays locked)? [Y/n]: "
            ).strip().lower()
            rebuild_requested = rebuild in ("", "y", "yes")
        else:
            rebuild = input("Also rebuild /etc/hosts and Android host_names.txt after scrubbing? [Y/n]: ").strip().lower()
            if rebuild in ("", "y", "yes"):
                cmd.append("--rebuild-hosts")

    was_watching = pause_watcher_for_maintainer(require_pause=(not sealed))
    try:
        subprocess.run(cmd, cwd=WORK_DIR, check=False)
        if sealed and rebuild_requested and os.path.exists(ANDROID_HOSTS_SCRIPT):
            print("[*] Rebuilding Android host_names.txt from scrubbed raw_domains.txt...")
            subprocess.run(["sudo", sys.executable, ANDROID_HOSTS_SCRIPT], cwd=WORK_DIR, check=False)
            print(
                f"{CYAN}[*] Tip: Run Option [2] to push scrubbed raw_domains.txt to GitHub "
                f"so sealed watcher sync adopts the cleaned list.{RESET}"
            )
    finally:
        resume_watcher_for_maintainer(was_watching)
    fix_repo_ownership()


def action_9_recompile_linux_binary():
    print(f"\n{BOLD}{CYAN}[9] Recompiling Standalone Linux 'exele' + 'exele-watcher' Binaries & .tar.gz Archive...{RESET}")
    if not os.path.exists(CLIENT_SCRIPT):
        print(f"{RED}[-] Client script not found at {CLIENT_SCRIPT}{RESET}")
        return

    if not os.path.exists("/tmp/build_env/bin/pyinstaller"):
        print("[*] Creating PyInstaller build environment in /tmp/build_env...")
        subprocess.run([sys.executable, "-m", "venv", "/tmp/build_env"], check=False)
        subprocess.run(["/tmp/build_env/bin/pip", "install", "pyinstaller"], check=False)

    for p in ("build", "dist", "exele.spec", "exele-watcher.spec"):
        full_p = os.path.join(WORK_DIR, p)
        if os.path.isdir(full_p):
            shutil.rmtree(full_p, ignore_errors=True)
        elif os.path.exists(full_p):
            os.remove(full_p)

    print("[*] Compiling exele_client.py -> dist/exele ...")
    subprocess.run(
        ["/tmp/build_env/bin/pyinstaller", "--onefile", "--clean", "--name", "exele", CLIENT_SCRIPT],
        cwd=WORK_DIR,
        check=False,
    )

    dist_dir = os.path.join(WORK_DIR, "dist")
    tar_members = ["exele"]

    if os.path.exists(WATCHER_SCRIPT):
        print("[*] Compiling exele_watcher.py -> dist/exele-watcher ...")
        subprocess.run(
            ["/tmp/build_env/bin/pyinstaller", "--onefile", "--clean", "--name", "exele-watcher", WATCHER_SCRIPT],
            cwd=WORK_DIR,
            check=False,
        )
        shutil.copy2(WATCHER_SCRIPT, os.path.join(dist_dir, "exele_watcher.py"))
        if os.path.exists(os.path.join(dist_dir, "exele-watcher")):
            tar_members.append("exele-watcher")
        tar_members.append("exele_watcher.py")

    bin_path = os.path.join(dist_dir, "exele")
    if os.path.exists(bin_path):
        subprocess.run(["tar", "-czvf", "exele-linux-x64.tar.gz"] + tar_members, cwd=dist_dir, check=False)
        fix_repo_ownership()
        print(f"\n{GREEN}[+] Compiled Linux release archive ready at:{RESET}")
        print(f"    {dist_dir}/exele-linux-x64.tar.gz")
        inst = input("\nAlso install freshly compiled 'exele' binary to /usr/local/bin now? [Y/n]: ").strip().lower()
        if inst in ("", "y", "yes"):
            sealed, _ = is_entropy_sealed()
            watcher_bin = os.path.join(dist_dir, "exele-watcher")
            if os.path.exists(watcher_bin):
                subprocess.run(["sudo", "chattr", "-i", INSTALLED_WATCHER_BIN], stderr=subprocess.DEVNULL, check=False)
                subprocess.run(["sudo", "cp", "-f", watcher_bin, INSTALLED_WATCHER_BIN], check=False)
                subprocess.run(["sudo", "chmod", "755", INSTALLED_WATCHER_BIN], check=False)
            if sealed:
                subprocess.run(["sudo", "chattr", "-i", INSTALLED_LINUX_BIN], stderr=subprocess.DEVNULL, check=False)
                subprocess.run(["sudo", "cp", "-f", bin_path, INSTALLED_LINUX_BIN], check=False)
                subprocess.run(["sudo", "chmod", "755", INSTALLED_LINUX_BIN], check=False)
                print(
                    f"{GREEN}[+] Updated {INSTALLED_LINUX_BIN} while keeping sealed "
                    f"{WATCHER_SERVICE} uninterrupted.{RESET}"
                )
            else:
                subprocess.run(["sudo", bin_path, "--install-auto-update"], cwd=WORK_DIR, check=False)
    else:
        print(f"{RED}[-] PyInstaller build failed.{RESET}")


def action_10_build_android_apk():
    print(f"\n{BOLD}{CYAN}[10] Build Signed Exele Android Release APK (exele-android.apk){RESET}")
    gradlew_path = os.path.join(ANDROID_PROJECT_DIR, "gradlew")
    gradle_kts = os.path.join(ANDROID_PROJECT_DIR, "app", "build.gradle.kts")
    if not os.path.exists(gradlew_path):
        print(f"{RED}[-] Android project not found at {ANDROID_PROJECT_DIR}{RESET}")
        return

    bump = input("Increment Android versionCode by +1 for an in-place phone Update? [y/N]: ").strip().lower()
    if bump in ("y", "yes") and os.path.exists(gradle_kts):
        with open(gradle_kts, "r", encoding="utf-8") as f:
            txt = f.read()
        m = re.search(r"versionCode\s*=\s*(\d+)", txt)
        if m:
            new_vc = int(m.group(1)) + 1
            txt = re.sub(r"versionCode\s*=\s*\d+", f"versionCode = {new_vc}", txt)
            new_vn = input(f"Enter new versionName (or press Enter for 1.0.{new_vc}): ").strip() or f"1.0.{new_vc}"
            txt = re.sub(r'versionName\s*=\s*"[^"]+"', f'versionName = "{new_vn}"', txt)
            with open(gradle_kts, "w", encoding="utf-8") as f:
                f.write(txt)
            print(f'{GREEN}[+] Updated build.gradle.kts to versionCode={new_vc}, versionName="{new_vn}"{RESET}')

    res = subprocess.run(["./gradlew", "assembleRelease"], cwd=ANDROID_PROJECT_DIR, check=False)
    rel_apk = os.path.join(ANDROID_PROJECT_DIR, "app", "build", "outputs", "apk", "release", "app-release.apk")
    out_apk = os.path.join(ANDROID_PROJECT_DIR, "exele-android.apk")

    if res.returncode == 0 and os.path.exists(rel_apk):
        shutil.copy2(rel_apk, out_apk)
        size_mb = os.path.getsize(out_apk) / (1024 * 1024)
        print(f"\n{GREEN}[+] Signed APK ready ({size_mb:.2f} MB): {out_apk}{RESET}")
        serve = input("Start temporary Wi-Fi download server on port 8080 for your phone? [y/N]: ").strip().lower()
        if serve in ("y", "yes"):
            lan_ip = get_local_lan_ip()
            print(f"\n{BOLD}{GREEN}[*] Open this URL on your phone browser (Press Ctrl+C when downloaded):{RESET}")
            print(f"    http://{lan_ip}:8080/exele-android.apk\n")
            try:
                subprocess.run(
                    [sys.executable, "-m", "http.server", "8080", "--directory", ANDROID_PROJECT_DIR],
                    check=False,
                )
            except KeyboardInterrupt:
                print(f"\n{CYAN}[*] Wi-Fi server stopped.{RESET}")
    else:
        print(f"{RED}[-] Android APK build failed. Check Gradle output above.{RESET}")


def action_11_install_desktop_launcher():
    print(f"\n{BOLD}{CYAN}[11] Creating / Refreshing Desktop & Start Menu Shortcut...{RESET}")
    user = current_desktop_user()
    home_dir = os.path.expanduser(f"~{user}")
    desktop_entry = (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=Exele Control Center\n"
        "Comment=Maintain Exele Blocklists, Linux Watcher, Windows & Android Releases\n"
        f"Exec=python3 {WORK_DIR}/exele_manager.py\n"
        "Icon=security-high\n"
        "Terminal=true\n"
        "Categories=Utility;Security;Network;\n"
    )
    targets = [
        os.path.join(home_dir, ".local", "share", "applications", "Exele.desktop"),
        os.path.join(home_dir, "Desktop", "Exele.desktop"),
    ]
    for path in targets:
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(desktop_entry)
            os.chmod(path, 0o755)
            pw = pwd.getpwnam(user)
            if os.geteuid() == 0:
                os.chown(path, pw.pw_uid, pw.pw_gid)
            print(f"{GREEN}[+] Installed shortcut: {path}{RESET}")
        except Exception as e:
            print(f"{YELLOW}[!] Could not write {path}: {e}{RESET}")


# ---------------- MAIN DASHBOARD LOOP ---------------- #

def main():
    while True:
        os.system("clear")
        st = get_system_status()
        adult_badge = f"{GREEN}ACTIVE{RESET}" if st["adult_active"] else f"{RED}INACTIVE{RESET}"
        if st["sealed"]:
            seal_badge = f"{CYAN}PERMANENTLY SEALED ({st['seal_fp']} | Zero-Unlock Crawler Ready){RESET}"
        else:
            seal_badge = f"{YELLOW}UNSEALED (Maintainer / Switchable){RESET}"
        watcher_badge = f"{GREEN}RUNNING (exele-watcher){RESET}" if st["watcher_active"] else f"{YELLOW}STOPPED{RESET}"
        social_badge = f"{GREEN}ACTIVE (1-18 Atomic Lock){RESET}" if st["social_active"] else f"{YELLOW}OFF (All Allowed){RESET}"
        client_badge = f"{GREEN}INSTALLED (/usr/local/bin/exele){RESET}" if st["client_installed"] else f"{YELLOW}Not installed yet{RESET}"
        git_badge = f"{YELLOW}Unpushed local changes{RESET}" if st["git_dirty"] else f"{GREEN}Synced with GitHub{RESET}"

        print(f"{BOLD}{CYAN}========================================================================{RESET}")
        print(f"{BOLD}                     EXELE CONTROL CENTER (WORKER)                      {RESET}")
        print(f"{BOLD}{CYAN}========================================================================{RESET}")
        print(f"  Verified Adult Domains : {BOLD}{st['raw_count']:,}{RESET}  (Social Domains: {st['social_count']:,})")
        print(f"  Local Adult Shield     : {adult_badge}")
        print(f"  Entropy Vault Seal     : {seal_badge}")
        print(f"  Hosts Watcher Daemon   : {watcher_badge}")
        print(f"  Social Media Shield    : {social_badge}")
        print(f"  Linux System Client    : {client_badge}")
        print(f"  Android Release APK    : {st['apk_info']}")
        print(f"  GitHub Repo Status     : {git_badge}")
        print(f"{CYAN}------------------------------------------------------------------------{RESET}")
        print("  [1] Run Full Domain Scraper (Seed Directories + my_searches.py)")
        print("  [2] Update & Push Public Blocklists to GitHub")
        print("  [3] Run Exele on This Machine (Local Updater / Client / 1-18 Social)")
        print("  [4] Run Targeted Custom Search Crawl (-q custom phrases)")
        print("  [5] Full Auto-Pipeline (Scrape -> Sync Vault -> Push to GitHub)")
        print("  [6] Quick-Add Specific Website(s) to raw_domains.txt")
        print("  [7] Check if a Website is Blocked / Remove False-Positive")
        print("  [8] Scrub Dead / NXDOMAIN Domains from raw_domains.txt")
        print("  [9] Recompile Standalone Linux Binaries (exele-linux-x64.tar.gz)")
        print(" [10] Build Signed Android Release APK (exele-android.apk + Port 8080)")
        print(" [11] Create / Refresh Desktop & Start Menu Shortcut (Exele.desktop)")
        print("  [0] Exit")
        print(f"{CYAN}========================================================================{RESET}")

        try:
            choice = input("Select an option [0-11]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if choice == "0":
            break
        elif choice == "1":
            action_1_full_scraper()
            pause()
        elif choice == "2":
            action_2_push_github()
            pause()
        elif choice == "3":
            action_3_run_blocker()
            pause()
        elif choice == "4":
            action_4_custom_search()
            pause()
        elif choice == "5":
            action_5_full_pipeline()
            pause()
        elif choice == "6":
            action_6_quick_add_domains()
            pause()
        elif choice == "7":
            action_7_check_or_unblock_domain()
            pause()
        elif choice == "8":
            action_8_prune_dead_domains()
            pause()
        elif choice == "9":
            action_9_recompile_linux_binary()
            pause()
        elif choice == "10":
            action_10_build_android_apk()
            pause()
        elif choice == "11":
            action_11_install_desktop_launcher()
            pause()


if __name__ == "__main__":
    main()
