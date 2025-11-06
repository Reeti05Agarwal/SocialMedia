#!/usr/bin/env python3
"""
Social Media Impersonation Scanner (CLI-first)
Phase 1: Playwright-based Twitter (X) scraper (no API keys required)
"""
import argparse
import logging
import sys
import json
import csv
from collections import namedtuple
from datetime import datetime
from typing import List, Tuple, Dict
from dotenv import load_dotenv
import os
import re
import whois
import difflib
import time

# Playwright (sync API)
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
from bs4 import BeautifulSoup

# ========= Load environment variables =========
load_dotenv()

# ========= Levenshtein / similarity =========
try:
    from Levenshtein import ratio as levenshtein_ratio
except Exception:
    def levenshtein_ratio(a: str, b: str) -> float:
        return difflib.SequenceMatcher(None, (a or "").lower(), (b or "").lower()).ratio()

# ========= Logging =========
LOG_FILE = "scanner.log"
LOG_FORMAT = "%(asctime)s - %(levelname)s - %(message)s"

def configure_logging(verbose: bool):
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format=LOG_FORMAT, filename=LOG_FILE, filemode='a')
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(level)
    ch.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logging.getLogger('').addHandler(ch)
    logging.info("Logging configured (verbose=%s).", verbose)

# ========= Data structure =========
Profile = namedtuple("Profile", [
    "username", "name", "bio",
    "followers", "following",
    "account_age_days", "verified"
])

# ========= Playwright-based fetcher =========
def fetch_profiles_for_platform(username: str, platform: str, use_mock: bool = False, max_scrolls: int = 4) -> Tuple[Profile, List[Profile]]:
    """
    Fetch the target + potential impersonators from social media using Playwright.
    - username: target handle (no @)
    - platform: "twitter" supported (uses x.com search)
    - use_mock: return mock data for offline testing
    - max_scrolls: how many times to scroll to load more results
    Returns (target_profile, list_of_suspect_profiles)
    """

    # ---------- MOCK MODE ----------
    if use_mock:
        target = Profile(
            username=username, name="Elon Musk",
            bio="Tesla, SpaceX, X, the Boring Company, Neuralink",
            followers=150_000_000, following=350,
            account_age_days=5000, verified=True
        )
        suspects = [
            Profile("elonnmussk", "Elonn Musk", target.bio, 1200, 5000, 10, False),
            Profile("elonfan2024", "Elon Musk Fan", "Just a fan account", 50_000, 10, 800, False),
            Profile("el0nmusk", "Elon Musk", "Official account", 9000, 2, 50, False),
        ]
        return target, suspects

    if platform.lower() != "twitter":
        raise ValueError("Currently only Twitter/X (platform='twitter') is supported by this fetcher.")

    logging.info("Launching Playwright and searching X (twitter) for user '%s' ...", username)

    suspects: List[Profile] = []
    target = Profile(username=username, name=username, bio="", followers=0, following=0, account_age_days=0, verified=False)

    # Use Playwright to render the search page and scroll to load results
    with sync_playwright() as pw:
        browser = None
        try:
            browser = pw.chromium.launch(headless=True, args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
            ])
            context = browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                viewport={"width": 1280, "height": 800}
            )
            page = context.new_page()

            # Construct the search URL for user results
            search_q = username.replace(" ", "+")
            url = f"https://x.com/search?q={search_q}&f=user"

            page.goto(url, wait_until="domcontentloaded", timeout=15000)

            # Wait reasonable time for JS to populate results
            # Try multiple waits: look for main results container, else wait a bit
            try:
                page.wait_for_selector('div[aria-label="Timeline: Search timeline"]', timeout=6000)
            except PlaywrightTimeoutError:
                # fallback short sleep
                time.sleep(2)

            # Scroll to load additional results (makes the page perform lazy-load)
            for i in range(max_scrolls):
                # scroll near bottom
                page.evaluate("window.scrollBy(0, document.body.scrollHeight)")
                time.sleep(1.0 + (i * 0.5))  # increasing pause
            # final small wait to let content settle
            time.sleep(1.0)

            html = page.content()
            soup = BeautifulSoup(html, "html.parser")

            # X's markup may change — try a few strategies
            # Strategy A: look for user result cards (data-testid attributes or role attributes)
            user_cards = soup.select('div[data-testid="UserCell"], div[data-testid="Result"], div[role="article"]')

            # If no user_cards found, try to find links that look like profile URLs
            if not user_cards:
                # Find anchor tags linking to /<handle>
                possible_handles = set()
                for a in soup.find_all('a', href=True):
                    href = a['href']
                    # skip out-of-domain links and long query links
                    if href.startswith("/") and len(href.split("/")) == 2:
                        handle = href.lstrip("/").strip()
                        if re.match(r'^[A-Za-z0-9_]{3,20}$', handle) and handle.lower() != username.lower():
                            possible_handles.add(handle)
                # build suspects by fetching small card sections for each handle
                handles = list(possible_handles)[:30]
                for h in handles:
                    # try to pull display name and bio from snippet elements in page (if present)
                    # fallback to handle for name and empty bio
                    suspects.append(Profile(h, h, "", 0, 0, 0, False))
            else:
                # parse each card to extract handle, name, bio
                for card in user_cards:
                    try:
                        # Attempt to find handle: any anchor with href="/<handle>"
                        handle = None
                        for a in card.find_all('a', href=True):
                            m = re.match(r'^/([A-Za-z0-9_]{3,20})$', a['href'])
                            if m:
                                handle = m.group(1)
                                break
                        # fallback: look for @username text
                        if not handle:
                            txt = card.get_text(" ", strip=True)
                            m2 = re.search(r'@([A-Za-z0-9_]{3,20})', txt)
                            if m2:
                                handle = m2.group(1)

                        if not handle or handle.lower() == username.lower():
                            continue

                        # name: try common tag patterns
                        name = ""
                        name_tag = card.find(lambda tag: tag.name in ["div", "span", "strong"] and tag.get_text(strip=True) and len(tag.get_text(strip=True)) < 50)
                        if name_tag:
                            name = name_tag.get_text(strip=True)
                        else:
                            name = handle

                        # bio: look for description-like blocks
                        bio = ""
                        bio_tag = card.find(lambda t: t.name in ["div", "span", "p"] and t.get_text(strip=True) and len(t.get_text(strip=True)) < 300 and "@" not in t.get_text())
                        if bio_tag:
                            # ensure it's not the name repeated
                            txt = bio_tag.get_text(" ", strip=True)
                            if len(txt) > 2 and txt.lower() not in name.lower():
                                bio = txt

                        verified = "verified" in card.get_text(" ", strip=True).lower()

                        suspects.append(Profile(handle, name, bio, 0, 0, 0, verified))
                    except Exception:
                        # be robust to DOM differences
                        continue

            # close page/context
            try:
                page.close()
                context.close()
            except Exception:
                pass

        except Exception as e:
            logging.exception("Playwright error: %s", e)
        finally:
            if browser:
                try:
                    browser.close()
                except Exception:
                    pass

    # deduplicate suspects by handle (keep first)
    seen = set()
    unique_suspects = []
    for s in suspects:
        h = s.username.lower()
        if h not in seen:
            seen.add(h)
            unique_suspects.append(s)

    logging.info("Found %d potential impersonators", len(unique_suspects))
    return target, unique_suspects

# ========= WHOIS helpers =========
def extract_domains_from_text(text: str) -> List[str]:
    pattern = r'(https?://)?([A-Za-z0-9-]+\.[A-Za-z]{2,})(/[^\s]*)?'
    domains = set()
    for match in re.findall(pattern, text):
        domain = match[1].lower()
        if domain and not any(s in domain for s in ["twitter.com", "instagram.com", "facebook.com", "x.com"]):
            domains.add(domain)
    return list(domains)

def whois_lookup(domain: str) -> Dict[str, str]:
    try:
        data = whois.whois(domain)
        created = None
        if isinstance(data.creation_date, list):
            created = data.creation_date[0].strftime("%Y-%m-%d") if data.creation_date[0] else None
        elif data.creation_date:
            created = data.creation_date.strftime("%Y-%m-%d")
        return {"domain": domain, "created": created, "registrar": data.registrar}
    except Exception as e:
        return {"domain": domain, "error": str(e)}

# ========= Similarity + risk scoring =========
def similarity(a, b): return levenshtein_ratio(a or "", b or "")

DEFAULT_WEIGHTS = {
    "HANDLE": 30, "NAME": 20, "BIO": 15,
    "FOLLOWER_ANOMALY": 15, "ACCOUNT_AGE": 10, "VERIFIED": 10
}

def calculate_risk_score(target, suspect):
    reasons = []
    handle_sim = similarity(target.username, suspect.username)
    name_sim = similarity(target.name, suspect.name)
    bio_sim = similarity(target.bio, suspect.bio)

    score = (
        handle_sim * DEFAULT_WEIGHTS["HANDLE"] +
        name_sim * DEFAULT_WEIGHTS["NAME"] +
        bio_sim * DEFAULT_WEIGHTS["BIO"]
    )
    if suspect.verified:
        score -= DEFAULT_WEIGHTS["VERIFIED"]

    final = int(round((score / 90) * 100))
    if final >= 70: reasons.append("HIGH RISK: strong indicators of impersonation.")
    elif final >= 40: reasons.append("MEDIUM RISK: possible impersonation.")
    else: reasons.append("LOW RISK: likely benign.")
    return final, reasons

# ========= Output =========
def pretty_print_results(target, results):
    print("\n" + "="*70)
    print(f"TARGET: @{target.username} ({target.name})   Verified: {target.verified}")
    print("="*70 + "\n")

    header = f"{'RISK':<8} {'SCORE':<6} {'USERNAME':<20} {'NAME':<20} {'H_SIM':<6} {'N_SIM':<6}"
    print(header)
    print("-"*len(header))
    for r in results:
        risk_label = "HIGH🚨" if r["risk_score"] >= 70 else ("MEDIUM⚠️" if r["risk_score"] >= 40 else "LOW🟢")
        print(f"{risk_label:<8} {r['risk_score']:<6} {r['username']:<20} {r['name']:<20} {r['handle_sim']:<6} {r['name_sim']:<6}")
        print(f"   Reasons: {', '.join(r['reasons'][:2])} ...")

# ========= Runner =========
def run_profile_scan(args):
    logging.info("Starting profile scan for %s on %s", args.username, args.platform)
    target, suspects = fetch_profiles_for_platform(args.username, args.platform, use_mock=args.mock)
    results = []
    for s in suspects:
        handle_sim = similarity(target.username, s.username)
        name_sim = similarity(target.name, s.name)
        risk_score, reasons = calculate_risk_score(target, s)
        results.append({
            "username": s.username,
            "name": s.name,
            "risk_score": risk_score,
            "handle_sim": f"{handle_sim:.2f}",
            "name_sim": f"{name_sim:.2f}",
            "reasons": reasons
        })
    results.sort(key=lambda x: x['risk_score'], reverse=True)
    pretty_print_results(target, results)

# ========= CLI =========
def build_cli():
    parser = argparse.ArgumentParser(description="Social Media Impersonation Scanner (Playwright)")
    subparsers = parser.add_subparsers(dest="command")

    profile = subparsers.add_parser("profile", help="Scan username for impersonators")
    profile.add_argument("--username", required=True, help="Target username (no @)")
    profile.add_argument("--platform", required=True, choices=["twitter", "instagram"], help="Platform (twitter supported)")
    profile.add_argument("--mock", action="store_true", help="Use mock test data")
    profile.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    return parser

def main():
    parser = build_cli()
    args = parser.parse_args()
    if args.command is None:
        parser.print_help()
        return
    configure_logging(args.verbose)
    if args.command == "profile":
        run_profile_scan(args)

if __name__ == "__main__":
    main()
