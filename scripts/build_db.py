#!/usr/bin/env python3
"""Build the Chrome Releases 2026+ vulnerability ledger.

Fetches Chrome Releases blog posts from the public Blogger Atom feed, parses every
CVE entry, deduplicates to one canonical bug per CVE while retaining each release
appearance, and writes static JSON files + a SQLite database for the website.

Usage:
    python scripts/build_db.py
    python scripts/build_db.py --feed-cache /tmp/feed2026
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sqlite3
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parent.parent
SITE_DATA = ROOT / "site" / "data"
FEED_URL = "https://chromereleases.googleblog.com/feeds/posts/default?alt=json&max-results=50&start-index={start}"
BLOG_URL = "https://chromereleases.googleblog.com"
YEAR_START = "2026-01-01"

CVE_RE = re.compile(r"CVE-(\d{4})-(\d+)")
SEVERITY_RE = re.compile(r"\b(Critical|High|Medium|Low)\b")
REWARD_BRACKET_RE = re.compile(r"\[\s*(\$[0-9][0-9,]*(?:\.[0-9]+)?|\$TBD|\$TBA|N/?A|TBD|TBA)\s*\]", re.I)
BUGID_BRACKET_RE = re.compile(r"\[\s*(\d{6,12})\s*\]")
PLAIN_BUGID_RE = re.compile(r"(?<![\w.$-])(\d{7,12})(?![\w.\-])")

FOOTER_MARKERS = [
    "We would also like",
    "Many of our security",
    "Interested in switching",
    "Google is aware that an exploit",
    "If you have devices",
    "Release notes for",
    "Want to know more",
    "The ChromeOS Stable channel",
    "If you find new issues",
    "If you find a new issue",
    "Please see the",
    "And also:",
    "Android Security fixes",
    "ChromeOS communities",
    "Report an issue or send feedback",
]

HEADINGS = [
    ("chrome_browser", "Chrome Browser Security Fixes:"),
    ("chromeos_vrp", "ChromeOS Vulnerability Rewards Program Reported Bug Fixes:"),
    ("third_party", "Other 3rd Party Security Fixes Included:"),
    ("android", "Android Security fixes can be found"),
    ("security", "Security Fixes and Rewards"),
    ("security", "Security Fixed and Rewards:"),
    ("security", "Security Fixes Included:"),
    ("security", "Security Fixes:"),
]

# Display-canonical bug types. Keys are lower-cased, punctuation-trimmed raw values.
BUG_TYPE_ALIASES = {
    "use after free": "Use after free",
    "use-after-free": "Use after free",
    "use after free vulnerability": "Use after free",
    "type confusion": "Type confusion",
    "uninitialized use": "Uninitialized use",
    "use of uninitialized variable": "Use of uninitialized variable",
    "uninitialized resource": "Uninitialized resource",
    "race": "Race condition",
    "race condition": "Race condition",
    "concurrent execution using shared resource with improper synchronization": "Race condition",
    "heap buffer overflow": "Heap buffer overflow",
    "stack buffer overflow": "Stack buffer overflow",
    "buffer overflow": "Buffer overflow",
    "out of bounds read": "Out of bounds read",
    "out-of-bounds read": "Out of bounds read",
    "out of bounds write": "Out of bounds write",
    "out-of-bounds write": "Out of bounds write",
    "out of bounds read and write": "Out of bounds read and write",
    "out of bounds memory access": "Out of bounds memory access",
    "out of bounds access": "Out of bounds access",
    "out-of-bounds access": "Out of bounds memory access",
    "integer overflow": "Integer overflow",
    "insufficient policy enforcement": "Insufficient policy enforcement",
    "incorrect security ui": "Incorrect security UI",
    "ui misrepresentation": "UI misrepresentation",
    "incorrect authorization": "Incorrect authorization",
    "missing authorization": "Missing authorization",
    "insufficient validation of untrusted input": "Insufficient validation of untrusted input",
    "insufficient data validation": "Insufficient data validation",
    "improper input validation": "Improper input validation",
    "improper state validation": "Improper state validation",
    "information leak": "Information leak",
    "information loss": "Information loss",
    "side-channel information leakage": "Side-channel information leakage",
    "observable discrepancy": "Observable discrepancy",
    "incorrect reference resolution": "Incorrect reference resolution",
    "confused deputy": "Confused deputy",
    "policy bypass": "Policy bypass",
    "inappropriate implementation": "Inappropriate implementation",
    "memory corruption": "Memory corruption",
    "object lifecycle issue": "Object lifecycle issue",
    "incomplete cleanup": "Incomplete cleanup",
    "use of released resource": "Use of released resource",
    "object corruption": "Object corruption",
    "unsafe navigation": "Unsafe navigation",
    "privilege elevation": "Privilege elevation",
    "improper privilege management": "Improper privilege management",
    "improper resource exposure": "Improper resource exposure",
    "improper resource control": "Improper resource control",
    "improper initialization": "Improper initialization",
    "improper access control": "Improper access control",
    "improper certificate validation": "Improper certificate validation",
    "improper authentication request restriction": "Improper authentication request restriction",
    "improper output encoding": "Improper output encoding",
    "improper handling of case sensitivity": "Improper handling of case sensitivity",
    "improper enforcement of behavioral workflow": "Improper enforcement of behavioral workflow",
    "improper adherence to coding standards": "Improper adherence to coding standards",
    "improper control of a resource through its lifetime": "Improper control of a resource through its lifetime",
    "incorrect provision of specified functionality": "Incorrect provision of specified functionality",
    "incorrect calculation": "Incorrect calculation",
    "incorrect type conversion or cast": "Incorrect type conversion or cast",
    "incorrect security ui": "Incorrect security UI",
    "expired pointer dereference": "Expired pointer dereference",
    "free of non-heap memory": "Free of non-heap memory",
    "origin validation error": "Origin validation error",
    "link following": "Link following",
    "code injection": "Code injection",
    "script injection": "Script injection",
    "injection": "Injection",
    "cross-site scripting": "Cross-site scripting",
    "cross-site request forgery": "Cross-site request forgery",
    "clickjacking": "Clickjacking",
    "cryptographic flaw": "Cryptographic flaw",
    "nonce reuse": "Nonce reuse",
    "inadequate encryption strength": "Inadequate encryption strength",
    "protection mechanism failure": "Protection mechanism failure",
    "exposure of sensitive information": "Exposure of sensitive information",
    "externally controlled reference": "Externally controlled reference",
    "server-side request forgery": "Server-side request forgery",
    "uncontrolled recursion": "Uncontrolled recursion",
    "unchecked return value": "Unchecked return value",
    "uncontrolled search path element": "Uncontrolled search path element",
    "operation on a resource after expiration or release": "Operation on a resource after expiration or release",
    "off-by-one error": "Off-by-one error",
    "bad cast": "Bad cast",
    "security issue": "Security issue",
    "vulnerability": "Unspecified vulnerability",
    "third-party advisory": "Third-party advisory",
}

ORG_KEYWORDS = re.compile(
    r"(Security|Lab|University|Team|Google|Microsoft|Anthropic|depthfirst|VinFast|"
    r"Tencent|Xuanwu|Research|Institute|Inc\b|Ltd\b|Corp|Group|VRI\b|NVIDIA|Qualcomm|"
    r"Samsung|Meta\b|Apple|Mozilla|Cisco|Zscaler|Palo Alto|CrowdStrike|TippingPoint|"
    r"Trend|Kaspersky|Huawei|ByteDance|Alibaba|Baidu|Qihoo|Ant Group|OPPO|vivo|Xiaomi|"
    r"Honor|Sony|NTT|NEC|Fujitsu|Hitachi|MIT\b|Stanford|Berkeley|CMU|Carnegie|Seoul|"
    r"KAIST|Purdue|Georgia|ETH|EPFL|TU\b|Dept|Department|School|College|Intern|"
    r"HexHive|XBOW|Cantina|Neonix|Winfunc|STAR Labs|Amber|KunLun|Octane|Ada Logics|"
    r"SYZD|DEVCORE|bypasslabs|Hap Security|Certitude|CodeBuddy|Tianqiong|Wuheng|"
    r"Cyber|@ Meta|Solidlab|Calif\.io)",
    re.I,
)
ALIASES_FINDER = {
    "xinyang": "Xinyang Ge",
    "qymag1c": "QYmag1c",
    "anonymous": "Anonymous",
}
FINDER_CANON = {
    "xinyang ge": "Xinyang Ge",
    "zhenpeng (leo) lin": "Zhenpeng (Leo) Lin",
    "quyen son": "Quyen Son",
    "syn4pse": "Syn4pse",
    "weipeng jiang (@krace)": "Weipeng Jiang (@Krace)",
    "krace": "Weipeng Jiang (@Krace)",
    "qymag1c": "QYmag1c",
    "hafiizh": "Hafiizh",
    "anonymous": "Anonymous",
    "google": "Google",
    "google threat analysis group": "Google Threat Analysis Group",
    "google threat intelligence": "Google Threat Intelligence",
    "openai codex security (amyb)": "OpenAI Codex Security (amyb)",
    "openai codex security (kylebot)": "OpenAI Codex Security (kylebot)",
    "vlad stolyarov": "Vlad Stolarov" if False else "Vlad Stolyarov",
}


def clean_line(s: str) -> str:
    return re.sub(r"[ \t\r\f\v]+", " ", s.replace("\xa0", " ")).strip()


def post_text(content: str) -> str:
    soup = BeautifulSoup(content or "", "html.parser")
    for br in soup.find_all("br"):
        br.replace_with("\n")
    for tag in soup.find_all(["p", "div", "li", "tr", "h1", "h2", "h3", "h4"]):
        tag.append("\n")
    raw = soup.get_text("")
    lines = [clean_line(x) for x in raw.split("\n")]
    return "\n".join(x for x in lines if x)


FEED_UPDATED: dict[str, str | None] = {"at": None}


def fetch_posts(cache_dir: Path | None, max_pages: int = 60) -> list[dict]:
    posts: list[dict] = []
    seen: set[str] = set()
    for page in range(max_pages):
        start = 1 + page * 50
        cache_file = (cache_dir / f"{start}.json") if cache_dir else None
        raw = None
        if cache_file and cache_file.exists():
            raw = cache_file.read_bytes()
        else:
            for attempt in range(4):
                try:
                    req = urllib.request.Request(
                        FEED_URL.format(start=start),
                        headers={"User-Agent": "Mozilla/5.0 (compatible; ChromeSecurityLedger/1.0; +https://github.com/)"},
                    )
                    raw = urllib.request.urlopen(req, timeout=60).read()
                    json.loads(raw)
                    break
                except Exception as exc:  # noqa: BLE001
                    print(f"  feed request start={start} attempt={attempt+1} failed: {exc}", file=sys.stderr)
                    time.sleep(2 + attempt * 2)
            if raw is None:
                raise SystemExit(f"Could not fetch feed page start={start}")
            if cache_file:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                cache_file.write_bytes(raw)
        data = json.loads(raw)
        if page == 0:
            try:
                FEED_UPDATED["at"] = data.get("feed", {}).get("updated", {}).get("$t")
            except Exception:  # noqa: BLE001
                FEED_UPDATED["at"] = None
        entries = data.get("feed", {}).get("entry", [])
        if not entries:
            break
        oldest = "9999"
        for e in entries:
            published = e.get("published", {}).get("$t", "")
            date = published[:10]
            oldest = min(oldest, date)
            link = ""
            for l in e.get("link", []):
                if l.get("rel") == "alternate":
                    link = l.get("href", "")
            if not link:
                link = (e.get("link") or [{}])[-1].get("href", "")
            if link in seen:
                continue
            # Keep every post from 2026 onward (rolling ledger).
            if date >= YEAR_START:
                seen.add(link)
                author = ""
                try:
                    author = e.get("author", [{}])[0].get("name", {}).get("$t", "")
                except Exception:  # noqa: BLE001
                    pass
                posts.append(
                    {
                        "date": date,
                        "published": published,
                        "title": e.get("title", {}).get("$t", "").strip(),
                        "url": link,
                        "content": e.get("content", {}).get("$t", ""),
                        "author": author,
                    }
                )
        print(f"  feed start={start}: {len(entries)} entries, oldest={oldest}, kept={len(posts)}")
        if oldest < YEAR_START:
            break
        time.sleep(0.25)
    # newest first
    posts.sort(key=lambda p: (p["date"], p["published"]), reverse=True)
    return posts


def parse_reward(raw: str | None):
    if raw is None:
        return None, None, "unknown"
    r = re.sub(r"\s+", "", raw).upper()
    if r in ("N/A", "NA"):
        return "N/A", None, "na"
    if r in ("TBD", "TBA", "$TBD", "$TBA"):
        return "TBD", None, "tbd"
    if r.startswith("$") and re.fullmatch(r"\$[0-9][0-9,]*(?:\.[0-9]+)?", r):
        val = float(r[1:].replace(",", ""))
        return f"${val:,.0f}", val, "paid"
    return raw, None, "unknown"


def split_org_and_finder(raw: str):
    """Return (finder, org, note) from a raw reporter string."""
    s = (raw or "").strip()
    if not s:
        return None, None, None
    s = s.strip("[]").strip()
    s = re.sub(r"\((?:https?://)[^)]*\)", "", s, flags=re.I).strip()
    s = re.sub(r"\s+", " ", s).strip(" .;")
    if not s or s.lower() in ("[]", "unknown", "n/a", "none"):
        return None, None, None
    note = None
    # "Found by XBOW and triaged by Andrés Luksenberg" / "Found by X and triaged by Y"
    m = re.match(r"^(?:Found by|Identified by)\s+(.+?)(?:\s+and\s+triaged by\s+(.+))?$", s, re.I)
    if m:
        s = m.group(1).strip()
        if m.group(2):
            note = "triaged by " + m.group(2).strip()
    # "X, assisted by Claude"
    m = re.match(r"^(.+?),\s*assisted by\s+(.+)$", s, re.I)
    if m:
        s = m.group(1).strip()
        note = ((note + "; ") if note else "") + "assisted by " + m.group(2).strip()
    # "X from Org" / "X at Org" / "X of Org"
    m = re.match(r"^(.+?)\s+(?:from|at|of)\s+(.+)$", s, re.I)
    if m and not re.search(r"\b(?:University|Institute|Lab|Team|Dept|Department|School|College)\s*$", m.group(1), re.I):
        left, right = m.group(1).strip(), m.group(2).strip()
        if ORG_KEYWORDS.search(right):
            s = left
            # parentheses affiliation on the left may still exist; process below, then combine org
            # We'll use a marker by returning directly after parenthesis handling.
            # For now strip any org parentheses from left and capture.
            p = re.match(r"^(.+?)\s*\(([^()]+)\)$", s)
            if p and not p.group(2).strip().startswith("@") and ORG_KEYWORDS.search(p.group(2)):
                s = p.group(1).strip()
            finder = canonical_finder(s)
            return finder, normalize_org(right), note
    # Parentheses affiliation, e.g. "Jihyeon Jeong (Compsec Lab, Seoul National University / Intern)"
    org = None
    m = re.match(r"^(.+?)\s*\(([^()]+)\)$", s)
    if m:
        inside = m.group(2).strip()
        outside = m.group(1).strip()
        is_handle = inside.startswith("@") or re.fullmatch(r"@?[\w.\-]+", inside or "") and not ORG_KEYWORDS.search(inside)
        if inside and not is_handle and ORG_KEYWORDS.search(inside) and not re.search(r"\b(?:19|20)\d\d\b", inside):
            org = normalize_org(inside)
            s = outside
    # Special: OpenAI Codex Security (amyb) — keep the agent name in finder, org OpenAI
    if re.match(r"^OpenAI Codex Security", s, re.I):
        org = "OpenAI"
    finder = canonical_finder(s)
    if finder == "Google" or (finder and finder.startswith("Google ")):
        org = org or "Google"
    return finder, org, note


def normalize_org(org: str | None) -> str | None:
    if not org:
        return None
    o = re.sub(r"\s+", " ", org.strip(" [].,;")).strip()
    if o.lower() in ("the", "n/a", "none", "-", "unknown"):
        return None
    fixes = {
        "VinFast (@zer0qs)": "VinFast",
        "VinFast Cybersecurity": "VinFast",
        "STAR Labs SG Pte. Ltd.": "STAR Labs SG",
        "STAR Labs SG Pte. LTd.": "STAR Labs SG",
        "STARLABS SG": "STAR Labs SG",
        "Palo Alto Networks]": "Palo Alto Networks",
        "Seoul National University]": "Seoul National University",
        "KAIST Hacking Lab]": "KAIST Hacking Lab",
        "Winfunc Research (winfunc.com)]": "Winfunc Research",
        "Winfunc Research (winfunc.com)": "Winfunc Research",
        "Team N1TRO)": "Team N1TRO",
        "National Yang Ming Chiao Tung University, Dept. of CS, Security and Systems Lab.]": "National Yang Ming Chiao Tung University, Dept. of CS, Security and Systems Lab",
    }
    return fixes.get(o, o)


def canonical_finder(name: str) -> str:
    n = re.sub(r"\s+", " ", name.strip(" [].,;")).strip()
    n = re.sub(r"\s*\(https?://[^)]*\)", "", n, flags=re.I).strip()
    low = n.lower()
    if low in ALIASES_FINDER:
        n = ALIASES_FINDER[low]
    low = n.lower()
    return FINDER_CANON.get(low, n)


def norm_bug_type(raw: str | None) -> str | None:
    if not raw:
        return None
    t = re.sub(r"\s+", " ", raw.strip(" .,:;")).strip()
    if not t:
        return None
    if len(t) > 70 or re.search(r"(A full list|Available|Interested in switching|We would also|This update includes)", t, re.I):
        return None
    if t in (",", "Exists", "Release", "and"):
        return None
    low = t.lower()
    # Common third-party / kernel prose forms.
    if re.search(r"use[- ]after[- ]free|\buaf\b", low):
        return "Use after free"
    if "out-of-bounds" in low or "out of bounds" in low:
        return "Out of bounds access"
    if "double[- ]free" in low:
        return "Double free"
    if "null pointer" in low or "memory safety" in low or "memory leak" in low:
        return "Memory safety issue"
    if "invalid memory access" in low:
        return "Invalid memory access"
    if "privilege escalation" in low:
        return "Privilege escalation"
    if "buffer size" in low:
        return "Buffer overflow"
    if low in BUG_TYPE_ALIASES:
        return BUG_TYPE_ALIASES[low]
    # Title-case lower-case multi-word leftovers while preserving acronyms / handles.
    if t.islower():
        t = t[0].upper() + t[1:]
    return t


def norm_component(raw: str | None) -> str | None:
    if not raw:
        return None
    # Do not strip trailing ")" here: components like "Linux kernel (ipv4)"
    # and "Web Authentication (Passkeys & Security Keys)" legitimately end in it.
    c = re.sub(r"\s+", " ", raw).strip(" .,:;")
    if c.count(")") > c.count("("):
        c = c.rstrip(")")
    elif c.count("(") > c.count(")"):
        if "." not in c and c.count("(") - c.count(")") <= 2:
            c = c + ")" * (c.count("(") - c.count(")"))
    # Trim platform qualifiers found in a few ChromeOS/LTS bulletins.
    c = re.sub(r"\s+on\s+(?:Android|ChromeOS|Linux|Windows|Mac|iOS)\b.*$", "", c, flags=re.I).strip()
    c = re.sub(r"\s+via\s+\S+.*$", "", c).strip()
    c = c.strip(" .:;")  # keep a closing ")" that belongs to the component name
    if not c or len(c) > 60:
        return None
    fixes = {
        "media": "Media",
        "browser ui": "Browser UI",
        "browser UI": "Browser UI",
        "filesystem": "FileSystem",
        "web midi": "Web MIDI",
        "webcodecs": "WebCodecs",
        "webrtc": "WebRTC",
        "webgl": "WebGL",
        "webgpu": "WebGPU",
        "webxr": "WebXR",
        "webaudio": "WebAudio",
        "webassembly": "WebAssembly",
        "websockets": "WebSockets",
        "pdfium": "PDFium",
        "skia": "Skia",
        "angle": "ANGLE",
        "v8": "V8",
        "gpu": "GPU",
        "dom": "DOM",
        "css": "CSS",
        "svg": "SVG",
        "pdf": "PDF",
        "ui": "UI",
        "os": "OS",
    }
    return fixes.get(c, fixes.get(c.lower(), c))


def bug_family(bug_type: str | None) -> str:
    if not bug_type:
        return "Unclassified"
    l = bug_type.lower()
    if any(
        k in l
        for k in (
            "use after free",
            "double free",
            "memory safety",
            "invalid memory access",
            "heap buffer",
            "stack buffer",
            "buffer overflow",
            "out of bounds",
            "type confusion",
            "integer overflow",
            "uninitialized",
            "memory corruption",
            "object corruption",
            "object lifecycle",
            "use of released",
            "expired pointer",
            "free of non-heap",
            "race",
            "concurrent",
            "bad cast",
            "off-by-one",
        )
    ):
        return "Memory & concurrency"
    if any(
        k in l
        for k in (
            "authorization",
            "policy",
            "privilege",
            "origin validation",
            "permission",
            "bypass",
            "confused deputy",
            "security ui",
            "ui misrepresentation",
            "access control",
            "privilege escalation",
            "clickjacking",
            "csrf",
            "cross-site",
        )
    ):
        return "Access & policy"
    if any(k in l for k in ("validation", "input", "injection", "encoding", "sanitiz", "state validation", "certificate", "cryptographic", "nonce", "encryption")):
        return "Input & crypto"
    if any(k in l for k in ("information leak", "information loss", "exposure", "side-channel", "observable discrepancy")):
        return "Disclosure"
    if any(k in l for k in ("third-party", "reference", "link following", "cleanup", "initialization", "resource", "calculation", "implementation", "security issue", "protection mechanism")):
        return "Logic & implementation"
    return "Other"


def parse_post(post: dict, release_id: int) -> dict:
    text = post_text(post["content"])
    title = post["title"]
    tl = title.lower()
    if "long term support" in tl or re.search(r"\blts\b", tl):
        channel = "LTS"
    elif "extended stable" in tl:
        channel = "Extended Stable"
    elif "stable" in tl:
        channel = "Stable"
    elif "beta" in tl:
        channel = "Beta"
    elif "dev" in tl:
        channel = "Dev"
    elif "canary" in tl:
        channel = "Canary"
    else:
        channel = "Other"
    if "chromeos" in tl or "chrome os" in tl:
        platform = "ChromeOS"
    elif "desktop" in tl:
        platform = "Desktop"
    elif "android" in tl:
        platform = "Android"
    elif "ios" in tl:
        platform = "iOS"
    else:
        platform = "Other"
    versions: list[str] = []
    for vm in re.finditer(r"\b\d+\.\d+\.\d+\.\d+\b", text):
        if vm.group(0) not in versions:
            versions.append(vm.group(0))
    claimed = None
    cm = re.search(r"(?:This update includes|There are)\s+(\d+)\s+security fix", text, re.I)
    if cm:
        claimed = int(cm.group(1))
    flat = re.sub(r"\s+", " ", text)
    exploit_cves = set(re.findall(r"exploit for\s+(CVE-\d{4}-\d+)\s+exists in the wild", flat, re.I))
    exploit_cves = {c.upper().replace("CVE-", "CVE-") for c in exploit_cves}

    # Section heading offsets for ChromeOS bulletins.
    heading_positions: list[tuple[int, str]] = []
    # Match headings as complete lines so "Security Fixes:" does not match inside
    # "Chrome Browser Security Fixes:" or "Security Fixes and Rewards".
    line_offsets: list[tuple[int, str]] = []
    off = 0
    for line in text.split("\n"):
        line_offsets.append((off, line.strip()))
        off += len(line) + 1
    heading_lookup = {}
    for key, heading in HEADINGS:
        heading_lookup.setdefault(heading.strip(), key)
    for pos, stripped in line_offsets:
        if stripped in heading_lookup:
            heading_positions.append((pos, heading_lookup[stripped]))
    heading_positions.sort()
    and_also_pos = text.find("And also:")

    ms = list(CVE_RE.finditer(text))
    occs: list[dict] = []
    # ---- pass 1: metadata tokens before each CVE
    for i, m in enumerate(ms):
        cve = m.group(0)
        cve_year = int(m.group(1))
        prev_end = ms[i - 1].end() if i > 0 else 0
        pre = text[prev_end : m.start()]
        is_reference = and_also_pos >= 0 and m.start() > and_also_pos
        section = "default"
        for pos, key in heading_positions:
            if pos <= m.start():
                section = key
            else:
                break
        scope = "browser"
        if "chromeos" in tl:
            if section == "third_party":
                scope = "third_party"
            elif section == "chromeos_vrp":
                scope = "chromeos"
            elif section == "android":
                scope = "android"
            elif section == "chrome_browser":
                scope = "browser"
            elif heading_positions:
                scope = "browser"
            else:
                scope = "browser"
        if is_reference:
            scope = "reference"

        # reward
        reward_matches = list(REWARD_BRACKET_RE.finditer(pre))
        reward_span = reward_matches[-1].span() if reward_matches else None
        reward_raw_raw = reward_matches[-1].group(1).strip() if reward_matches else None

        # bug id: prefer bracketed, else last standalone numeric id after removing CVE/date noise
        bugid_span = None
        bug_id = None
        bid_matches = list(BUGID_BRACKET_RE.finditer(pre))
        if bid_matches:
            bm = bid_matches[-1]
            bug_id = bm.group(1)
            bugid_span = bm.span()
        else:
            noise = CVE_RE.sub(" ", pre)
            noise = re.sub(r"\d{4}-\d{2}-\d{2}", " ", noise)
            # remove reward spans' numeric characters
            for rm in REWARD_BRACKET_RE.finditer(noise):
                pass
            noise = REWARD_BRACKET_RE.sub(" ", noise)
            plain = list(PLAIN_BUGID_RE.finditer(noise))
            if plain:
                pm = plain[-1]
                bug_id = pm.group(1)
                bugid_span = pm.span()

        sev_matches = list(SEVERITY_RE.finditer(pre))
        sev_match = sev_matches[-1] if sev_matches else None
        severity = sev_match.group(1) if sev_match else None

        if is_reference:
            meta_start = m.start()
            reward_raw_raw = None
            bug_id = None
            severity = None
        else:
            spans = [s for s in (reward_span, bugid_span, sev_match.span() if sev_match else None) if s]
            if spans:
                meta_start = min(s[0] for s in spans)
            else:
                # Nothing found: use start of non-whitespace pre (or CVE start).
                meta_start = prev_end + (len(pre) - len(pre.lstrip()))
                if meta_start >= m.start():
                    meta_start = m.start()

        occs.append(
            {
                "cve": cve,
                "cve_year": cve_year,
                "is_reference": is_reference,
                "scope": scope,
                "section": section,
                "meta_start": meta_start,
                "reward_raw_raw": reward_raw_raw,
                "bug_id": bug_id,
                "severity": severity,
                "start": m.start(),
                "end": m.end(),
                "index": i,
            }
        )

    # ---- pass 2: descriptions / reporters using next entry's metadata start as suffix boundary
    for i, o in enumerate(occs):
        m_end = o["end"]
        if o["is_reference"]:
            o.update(
                desc="",
                bug_type_raw=None,
                bug_type=None,
                component=None,
                reporter_raw=None,
                finder=None,
                finder_org=None,
                finder_note=None,
                reported_date=None,
                reward_raw=None,
                reward_usd=None,
                reward_state="unknown",
                exploit_wild=False,
            )
            continue
        if i + 1 < len(occs):
            next_o = occs[i + 1]
            suffix_end = next_o["meta_start"] if next_o["meta_start"] > m_end else next_o["start"]
            suffix_end = max(suffix_end, m_end)
        else:
            suffix_end = len(text)
        suf = text[m_end:suffix_end]
        # Cut boilerplate lines.
        cut = len(suf)
        for marker in FOOTER_MARKERS:
            pos = suf.find(marker)
            if pos >= 0:
                cut = min(cut, pos)
        suf = suf[:cut]
        if o["scope"] == "third_party":
            # ChromeOS third-party bullets are line-oriented; do not let one
            # bullet's description bleed into the next severity line.
            suf = suf.split("\n", 1)[0]
            # In some reflowed bulletins the next bullet's "High Fixes" lands
            # on the same text line; cut there.
            suf = re.split(r"\s+(?:Critical|High|Medium|Low)\s+Fixes(?:\s+CVE-|\s)", suf, maxsplit=1)[0]
        s = suf.strip()
        s = re.sub(r"^:\s*", "", s).strip()
        desc = ""
        reporter_raw = None
        reported_date = None

        rep_m = re.search(r"Reported by\s+(.*?)\s+on\s+(\d{4}-\d{2}-\d{2})", s, re.S)
        date_only_m = re.search(r"(?:^|\s)on\s+(\d{4}-\d{2}-\d{2})", s)
        if rep_m:
            reporter_raw = clean_line(rep_m.group(1)).strip(" []")
            if reporter_raw == "":
                reporter_raw = None
            reported_date = rep_m.group(2)
            desc_part = s[: rep_m.start()]
        elif date_only_m:
            reported_date = date_only_m.group(1)
            desc_part = s[: date_only_m.start()]
        else:
            desc_part = s
        desc_part = re.sub(r"\s+", " ", desc_part).strip()
        desc_part = re.sub(r"^:\s*", "", desc_part).strip()
        desc_part = desc_part.rstrip(" .;").strip()
        # Compact LTS bullets occasionally end with a glued next-bullet bug id
        # and severity (e.g. "...interface.439058242 Medium"). Strip that tail.
        desc_part = re.sub(r"\.?\d{7,12}\s+(?:Critical|High|Medium|Low)\s*$", "", desc_part, flags=re.I).strip()
        desc_part = re.sub(r"\s+Andy Wu\s+Google ChromeOS?\s*$", "", desc_part).strip()
        # Drop suffixes that are just a leftover bug id / severity line from
        # compact bulletins (e.g. "504629701 High").
        if re.fullmatch(r"\d{7,12}\s+(Critical|High|Medium|Low)", desc_part, re.I):
            desc_part = ""
        if re.match(r"^(?:Critical|High|Medium|Low)\b", desc_part) and len(desc_part) < 20:
            desc_part = ""
        if desc_part.startswith("[") or desc_part.startswith("Google is aware") or desc_part.lower().startswith("fixes "):
            if desc_part.lower().startswith("fixes "):
                # rare: the CVE is followed by "Fixes ..."? strip prefix
                desc_part = re.sub(r"^fixes\s+", "", desc_part, flags=re.I).strip()
            else:
                desc_part = ""
        if "Reported by" in desc_part:
            desc_part = desc_part.split("Reported by")[0].strip().rstrip(" .;")
        desc = desc_part

        # Third-party section entries often have prose rather than a type/component.
        bug_type_raw = None
        component = None
        if desc:
            long_prose = len(desc) > 78 or re.search(r"\b(?:could allow|allows|potentially|resulting|attacker|vulnerability in the)\b", desc, re.I)
            if long_prose and o["scope"] == "third_party":
                # Free-text advisory: keep the sentence as description and
                # classify generically rather than forcing a bad split.
                bug_type_raw = "Third-party advisory"
                component = None
            elif " in " in desc:
                bt, comp = desc.rsplit(" in ", 1)
                bug_type_raw = bt.strip()
                component = norm_component(comp)
            elif re.match(r"^[A-Za-z0-9 .+#/-]+:$", desc):
                component = norm_component(desc[:-1])
            else:
                bug_type_raw = desc
        # Third-party ChromeOS bullets are sometimes one line per bullet, so a
        # single missing "Fixes" line can make two bullets look like one
        # description. Split off the next severity marker if it bled in.
        if o["scope"] == "third_party" and component:
            m_sep = re.search(r"\s+(Critical|High|Medium|Low)\s+Fixes\b", component)
            if m_sep:
                component = component[: m_sep.start()].strip(" .,:;")
        bug_type = norm_bug_type(bug_type_raw)
        if o["scope"] not in ("browser",) and not component and (not bug_type or len(bug_type or "") > 48):
            bug_type = "Third-party advisory"
            bug_type_raw = bug_type
        # Boilerplate / fragment descriptions on third-party bullets get a
        # generic type rather than an arbitrary phrase.
        if o["scope"] == "third_party" and bug_type and (
            re.search(r"\b(?:vulnerability|advisory|LPE|DoS)\b$", bug_type, re.I)
            or "Andy Wu" in bug_type
            or bug_type in ("(Zapscape) - KVM VM Escape",)
        ):
            if re.search(r"KVM VM Escape|VM Escape", bug_type, re.I):
                bug_type = "VM escape"
            elif re.search(r"LPE|privilege escalation", bug_type, re.I):
                bug_type = "Privilege escalation"
            elif re.search(r"DoS|denial of service|hang", bug_type, re.I):
                bug_type = "Denial of service"
            elif re.search(r"deadlock", bug_type, re.I):
                bug_type = "Deadlock"
            elif re.search(r"information leak|info leak", bug_type, re.I):
                bug_type = "Information leak"
            else:
                bug_type = "Third-party advisory"
            bug_type_raw = bug_type
        # ChromeOS "Chrome Browser Security Fixes" bullets without an "in"
        # component sometimes glue the component after the type.
        if o["scope"] == "browser" and component is None and bug_type and desc and desc.startswith(bug_type + " "):
            rem = desc[len(bug_type) + 1 :].strip()
            if rem and not any(ch.isdigit() for ch in rem):
                component = norm_component(rem)
        # Compact LTS/ChromeOS bullets occasionally glue the component onto the
        # type without "in" (e.g. "Insufficient validation of untrusted input
        # Accessibility"). Split the known type prefix from the rest.
        if bug_type and re.search(r"\bLPE\b|privilege escalation", bug_type, re.I):
            bug_type = "Privilege escalation"; bug_type_raw = bug_type
        if bug_type and component is None and o["scope"] == "browser" and desc:
            for prefix in sorted(BUG_TYPE_ALIASES.values(), key=len, reverse=True):
                if desc.startswith(prefix + " ") and len(desc) > len(prefix) + 2:
                    rem = desc[len(prefix) + 1 :].strip()
                    if rem and not any(ch.isdigit() for ch in rem):
                        bug_type = prefix
                        bug_type_raw = prefix
                        component = norm_component(rem)
                    break

        # For third-party entries where CVE is in prose e.g. "Fixes CVE-... text"
        if o["scope"] != "browser" and not desc:
            bug_type = bug_type or "Third-party advisory"

        # finder + org
        finder, finder_org, finder_note = split_org_and_finder(reporter_raw) if reporter_raw else (None, None, None)
        reward_raw, reward_usd, reward_state = parse_reward(o["reward_raw_raw"])
        exploit_wild = o["cve"] in exploit_cves or o["cve"].upper() in {x.upper() for x in exploit_cves}
        o.update(
            desc=desc,
            bug_type_raw=bug_type_raw,
            bug_type=bug_type,
            bug_family=bug_family(bug_type),
            component=component,
            reporter_raw=reporter_raw,
            finder=finder,
            finder_org=finder_org,
            finder_note=finder_note,
            reported_date=reported_date,
            reward_raw=reward_raw,
            reward_usd=reward_usd,
            reward_state=reward_state,
            exploit_wild=exploit_wild,
        )

    release = {
        "id": release_id,
        "date": post["date"],
        "title": title,
        "url": post["url"],
        "channel": channel,
        "platform": platform,
        "versions": versions,
        "claimed_fixes": claimed,
        "author": post.get("author") or None,
        "is_security": len(occs) > 0,
        "appearance_count": len(occs),
        "unique_cve_count": len({o["cve"] for o in occs}),
        "exploit_wild_count": len({o["cve"] for o in occs if o["exploit_wild"]}),
        "_occurrences": occs,
    }
    return release


def pick_primary(occ_list: list[tuple[dict, dict]]) -> tuple[dict, dict]:
    """Choose the richest appearance as the canonical record source."""
    def score(item):
        rel, o = item
        s = 0
        if o.get("desc"):
            s += 8
        if o.get("finder"):
            s += 5
        if o.get("reported_date"):
            s += 3
        if o.get("bug_id"):
            s += 2
        if o.get("severity"):
            s += 1
        if o.get("reward_state") == "paid":
            s += 2
        # Prefer detailed browser bulletins over LTS/compact; then earliest.
        if o.get("scope") == "browser":
            s += 2
        # More informative descriptions slightly preferred, but not huge.
        s += min(len(o.get("desc") or ""), 80) / 1000.0
        return s

    # Sort by score desc, then release date asc, then release id asc
    ranked = sorted(occ_list, key=lambda it: (-score(it), it[0]["date"], it[0]["id"]))
    return ranked[0]


def _fallback_timestamp(posts: list[dict]) -> str:
    """Deterministic fallback when the feed has no top-level updated value."""
    if not posts:
        return "1970-01-01T00:00:00Z"
    newest = max(p.get("published", "") for p in posts)
    return newest or "1970-01-01T00:00:00Z"


def build(posts: list[dict], out_dir: Path, sqlite_path: Path | None = None, feed_updated_at: str | None = None):
    out_dir.mkdir(parents=True, exist_ok=True)
    # chronological release ids (oldest first, stable when new posts append)
    chron = sorted(posts, key=lambda p: (p["date"], p["published"], p["url"]))
    releases = []
    for idx, post in enumerate(chron, start=1):
        releases.append(parse_post(post, idx))

    # relational appearances with canonical bug grouping
    by_cve: dict[str, list[tuple[dict, dict]]] = defaultdict(list)
    appearances_raw: list[dict] = []
    for rel in releases:
        for o in rel["_occurrences"]:
            by_cve[o["cve"]].append((rel, o))
            appearances_raw.append((rel, o))

    bugs: list[dict] = []
    for cve, items in sorted(by_cve.items(), key=lambda kv: kv[0]):
        primary_rel, primary = pick_primary(items)

        # union fields
        def first_nonempty(field):
            # prefer primary, then chronological items with value
            if primary.get(field):
                return primary[field]
            for rel, o in sorted(items, key=lambda it: (it[0]["date"], it[0]["id"])):
                if o.get(field):
                    return o[field]
            return None

        # severity: majority non-null, tie primary
        sev_counts = Counter(o["severity"] for _, o in items if o.get("severity"))
        severity = primary.get("severity") or (sev_counts.most_common(1)[0][0] if sev_counts else None)
        if sev_counts and severity not in sev_counts:
            severity = sev_counts.most_common(1)[0][0]

        # bug id: majority non-null
        bid_counts = Counter(o["bug_id"] for _, o in items if o.get("bug_id"))
        bug_id = primary.get("bug_id") or (bid_counts.most_common(1)[0][0] if bid_counts else None)
        if bid_counts and (not bug_id or bug_id not in bid_counts):
            bug_id = bid_counts.most_common(1)[0][0]

        desc = first_nonempty("desc")
        bug_type = first_nonempty("bug_type")
        component = first_nonempty("component")
        bug_type_raw = first_nonempty("bug_type_raw")
        finder = first_nonempty("finder")
        finder_org = first_nonempty("finder_org")
        finder_note = first_nonempty("finder_note")
        reporter_raw = first_nonempty("reporter_raw")
        reported_date = first_nonempty("reported_date")

        # reward aggregation: paid outranks tbd outranks na/unknown
        paid = [(o["reward_usd"], o.get("reward_raw")) for _, o in items if o.get("reward_state") == "paid" and o.get("reward_usd") is not None]
        if paid:
            # Use highest disclosed amount; usually identical across appearances.
            reward_usd = max(x[0] for x in paid)
            reward_state = "paid"
            reward_raw = f"${reward_usd:,.0f}"
            paid_vals = sorted({x[0] for x in paid})
            reward_variants = [f"${v:,.0f}" for v in paid_vals]
        else:
            reward_usd = None
            states = {o.get("reward_state") for _, o in items}
            if "tbd" in states:
                reward_state = "tbd"
                reward_raw = "TBD"
            elif "na" in states:
                reward_state = "na"
                reward_raw = "N/A"
            else:
                reward_state = "unknown"
                reward_raw = None
            reward_variants = []

        exploit_wild = any(o.get("exploit_wild") for _, o in items)
        scope_priority = ["browser", "chromeos", "third_party", "android", "reference"]
        scopes = {o.get("scope") for _, o in items}
        scope = next((s for s in scope_priority if s in scopes), "browser")
        # If bug has any real (non-reference) appearance, ignore reference-only marking.
        if scope == "reference" and any(not o.get("is_reference") for _, o in items):
            scope = "browser"

        ordered = sorted(items, key=lambda it: (it[0]["date"], it[0]["id"], it[1]["index"]))
        first_rel = ordered[0][0]
        last_rel = ordered[-1][0]

        appearances = []
        for rel, o in ordered:
            appearances.append(
                {
                    "release_id": rel["id"],
                    "date": rel["date"],
                    "channel": rel["channel"],
                    "platform": rel["platform"],
                    "title": rel["title"],
                    "url": rel["url"],
                    "versions": rel["versions"],
                    "severity": o.get("severity"),
                    "reward_raw": o.get("reward_raw"),
                    "reward_usd": o.get("reward_usd"),
                    "reward_state": o.get("reward_state"),
                    "bug_id": o.get("bug_id"),
                    "finder": o.get("finder"),
                    "reported_date": o.get("reported_date"),
                    "desc": o.get("desc"),
                    "scope": o.get("scope"),
                }
            )

        bug = {
            "cve": cve,
            "cve_year": items[0][1]["cve_year"],
            "bug_id": bug_id,
            "severity": severity,
            "scope": scope,
            "bug_type": bug_type,
            "bug_type_raw": bug_type_raw,
            "bug_family": bug_family(bug_type),
            "component": component,
            "desc": desc,
            "finder": finder,
            "finder_org": finder_org,
            "finder_note": finder_note,
            "reporter_raw": reporter_raw,
            "reported_date": reported_date,
            "reward_state": reward_state,
            "reward_raw": reward_raw,
            "reward_usd": reward_usd,
            "reward_variants": reward_variants,
            "exploit_wild": exploit_wild,
            "first_release_id": first_rel["id"],
            "first_release_date": first_rel["date"],
            "last_release_date": last_rel["date"],
            "appearances_count": len(appearances),
            "appearances": appearances,
            "issue_url": f"https://issues.chromium.org/issues/{bug_id}" if bug_id else None,
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "source_url": primary_rel["url"],
        }
        bugs.append(bug)

    # Clean internal fields from releases and enrich
    release_json = []
    for rel in releases:
        rel_out = {k: v for k, v in rel.items() if not k.startswith("_")}
        cves = {o["cve"] for o in rel["_occurrences"]}
        rel_out["cve_ids"] = sorted(cves)
        release_json.append(rel_out)

    # Sort bugs newest CVE first? Keep alphabetical CVE in file for deterministic diff; UI sorts.
    # Meta / coverage
    all_occs = [o for rel in releases for o in rel["_occurrences"]]
    counts = {
        "releases_all": len(release_json),
        "releases_security": sum(1 for r in release_json if r["is_security"]),
        "releases_with_described_cves": sum(1 for r in releases if r["_occurrences"] and any(o.get("desc") for o in r["_occurrences"])),
        "bugs_total": len(bugs),
        "bugs_browser": sum(1 for b in bugs if b["scope"] == "browser"),
        "bugs_chromeos": sum(1 for b in bugs if b["scope"] == "chromeos"),
        "bugs_third_party": sum(1 for b in bugs if b["scope"] == "third_party"),
        "bugs_android": sum(1 for b in bugs if b["scope"] == "android"),
        "bugs_reference": sum(1 for b in bugs if b["scope"] == "reference"),
        "bugs_with_description": sum(1 for b in bugs if b["desc"]),
        "bugs_with_finder": sum(1 for b in bugs if b["finder"]),
        "bugs_with_bug_id": sum(1 for b in bugs if b["bug_id"]),
        "bugs_with_reported_date": sum(1 for b in bugs if b["reported_date"]),
        "bugs_with_paid_reward": sum(1 for b in bugs if b["reward_state"] == "paid"),
        "bugs_exploit_wild": sum(1 for b in bugs if b["exploit_wild"]),
        "total_reward_usd": sum(b["reward_usd"] or 0 for b in bugs if b["reward_state"] == "paid"),
        "appearances_total": sum(len(r["_occurrences"]) for r in releases),
        "appearances_browser": sum(1 for o in all_occs if o.get("scope") == "browser"),
        "unique_finders": len({b["finder"] for b in bugs if b["finder"]}),
        "unique_orgs": len({b["finder_org"] for b in bugs if b["finder_org"]}),
        "unique_components": len({b["component"] for b in bugs if b["component"]}),
        "unique_bug_types": len({b["bug_type"] for b in bugs if b["bug_type"]}),
    }
    coverage = {
        "bug_id_missing": sum(1 for b in bugs if not b["bug_id"]),
        "severity_missing": sum(1 for b in bugs if not b["severity"]),
        "desc_missing": sum(1 for b in bugs if not b["desc"]),
        "finder_missing": sum(1 for b in bugs if not b["finder"]),
        "reported_date_missing": sum(1 for b in bugs if not b["reported_date"]),
        "reward_unknown": sum(1 for b in bugs if b["reward_state"] == "unknown"),
        "reward_tbd": sum(1 for b in bugs if b["reward_state"] == "tbd"),
        "reward_na": sum(1 for b in bugs if b["reward_state"] == "na"),
    }
    max_date = max((r["date"] for r in release_json), default=None)
    min_date = min((r["date"] for r in release_json), default=None)
    meta = {
        "schema_version": 1,
        # Deterministic timestamp: the source feed's own last-updated time.
        # This keeps rebuilds byte-identical when the feed has not changed, so
        # scheduled refresh jobs commit only on real data changes.
        "generated_at": feed_updated_at or _fallback_timestamp(posts),
        "source": {
            "name": "Chrome Releases",
            "url": BLOG_URL,
            "feed": "https://chromereleases.googleblog.com/feeds/posts/default",
        },
        "range": {"from": YEAR_START, "to": max_date, "first_release": min_date, "last_release": max_date},
        "counts": counts,
        "coverage": coverage,
        "generated_from_posts": len(posts),
        "notes": [
            "One canonical record per CVE; repeated security-fix listings across Stable, Extended Stable, LTS and ChromeOS releases are retained as appearances.",
            "Rewards are as printed in Chrome release posts. TBD and N/A are preserved; paid reward is the maximum numeric amount disclosed for that CVE.",
            "Finder/org fields are normalized heuristically from free-text 'Reported by' strings; check the raw reporter text before citing attribution.",
            "Third-party OS/kernel fixes listed in ChromeOS bulletins are tagged with scope=third_party and are not Chrome browser bugs.",
            "Exploit-in-the-wild flags come from 'Google is aware that an exploit for CVE-… exists in the wild' sentences.",
        ],
    }

    # Write JSON (compact but readable)
    def dump_json(path: Path, data):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
            fh.write("\n")

    dump_json(out_dir / "meta.json", meta)
    dump_json(out_dir / "bugs.json", bugs)
    dump_json(out_dir / "releases.json", release_json)
    lite_fields = [
        "cve", "cve_year", "bug_id", "severity", "scope", "bug_type", "bug_family",
        "component", "desc", "finder", "finder_org", "finder_note", "reported_date",
        "reward_state", "reward_usd", "reward_raw", "exploit_wild", "first_release_id",
        "first_release_date", "last_release_date", "appearances_count", "issue_url",
        "nvd_url", "source_url", "appearances",
    ]
    lite_rows = []
    for b in bugs:
        app = [
            [
                a["release_id"], a["date"], a["channel"], a["platform"], a["severity"],
                a["reward_raw"], a["reward_state"], a["reward_usd"], a["reported_date"],
            ]
            for a in b["appearances"]
        ]
        row = [
            b["cve"], b["cve_year"], b["bug_id"], b["severity"], b["scope"], b["bug_type"],
            b["bug_family"], b["component"], b["desc"], b["finder"], b["finder_org"],
            b["finder_note"], b["reported_date"], b["reward_state"], b["reward_usd"],
            b["reward_raw"], 1 if b["exploit_wild"] else 0, b["first_release_id"],
            b["first_release_date"], b["last_release_date"], b["appearances_count"],
            b["issue_url"], b["nvd_url"], b["source_url"], app,
        ]
        lite_rows.append(row)
    dump_json(out_dir / "bugs-lite.json", {"fields": lite_fields, "rows": lite_rows})

    schema = {
        "description": "Normalized JSON database of Chrome security findings from Chrome Releases posts, 2026 onward.",
        "files": {
            "meta.json": "Build metadata, counts, coverage and notes. generated_at is the feed's last-updated time (deterministic across rebuilds).",
            "bugs.json": "Canonical bug records keyed by CVE with nested release appearances.",
            "bugs-lite.json": "Columnar compact version of bugs.json used by the static UI for fast startup.",
            "releases.json": "All Chrome Releases blog posts in range, chronological ids, versions and CVE ids.",
            "chrome-releases-2026.sqlite": "Relational SQLite mirror of bugs, releases and appearances.",
        },
        "bug_fields": {
            "cve": "CVE identifier (primary key).",
            "cve_year": "Year parsed from CVE id.",
            "bug_id": "Chromium issue id when printed in the bulletin.",
            "severity": "Critical | High | Medium | Low (as printed).",
            "scope": "browser | chromeos | third_party | android | reference.",
            "bug_type": "Normalized vulnerability class.",
            "bug_family": "Coarse family for grouping.",
            "component": "Chromium component parsed after 'in'.",
            "finder": "Normalized reporter/finder name (may be an alias or team).",
            "finder_org": "Normalized organization parsed from the reporter string.",
            "reported_date": "Date the bug was reported, as printed (YYYY-MM-DD).",
            "reward_state": "paid | tbd | na | unknown.",
            "reward_usd": "Numeric USD reward when paid, else null.",
            "exploit_wild": "True if Google stated an exploit exists in the wild.",
            "first_release_date": "Earliest release appearance in the ledger.",
            "appearances": "Every release listing for this CVE (release_id, date, channel, platform, severity, reward, etc.).",
        },
        "release_fields": {
            "id": "Stable chronological integer id (1 = oldest in range).",
            "date": "Publication date YYYY-MM-DD.",
            "title": "Post title.",
            "url": "Original Chrome Releases URL.",
            "channel": "Stable | Extended Stable | LTS | Beta | Dev | Canary | Other.",
            "platform": "Desktop | ChromeOS | Android | iOS | Other.",
            "versions": "Browser version strings found in post.",
            "claimed_fixes": "Number claimed in 'This update includes N security fixes', when present.",
            "cve_ids": "CVEs listed in this post (may repeat across releases).",
        },
    }
    dump_json(out_dir / "schema.json", schema)

    if sqlite_path:
        build_sqlite(sqlite_path, bugs, release_json, releases)
        # also copy / hardlink? write a schema.sql next to it
        (out_dir / "schema.sql").write_text(SQLITE_SCHEMA, encoding="utf-8")

    print("\nBUILD SUMMARY")
    for k, v in counts.items():
        print(f"  {k}: {v}")
    print("  coverage:", coverage)
    return meta, bugs, release_json


SQLITE_SCHEMA = """-- Chrome Releases Security Ledger (SQLite mirror)
CREATE TABLE releases (
  id INTEGER PRIMARY KEY,
  date TEXT NOT NULL,
  title TEXT NOT NULL,
  url TEXT NOT NULL,
  channel TEXT,
  platform TEXT,
  versions TEXT,
  claimed_fixes INTEGER,
  author TEXT,
  is_security INTEGER,
  appearance_count INTEGER,
  unique_cve_count INTEGER,
  exploit_wild_count INTEGER
);
CREATE TABLE bugs (
  cve TEXT PRIMARY KEY,
  cve_year INTEGER,
  bug_id TEXT,
  severity TEXT,
  scope TEXT,
  bug_type TEXT,
  bug_type_raw TEXT,
  bug_family TEXT,
  component TEXT,
  description TEXT,
  finder TEXT,
  finder_org TEXT,
  finder_note TEXT,
  reporter_raw TEXT,
  reported_date TEXT,
  reward_state TEXT,
  reward_raw TEXT,
  reward_usd REAL,
  exploit_wild INTEGER,
  first_release_id INTEGER,
  first_release_date TEXT,
  last_release_date TEXT,
  appearances_count INTEGER,
  issue_url TEXT,
  nvd_url TEXT,
  source_url TEXT,
  FOREIGN KEY(first_release_id) REFERENCES releases(id)
);
CREATE TABLE appearances (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cve TEXT NOT NULL,
  release_id INTEGER NOT NULL,
  date TEXT,
  channel TEXT,
  platform TEXT,
  severity TEXT,
  reward_raw TEXT,
  reward_state TEXT,
  reward_usd REAL,
  bug_id TEXT,
  finder TEXT,
  reported_date TEXT,
  description TEXT,
  scope TEXT,
  FOREIGN KEY(cve) REFERENCES bugs(cve),
  FOREIGN KEY(release_id) REFERENCES releases(id)
);
CREATE TABLE release_cves (
  release_id INTEGER NOT NULL,
  cve TEXT NOT NULL,
  PRIMARY KEY (release_id, cve)
);
CREATE INDEX idx_bugs_type ON bugs(bug_type);
CREATE INDEX idx_bugs_family ON bugs(bug_family);
CREATE INDEX idx_bugs_finder ON bugs(finder);
CREATE INDEX idx_bugs_org ON bugs(finder_org);
CREATE INDEX idx_bugs_component ON bugs(component);
CREATE INDEX idx_bugs_severity ON bugs(severity);
CREATE INDEX idx_bugs_reward ON bugs(reward_usd);
CREATE INDEX idx_bugs_reported ON bugs(reported_date);
CREATE INDEX idx_bugs_first_release ON bugs(first_release_date);
CREATE INDEX idx_app_cve ON appearances(cve);
CREATE INDEX idx_app_release ON appearances(release_id);
CREATE INDEX idx_app_date ON appearances(date);
CREATE INDEX idx_app_scope ON appearances(scope);
CREATE INDEX idx_release_date ON releases(date);
CREATE INDEX idx_release_cves_cve ON release_cves(cve);
"""


def build_sqlite(path: Path, bugs: list[dict], releases: list[dict], raw_releases: list[dict]):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    con = sqlite3.connect(path)
    cur = con.cursor()
    cur.executescript(SQLITE_SCHEMA)
    for r in releases:
        cur.execute(
            "INSERT INTO releases VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                r["id"], r["date"], r["title"], r["url"], r["channel"], r["platform"],
                json.dumps(r["versions"], separators=(",", ":")), r["claimed_fixes"], r["author"],
                1 if r["is_security"] else 0, r["appearance_count"], r["unique_cve_count"], r["exploit_wild_count"],
            ),
        )
        for cve in r["cve_ids"]:
            cur.execute("INSERT OR IGNORE INTO release_cves(release_id, cve) VALUES (?,?)", (r["id"], cve))
    for b in bugs:
        cur.execute(
            "INSERT INTO bugs VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                b["cve"], b["cve_year"], b["bug_id"], b["severity"], b["scope"], b["bug_type"], b["bug_type_raw"],
                b["bug_family"], b["component"], b["desc"], b["finder"], b["finder_org"], b["finder_note"],
                b["reporter_raw"], b["reported_date"], b["reward_state"], b["reward_raw"], b["reward_usd"],
                1 if b["exploit_wild"] else 0, b["first_release_id"], b["first_release_date"],
                b["last_release_date"], b["appearances_count"], b["issue_url"], b["nvd_url"], b["source_url"],
            ),
        )
        for a in b["appearances"]:
            cur.execute(
                "INSERT INTO appearances(cve,release_id,date,channel,platform,severity,reward_raw,reward_state,reward_usd,bug_id,finder,reported_date,description,scope) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    b["cve"], a["release_id"], a["date"], a["channel"], a["platform"], a["severity"],
                    a["reward_raw"], a["reward_state"], a["reward_usd"], a["bug_id"], a["finder"],
                    a["reported_date"], a["desc"], a["scope"],
                ),
            )
    con.commit()
    con.execute("VACUUM")
    con.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed-cache", type=Path, default=None, help="Directory of cached feed pages (start-index.json)")
    ap.add_argument("--out", type=Path, default=SITE_DATA)
    ap.add_argument("--sqlite", type=Path, default=None)
    ap.add_argument("--no-sqlite", action="store_true")
    args = ap.parse_args()
    out = args.out
    sqlite_path = None if args.no_sqlite else (args.sqlite or out / "chrome-releases-2026.sqlite")
    print(f"Fetching Chrome Releases feed since {YEAR_START}...")
    posts = fetch_posts(args.feed_cache)
    print(f"Posts kept: {len(posts)} (oldest {min((p['date'] for p in posts), default='-')}, newest {max((p['date'] for p in posts), default='-')})")
    if not posts:
        raise SystemExit("No posts fetched")
    build(posts, out, sqlite_path, FEED_UPDATED["at"])
    print(f"\nWrote {out / 'meta.json'}, bugs.json, releases.json, schema.json" + (f", {sqlite_path.name}" if sqlite_path else ""))


if __name__ == "__main__":
    main()
