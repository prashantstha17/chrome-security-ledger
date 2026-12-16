#!/usr/bin/env python3
"""Build the Chrome Releases full-history vulnerability ledger (every post since 2008).

Fetches Chrome Releases blog posts from the public Blogger Atom feed, parses every
CVE entry, deduplicates to one canonical bug per CVE while retaining each release
appearance, and writes static JSON files + a SQLite database for the website.

Usage:
    python scripts/build_db.py
    python scripts/build_db.py --feed-cache /tmp/feedall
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
YEAR_START = "2008-01-01"
OLD_FORMAT_CUTOFF = "2018-06-01"

CVE_RE = re.compile(r"CVE-(\d{4})-(\d+)")
SEVERITY_RE = re.compile(r"\b(Critical|High|Medium|Moderate|Low)\b")
REWARD_BRACKET_RE = re.compile(r"\[\s*(\$[0-9][0-9,]*(?:\.[0-9]+)?(?:\s*each)?|\$TBD|\$TBA|N/?A|TBD|TBA)\s*\]", re.I)
BUGID_BRACKET_RE = re.compile(r"\[\s*(\d{4,12})\s*\]")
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


def fetch_posts(cache_dir: Path | None, max_pages: int = 150) -> list[dict]:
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
            # Keep the full Chrome Releases history (rolling ledger).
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
        time.sleep(0.05)
    # newest first
    posts.sort(key=lambda p: (p["date"], p["published"]), reverse=True)
    return posts


def parse_reward(raw: str | None):
    if raw is None:
        return None, None, "unknown"
    r = re.sub(r"\s+", "", raw).upper()
    r = re.sub(r"EACH$", "", r)
    if r in ("N/A", "NA"):
        return "N/A", None, "na"
    if r in ("TBD", "TBA", "$TBD", "$TBA"):
        return "TBD", None, "tbd"
    if r.startswith("$") and re.fullmatch(r"\$[0-9][0-9,]*(?:\.[0-9]+)?", r):
        val = float(r[1:].replace(",", ""))
        return f"${val:,.0f}", val, "paid"
    return raw, None, "unknown"


def norm_severity(raw: str | None) -> str | None:
    if not raw:
        return None
    v = raw.strip().capitalize()
    if v == "Moderate":
        return "Medium"
    return v if v in ("Critical", "High", "Medium", "Low") else None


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
    o = re.split(r"\.[\s]+(?:The|This|We|Google Chrome)\b", o)[0].strip(" .,;")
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
    raw = re.sub(r"^(?:the|a|an)\s+", "", raw.strip(), flags=re.I)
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


# ── Older bulletin formats (2008–2018) ──────────────────────────────────────
# Before mid-2018 Chrome Releases used several shapes:
#   * "CVE: CVE-2008-5258" followed by prose / Severity: High / Credit: ...
#   * "Severity: Critical" / "Credit: ..." blocks (2008–2010)
#   * standalone "CVE-2009-2121: Buffer overflow ..." lines with a paragraph
#   * "[$1000] [106672] High CVE-2011-3921: Use-after-free in animation frames.
#      Credit to Boris Zbarsky of Mozilla." (2011–2018)
#   * "[Windows only] [164490] Low CVE-2012-5154: ..." (platform tags)
#   * occasional one-line prose mentions ("Updated libpng for CVE-2010-0205").
# parse_old_post extracts those into the same occurrence shape as the modern
# parser. It is intentionally conservative: if a CVE has no structured metadata
# we keep the record with blanks rather than guessing.

OLD_SEV_LINE_RE = re.compile(r"^\s*Severity\s*:\s*(Critical|High|Medium|Moderate|Low)\b", re.I)
OLD_CREDIT_LINE_RE = re.compile(r"^\s*(?:Credit|Thanks)\s*:\s*(.+)$", re.I)
OLD_CREDIT_INLINE_RE = re.compile(r"\bCredit(?:ed)?\s+to\s+(.+?)(?:\.\s|\.$|$)", re.I)
OLD_HEADER_LINE_RE = re.compile(
    r"^(?:\[\$?[^\]]*\]\s*)*"  # optional reward/platform brackets handled separately
    r"(?:\[[^\]]*\]\s*)*"
    r"(?:(?:Windows|Mac|Linux|Chrome ?OS|Android|iOS)\s*(?:only|/ ?\w+\s*only)?\s*)*"
)
OLD_FOOTER_RE = re.compile(
    r"^(?:The full list|Full details|We would also|Many of our|Interested in|"
    r"If you find|You can find|The bug \[|The bugs \[|Known Issues|"
    r"Release notes|Want to know|If you have devices|"
    r"Additional|In addition,|As usual,|"
    r"Multiple vulnerabilities|Many of the above|Edited|Edit \d|"
    r"Security Fixes?[: ]*$|Security Updates[: ]*$|Source:|$)",
    re.I,
)


def _strip_brackets_prefix(line: str):
    """Strip leading [platform only] / [reward] tags, returning (tags, rest)."""
    tags = []
    rest = line.strip()
    while rest.startswith("["):
        m = re.match(r"^\[([^\]]*)\]\s*(.*)$", rest)
        if not m:
            break
        tags.append(m.group(1).strip())
        rest = m.group(2).strip()
    return tags, rest


def _parse_reward_tag(tag: str) -> str | None:
    t = tag.strip()
    if re.fullmatch(r"\$[0-9][0-9,]*(?:\.[0-9]+)?(?:\s*each)?", t, re.I):
        return t
    if t.upper() in ("$TBD", "TBD", "$TBA", "TBA", "N/A", "NA", "$N/A"):
        return t.replace("$", "") if t.upper() in ("$N/A", "$TBD", "$TBA") else t
    return None


def _clean_old_desc(text: str) -> str:
    t = re.sub(r"\s+", " ", text).strip()
    t = re.sub(r"^[:\-–]\s*", "", t)
    t = re.sub(r"\s*Credit(?:ed)?\s+to\s+.*$", "", t, flags=re.I)
    t = re.sub(r"\s*Thanks\s+to\s+.*$", "", t, flags=re.I)
    # Old bulletins often put "Severity: X" or "[$...] [id] High" after prose.
    t = re.sub(r"\s+(?:Critical|High|Medium|Moderate|Low)\s*\[?\d{4,}\]?\s*$", "", t, flags=re.I)
    t = re.sub(r"\s*\[?\$?\d[^\]]*\]?\s*\[\d+\].*$", "", t)
    t = re.sub(r"\s+-\s*$", "", t)
    t = re.sub(r"\s*\(\d{4,}\)\s*$", "", t)
    t = re.sub(r"\s+for\s*$", "", t)
    t = re.sub(r"\s+is vulnerable to\s*$", "", t)
    t = re.sub(r"\s*\[(?:\$[^\]]*|\d{4,}\s*only|[^\]]*only)\]\s*", " ", t, flags=re.I)
    t = re.sub(r"\s+", " ", t).strip(" .;:,")
    return t


def _old_bug_type_component(desc: str, severity_hint: str | None = None):
    """Map old prose descriptions to a type and component when clear."""
    d = desc.strip()
    if not d:
        return None, None
    low = d.lower()
    # explicit "<type> in <component>" (common 2011–2017)
    if " in " in d:
        bt, comp = d.rsplit(" in ", 1)
        bt_c = norm_bug_type(bt)
        comp_c = norm_component(comp)
        # If the right side is a sentence tail, fall back to whole description.
        if comp_c and len(bt) <= 60 and not re.search(r"\b(?:because|which|that|when|allows|could|where)\b", bt, re.I):
            return bt_c, comp_c
    # Known old type phrases at start of description.
    starts = [
        (r"^use[- ]after[- ]free\b", "Use after free"),
        (r"^stale (?:pointer|font|node|style)", "Stale pointer"),
        (r"^dangling pointer", "Dangling pointer"),
        (r"^double[- ]free\b", "Double free"),
        (r"^off[- ]by[- ](?:one|three)\b", "Off-by-one error"),
        (r"^heap[- ](?:buffer[- ])?overflow\b", "Heap buffer overflow"),
        (r"^stack[- ](?:buffer[- ])?overflow\b", "Stack buffer overflow"),
        (r"^buffer overflow\b", "Buffer overflow"),
        (r"^heap overflow\b", "Heap overflow"),
        (r"^out[- ]of[- ]bounds (?:read|write|access|memory access|stack access)\b", None),
        (r"^oob (?:read|write)\b", "Out of bounds access"),
        (r"^integer overflow", "Integer overflow"),
        (r"^type confusion\b", "Type confusion"),
        (r"^bad cast\b", "Bad cast"),
        (r"^race(?: condition)?\b", "Race condition"),
        (r"^memory corruption\b", "Memory corruption"),
        (r"^uninitiali[sz]ed", "Uninitialized use"),
        (r"^information (?:leak|disclosure)\b", "Information leak"),
        (r"^info(?:rmation)? leak\b", "Information leak"),
        (r"^same[- ]origin(?: policy)? (?:bypass|violation)\b", "Same-origin bypass"),
        (r"^cross[- ]origin (?:bypass|violation|script injection|access|policy violation)", "Cross-origin bypass"),
        (r"^uxss\b|^universal xss\b", "Universal XSS"),
        (r"^xss\b|^cross[- ]site scripting\b", "Cross-site scripting"),
        (r"^url (?:bar )?spoof(?:ing)?\b|^address spoofing\b|^ui spoof(?:ing)?\b", "URL spoofing"),
        (r"^clickjacking\b", "Clickjacking"),
        (r"^csrf\b|^cross[- ]site request forgery\b", "Cross-site request forgery"),
        (r"^privilege (?:elevation|escalation)\b", "Privilege escalation"),
        (r"^crash\b|^browser crash\b|^denial of service\b", "Denial of service"),
        (r"^directory traversal\b", "Path traversal"),
        (r"^code injection\b|^script injection\b", "Code injection"),
        (r"^insufficient (?:policy enforcement|validation|data validation)\b", None),
        (r"^improper (?:input|state) validation\b", None),
        (r"^missing (?:filename )?sanitization\b|^sanitize\b", "Improper input validation"),
        (r"^incorrect (?:security ui|permissions?)\b", None),
        (r"^extension (?:permission )?bypass\b", "Insufficient policy enforcement"),
        (r"^input validation (?:error|issue|flaw)\b", "Improper input validation"),
        (r"^(?:custom headers|.*\bCORS\b.*\bOPTIONS\b)", "CORS bypass"),
        (r"^unauthori[sz]ed memory read\b", "Out of bounds read"),
        (r"^stack consumption vulnerability\b", "Denial of service"),
        (r"^various fixes\b|^fixes from internal audits\b|^multiple vulnerabilities in v8\b", "Unspecified vulnerability"),
        (r"^bad extension\b|^extension\b.*\b(?:bypass|inject)", "Insufficient policy enforcement"),
        (r"^possible (?:browser crash|crashes?)\b|^browser crash\b", "Denial of service"),
        (r"^weak random\b", "Insufficient randomness"),
        (r"^history sniffing\b|^cookie theft\b", "Information leak"),
        (r"^origin confusion\b", "Origin validation error"),
        (r"^insufficient (?:isolation|escaping|permission|permissions|checks?)\b", "Insufficient policy enforcement"),
        (r"^incorrect (?:permissions?|security ui)\b", "Incorrect security UI"),
        (r"^missing (?:filename )?sanitization\b", "Improper input validation"),
        (r"^uninitiali[sz]ed[- ](?:value|memory|pointer)\b", "Uninitialized use"),
        (r"^read from uninitialized pointer\b", "Uninitialized use"),
        (r"^lifetime and (?:threading|re-?entrancy) issues\b", "Use after free"),
        (r"^stale (?:style|font|node)\b", "Use after free"),
    ]
    m = re.match(r"^out[- ]of[- ]bounds (read and write|read|write|access|memory access|stack access)", low)
    if m:
        kind = m.group(1)
        canon = {
            "read and write": "Out of bounds read and write",
            "read": "Out of bounds read",
            "write": "Out of bounds write",
            "access": "Out of bounds access",
            "memory access": "Out of bounds memory access",
            "stack access": "Out of bounds access",
        }[kind]
        return canon, None
    for pat, canon in starts:
        if re.search(pat, low):
            if canon is None:
                return norm_bug_type(d[:80]), None
            return canon, None
    # Keyword fallback for short titles / prose descriptions.
    if re.search(r"\buniversal\s+xss\b|\buxss\b|\buXSS\b", d):
        return "Universal XSS", None
    if re.search(r"\bsame[- ]origin\b", low) and re.search(r"bypass|violation", low):
        return "Same-origin bypass", None
    if re.search(r"\bcross[- ]origin\b", low) and re.search(r"bypass|violation|injection|access", low):
        return "Cross-origin bypass", None
    if re.search(r"\bxss\b|cross[- ]site scripting", low):
        return "Cross-site scripting", None
    if re.search(r"spoof", low):
        return "URL spoofing", None
    if re.search(r"information leak|info leak|memory leak|history sniff|data leak|disclos", low):
        return "Information leak", None
    if re.search(r"use[- ]after[- ]free|stale (?:pointer|style|font|node)|dangling pointer|object corruption|corrupt node", low):
        return "Use after free", None
    if re.search(r"out[- ]of[- ]bounds|out of bounds", low):
        return "Out of bounds access", None
    if re.search(r"heap (?:buffer )?overflow", low):
        return "Heap buffer overflow", None
    if re.search(r"stack (?:buffer )?overflow", low):
        return "Stack buffer overflow", None
    if re.search(r"buffer overflow", low):
        return "Buffer overflow", None
    if re.search(r"integer (?:over|under)flow", low):
        return "Integer overflow", None
    if re.search(r"type confusion", low):
        return "Type confusion", None
    if re.search(r"memory corruption", low):
        return "Memory corruption", None
    if re.search(r"race condition|\brace\b|thread safety", low):
        return "Race condition", None
    if re.search(r"bypass", low):
        return "Policy bypass", None
    if re.search(r"denial of service|crashes?\b|\bcrash\b", low):
        return "Denial of service", None
    if re.search(r"vulnerability|vulnerabilit", low):
        return "Unspecified vulnerability", None
    return None, None


def _clean_old_reporter(raw: str | None) -> str | None:
    if not raw:
        return None
    r = re.sub(r"\s+", " ", raw).strip(" .;")
    r = re.sub(r"^(?:Thanks to|Credit to|Credit:)\s*", "", r, flags=re.I)
    r = re.sub(r"\s+for (?:responsibly )?reporting.*$", "", r, flags=re.I)
    r = re.sub(r"\s+reported through\s+.*$", "", r, flags=re.I)
    r = re.sub(r"\s+of the Chromium development community.*$", "", r, flags=re.I)
    r = re.sub(r"^(?:Found internally by|Original discovery by|This issue was found by)\s+", "", r, flags=re.I)
    r = re.sub(r"^Original discovery by\s+(.+?)\s+of\s+[A-Z].*$", r"\1", r)
    r = re.sub(r"\s+of\s+[^,]+,\s+[^,]+$", "", r)
    r = re.sub(r"^(?:the\s+)?Google Chrome security team.*$", "Google Chrome Security Team", r, flags=re.I)
    r = r.strip(" .;")
    return r or None


def parse_old_post(post: dict, release_id: int, release: dict, text: str, title_lower: str):
    """Parse pre-mid-2018 bulletins. Returns a list of occurrence dicts."""
    old_is_chromeos = ("chromeos" in title_lower or "chrome os" in title_lower) and "chrome browser security" not in text.lower()
    ms = list(CVE_RE.finditer(text))
    if not ms:
        return []
    occs: list[dict] = []
    # Precompute line starts for block-aware extraction.
    lines = text.split("\n")
    line_starts = []
    off = 0
    for ln in lines:
        line_starts.append(off)
        off += len(ln) + 1

    def line_index_at(pos: int) -> int:
        # binary search
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo

    for i, m in enumerate(ms):
        cve = m.group(0)
        cve_year = int(m.group(1))
        li = line_index_at(m.start())
        line = lines[li]
        prev_end = ms[i - 1].end() if i > 0 else 0
        pre_global = text[prev_end:m.start()]
        pre_line = text[line_starts[li]:m.start()]

        # ---- structured modern-ish bulletin line: [reward][bugid] Sev CVE: desc
        tags, rest = _strip_brackets_prefix(line)
        reward_tag = None
        bug_id = None
        for tg in tags:
            rw = _parse_reward_tag(tg)
            if rw:
                reward_tag = rw
            elif re.fullmatch(r"\d{4,12}", tg):
                if bug_id is None:
                    bug_id = tg
            elif re.fullmatch(r"\$TBD|\$TBA|TBD|TBA|N/A|NA", tg, re.I):
                reward_tag = tg
        if bug_id is None:
            for mt in BUGID_BRACKET_RE.finditer(pre_line):
                bug_id = mt.group(1)
        if reward_tag is None:
            for mt in REWARD_BRACKET_RE.finditer(pre_line):
                reward_tag = mt.group(1).strip()

        # severity: on same line before CVE, or "Severity: X" after CVE in block
        sev = None
        msv = None
        for mt in SEVERITY_RE.finditer(pre_line):
            msv = mt
            sev = norm_severity(mt.group(1))
        severity = sev
        reported_date = None
        reporter_raw = None
        desc_part = ""

        # ---- determine whether this is a structured bulletin ("CVE-2011-...: desc")
        # vs a standalone block ("CVE-2009-..." on its own line with prose below).
        after_cve = line[m.end() - line_starts[li]:] if m.start() >= line_starts[li] else ""
        inline_pos = line.find(cve)
        # A CVE mentioned in the middle of a prose line (not a bulletin bullet)
        # should not inherit unrelated lines from the block below it.
        before_cve = line[:inline_pos].strip() if inline_pos > 0 else ""
        prose_mention = (inline_pos > 0
            and before_cve.upper() not in ("CVE:", "CVE", "CVE-")
            and not re.search(r"\[\s*(?:\$|TBD|NA|N/A|\d{4,})", before_cve, re.I)
            and not re.match(r"^(?:Critical|High|Medium|Moderate|Low)$", before_cve)
            and not re.search(r"\b(?:Critical|High|Medium|Moderate|Low)\s*$", before_cve)
            and not re.search(r"\]\s*(?:Critical|High|Medium|Moderate|Low)\s*$", before_cve))
        # Two CVEs sharing one heading line ("CVE: CVE-2007-0048, CVE-2007-0045")
        # both use the surrounding block prose, not the separator as a title.
        same_line_other = bool(CVE_RE.search(line[line.find(cve) + len(cve):])) if cve in line else False
        if same_line_other:
            after_cve = ""
        inline_desc = ""
        if re.match(r"^\s*:", after_cve):
            inline_desc = after_cve.split(":", 1)[1]
            inline_desc = re.split(r"\.\s+Credit(?:ed)?\s+to\b|\.\s*Credit(?:ed)?\s+to\b", inline_desc, maxsplit=1, flags=re.I)[0]
            inline_desc = re.split(r"\s+Credit(?:ed)?\s+to\b", inline_desc, maxsplit=1, flags=re.I)[0]
        elif after_cve.strip():
            # "CVE-2009-2121 Buffer overflow ..." or "CVE-2011-1290 [75712] High Memory corruption ..."
            tail = after_cve.strip()
            tail = re.sub(r"^\[[^\]]*\]\s*", "", tail)
            tail = re.sub(r"^(Critical|High|Medium|Moderate|Low)\b\s*", "", tail, flags=re.I)
            inline_desc = tail
        if inline_desc:
            desc_part = re.sub(r"\s+", " ", inline_desc).strip(" .;")
            if re.match(r"^(?:High|Medium|Moderate|Low|Critical)\b\s*", desc_part):
                desc_part = re.sub(r"^(?:High|Medium|Moderate|Low|Critical)\b\s*", "", desc_part)

        # credit on the same line
        if not reporter_raw:
            mc = OLD_CREDIT_INLINE_RE.search(line)
            if mc:
                reporter_raw = clean_line(mc.group(1)).strip(" .;")
        if not reported_date:
            md = re.search(r"\bon\s+(\d{4}-\d{2}-\d{2})\b", line)
            if md:
                reported_date = md.group(1)

        # ---- block scanning: lines after the CVE until next CVE / next section
        next_cve_line = line_index_at(ms[i + 1].start()) if i + 1 < len(ms) else len(lines)
        if prose_mention:
            # Keep the containing line as description and skip block prose.
            desc_part = line.strip()
            desc_part = CVE_RE.sub("", desc_part).strip(" :-–")
            desc_part = re.sub(r"^.*?\b(?:for|of|in|about)\s+", "", desc_part, flags=re.I) if re.search(r"\b(?:for|of|in|about)\s+$", line[:inline_pos], re.I) else desc_part
            block_lines = []
        else:
            raw_block = lines[li + 1:next_cve_line] if next_cve_line > li + 1 else []
            block_lines = []
            for ln in raw_block:
                if OLD_FOOTER_RE.match(ln.strip()):
                    if not OLD_SEV_LINE_RE.match(ln) and not OLD_CREDIT_LINE_RE.match(ln):
                        break
                block_lines.append(ln)

        # Metadata can also follow the CVE on the same line, e.g.
        # "[$1337] CVE-2011-1290 [75712] High Memory corruption ...".
        if not severity or bug_id is None:
            after_meta = after_cve
            if bug_id is None:
                mb = re.match(r"^\s*\[(\d{4,12})\]", after_meta)
                if mb:
                    bug_id = mb.group(1)
                    after_meta = after_meta[mb.end():]
            if not severity:
                ms2 = re.search(r"\b(Critical|High|Medium|Moderate|Low)\b", after_meta)
                if ms2:
                    severity = norm_severity(ms2.group(1))
                    if desc_part:
                        desc_part = re.sub(r"^\s*(?:Critical|High|Medium|Moderate|Low)\b\s*", "", desc_part, flags=re.I).strip()
                        desc_part = re.sub(r"\s*\((?:Critical|High|Medium|Moderate|Low)\)\s*$", "", desc_part, flags=re.I).strip()

        block_text = "\n".join(block_lines)
        # severity/credit lines anywhere in the block
        if not severity:
            for ln in block_lines:
                msvl = OLD_SEV_LINE_RE.match(ln)
                if msvl:
                    severity = norm_severity(msvl.group(1))
                    break
        if not reporter_raw:
            # "Credit: ..." / "Thanks: ..." line
            for ln in block_lines:
                mcl = OLD_CREDIT_LINE_RE.match(ln)
                if mcl:
                    reporter_raw = clean_line(mcl.group(1)).strip(" .;")
                    break
            else:
                # inline "Credit to ..." in block prose
                mc = OLD_CREDIT_INLINE_RE.search(block_text)
                if mc:
                    reporter_raw = clean_line(mc.group(1)).strip(" .;")
        if not reported_date:
            md = re.search(r"\bon\s+(\d{4}-\d{2}-\d{2})\b", block_text)
            if md:
                reported_date = md.group(1)

        # A "CVE: CVE-..." line often has its title on the preceding line.
        if not desc_part:
            for j in range(li - 1, max(-1, li - 4), -1):
                prev_ln = lines[j].strip()
                if not prev_ln:
                    continue
                if (OLD_SEV_LINE_RE.match(prev_ln) or OLD_CREDIT_LINE_RE.match(prev_ln)
                        or re.match(r"^(?:Edit\b|Security|CVE:|Credit:|Severity:|More info|"
                                    r"Mitigations?|Affected versions|Known Issues|Issue \d+|"
                                    r"This release|Google Chrome|The ChromeOS|A new\b)", prev_ln, re.I)
                        or prev_ln.endswith(":") or CVE_RE.search(prev_ln)):
                    continue
                if len(prev_ln) <= 120:
                    desc_part = prev_ln
                break

        # If no description yet, take the first prose line of the block that is
        # not metadata (Severity:/Credit:/More info/Mitigation/etc.).
        if not desc_part and block_lines:
            for ln in block_lines:
                s_ln = ln.strip()
                if not s_ln:
                    continue
                if (OLD_SEV_LINE_RE.match(s_ln) or OLD_CREDIT_LINE_RE.match(s_ln)
                        or re.match(r"^(?:More info|Mitigations?|Affected versions|See |This issue|"
                                    r"Note|Issue \d+|Severity|Credit|Thanks|http)\b", s_ln, re.I)):
                    continue
                if CVE_RE.search(s_ln):
                    continue
                desc_part = s_ln
                break
        # "See http..." or prose immediately after header title line for old blocks:
        desc = _clean_old_desc(desc_part)
        if len(desc) > 220:
            desc = desc[:217].rstrip() + "…"

        # If title line was merely a short phrase like "Memory corruption", that
        # is the type; prose below is the longer description. Store the type in
        # desc/type fields and keep the first prose sentence as a secondary note
        # only if it is not metadata.
        bug_type, component = _old_bug_type_component(desc)
        # Normalize common old bug-type phrases to modern canonical labels.
        if bug_type:
            if re.search(r"^input validation", bug_type, re.I):
                bug_type = "Improper input validation"
            elif re.search(r"^stack consumption", bug_type, re.I):
                bug_type = "Denial of service"
            elif re.search(r"^unauthori[sz]ed memory read", bug_type, re.I):
                bug_type = "Out of bounds read"
            elif re.search(r"^stale|^dangling", bug_type, re.I):
                bug_type = "Use after free"
            elif re.search(r"^heap overflow$", bug_type, re.I):
                bug_type = "Heap buffer overflow"
            elif re.search(r"^off-by-three$", bug_type, re.I):
                bug_type = "Off-by-one error"
        if bug_type:
            bt_low = bug_type.lower()
            alias_map = {
                "stale pointer": "Use after free",
                "dangling pointer": "Use after free",
                "heap overflow": "Heap buffer overflow",
                "same-origin bypass": "Same-origin bypass",
                "cross-origin bypass": "Cross-origin bypass",
                "universal xss": "Universal XSS",
                "uxss": "Universal XSS",
                "uXSS": "Universal XSS",
                "xss": "Cross-site scripting",
                "cross-site scripting": "Cross-site scripting",
                "url spoof": "URL spoofing",
                "url spoofing": "URL spoofing",
                "address spoofing": "URL spoofing",
                "ui spoof": "URL spoofing",
                "ui spoofing": "URL spoofing",
                "off-by-one error": "Off-by-one error",
                "off-by-three": "Off-by-one error",
                "denial of service": "Denial of service",
                "path traversal": "Path traversal",
                "memory corruption": "Memory corruption",
                "buffer error": "Buffer overflow",
                "bad cast": "Bad cast",
                "race": "Race condition",
                "race condition": "Race condition",
                "bad bounds check": "Insufficient validation of untrusted input",
            }
            bug_type = alias_map.get(bug_type.lower() if bug_type.lower() in alias_map else bug_type, bug_type)
            bug_type = alias_map.get(bt_low, bug_type)
        if not desc and inline_desc:
            desc = _clean_old_desc(inline_desc)

        # reference-style prose mention on a Dev channel / edit line: still a
        # finding but almost all fields blank.
        reward_raw, reward_usd, reward_state = parse_reward(reward_tag)
        reporter_raw = _clean_old_reporter(reporter_raw)
        finder, finder_org, finder_note = split_org_and_finder(reporter_raw) if reporter_raw else (None, None, None)
        exploit_wild = bool(re.search(r"exploit for\s+" + re.escape(cve) + r"\s+exists in the wild", re.sub(r"\s+", " ", text), re.I))
        occs.append({
            "cve": cve, "cve_year": cve_year, "is_reference": False, "scope": "chromeos" if old_is_chromeos else "browser",
            "section": "old", "meta_start": m.start(), "reward_raw_raw": reward_tag,
            "bug_id": bug_id, "severity": severity, "start": m.start(), "end": m.end(),
            "index": i, "desc": desc, "bug_type_raw": bug_type, "bug_type": bug_type,
            "bug_family": bug_family(bug_type), "component": component,
            "reporter_raw": reporter_raw, "finder": finder, "finder_org": finder_org,
            "finder_note": finder_note, "reported_date": reported_date,
            "reward_raw": reward_raw, "reward_usd": reward_usd, "reward_state": reward_state,
            "exploit_wild": exploit_wild,
        })
    return occs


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

    # Pre-2017-06 bulletins (and the occasional 2017–2018 post without
    # "Reported by") use older layouts; parse them with a dedicated pass.
    use_old = post["date"] < "2017-06-01" or (post["date"] < "2018-06-01" and "Reported by" not in text)
    if use_old:
        old_occs = parse_old_post(post, release_id, {}, text, tl)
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
            "is_security": len(old_occs) > 0,
            "appearance_count": len(old_occs),
            "unique_cve_count": len({o["cve"] for o in old_occs}),
            "exploit_wild_count": len({o["cve"] for o in old_occs if o["exploit_wild"]}),
            "_occurrences": old_occs,
        }
        return release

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
        # Comma/semicolon-separated CVE lists ("CVE-2023-21162, CVE-2023-21163")
        # do not carry per-CVE metadata; mark as bulk references.
        if i > 0 and re.fullmatch(r"[\s,;]+", pre or ""):
            is_reference = True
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
            elif section in ("security", "default"):
                # For ChromeOS bulletins, fixes outside the browser subsection
                # are OS/third-party fixes, not Chrome browser CVEs.
                scope = "chromeos" if heading_positions else "browser"
            else:
                scope = "browser"
        if "chromeos" in tl and not any(k == "chrome_browser" for _, k in heading_positions):
            scope = "chromeos"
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
            bm = bid_matches[0]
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
        severity = norm_severity(sev_match.group(1)) if sev_match else None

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
        desc_part = re.sub(r"\s*(?:\[(?:NA|N/A|TBD|\$?[0-9,]+)\]\s*)+.*$", "", desc_part, flags=re.I).strip() if re.search(r"\[(?:NA|N/A)\]", desc_part, re.I) else desc_part
        desc_part = re.sub(r"\s+(?:Critical|High|Medium|Low)\s+Fixes(?:\s+for)?\s*$", "", desc_part, flags=re.I).strip()
        desc_part = re.sub(r"\s+Andy Wu\s+Google ChromeOS?\s*$", "", desc_part).strip()
        desc_part = re.sub(r"\s+(?:Giuliana Pritchard|Luis Menezes|Alon Bajayo|Cole Brown|Durga Nallari)\s+Google Chrome\s?OS\s*$", "", desc_part, flags=re.I).strip()
        desc_part = re.sub(r"\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}\s+Google Chrome\s?OS\s*$", "", desc_part).strip()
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

        # For third-party/OS entries where CVE is in prose e.g. "Fixes CVE-... text"
        if o["scope"] != "browser":
            if not desc:
                bug_type = bug_type or "OS/third-party fix"
                bug_type_raw = bug_type
            elif bug_type is None or len(bug_type) > 48 or re.search(
                r"\b(?:impacted|platforms?|kernel|processor|driver|firmware|bootloader|chipset)\b", bug_type, re.I
            ):
                # Prose bullets such as "on impacted AMD platforms" or
                # "in Linux Kernel" are OS/vendor advisories, not a browser
                # vulnerability class.
                if re.search(r"linux\s*kernel", desc, re.I):
                    component = "Linux Kernel"
                bug_type = "OS/third-party fix"
                bug_type_raw = bug_type
                if desc.lower().startswith(("on impacted", "in linux kernel", "fixes ", "fixes for ")):
                    desc = desc if len(desc) <= 110 else desc[:107].rstrip() + "…"
            elif not component and re.search(r"linux\s*kernel", desc or "", re.I):
                component = "Linux Kernel"
        if o["scope"] in ("chromeos", "third_party", "android") and bug_type and len(bug_type.split()) == 1 and re.search(r"linux|kernel|driver|firmware|platform|processor|amd|intel|mali|arm", (desc or "") + " " + bug_type, re.I):
            bug_type = "OS/third-party fix"
            bug_type_raw = bug_type
        if o["scope"] in ("chromeos", "third_party", "android") and bug_type and (
            len(bug_type) > 48 or re.search(r"\b(?:impacted|platforms?|Fixes|Linux Kernel|processor|driver|firmware)\b", bug_type, re.I)
        ):
            bug_type = "OS/third-party fix"
            bug_type_raw = bug_type
        # Reference/bulk list entries carry no per-CVE detail.
        if o["scope"] == "reference":
            desc = ""
            bug_type = None
            component = None
            reporter_raw = None
            finder = finder_org = finder_note = None
            reported_date = None
            reward_raw = None
            reward_usd = None
            reward_state = "unknown"
            bug_id = None
            severity = None
            o.update(desc="", bug_type_raw=None, bug_type=None, bug_family="Unclassified",
                     component=None, reporter_raw=None, finder=None, finder_org=None,
                     finder_note=None, reported_date=None, reward_raw=None, reward_usd=None,
                     reward_state="unknown", bug_id=None, severity=None, exploit_wild=False)
            continue

        # finder + org
        finder, finder_org, finder_note = split_org_and_finder(reporter_raw) if reporter_raw else (None, None, None)
        if finder_org:
            finder_org = re.sub(r"\s+Google Chrome.*$", "", finder_org, flags=re.I).strip(" .,;") or None
            finder_org = re.split(r"\s+(?:The|This|We)\s+[A-Z]", finder_org)[0].strip(" .,;") or None
        if finder and finder_org and finder.lower() == finder_org.lower():
            finder_org = None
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
            "One canonical record per CVE across the full feed from 2008; repeated security-fix listings across Stable, Extended Stable, LTS and ChromeOS releases are retained as appearances.",
            "Rewards are as printed in Chrome release posts (including old \"$X each\" and bare-USD forms). TBD and N/A are preserved; paid reward is the maximum numeric amount disclosed for that CVE.",
            "Finder/org fields are normalized heuristically from free-text 'Reported by' / 'Credit to' / 'Thanks to' strings (pre-2017 posts use the older forms); check the raw reporter text before citing attribution.",
            "Third-party OS/kernel fixes listed in ChromeOS bulletins are tagged scope=third_party or scope=chromeos and are not Chrome browser bugs.",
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
        "description": "Normalized JSON database of Chrome security findings from all Chrome Releases posts (2008 onward).",
        "files": {
            "meta.json": "Build metadata, counts, coverage and notes. generated_at is the feed's last-updated time (deterministic across rebuilds).",
            "bugs.json": "Canonical bug records keyed by CVE with nested release appearances.",
            "bugs-lite.json": "Columnar compact version of bugs.json used by the static UI for fast startup.",
            "releases.json": "All Chrome Releases blog posts in range, chronological ids, versions and CVE ids.",
            "chrome-releases.sqlite": "Relational SQLite mirror of bugs, releases and appearances.",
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
    sqlite_path = None if args.no_sqlite else (args.sqlite or out / "chrome-releases.sqlite")
    print(f"Fetching every Chrome Releases feed entry since {YEAR_START}...")
    posts = fetch_posts(args.feed_cache)
    print(f"Posts kept: {len(posts)} (oldest {min((p['date'] for p in posts), default='-')}, newest {max((p['date'] for p in posts), default='-')})")
    if not posts:
        raise SystemExit("No posts fetched")
    build(posts, out, sqlite_path, FEED_UPDATED["at"])
    print(f"\nWrote {out / 'meta.json'}, bugs.json, releases.json, schema.json" + (f", {sqlite_path.name}" if sqlite_path else ""))


if __name__ == "__main__":
    main()
