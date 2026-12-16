#!/usr/bin/env python3
"""Sanity checks for the generated Chrome Security Ledger data.

Run after scripts/build_db.py:
    python scripts/check_db.py
"""
from __future__ import annotations

import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Supports both layouts this script ships in:
#   upstream repo:      <root>/site/data
#   embedded t1pwebsite: <root>/data  (chrome-linux-tracker/)
if (ROOT / "site" / "data" / "meta.json").exists():
    DATA = ROOT / "site" / "data"
elif (ROOT / "data" / "meta.json").exists():
    DATA = ROOT / "data"
else:
    DATA = ROOT / "site" / "data"


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    raise SystemExit(1)


def main() -> None:
    meta = json.loads((DATA / "meta.json").read_text())
    bugs = json.loads((DATA / "bugs.json").read_text())
    lite = json.loads((DATA / "bugs-lite.json").read_text())
    releases = json.loads((DATA / "releases.json").read_text())

    # ── Core invariants ──────────────────────────────────────────────
    cves = [b["cve"] for b in bugs]
    if len(cves) != len(set(cves)):
        fail("duplicate canonical CVE in bugs.json")
    if len(lite["rows"]) != len(bugs):
        fail("bugs-lite row count differs from bugs.json")
    if len(lite["fields"]) != len(lite["rows"][0]):
        fail("bugs-lite column count mismatch")

    rel_ids = {r["id"] for r in releases}
    if len(rel_ids) != len(releases):
        fail("duplicate release id")
    if sorted(rel_ids) != list(range(1, len(releases) + 1)):
        fail("release ids are not a dense chronological sequence")

    total_apps = 0
    for b in bugs:
        if not b["cve"].startswith("CVE-"):
            fail(f"bad CVE id {b['cve']!r}")
        if b["appearances_count"] != len(b["appearances"]):
            fail(f"{b['cve']}: appearances_count != len(appearances)")
        total_apps += len(b["appearances"])
        for a in b["appearances"]:
            if a["release_id"] not in rel_ids:
                fail(f"{b['cve']}: appearance references missing release {a['release_id']}")
        if b["scope"] not in ("browser", "chromeos", "third_party", "android", "reference"):
            fail(f"{b['cve']}: unknown scope {b['scope']!r}")
        if b["severity"] not in (None, "Critical", "High", "Medium", "Low"):
            fail(f"{b['cve']}: unknown severity {b['severity']!r}")
        if b["reward_state"] not in ("paid", "tbd", "na", "unknown"):
            fail(f"{b['cve']}: unknown reward_state {b['reward_state']!r}")
        if b["reward_state"] == "paid" and not isinstance(b["reward_usd"], (int, float)):
            fail(f"{b['cve']}: paid reward without numeric reward_usd")
        if b["reward_state"] != "paid" and b["reward_usd"] is not None:
            fail(f"{b['cve']}: non-paid reward has reward_usd")

    if total_apps != meta["counts"]["appearances_total"]:
        fail("meta appearances_total mismatch")
    if len(bugs) != meta["counts"]["bugs_total"]:
        fail("meta bugs_total mismatch")
    if len(releases) != meta["counts"]["releases_all"]:
        fail("meta releases_all mismatch")

    # ── Spot checks against the example post from the brief ──────────
    by_cve = {b["cve"]: b for b in bugs}
    example = by_cve.get("CVE-2026-153134")
    if not example:
        fail("example CVE-2026-153134 missing")
    if (
        example["bug_type"] != "Use after free"
        or example["component"] != "Tint"
        or example["severity"] != "Critical"
        or example["finder"] != "Zhenpeng (Leo) Lin"
        or example["finder_org"] != "depthfirst"
        or example["reward_usd"] != 10000
        or example["reported_date"] != "2026-11-22"
    ):
        fail(f"example CVE parsed incorrectly: {example}")

    sw = by_cve.get("CVE-2026-3909")
    if not sw or not sw["exploit_wild"]:
        fail("exploit-in-the-wild flag missing on CVE-2026-3909")

    # Historical spot checks across the full feed (2008+).
    hist = by_cve.get("CVE-2012-5145")
    if not hist or hist["severity"] != "High" or hist["reward_usd"] != 1000 or hist["bug_type"] != "Use after free":
        fail(f"historical CVE-2012-5145 parsed incorrectly: {hist}")
    old = by_cve.get("CVE-2009-1441")
    if not old or old["severity"] != "Critical":
        fail(f"historical CVE-2009-1441 severity missing: {old}")
    if meta["range"]["first_release"] >= "2010-01-01":
        fail("dataset does not reach the early Chrome Releases history")
    if len(releases) < 6000:
        fail("expected the full Chrome Releases feed history (6000+ posts)")

    # ── SQLite mirror consistency ────────────────────────────────────
    db_path = DATA / "chrome-releases.sqlite"
    if db_path.exists():
        con = sqlite3.connect(db_path)
        q = lambda sql: con.execute(sql).fetchone()[0]
        if q("select count(*) from bugs") != len(bugs):
            fail("sqlite bugs count mismatch")
        if q("select count(*) from releases") != len(releases):
            fail("sqlite releases count mismatch")
        if q("select count(*) from appearances") != total_apps:
            fail("sqlite appearances count mismatch")
        if q("select count(*) from bugs b where not exists (select 1 from appearances a where a.cve=b.cve)") != 0:
            fail("sqlite bug without appearance")
        con.close()

    # ── Informational summary ────────────────────────────────────────
    print(f"OK  {len(releases)} releases · {len(bugs)} canonical CVEs · {total_apps} appearances")
    scope = Counter(b["scope"] for b in bugs)
    print("    scope:", dict(scope))
    print(f"    paid bounties: {meta['counts']['bugs_with_paid_reward']} CVEs · ${meta['counts']['total_reward_usd']:,.0f}")
    print(f"    exploited in the wild: {meta['counts']['bugs_exploit_wild']}")
    print("    top bug types:", ", ".join(f"{k} ({v})" for k, v in Counter(b["bug_type"] for b in bugs if b["scope"] == "browser").most_common(6)))


if __name__ == "__main__":
    main()
