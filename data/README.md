# Data layout

Generated files live in `site/data/` because GitHub Pages serves the site from `site/`.

| File | What it is |
| --- | --- |
| `site/data/meta.json` | Build time, date range, counts, coverage and notes |
| `site/data/bugs.json` | Canonical bug records keyed by CVE, with nested release appearances |
| `site/data/bugs-lite.json` | Compact columnar rows used by the browser UI |
| `site/data/releases.json` | Every Chrome Releases post in the range, with versions and CVE ids |
| `site/data/chrome-releases.sqlite` | SQLite mirror (tables `bugs`, `releases`, `appearances`, `release_cves`) |
| `site/data/schema.json` | Field documentation |
| `site/data/schema.sql` | SQLite DDL |

## Grouping model

- **Bug type** is the vulnerability class printed after the CVE, e.g. `Use after free`, normalized for case and common aliases (`Race` → `Race condition`, `Out-of-bounds read` → `Out of bounds read`).
- **Component** is the product area after ` in `, e.g. `Tint`, `V8`, `ANGLE`.
- **Bug family** is a coarse roll-up of type (Memory & concurrency, Access & policy, Input & crypto, Disclosure, Logic & implementation, Other).
- **Finder** is the normalized name from the `Reported by …` line. **Organisation** is parsed from `from/at/of` or a parenthesised affiliation. The untouched `reporter_raw` is always kept.
- **Reward** is the bracketed field before the bug id. `paid` has a numeric `reward_usd`; `TBD` and `N/A` are preserved as states.
- **Scope**: `browser` for Chrome browser fixes, `third_party` for OS/kernel fixes in ChromeOS bulletins, `chromeos` for ChromeOS-platform fixes, `reference` for CVEs printed only in an `And also:` list or comma-separated bulk list. The UI defaults to browser.
- **Appearance**: one listing of a CVE in a release bulletin. A CVE listed in Chrome Desktop, Extended Stable, LTS and ChromeOS is one bug with several appearances.

## Example SQL

```sql
-- Findings by bug type in the browser scope
SELECT bug_type, COUNT(*) AS n
FROM bugs
WHERE scope = 'browser'
GROUP BY bug_type
ORDER BY n DESC;

-- Top paid finders
SELECT finder, COUNT(*) AS bugs, SUM(reward_usd) AS usd
FROM bugs
WHERE scope = 'browser' AND reward_state = 'paid'
GROUP BY finder
ORDER BY usd DESC
LIMIT 15;

-- Which releases listed a CVE
SELECT r.date, r.title, r.channel, r.platform
FROM appearances a JOIN releases r ON r.id = a.release_id
WHERE a.cve = 'CVE-2026-153134'
ORDER BY r.date;

-- Explorer: one row per CVE with first and last listing
SELECT cve, severity, bug_type, component, finder, finder_org,
       reported_date, reward_state, reward_usd, first_release_date, appearances_count
FROM bugs
WHERE scope = 'browser' AND bug_type = 'Use after free'
ORDER BY reward_usd DESC NULLS LAST
LIMIT 50;
```

## Updating

```bash
pip install beautifulsoup4
python scripts/build_db.py          # fetches the public Atom feed, rebuilds site/data
python scripts/check_db.py          # invariant + spot checks
```

The fetch walks the entire public feed back to the first post in 2008, so the ledger
grows automatically as new Chrome Releases posts appear. Commit the refreshed `site/data` files;
the static site needs no server code.
