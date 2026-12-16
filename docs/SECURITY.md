# Security policy & DevSecOps notes

## Reporting a vulnerability

This repository contains no server-side application code: it is a static site
(`site/`) plus a data build script (`scripts/build_db.py`). If you find a security
issue in the site code, the container configuration or the build pipeline, please
open a private GitHub security advisory ("Report a vulnerability") rather than a
public issue. If the issue is in a **Chrome CVE** listed in the data, report it to
Google through the [Chromium issue tracker](https://issues.chromium.org/) or the
[Chrome VRP](https://g.co/chrome/vrp); this ledger only mirrors public posts.

## Hardening summary

| Layer | Control |
| --- | --- |
| Runtime image | `nginx-unprivileged` (UID 101, non-root), no shell tools needed at runtime, Alpine base |
| Runtime flags | `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=16m`, `--cap-drop ALL`, `no-new-privileges`, `pids_limit`, memory/CPU caps, loopback-only port publish in Compose |
| Headers | strict CSP (`default-src 'self'`, no inline styles/scripts), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP/CORP/COEP, HSTS; `server_tokens off` |
| Supply chain | base images pinned by tag **and** digest; Python dependencies installed from `requirements.lock` with `--require-hashes`; GitHub Actions pinned by full commit SHA; optional GHCR publish with BuildKit provenance, SBOM, keyless cosign signature and attestation |
| CI | data invariants, live-feed drift check, `pip-audit`, hadolint, Docker build, read-only smoke test, Trivy image + config scans with SARIF upload, HIGH/CRITICAL gate, CodeQL (JS + Python), gitleaks, dependency review on PRs |
| Workflow permissions | top-level `contents: read`; only the refresh job opts into `contents: write`; Pages deploy uses OIDC (`pages: write`, `id-token: write`); `persist-credentials: false` on all checkouts |
| Data automation | scheduled refresh rebuilds from the public Atom feed, validates, and only then commits a signed-off commit; no force push; concurrency group prevents races |
| Static site | self-hosted fonts; no runtime requests except the opt-in **Check for new** JSONP call to `chromereleases.googleblog.com`; strict CSP allowing only that script origin; `esc()` on every data-derived string before `innerHTML` |

## Client-side "Check for new" (local only)

The header button runs entirely in the visitor's browser. It loads the public Chrome
Releases feed through a JSONP `<script>` tag (Google's feed has no CORS headers, so JSONP
is the only no-backend option), parses new bulletins client-side and stores results in
`localStorage` (keys `csl-live-bugs`, `csl-fresh-cves`, `csl-last-check`, `csl-today-posts`).
It never writes to GitHub, never sends data anywhere, and can be cleared from the **Data**
tab ("Clear local additions"). The feed HTML is stripped of its inline style/event
attributes before parsing so the page CSP stays clean.

## Why those refresh intervals

Chrome release bulletins are published on weekdays, typically in the late
afternoon/evening UTC, with occasional Monday posts and out-of-band emergency
updates. The refresh workflow runs:

- **05:40 UTC daily** — catches the previous day's posts while the feed is quiet.
- **17:40 UTC daily** — catches same-day posts.

Off-minute crons are used because GitHub schedules landing on `:00` are the most
delayed/dropped. A manual `workflow_dispatch` covers emergency releases. If you
want a slower cadence, keep only the `05:40` line; if you want near-real-time
during release windows, add `40 19 * * 2-5` (Tue–Fri evening UTC). Each run
costs a few seconds of Actions time and a commit only when data actually changed.

## What is *not* covered

- The SQLite file is a download artifact; the UI does not open it in the browser.
- GitHub Pages cannot set response headers, so the CSP there comes from the
  `<meta http-equiv>` tag and frame-ancestors protection is not available on
  Pages (use the container/Compose deployment if you need header-level controls).
- Data accuracy is bounded by what Google prints. Compact Extended Stable
  listings sometimes omit title, finder and bounty; those fields remain blank.
