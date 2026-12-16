# DevSecOps pipeline

```
push / PR ──► CI (data • pip-audit • hadolint • container scan/smoke • CodeQL • gitleaks • dependency review)
push site/** ──► Pages deploy (OIDC, least privilege)
05:40 + 17:40 UTC ──► refresh database ──► validate ──► commit only if changed ──► Pages deploy
```

## Workflows

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | push, PR, manual | Data invariants, live-feed drift check, `pip-audit`, hadolint, build container, read-only smoke test, Trivy image + config SARIF upload, HIGH/CRITICAL gate, CodeQL for JS + Python, gitleaks, |
| `.github/workflows/dependency-review.yml` | PR | Blocks PRs introducing high-severity vulnerable dependencies or AGPL/GPL-3.0 licenses |
| `.github/workflows/update-data.yml` | 05:40 & 17:40 UTC, manual | Rebuilds the database from the public Chrome Releases feed, validates it, commits only when the data changed, writes a job summary |
| `.github/workflows/pages.yml` | push to `site/**`, manual | Deploys `site/` to GitHub Pages through OIDC |
| `.github/workflows/publish-image.yml` | `v*` tags, manual | Builds multi-arch image to GHCR with provenance + SBOM, keyless cosign signature, build-provenance attestation and a Trivy gate |

All `uses:` references are pinned by full commit SHA with a version comment.
All checkouts use `persist-credentials: false`. Top-level permissions are read-only;
the refresh job is the only one with `contents: write`, and only on non-fork runs.

## Refresh action details

`update-data.yml`:

1. Installs `requirements.lock` with `--require-hashes --no-deps`.
2. Runs `python scripts/build_db.py` (public Atom feed → JSON + SQLite).
3. Runs `python scripts/check_db.py` (CVE uniqueness, appearance counts, SQLite
   parity, spot checks for the example post and the exploit-in-the-wild flag).
4. Checks `git diff -- site/data`. If nothing changed, it stops without a commit.
5. Commits as `github-actions[bot]` with a body containing range, counts, a
   truncated SQLite SHA-256 and the trigger reason; pulls with rebase; pushes
   normally (never force-push).
6. Appends a Markdown summary to the Actions job summary.

Scheduled runs on forks are skipped (`github.event.repository.fork == false`).
Manual `workflow_dispatch` accepts an optional reason that goes into the commit body.

## Beyond GitHub (container deployment)

```bash
make docker-build
make docker-test          # runs read-only with dropped caps, checks headers + data
make docker-run           # http://127.0.0.1:8080
docker compose up -d      # same flags via Compose
```

Image details:

- multi-stage: pinned Python builder → unprivileged nginx runtime
- non-root UID 101, `--read-only` friendly (`/tmp` tmpfs only)
- strict security headers at the edge (`deploy/security-headers.conf`), body and
  connection limits in `deploy/nginx-main.conf`
- data files built and validated during image build as well as in CI, so the
  container serves a consistent dataset even when the host has no network
- `/healthz` endpoint for probes

`publish-image.yml` handles registry publishing on version tags: GHCR login with
the scoped `GITHUB_TOKEN`, multi-arch build (`linux/amd64,linux/arm64`) with
BuildKit `provenance: mode=max` and `sbom: true`, keyless cosign signature on
the digest, GitHub build-provenance attestation pushed to the registry, a
CycloneDX SBOM artifact, and a HIGH/CRITICAL Trivy gate before the run is
considered successful. The regular CI workflow never pushes images or needs
registry credentials.

Verify a pulled image:

```bash
cosign verify ghcr.io/prashantstha17/chrome-security-ledger:latest \
  --certificate-identity-regexp '^https://github.com/prashantstha17/chrome-security-ledger/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/prashantstha17/chrome-security-ledger:latest --repo prashantstha17/chrome-security-ledger
```

Kubernetes starter manifests live in `deploy/k8s/` (non-root UID 101, read-only
root filesystem, dropped capabilities, seccomp RuntimeDefault, no service-account
token, memory-backed `/tmp`, default-deny egress NetworkPolicy).
