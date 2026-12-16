#!/usr/bin/env bash
# Smoke-test the container image: headers, static assets, data files and SPA.
set -euo pipefail
IMAGE="${1:-chrome-security-ledger:local}"
PORT="${2:-18080}"
C="csl-smoke-$$"
cleanup() { docker rm -f "$C" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$C" -p "127.0.0.1:${PORT}:8080" \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL --security-opt no-new-privileges:true "$IMAGE" >/dev/null

for i in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/healthz" | grep -q ok; then break; fi
  sleep 0.3
done

base="http://127.0.0.1:${PORT}"
check_code() { local code; code=$(curl -s -o /dev/null -w '%{http_code}' "$base$1"); if [ "$code" != "$2" ]; then echo "FAIL $1 expected $2 got $code"; exit 1; fi; }
check_code / 200
check_code /index.html 200
check_code /assets/app.js 200
check_code /assets/styles.css 200
check_code /assets/vendor/d3-hierarchy.min.js 200
check_code /data/meta.json 200
check_code /data/bugs-lite.json 200
check_code /data/bugs.json 200
check_code /data/releases.json 200
check_code /data/chrome-releases-2026.sqlite 200
check_code /healthz 200
check_code /.git/config 404
check_code /does-not-exist 200   # SPA shell fallback

headers=$(curl -sI "$base/")
for h in "content-security-policy" "x-content-type-options: nosniff" "x-frame-options: deny" "referrer-policy" "permissions-policy" "cross-origin-opener-policy" "strict-transport-security"; do
  echo "$headers" | grep -qi "^${h}" || { echo "FAIL missing header: $h"; echo "$headers"; exit 1; }
done
if echo "$headers" | grep -qiE '^server:.*nginx/[0-9]'; then echo "FAIL server version leaked"; echo "$headers"; exit 1; fi

# JSON is valid and has expected shape
curl -fsS "$base/data/meta.json" | python3 -c 'import json,sys; m=json.load(sys.stdin); assert m["counts"]["bugs_total"]>4000; print("meta ok", m["counts"]["bugs_total"])'
# CSS/JS are served as first-party only; no inline style attributes in shell
if curl -fsS "$base/index.html" | grep -q 'style='; then echo "FAIL inline style in index.html"; exit 1; fi
echo "smoke test passed for $IMAGE"
