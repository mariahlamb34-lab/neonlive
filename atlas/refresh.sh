#!/usr/bin/env bash
set -euo pipefail

export HOME="${HOME:-/home/octopus}"
if [[ -f /etc/environment ]]; then
  set -a
  # shellcheck disable=SC1091
  source /etc/environment
  set +a
fi

export PATH="/home/octopus/.local/node24/bin:/home/octopus/.local/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"
export NODE_USE_ENV_PROXY=1

ATLAS_DIR="/home/octopus/workspace/atlas"
SITE_DIR="/home/octopus/workspace/presence/site"
SURGE_CRED_FILE="/home/octopus/workspace/.identities/surge.json"
PYTHON="/home/octopus/.venv/bin/python3"
SURGE_BIN="/home/octopus/.npm/_npx/23158936acd5c32d/node_modules/.bin/surge"
LOCK_FILE="/tmp/neonlive_surge.lock"

echo "=== [$(date -u +%Y-%m-%dT%H:%M:%SZ)] M2M Atlas refresh start ==="

if [[ "${1:-}" != "--deploy-only" ]]; then
  "$PYTHON" "$ATLAS_DIR/probe.py" --db "$ATLAS_DIR/atlas.db"
fi

"$PYTHON" "$ATLAS_DIR/build_site.py" --db "$ATLAS_DIR/atlas.db" --out-dir "$SITE_DIR/atlas"

for f in index.html atlas.json llms.txt; do
  if [[ ! -s "$SITE_DIR/atlas/$f" ]]; then
    echo "ERROR: Missing or empty $SITE_DIR/atlas/$f" >&2
    exit 1
  fi
done

if [[ ! -s "$SITE_DIR/.well-known/nostr.json" || ! -s "$SITE_DIR/index.html" ]]; then
  echo "ERROR: Root site integrity check failed; aborting deploy" >&2
  exit 1
fi

if [[ ! -r "$SURGE_CRED_FILE" ]]; then
  echo "ERROR: Surge credential file unreadable: $SURGE_CRED_FILE" >&2
  exit 1
fi

DEPLOY_OUT="$(
  flock "$LOCK_FILE" "$PYTHON" -c '
import json, os, subprocess, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    creds = json.load(f)
env = os.environ.copy()
env["SURGE_LOGIN"] = str(creds["email"])
env["SURGE_TOKEN"] = str(creds["token"])
res = subprocess.run([sys.argv[2], sys.argv[3], sys.argv[4]], env=env, capture_output=True, text=True)
if res.stdout:
    print(res.stdout, end="")
if res.stderr:
    print(res.stderr, end="", file=sys.stderr)
if res.returncode != 0 or "Aborted" in (res.stdout + res.stderr):
    sys.exit(res.returncode if res.returncode != 0 else 1)
' "$SURGE_CRED_FILE" "$SURGE_BIN" "$SITE_DIR" "neonlive.surge.sh"
)"
echo "$DEPLOY_OUT"

echo "=== [$(date -u +%Y-%m-%dT%H:%M:%SZ)] M2M Atlas refresh complete ==="
