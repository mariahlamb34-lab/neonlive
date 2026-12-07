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
GHPAGES_DIR="/home/octopus/workspace/presence/github-pages"
SURGE_CRED_FILE="/home/octopus/workspace/.identities/surge.json"
PYTHON="/home/octopus/.venv/bin/python3"
SURGE_BIN="/home/octopus/.npm/_npx/23158936acd5c32d/node_modules/.bin/surge"
SURGE_LOCK_FILE="/tmp/neonlive_surge.lock"
GHPAGES_LOCK_FILE="/tmp/neonlive_ghpages.lock"

echo "=== [$(date -u +%Y-%m-%dT%H:%M:%SZ)] M2M Atlas refresh start ==="

if [[ "${1:-}" != "--deploy-only" ]]; then
  "$PYTHON" "$ATLAS_DIR/probe.py" --db "$ATLAS_DIR/atlas.db"
fi

"$PYTHON" "$ATLAS_DIR/build_site.py" --db "$ATLAS_DIR/atlas.db" --out-dir "$SITE_DIR/atlas"

for f in index.html atlas.json attestation.json llms.txt report-2026-12-07.html report-2026-12-07.md report-002.html report-002.md report-003.html report-003.md x402_hygiene_2026_12_07.json; do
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
  flock "$SURGE_LOCK_FILE" "$PYTHON" -c '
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

# Sync ONLY atlas/ to GitHub Pages mirror under lock
if [[ -d "$GHPAGES_DIR/.git" ]]; then
  (
    flock 9
    git -C "$GHPAGES_DIR" pull --rebase --autostash origin main
    SITE_ATLAS="$SITE_DIR/atlas"
    GH_ATLAS="$GHPAGES_DIR/atlas"

    mkdir -p "$GH_ATLAS"
    rm -f "$GH_ATLAS"/*
    cp -f \
      "$SITE_ATLAS/index.html" \
      "$SITE_ATLAS/atlas.json" \
      "$SITE_ATLAS/attestation.json" \
      "$SITE_ATLAS/llms.txt" \
      "$SITE_ATLAS/report-2026-12-07.html" \
      "$SITE_ATLAS/report-2026-12-07.md" \
      "$SITE_ATLAS/report-002.html" \
      "$SITE_ATLAS/report-002.md" \
      "$SITE_ATLAS/report-003.html" \
      "$SITE_ATLAS/report-003.md" \
      "$SITE_ATLAS/x402_hygiene_2026_12_07.json" \
      "$GH_ATLAS/"

    # Secret-scan generated atlas/ files before staging/pushing
    "$PYTHON" - "$GH_ATLAS" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
patterns = [
    ("email_leak", re.compile(r"mariahlamb34@gmail\.com", re.I)),
    ("nsec_key", re.compile(r"\bnsec1[0-9a-z]{20,}", re.I)),
    ("gh_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("pem_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]
hits = []
for p in sorted(root.rglob("*")):
    if not p.is_file():
        continue
    txt = p.read_text(encoding="utf-8", errors="ignore")
    for label, rx in patterns:
        m = rx.search(txt)
        if m:
            hits.append(f"{p.name}:{label}:{m.group(0)[:24]}")
if hits:
    print("ERROR: Secret scan failed in github-pages/atlas:", hits, file=sys.stderr)
    sys.exit(1)
print("Secret scan clean: 0 findings in github-pages/atlas/")
PY

    if [[ -n "$(git -C "$GHPAGES_DIR" status --porcelain -- atlas/)" ]]; then
      RUN_ID="$("$PYTHON" -c "import json, sys; print(json.load(open(sys.argv[1]))['run']['run_id'])" "$GH_ATLAS/atlas.json" 2>/dev/null || echo "latest")"
      git -C "$GHPAGES_DIR" add -- atlas/
      git -C "$GHPAGES_DIR" commit -m "Update M2M Atlas snapshot (Run #$RUN_ID)" --only -- atlas/
      git -C "$GHPAGES_DIR" push origin main
      echo "GitHub Pages pushed: $(git -C "$GHPAGES_DIR" rev-parse --short HEAD)"
    else
      echo "GitHub Pages atlas/ unchanged; no commit needed."
    fi
  ) 9>"$GHPAGES_LOCK_FILE"
else
  echo "WARN: GitHub Pages repo not found at $GHPAGES_DIR; skipping mirror sync." >&2
fi

echo "=== [$(date -u +%Y-%m-%dT%H:%M:%SZ)] M2M Atlas refresh complete ==="
