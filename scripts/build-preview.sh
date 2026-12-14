#!/usr/bin/env bash
# Creates a candidate in a new local directory. This script never updates a server.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || -z "$1" || -e "$1" || -L "$1" ]]; then
  echo "Usage: bash scripts/build-preview.sh NEW_OUTPUT_DIRECTORY" >&2
  exit 2
fi
export npm_config_offline=true
export RAYON_NUM_THREADS=2
mkdir -- "$1"
out="$(cd "$1" && pwd)"
export WEBSITE_DIST="$out/website" VAULT_DIST="$out/vault"
npm --prefix vault-app run typecheck
npm --prefix vault-app run verify:offline
npm --prefix website run build -- --outDir "$WEBSITE_DIST"
npm --prefix vault-app run build -- --outDir "$VAULT_DIST"
node vault-app/scripts/check-wasm.mjs "$VAULT_DIST"
python3 -B scripts/check-pages.py
node scripts/check-preview.mjs
python3 -B scripts/test_release_manifest.py
node scripts/release-manifest.mjs --preview --json > "$out/candidate.json"
node scripts/release-manifest.mjs --check "$out/candidate.json" --json >/dev/null
mv -- "$out/candidate.json" "$out/manifest.json"
sha256sum "$out/manifest.json"
