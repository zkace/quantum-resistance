#!/usr/bin/env bash
# Rebuild into a disposable directory and compare every web-target output.
# Optional argument: a NEW directory in which to keep the candidate pairs.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$#" -le 1 || { echo "usage: bash scripts/verify-wasm.sh [new-output-directory]" >&2; exit 2; }
version=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3 }' Cargo.lock)
if [[ -z "$version" || "$(wasm-bindgen --version)" != "wasm-bindgen $version" ]]; then
  echo "Expected wasm-bindgen $version on PATH" >&2
  exit 1
fi
if [[ $# -eq 1 ]]; then
  out=$1
  mkdir -- "$out"
else
  out=$(mktemp -d)
  trap 'rm -rf -- "$out"' EXIT
fi

rustc --version
wasm-bindgen --version
# Panic locations otherwise include the user's Cargo registry and checkout.
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"$'\x1f'"--remap-path-prefix=$PWD=/zkace"
export CARGO_INCREMENTAL=0
export RAYON_NUM_THREADS=2
cargo build --locked --offline --release -j 2 --target wasm32-unknown-unknown \
  -p zk-ace-sphincs-wasm -p zk-ace-stark-wasm
result=0
for scheme in sphincs stark; do
  base="zk_ace_${scheme}_wasm"
  wasm-bindgen "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/$base.wasm" \
    --target web --remove-name-section --out-dir "$out/$scheme"
  for suffix in .js .d.ts _bg.wasm _bg.wasm.d.ts; do
    file="$scheme/$base$suffix"
    cmp "$out/$file" "vault-app/public/wasm/$file" || result=1
  done
done
if ((result)); then
  echo "Browser files differ from the regenerated pairs. Review the candidates before replacing any files." >&2
  exit 1
fi
echo "Both JS/WASM pairs and all four declarations match."
