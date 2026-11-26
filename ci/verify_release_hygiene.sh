#!/usr/bin/env bash
set -euo pipefail

BIN="target/release/sim-cli"
cargo build --release --locked -p sim-cli

echo "[1/3] Checking release binary for unstripped debug notices..."
if file "$BIN" | grep -qi "not stripped"; then
  echo "FATAL: Release binary is not stripped!" >&2
  exit 1
fi

echo "[2/3] Scanning release binary strings for unremapped host path leaks..."
  echo "FATAL: Unremapped host filesystem path leaked into release binary!" >&2
  exit 1
fi

echo "[3/3] Verifying workspace publish=false, zero OSS licenses, and proprietary headers..."
python3 - <<'PY'
import glob, pathlib, re, sys


for toml_path in sorted(glob.glob("crates/*/Cargo.toml")):
    txt = pathlib.Path(toml_path).read_text()
    if not re.search(r'^\s*publish\s*=\s*false\s*$', txt, re.M):
        sys.exit(f"FATAL: {toml_path} does not enforce publish = false")
    if re.search(r'^\s*license(-file)?\s*=', txt, re.M):
        sys.exit(f"FATAL: {toml_path} must not declare an OSS license field")

for rs_path in sorted(pathlib.Path("crates").rglob("*.rs")):
    lines = rs_path.read_text().splitlines()
    if not lines or lines[0] != HEADER:
        sys.exit(f"FATAL: Missing proprietary header in {rs_path}")

print("PASS: All workspace manifests enforce publish=false, zero OSS licenses, and proprietary headers.")
PY

echo "PASS: Release binary hygiene, path-strip, and proprietary compliance verified."
