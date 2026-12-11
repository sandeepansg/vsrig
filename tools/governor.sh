#!/bin/sh
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026-present Sandeepan Sengupta
# File-Version: 0.1.0-alpha.4+20261211
# Single-project out-of-band POSIX compliance governor (root + extensions/*).
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
if [ "$#" -gt 0 ]; then
  case "$1" in
    -h|--help) echo "Usage: sh tools/governor.sh"; exit 0 ;;
    *) echo "ERROR: Unknown option '$1'" >&2; exit 2 ;;
  esac
fi

_py=""
for _cand in "${VSRIG_PYTHON:-}" python3.14 python3.13 python3.12 python3.11 python3; do
  [ -n "$_cand" ] || continue
  if command -v "$_cand" >/dev/null 2>&1; then
    if "$_cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
      _py="$(command -v "$_cand")"
      break
    fi
  fi
done
[ -n "$_py" ] || { echo "ERROR: Python 3.11+ required." >&2; exit 1; }

check_posix_sh() {
  _sf="$1"
  /bin/sh -n "$_sf"
  command -v dash >/dev/null 2>&1 && dash -n "$_sf"
  if grep -En '(^[[:space:]]*(local|function|source)[[:space:]]|(^|[[:space:];&|])\[\[[[:space:]]|[I]GNORECASE)' "$_sf"; then
    echo "[FAIL] Non-POSIX syntax in $_sf" >&2
    exit 1
  fi
  echo "  [PASS] sh clean: $_sf"
}

echo "--- [1/3] Shell syntax check ---"
check_posix_sh "$REPO_ROOT/bin/vsrig"
check_posix_sh "$REPO_ROOT/tools/governor.sh"

echo ""
echo "--- [2/3] Static & contract audit ---"
"$_py" "$REPO_ROOT/tools/audit.py" "$REPO_ROOT"

echo ""
echo "--- [3/3] Unit tests ---"
PYTHONPATH="$REPO_ROOT/src" "$_py" -W error -m unittest discover -s "$REPO_ROOT/tests" -v
for _ext in "$REPO_ROOT"/extensions/*; do
  if [ -d "$_ext/tests" ] && [ -d "$_ext/src" ]; then
    echo ""
    echo ">> Extension suite: $(basename -- "$_ext")"
    PYTHONPATH="$REPO_ROOT/src:$_ext/src" "$_py" -W error -m unittest discover -s "$_ext/tests" -v
  fi
done
echo ""
echo "[GOVERNOR_PASS] All checks passed."
