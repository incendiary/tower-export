#!/bin/bash
# Runs the extractor and checks the Phase 0 Verifier conditions. bash 3.2 safe.
# Usage: verify.sh (no arguments). Output folder: set TOWER_OUT_DIR (default ~/Tower Exports).
# Needs Python 3.11+: set PYTHON to override python3.
[ "$#" -eq 0 ] || { echo "usage: verify.sh" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
OUTDIR="${TOWER_OUT_DIR:-$HOME/Tower Exports}"
OUT="$OUTDIR/tool_export.json"
MS="$HOME/Library/Application Support/MobileSync/Backup"
PY="${PYTHON:-python3}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
fail=0
ok()  { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }

# -L follows a symlinked Backup or device folder; /usr/bin/stat avoids a GNU stat on PATH
snap_ms() { find -L "$MS" -type f -exec /usr/bin/stat -f '%N|%z|%m' {} + 2>/dev/null | sort; \
            find -L "$MS" -maxdepth 2 -type f \( -name 'Manifest.*' -o -name 'Info.plist' -o -name 'Status.plist' \) \
              -exec shasum -a 256 {} + 2>/dev/null | sort; }
mtime()   { [ -f "$OUT" ] && /usr/bin/stat -f %m "$OUT" || echo 0; }

"$PY" -c "import sys; sys.exit(sys.version_info < (3, 11))" || { echo "FAIL  need Python 3.11+ (set PYTHON=/path/to/python3)"; exit 1; }
snap_ms > "$T/ms.before"
[ -s "$T/ms.before" ] || { echo "FAIL  cannot read MobileSync (Full Disk Access?); 'unchanged' would be meaningless"; exit 1; }
prev="$(mtime)"
sizes_before="$(ls -A "$OUTDIR" | sort)"

"$PY" -I "$HERE/extract_tower_export.py" --out-dir "$OUTDIR"
rc=$?
[ "$rc" -eq 0 ] && ok "script exit 0" || bad "script exit $rc"

[ -s "$OUT" ] && ok "output exists and is non-empty" || bad "output missing or empty"
now="$(mtime)"
if [ "$prev" = 0 ]; then ok "first run, no previous copy"
elif [ "$now" -gt "$prev" ]; then ok "modified time newer than previous copy"
else echo "NOTE  STALE: modified time not newer (same backup as the last run, or not refreshed)"; fi

snap_ms > "$T/ms.after"
cmp -s "$T/ms.before" "$T/ms.after" && ok "MobileSync unchanged" || bad "MobileSync CHANGED"
grep -q rendapp "$HERE/extract_tower_export.py" && bad "script references rendapp" || ok "script never references rendapp"
extra="$(ls -A "$OUTDIR" | sort | grep -vxF -e tool_export.json | grep -vxFf <(echo "$sizes_before") )"
[ -z "$extra" ] && ok "no stray files in Tower Exports" || bad "unexpected files: $extra"

[ "$fail" -eq 0 ] && echo "VERIFIER: PASS" || echo "VERIFIER: FAIL"
exit "$fail"
