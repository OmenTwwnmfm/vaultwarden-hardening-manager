#!/usr/bin/env bash
# [25] keeps invalid selection input in its current prompt and still honors confirmation.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export VH_STATE="$T/state" VH_CHANGES="$T/changes" VH_LOG=/dev/null
mkdir -p "$VH_CHANGES"
# Loading the read-only list command defines the UI functions without modifying records.
# shellcheck source=scripts/vh-changes.sh
source scripts/vh-changes.sh list >/dev/null

id1=20261128-010203-101
id2=20261128-010203-102
for id in "$id1" "$id2"; do
  mkdir -p "$VH_CHANGES/$id"
  printf 'ID=%s\nTIME=2026-11-28 01:02:03\nDESC=test %s\nHOOKS=\n' "$id" "$id" >"$VH_CHANGES/$id/meta"
  printf 'applied\n' >"$VH_CHANGES/$id/status"
  : >"$VH_CHANGES/$id/files.tsv"
done
load_list
[[ ${#CHG_LIST[@]} == 2 && ${CHG_LIST[0]} == "$id2" ]] || { echo 'FAIL could not load fixture records' >&2; exit 1; }

confirm_yes() { printf '%s\n' "$1" >"$T/confirm"; return "${CONFIRM_RC:-1}"; }
change_rollback() { printf '%s\n' "$1" >"$T/rollback"; }

# Invalid index retries; the valid index reaches the ordinary confirmation prompt.
do_rollback <<'EOF' >/dev/null 2>&1
bad
1
EOF
grep -Fq "$id2" "$T/confirm" || { echo 'FAIL rollback index did not retry to a valid selection' >&2; exit 1; }
[[ ! -e $T/rollback ]] || { echo 'FAIL declined rollback changed a record' >&2; exit 1; }

CONFIRM_RC=0 do_rollback <<'EOF' >/dev/null 2>&1
0001
EOF
[[ $(<"$T/rollback") == "$id2" ]] || { echo 'FAIL leading-zero rollback index did not remain decimal' >&2; exit 1; }

delete_ids() { printf '%s\n' "$@" >"$T/delete"; }
delete_menu <<'EOF' >/dev/null 2>&1
x
1
3 99
02
EOF
[[ $(<"$T/delete") == $'序号 02\n'"$id1" ]] || { echo 'FAIL delete index list did not retry and normalize valid index' >&2; exit 1; }

echo 'PASS changes-input-retry'
