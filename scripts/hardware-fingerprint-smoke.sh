#!/bin/sh
# Usage: scripts/hardware-fingerprint-smoke.sh <program> [args...]
#
# Runs the HardwareFingerprint example twice and holds it to the CI smoke contract: it either prints
# the same "<64 hex> <source label>" line both times, or exits 1 with one "<source>: <reason>" line
# per tried source on stderr. Any other outcome (crash, exit 2, a different value on the second run,
# a malformed line) fails the job. Never prints a raw value: the program does not know one.
set -u

run_once() {
  out=$("$@" 2>"$ERR")
  rc=$?
  printf '%s\n' "$rc"
  printf '%s\n' "$out"
}

ERR=$(mktemp)
trap 'rm -f "$ERR"' EXIT

first=$(run_once "$@")
rc1=$(printf '%s\n' "$first" | sed -n 1p)
out1=$(printf '%s\n' "$first" | sed -n '2,$p')
err1=$(cat "$ERR")

second=$(run_once "$@")
rc2=$(printf '%s\n' "$second" | sed -n 1p)
out2=$(printf '%s\n' "$second" | sed -n '2,$p')

if [ "$rc1" != "$rc2" ] || [ "$out1" != "$out2" ]; then
  echo "smoke: the two runs disagree (exit $rc1 vs $rc2)" >&2
  exit 1
fi

case "$rc1" in
  0)
    if ! printf '%s\n' "$out1" | grep -Eq '^[0-9a-f]{64} [a-z-]+$'; then
      echo "smoke: exit 0 but the output is not '<64 hex> <source label>'" >&2
      exit 1
    fi
    echo "smoke: usable source: ${out1#* }"
    ;;
  1)
    if ! printf '%s\n' "$err1" | grep -Eq '^[a-z-]+(: [a-z-]+( \(os error [0-9]+\))?)?$'; then
      echo "smoke: exit 1 without per-source reasons on stderr" >&2
      exit 1
    fi
    if [ -n "$out1" ]; then
      echo "smoke: exit 1 but stdout is not empty" >&2
      exit 1
    fi
    echo "smoke: no usable source, reasons:"
    printf '%s\n' "$err1"
    ;;
  *)
    echo "smoke: unexpected exit code $rc1" >&2
    printf '%s\n' "$err1" >&2
    exit 1
    ;;
esac
