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
    # EVERY stderr line must be a reason line (and there must be at least one): a stray diagnostic or
    # stack trace next to valid-looking lines must fail, not pass.
    if [ -z "$err1" ] || printf '%s\n' "$err1" | grep -Evq '^[a-z-]+(: [a-z-]+( \(os error [0-9]+\))?)?$'; then
      echo "smoke: exit 1 but stderr is not exactly one reason line per tried source" >&2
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

# Per-source report: pin each source in turn and say what it returns on this runner, so a log never
# has to be read as "the source works" when it only says "the first usable source was X". Prints the
# label and "usable" or the reasons, never a value. A source that exits with anything but 0 or 1 fails.
for label in smbios-system-uuid smbios-serial platform-uuid boot-disk-serial permanent-mac os-machine-id; do
  extra=""
  [ "$label" = "os-machine-id" ] && extra="--allow-os-install-ids"
  out=$("$@" --sources "$label" $extra 2>"$ERR")
  rc=$?
  case "$rc" in
    0) echo "source $label: usable" ;;
    1) echo "source $label: $(tr '\n' ' ' <"$ERR")" ;;
    *)
      echo "smoke: source $label exited $rc" >&2
      cat "$ERR" >&2
      exit 1
      ;;
  esac
done
