#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Runs the #1303 macOS remount cases of a test binary, each in its own
# process, with TMPDIR on an APFS disk image that
# tests/darwin-remount-hook.sh remounts under a new st_dev.
#
#   darwin-remount-run.sh TEST_BINARY
#
# 1. Creates main.dmg, other.dmg and up to four fillers in a mktemp
#    directory under the real TMPDIR, with mount points inside it.
# 2. Calibrates: attach main alone, then the filler first and main after
#    it, and require a different st_dev; with up to three fillers, else
#    fail.  Then with more fillers, up to four, until a third st_dev, for
#    the cases that remount twice.  It never skips.  The devices are logged.
# 3. Runs every /remount/ case the binary lists with --tap -p, each from
#    the main image attached alone, with TMPDIR=<mnt>/tmp (GLib caches the
#    temp directory, so it is set before exec) and WYL_REMOUNT_HOOK set.
# 4. Empties <mnt>/tmp before each case, so that what a failed case leaves
#    behind cannot fill the image for the cases after it.
# 5. Fails on a failed case, a skipped case, or no case at all.
#
# A trap on EXIT, INT, TERM (a meson timeout) and HUP detaches every image
# and removes the work directory.  The work directory and this shell's PID
# are recorded in a state file beside the binary, under a mkdir lock, so a
# run after a SIGKILL detaches and removes only its predecessor's own
# directory, and only once that predecessor is dead.  Image creation and
# attach are retried, as hosted runners intermittently answer "Resource
# busy"; the st_dev check is not.

set -u

if [ $# -ne 1 ] || [ ! -x "$1" ]; then
  echo "usage: $0 TEST_BINARY" >&2
  exit 2
fi
binary=$1
here=$(cd "$(dirname "$0")" && pwd -P) || exit 1
hook=$here/darwin-remount-hook.sh
state_dir=$(cd "$(dirname "$binary")" && pwd -P) || exit 1
state=$state_dir/darwin-remount.state
lock=$state_dir/darwin-remount.lock
tmp_root=$(cd "${TMPDIR:-/tmp}" && pwd -P) || exit 1

# A work directory this script made: directly under the real TMPDIR, named
# by its mktemp template, and holding no mounted image.
owned () {
  case $1 in
    "$tmp_root"/wyl-remount.??????) ;;
    *) return 1 ;;
  esac
  [ -d "$1" ] && [ ! -L "$1" ]
}

release () {
  owned "$1" || return 0
  for point in "$1/mnt" "$1/other" "$1/fill1" "$1/fill2" "$1/fill3" \
      "$1/fill4"; do
    tries=0
    while mount | grep -F " on $point (" > /dev/null; do
      hdiutil detach "$point" -quiet && break
      tries=$((tries + 1))
      if [ "$tries" -ge 20 ]; then
        echo "darwin-remount-run: cannot detach $point; holders:" >&2
        lsof +f -- "$point" >&2
        return 1
      fi
      sleep 1
    done
  done
  rm -rf -- "$1"
}

# The lock is held for the whole run, its owner's PID inside it.  A lock
# whose owner is dead was left by a SIGKILL and is taken over.
locked=0
take_lock () {
  if ! mkdir "$lock" 2> /dev/null; then
    holder=$(cat "$lock/pid" 2> /dev/null) || holder=
    case $holder in
      ''|*[!0-9]*)
        echo "darwin-remount-run: $lock is held" >&2
        return 1 ;;
    esac
    if kill -0 "$holder" 2> /dev/null; then
      echo "darwin-remount-run: run $holder holds $lock" >&2
      return 1
    fi
    echo "darwin-remount-run: taking over $lock from dead run $holder"
  fi
  printf '%s\n' "$$" > "$lock/pid" || return 1
  locked=1
}
take_lock || exit 1

if [ -f "$state" ]; then
  release "$(sed -n 2p "$state")" || exit 1
  rm -f -- "$state"
fi

work=
cleanup () {
  status=$?
  trap - EXIT INT TERM HUP
  cd / || :
  if [ -z "$work" ] || release "$work"; then
    rm -f -- "$state"
    if [ "$locked" -eq 1 ]; then
      rm -f -- "$lock/pid"
      rmdir "$lock"
    fi
  fi
  exit "$status"
}
trap cleanup EXIT
work=$(mktemp -d "$tmp_root/wyl-remount.XXXXXX") || exit 1
owned "$work" || { echo "darwin-remount-run: bad work dir $work" >&2
                   exit 1; }
printf '%s\n%s\n' "$$" "$work" > "$state"
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# Makes <mnt>/tmp anew, only on the image mounted at this run's own work
# directory: owned refuses an empty or foreign path, and the mount check a
# mount point whose image is detached.
empty_tmp () {
  if ! owned "$work" \
      || ! mount | grep -F " on $work/mnt (" > /dev/null \
      || [ -L "$work/mnt/tmp" ]; then
    echo "darwin-remount-run: $work/mnt/tmp is not this run's" >&2
    return 1
  fi
  rm -rf -- "${work:?}/mnt/tmp" && mkdir -m 0700 "$work/mnt/tmp"
}

export WYL_REMOUNT_WORK="$work"
mkdir "$work/mnt" "$work/other" "$work/fill1" "$work/fill2" \
  "$work/fill3" "$work/fill4" || exit 1
image () {
  tries=1
  until hdiutil create -quiet -ov -size 128m -fs APFS -type UDIF \
      -volname "$1" "$work/$1.dmg"; do
    if [ "$tries" -ge 5 ]; then
      echo "darwin-remount-run: create $1 failed" >&2
      exit 1
    fi
    echo "darwin-remount-run: create $1 failed, retry $tries" >&2
    tries=$((tries + 1))
    sleep 2
  done
}
image main
image other
image fill1

sh "$hook" orig || exit 1
orig=$(stat -f %d "$work/mnt")
changed=$orig
fillers=0
for n in 1 2 3; do
  [ -f "$work/fill$n.dmg" ] || image "fill$n"
  WYL_REMOUNT_FILLERS=$n sh "$hook" changed || exit 1
  changed=$(stat -f %d "$work/mnt")
  sh "$hook" orig || exit 1
  if [ "$changed" != "$orig" ]; then
    fillers=$n
    break
  fi
done
echo "darwin-remount-run: calibration st_dev $orig alone, $changed after" \
  "$fillers filler(s), $(stat -f %d "$work/mnt") alone again"
if [ "$fillers" -eq 0 ]; then
  echo "darwin-remount-run: st_dev did not change with 3 fillers" >&2
  exit 1
fi
export WYL_REMOUNT_FILLERS="$fillers"
again=$changed
n=$fillers
while [ "$again" = "$orig" ] || [ "$again" = "$changed" ]; do
  n=$((n + 1))
  if [ "$n" -gt 4 ]; then
    echo "darwin-remount-run: no third st_dev with 4 fillers" >&2
    exit 1
  fi
  [ -f "$work/fill$n.dmg" ] || image "fill$n"
  WYL_REMOUNT_FILLERS_AGAIN=$n sh "$hook" again || exit 1
  again=$(stat -f %d "$work/mnt")
done
echo "darwin-remount-run: calibration st_dev $again after $n filler(s)"
export WYL_REMOUNT_FILLERS_AGAIN="$n"

# GLib lists one path per line, under TAP behind "# ", as
# tools/check-glib-test-list.sh reads it.
cases=$("$binary" -l | sed -n -e 's|^# /|/|' -e '\|^/[^ ]*/remount/|p')
if [ -z "$cases" ]; then
  echo "darwin-remount-run: no /remount/ case in $binary" >&2
  exit 1
fi
failed=0
count=0
for name in $cases; do
  count=$((count + 1))
  sh "$hook" orig || exit 1
  empty_tmp || exit 1
  log=$work/case.log
  TMPDIR=$work/mnt/tmp WYL_REMOUNT_HOOK=$hook \
    "$binary" --tap -p "$name" > "$log" 2>&1
  rc=$?
  cat "$log"
  if [ "$rc" -ne 0 ] || grep -q '^not ok' "$log"; then
    echo "darwin-remount-run: FAIL $name (exit $rc)" >&2
    failed=$((failed + 1))
  elif grep -q '# SKIP' "$log" || ! grep -q '^ok ' "$log"; then
    echo "darwin-remount-run: SKIP or no result for $name" >&2
    failed=$((failed + 1))
  else
    echo "darwin-remount-run: OK $name"
  fi
done
echo "darwin-remount-run: $count case(s), $failed failed"
[ "$failed" -eq 0 ]
