#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Remount hook for the #1303 macOS remount cases, called by the test binary
# through WYL_REMOUNT_HOOK and by tests/darwin-remount-run.sh.
#
#   darwin-remount-hook.sh changed   detach the main image, attach
#                                    WYL_REMOUNT_FILLERS filler images, then
#                                    the main image: a new st_dev
#   darwin-remount-hook.sh orig      detach every image, attach the main
#                                    image alone
#
# WYL_REMOUNT_WORK is the run's work directory, made by the wrapper; it
# holds main.dmg, fill<N>.dmg and their mount points mnt and fill<N>.  A
# detach is retried and never forced: a holder is a test bug, so the hook
# prints the holders (lsof) and fails.  An attach is retried, as hosted
# runners intermittently answer "Resource busy".  The main volume and every
# filler get .metadata_never_index, so Spotlight holds nothing open on them.

set -u

work=${WYL_REMOUNT_WORK:-}
fillers=${WYL_REMOUNT_FILLERS:-1}
if [ -z "$work" ] || [ ! -f "$work/main.dmg" ]; then
  echo "darwin-remount-hook: WYL_REMOUNT_WORK has no main.dmg" >&2
  exit 2
fi
case $fillers in
  1|2|3) ;;
  *) echo "darwin-remount-hook: WYL_REMOUNT_FILLERS must be 1-3" >&2
     exit 2 ;;
esac
cd / || exit 1

mounted () {
  mount | grep -F " on $1 (" > /dev/null
}

# The whole disk hdiutil lists first for an image: "mount" finds the image
# mounted at $2, "image" the image attached from the file $2.
image_disk () {
  hdiutil info | awk -v kind="$1" -v want="$2" '
    /^image-path/ { first = ""; img = $3 }
    /^\/dev\/disk[0-9]+[ \t]/ && first == "" {
      first = $1
      if (kind == "image" && img == want) { print first; exit }
    }
    kind == "mount" && /^\/dev\/disk/ && $NF == want { print first; exit }'
}

attached () {
  hdiutil info | awk -v disk="$1" '$1 == disk { found = 1 } END { exit !found }'
}

# Detach by the image's disk, not by the mount point: a hosted runner can
# unmount the volume and still hold the image attached, and the mount point
# then names nothing hdiutil can detach.
disk_detach () {
  tries=0
  while [ "$tries" -lt 20 ]; do
    attached "$1" || return 0
    err=$(hdiutil detach "$1" 2>&1) && return 0
    tries=$((tries + 1))
    sleep 1
  done
  echo "darwin-remount-hook: detach $2 ($1) failed: $err" >&2
  return 1
}

detach () {
  mounted "$1" || return 0
  disk=$(image_disk mount "$1")
  if [ -z "$disk" ]; then
    # The volume can go away between the two reads; the next attach
    # releases an image it left attached.
    mounted "$1" || return 0
    echo "darwin-remount-hook: no image disk for $1" >&2
    exit 1
  fi
  disk_detach "$disk" "$1" && return 0
  if mounted "$1"; then
    echo "darwin-remount-hook: holders of $1:" >&2
    lsof +f -- "$1" >&2
  fi
  exit 1
}

# An image left attached without its mount is released before it is
# attached again.
release () {
  disk=$(image_disk image "$1")
  [ -z "$disk" ] || disk_detach "$disk" "$1" || exit 1
}

attach () {
  release "$1"
  tries=1
  until hdiutil attach -nobrowse -owners on -mountpoint "$2" "$1" \
      > /dev/null; do
    if [ "$tries" -ge 5 ]; then
      echo "darwin-remount-hook: attach $1 at $2 failed" >&2
      exit 1
    fi
    echo "darwin-remount-hook: attach $1 failed, retry $tries" >&2
    tries=$((tries + 1))
    sleep 2
  done
}

detach "$work/mnt"
for n in 1 2 3; do
  detach "$work/fill$n"
done
case ${1:-} in
  changed)
    n=1
    while [ "$n" -le "$fillers" ]; do
      attach "$work/fill$n.dmg" "$work/fill$n"
      : > "$work/fill$n/.metadata_never_index" || exit 1
      n=$((n + 1))
    done ;;
  orig) ;;
  *) echo "usage: $0 changed|orig" >&2
     exit 2 ;;
esac
attach "$work/main.dmg" "$work/mnt"
: > "$work/mnt/.metadata_never_index" || exit 1
