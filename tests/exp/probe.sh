#!/usr/bin/env bash
# EXPERIMENT ONLY: what macFUSE's FSKit backend sends for macOS-only operations
set -uo pipefail

clang -Wall -o /tmp/probe tests/exp/probe.c || exit 1
cargo build --release --example simple || exit 1
BIN=$PWD/target/release/examples/simple
MNT=/private/tmp/exp-mnt
DATA=/private/tmp/exp-data
PID=

limit() { perl -e 'alarm shift; exec @ARGV' "$@"; }
mounted() { mount | grep -q " on $MNT ("; }

mount_fs() {
  local label=$1; shift
  LOG=/tmp/exp-$label.log
  rm -rf "$DATA"; mkdir -p "$DATA" "$MNT"
  "$BIN" -vvv --data-dir "$DATA" --mount-point "$MNT" "$@" > "$LOG" 2>&1 &
  PID=$!
  for _ in $(seq 1 60); do
    mounted && { echo "mounted ($label), pid $PID"; return 0; }
    kill -0 $PID 2>/dev/null || break
    sleep 0.5
  done
  echo "NOT mounted ($label); exit status: $(wait $PID; echo $?)"; tail -n 30 "$LOG"
  return 1
}

unmount_fs() {
  limit 20 umount "$MNT" || limit 20 umount -f "$MNT" || limit 20 diskutil unmount force "$MNT"
  limit 20 wait $PID 2>/dev/null
  mounted && echo "STILL MOUNTED after unmount"
}

show() { echo "--- $1 from $LOG:"; grep -E "$2" "$LOG" | sed -e 's/^.*\] //' | sort | uniq -c | head -${3:-60}; }

echo "::group::macFUSE version"
defaults read /Library/Filesystems/macfuse.fs/Contents/Info.plist CFBundleShortVersionString
sw_vers
echo "::endgroup::"

echo "::group::E3 setvolname on HFS+ and APFS images (validates the probe)"
for fs in HFS+ APFS; do
  rm -f /tmp/exp-$fs.dmg
  hdiutil create -quiet -size 20m -fs $fs -volname ExpVol /tmp/exp-$fs.dmg
  dev=$(hdiutil attach -nobrowse -mountpoint /private/tmp/exp-img /tmp/exp-$fs.dmg | tail -1)
  echo "$fs attached: $dev"
  /tmp/probe setvolname /private/tmp/exp-img Renamed$fs
  diskutil info /private/tmp/exp-img | grep -i "volume name"
  hdiutil detach -quiet /private/tmp/exp-img || hdiutil detach -force /private/tmp/exp-img
done
echo "::endgroup::"

echo "::group::E3b setvolname on FSKit"
if mount_fs volname; then
  /tmp/probe setvolname $MNT ProbeName
  limit 30 osascript -e "tell application \"Finder\" to set name of (POSIX file \"$MNT\" as alias) to \"FinderName\"" 2>&1
  mount | grep " on $MNT ("
  grep -E "SETVOLNAME|setvolname|Not Implemented" "$LOG" | head
  unmount_fs
fi
echo "::endgroup::"

kill_test() {
  local label=$1; shift
  echo "::group::$label"
  if mount_fs "$label" "$@"; then
    show "mount line" "INIT response"
    mount | grep " on $MNT ("
    kill -9 $PID; wait $PID 2>/dev/null
    sleep 5
    if mounted; then echo "RESULT $label: still mounted 5s after kill -9"; else echo "RESULT $label: unmounted after kill -9"; fi
    sleep 10
    if mounted; then echo "RESULT $label: still mounted 15s after kill -9"; fi
    echo "ls after kill:"; limit 10 ls $MNT; echo "ls status $?"
    mounted && { limit 20 umount $MNT || limit 20 umount -f $MNT || limit 20 diskutil unmount force $MNT; }
    mounted && echo "COULD NOT UNMOUNT"
  else
    echo "RESULT $label: mount failed"
  fi
  echo "::endgroup::"
}
kill_test dt-kill -o daemon_timeout=5
kill_test dt-au-kill --auto-unmount -o daemon_timeout=5

echo "::group::dt-stop: daemon_timeout=5, server stopped (unresponsive) rather than killed"
if mount_fs dt-stop -o daemon_timeout=5; then
  kill -STOP $PID
  limit 30 ls $MNT; echo "ls status $?"
  sleep 10
  if mounted; then echo "RESULT dt-stop: still mounted"; else echo "RESULT dt-stop: unmounted"; fi
  kill -CONT $PID; sleep 2
  if kill -0 $PID 2>/dev/null; then echo "server still running"; else echo "server exited: $(wait $PID; echo $?)"; fi
  limit 10 ls $MNT; echo "ls status $?"
  tail -n 20 "$LOG"
  mounted && unmount_fs
fi
echo "::endgroup::"
