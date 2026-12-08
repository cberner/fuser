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

echo "::group::E1 defaults: capabilities, ops"
if mount_fs defaults; then
  show "INIT and capabilities" "INIT|capability"
  dd if=/dev/zero of=$MNT/big bs=1048576 count=8 2>&1 | tail -1
  show "write sizes" "WRITE fh" 5
  grep -E "WRITE fh" "$LOG" | sed -e 's/.*size \([0-9]*\).*/\1/' | sort -n | uniq -c

  echo hello > $MNT/a; echo world > $MNT/b
  echo "== stat birthtime"; stat -f 'birth %B %SB' $MNT/a
  echo "== getattrlist"; /tmp/probe getx $MNT/a
  echo "== GetFileInfo"; GetFileInfo -d $MNT/a 2>&1
  : > "$LOG.mark1"; MARK=$(wc -l < "$LOG")
  echo "== setattrlist crtime 1000000000"; /tmp/probe setcrtime $MNT/a 1000000000; stat -f 'birth %B' $MNT/a
  echo "== SetFile -d"; SetFile -d '01/01/2001 00:00:00' $MNT/a 2>&1; stat -f 'birth %B' $MNT/a
  echo "== touch"; touch $MNT/a
  echo "== cp -p"; cp -p /etc/hosts $MNT/hosts_cp && echo ok
  echo "== ditto"; ditto /etc/hosts $MNT/hosts_ditto && echo ok
  echo "== mv from tmp"; echo x > /tmp/exp-mv; mv /tmp/exp-mv $MNT/mv && echo ok
  echo "== tar -x"; (cd /tmp && tar -cf exp.tar /etc/hosts 2>/dev/null) && tar -xf /tmp/exp.tar -C $MNT && echo ok
  echo "== rsync -a"; rsync -a /etc/hosts $MNT/hosts_rsync && echo ok
  echo "== cp -c (clonefile)"; cp -c /etc/hosts $MNT/hosts_clone 2>&1 && echo ok
  echo "== xattr"; xattr -w user.test v $MNT/a && xattr -l $MNT/a
  echo "== Finder duplicate (DesktopServicesHelper?)"
  mkdir -p /tmp/exp-src && echo finder > /tmp/exp-src/finder.txt
  limit 60 osascript -e "tell application \"Finder\" to duplicate (POSIX file \"/tmp/exp-src/finder.txt\" as alias) to (POSIX file \"$MNT\" as alias)" 2>&1
  ls -la $MNT/finder.txt 2>&1; stat -f 'birth %B %SB' $MNT/finder.txt 2>&1
  show "crtime in SETATTR" "EXP crtime"
  show "SETATTR" "SETATTR" 40

  echo "== exchangedata"; /tmp/probe exchange $MNT/a $MNT/b; echo "a=$(cat $MNT/a) b=$(cat $MNT/b)"
  echo "== renamex_np swap via mv?"; true
  echo "== setvolname"; /tmp/probe setvolname $MNT ProbeName
  echo "== diskutil rename"; limit 30 diskutil rename $MNT ProbeName2 2>&1
  echo "== volume name now"; mount | grep " on $MNT ("; diskutil info $MNT 2>&1 | grep -i "volume name"
  show "macOS-only ops" "SETVOLNAME|GETXTIMES|EXCHANGE|Not Implemented|EXP"
  show "all opcodes" "thread=" 80 | awk '{print}' >/dev/null
  echo "--- opcode counts:"; grep -oE "\] [A-Z_]+ |FUSE\([0-9]+\) ino [^ ]+ [A-Z_]+" "$LOG" | awk '{print $NF}' | sort | uniq -c | sort -rn | head -50
  unmount_fs
fi
echo "::endgroup::"

echo "::group::E2 extra flags EXPORT_SUPPORT|BIG_WRITES"
if FUSER_EXP_EXTRA_FLAGS=30 mount_fs bigwrites; then
  show "INIT and capabilities" "INIT|capability.*(BIG|EXPORT)"
  dd if=/dev/zero of=$MNT/big bs=1048576 count=8 2>&1 | tail -1
  grep -E "WRITE fh" "$LOG" | sed -e 's/.*size \([0-9]*\).*/\1/' | sort -n | uniq -c
  cat $MNT/big | wc -c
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
kill_test au-acl-all --auto-unmount
kill_test no-au
FUSER_EXP_OWNER=1 kill_test au-owner-checked --auto-unmount
FUSER_EXP_OWNER=1 FUSER_EXP_SKIP_AU=1 kill_test au-owner-unchecked --auto-unmount
