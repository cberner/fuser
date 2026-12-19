#!/usr/bin/env bash

set -ex

exit_handler() {
    exit "$XFSTESTS_EXIT_STATUS"
}
trap exit_handler TERM
trap "kill 0" INT EXIT

export RUST_BACKTRACE=1

TEST_DATA_DIR=$(mktemp --directory)
SCRATCH_DATA_DIR=$(mktemp --directory)
TEST_DIR=$(mktemp --directory)
SCRATCH_DIR=$(mktemp --directory)

set +e
# Clear mount log file, since the tests append to it
echo "" > /code/logs/xfstests_mount.log
DIR=/var/tmp/fuse-xfstests/check-fuser
mkdir -p $DIR
cd /code/fuse-xfstests

# Writes directly to scratch block dev
echo "generic/062" >> xfs_excludes.txt

# TODO: takes > 10min
echo "generic/069" >> xfs_excludes.txt

# TODO: Passes, but takes ~30min
echo "generic/127" >> xfs_excludes.txt

# TODO: requires more complete falloc support. Also fills up the entire hard disk...
echo "generic/103" >> xfs_excludes.txt

# Raising the file size limit is not allowed inside Docker, which drops CAP_SYS_RESOURCE. The
# test lowers the limit and its cleanup sets it back to unlimited, and the shell's refusal
# lands in the output. The filesystem's part, a truncate past the limit failing, passes
echo "generic/394" >> xfs_excludes.txt

# Looks for the flock it took in /proc/locks, which inside a PID namespace lists only the
# locks whose owner is still alive there. The owner is the flock(1) that took the lock and
# has exited, so inside Docker the lock is never listed, on any filesystem. Passes outside
echo "generic/504" >> xfs_excludes.txt

# TODO: requires support for system.posix_acl_access xattr sync'ing to file permissions
# Some information about it linked from here: https://stackoverflow.com/questions/29569408/documentation-of-posix-acl-access-and-friends
echo "generic/099" >> xfs_excludes.txt
echo "generic/105" >> xfs_excludes.txt
echo "generic/375" >> xfs_excludes.txt

# TODO: requires inheriting a directory's default ACL at creation. The xattr itself round-trips,
# but nothing consults it when a file is created, so the umask applies where the default ACL
# should have: the test asks for mode 0666 under a 0775 default ACL and wants 0664, not 0644.
# Nothing to do with the O_TMPFILE this test creates the file with - an ordinary create() in the
# same directory gets the mode wrong the same way
echo "generic/389" >> xfs_excludes.txt

# TODO: requires support for remounting read-only. 306 and 452 additionally need a change in
# fuse-xfstests, whose _scratch_remount answers "fuse.fuser does not support any options"
# without attempting the remount; 294 goes through _try_scratch_mount and does attempt it
echo "generic/294" >> xfs_excludes.txt
echo "generic/306" >> xfs_excludes.txt
echo "generic/452" >> xfs_excludes.txt

# TODO: exercises the noatime, relatime and strictatime mount options, and a read-only
# mount. fuse-xfstests cannot ask for any of them: _fuser_mount reads $4 for suid and drops
# the rest, so "_scratch_mount -o relatime" and "_scratch_cycle_mount noatime" both arrive as
# a plain mount. The example implements the kernel default, relatime, which is what the first
# phase wants; the noatime and strictatime phases need the option to reach the filesystem
echo "generic/003" >> xfs_excludes.txt

# TODO: Passes, but takes ~10min and writes > 20GB. Needs support for writing files with large holes,
# for this test to be fast
echo "generic/130" >> xfs_excludes.txt

# TODO: requires more complete ACL support
echo "generic/319" >> xfs_excludes.txt
echo "generic/444" >> xfs_excludes.txt

# TODO: Seems to cause a host OOM (even from inside Docker), when run with 84, 87, 88, 100, and 109
echo "generic/089" >> xfs_excludes.txt

# TODO: very slow. Passes, but takes > 30min
echo "generic/074" >> xfs_excludes.txt

# TODO: very slow. Ran for > 3hrs without completing
echo "generic/339" >> xfs_excludes.txt

# TODO: Passes, but takes ~60min on CI
echo "generic/006" >> xfs_excludes.txt
echo "generic/011" >> xfs_excludes.txt
echo "generic/070" >> xfs_excludes.txt

# TODO: very slow. Passes, but takes 20min
echo "generic/438" >> xfs_excludes.txt

# TODO: seems to crash host
echo "generic/476" >> xfs_excludes.txt

# TODO: writing to /proc/sys/vm/drop_caches is not allowed inside Docker
echo "generic/086" >> xfs_excludes.txt
echo "generic/391" >> xfs_excludes.txt
echo "generic/426" >> xfs_excludes.txt
echo "generic/467" >> xfs_excludes.txt
echo "generic/477" >> xfs_excludes.txt
# These two check that a file handle goes stale once the cache is dropped, so the failed
# drop leaves every handle resolvable and every check reports the opposite of what it wants
echo "generic/756" >> xfs_excludes.txt
echo "generic/777" >> xfs_excludes.txt

# Triggering memory compaction is not allowed inside Docker: /proc/sys/vm/compact_memory is
# read-only. Also very slow, running for > 11min before failing
echo "generic/750" >> xfs_excludes.txt

# Clearing the kernel ring buffer is not allowed inside Docker. The test itself passes; only
# dmesg's complaint about it shows up in the output
echo "generic/310" >> xfs_excludes.txt

# Setting sysctls is not allowed inside Docker: /proc/sys is mounted read-only. 597 and 598
# toggle fs.protected_symlinks / fs.protected_regular and 460 the vm dirty ratios, and
# sysctl's refusal to do so lands in the output - 460's body otherwise passes. Making
# /proc/sys writable would let them through, but those knobs are global, so the container
# would be reaching out and changing the host's
echo "generic/460" >> xfs_excludes.txt
echo "generic/597" >> xfs_excludes.txt
echo "generic/598" >> xfs_excludes.txt

# Sizes its AIO working set from the filesystem's free space, so now that statfs reports the
# real figure it queues writes by the gigabyte. Its own guard against that reads `free`, which
# inside Docker reports the host's memory rather than the container's limit, so it overshoots
# and the OOM killer takes it
echo "generic/551" >> xfs_excludes.txt

# Requires reporting inode flags through statx, which the kernel does not pass on. The example
# answers FUSE_STATX with stx_attributes set, but the kernel takes only the basic attributes
# and the birth time from that reply, and fills stx_attributes from its own inode flags, which
# never learn about ours. So every flag the test sets reads back as unset
echo "generic/424" >> xfs_excludes.txt

# fsx against hugepage-backed buffers, which cannot be set up here: MADV_COLLAPSE is refused
# and init_hugepages_buf fails before any filesystem operation runs
echo "generic/759" >> xfs_excludes.txt
echo "generic/760" >> xfs_excludes.txt

# Toggling CPUs offline is not allowed inside Docker: /sys/devices/system/cpu/*/online is
# read-only
echo "generic/650" >> xfs_excludes.txt

# Mounts overlayfs on top of the filesystem under test, which is refused here
echo "generic/631" >> xfs_excludes.txt

# Mounts the same device twice and assumes the two mounts share a superblock, as the test's own
# _exclude_fs list for nfs, overlay and tmpfs concedes. Each fuser mount is a separate process
# with its own state, so a file created through one mount is not visible through the other
echo "generic/732" >> xfs_excludes.txt

# FIBMAP is not allowed inside Docker, which drops CAP_SYS_RAWIO. With it the test passes, but
# to no purpose: the kernel answers FIBMAP itself for a FUSE mount with no block device
echo "generic/519" >> xfs_excludes.txt

# TODO: Tries to create 50k+ files, which OOMs
echo "generic/531" >> xfs_excludes.txt

# Test requires mounting a loopback device
echo "generic/564" >> xfs_excludes.txt

# Very slow
echo "generic/117" >> xfs_excludes.txt
echo "generic/471" >> xfs_excludes.txt
echo "generic/642" >> xfs_excludes.txt
echo "generic/676" >> xfs_excludes.txt
echo "generic/707" >> xfs_excludes.txt
echo "generic/736" >> xfs_excludes.txt

# Too slow (>2min each)
echo "generic/007" >> xfs_excludes.txt
echo "generic/109" >> xfs_excludes.txt
echo "generic/120" >> xfs_excludes.txt
echo "generic/208" >> xfs_excludes.txt
echo "generic/323" >> xfs_excludes.txt


# FUSER_API_OPTIONS says which API serves the filesystem. Empty, it is `Filesystem`. `--async`
# is the async API
FUSER_EXTRA_MOUNT_OPTIONS="--auto-unmount --dev $FUSER_API_OPTIONS" TEST_DEV="$TEST_DATA_DIR" TEST_DIR="$TEST_DIR" SCRATCH_DEV="$SCRATCH_DATA_DIR" SCRATCH_MNT="$SCRATCH_DIR" \
./check-fuser -E xfs_excludes.txt "$@" \
| tee /code/logs/xfstests.log

export XFSTESTS_EXIT_STATUS=${PIPESTATUS[0]}

# The idmapped mount tests skip themselves on a filesystem that does not allow idmapped mounts,
# which the example does only with --idmap. That also turns on default_permissions, so they get
# a run of their own rather than changing who checks access in every other test. generic/645
# builds a tree of nested user namespaces, and did not finish in 19 minutes. Skipped when
# the caller named the tests to run
if [ $# -eq 0 ]
then
  FUSER_EXTRA_MOUNT_OPTIONS="--auto-unmount --dev --idmap $FUSER_API_OPTIONS" TEST_DEV="$TEST_DATA_DIR" TEST_DIR="$TEST_DIR" SCRATCH_DEV="$SCRATCH_DATA_DIR" SCRATCH_MNT="$SCRATCH_DIR" \
  ./check-fuser -g idmapped -e generic/645 \
  | tee /code/logs/xfstests_idmap.log

  IDMAP_EXIT_STATUS=${PIPESTATUS[0]}
  if [ "$XFSTESTS_EXIT_STATUS" -eq 0 ]
  then
    export XFSTESTS_EXIT_STATUS=$IDMAP_EXIT_STATUS
  fi
fi

if [ $XFSTESTS_EXIT_STATUS ]
then
  cat /code/fuse-xfstests/results/generic/*.bad
  cp /code/fuse-xfstests/results/generic/*.bad /code/logs/
fi

rm -rf ${TEST_DATA_DIR}
rm -rf ${TEST_DIR}
rm -rf ${SCRATCH_DATA_DIR}
rm -rf ${SCRATCH_DIR}
