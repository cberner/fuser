//! POSIX locks on the bytes of files: the filesystem's, through setlk and getlk, or for a
//! filesystem that has neither, kept in a table here

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use zerocopy::IntoBytes;

use super::Fuse;
use super::FuseResult;
use super::decode;
use crate::ll::fuse_abi::fuse_file_lock;
use crate::ll::fuse_abi::fuse_lk_in;
use crate::ll::fuse_abi::fuse_lk_out;
use crate::ll::fuse_abi::fuse_opcode;

// fcntl lock types, as FUSE carries them: c_short on macOS
#[allow(clippy::unnecessary_cast)]
const F_RDLCK: i32 = libc::F_RDLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_WRLCK: i32 = libc::F_WRLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_UNLCK: i32 = libc::F_UNLCK as i32;

/// The owner id of one who holds no lock: those of the owners that do must not reach it
pub(crate) const NO_LOCK_OWNER: u64 = u64::MAX;

/// The bytes a lock covers, from `start` to `end`, itself included
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ByteRange {
    pub(crate) start: u64,
    pub(crate) end: u64,
}

impl ByteRange {
    /// The whole of a file: as far as FUSE's signed offsets reach
    pub(crate) const WHOLE_FILE: ByteRange = ByteRange {
        start: 0,
        end: i64::MAX as u64,
    };

    fn overlaps(&self, other: &ByteRange) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}

/// A lock that is held
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeldLock {
    /// Who holds it, of the locks kept here. The filesystem names no owner of its own: zero
    pub(crate) owner: u64,
    pub(crate) range: ByteRange,
    pub(crate) write: bool,
}

impl HeldLock {
    /// The lock that the filesystem answered GETLK with, if it is one
    fn told_by(found: fuse_file_lock) -> Option<Self> {
        (found.typ != F_UNLCK).then_some(HeldLock {
            owner: 0,
            range: ByteRange {
                start: found.start,
                end: found.end,
            },
            write: found.typ == F_WRLCK,
        })
    }
}

/// Why a lock was not taken, or cannot be
#[derive(Debug)]
pub(crate) enum LockError {
    /// A lock that another holds is in the way
    Conflict(HeldLock),
    Errno(i32),
}

impl From<i32> for LockError {
    fn from(errno: i32) -> Self {
        LockError::Errno(errno)
    }
}

/// The locks kept here, by node, for filesystems without getlk and setlk
#[derive(Debug, Default)]
pub(super) struct LockTable(HashMap<u64, Vec<HeldLock>>);

impl LockTable {
    /// The lock of another owner that a read or write lock on `range` would conflict with
    fn conflict(&self, node: u64, owner: u64, range: ByteRange, write: bool) -> Option<HeldLock> {
        self.0
            .get(&node)?
            .iter()
            .find(|held| {
                held.owner != owner && held.range.overlaps(&range) && (write || held.write)
            })
            .copied()
    }

    /// Takes a lock, in place of what the owner held of the range. Fails with the lock of
    /// another owner that it conflicts with
    fn lock(
        &mut self,
        node: u64,
        owner: u64,
        range: ByteRange,
        write: bool,
    ) -> std::result::Result<(), HeldLock> {
        if let Some(held) = self.conflict(node, owner, range, write) {
            return Err(held);
        }
        self.unlock(node, owner, range);
        self.0.entry(node).or_default().push(HeldLock {
            owner,
            range,
            write,
        });
        Ok(())
    }

    /// Drops the owner's locks on `range`, keeping what of them lies outside it
    fn unlock(&mut self, node: u64, owner: u64, range: ByteRange) {
        let Some(locks) = self.0.get_mut(&node) else {
            return;
        };
        let mut remaining = Vec::with_capacity(locks.len());
        for held in locks.drain(..) {
            if held.owner != owner || !held.range.overlaps(&range) {
                remaining.push(held);
                continue;
            }
            let mut keep_part = |start, end| {
                remaining.push(HeldLock {
                    range: ByteRange { start, end },
                    ..held
                });
            };
            if held.range.start < range.start {
                keep_part(held.range.start, range.start - 1);
            }
            if range.end < held.range.end {
                keep_part(range.end + 1, held.range.end);
            }
        }
        if remaining.is_empty() {
            self.0.remove(&node);
        } else {
            *locks = remaining;
        }
    }

    fn has_locks(&self, node: u64, owner: u64) -> bool {
        self.0
            .get(&node)
            .is_some_and(|locks| locks.iter().any(|held| held.owner == owner))
    }
}

fn fcntl_type(write: bool) -> i32 {
    if write { F_WRLCK } else { F_RDLCK }
}

/// Fails with the lock that is in the way, if one is
fn unless_held(held: Option<HeldLock>) -> Result<(), LockError> {
    held.map_or(Ok(()), |held| Err(LockError::Conflict(held)))
}

fn lk_in(fh: u64, owner: u64, start: u64, end: u64, lock_type: i32) -> fuse_lk_in {
    fuse_lk_in {
        fh,
        owner,
        lk: fuse_file_lock {
            start,
            end,
            typ: lock_type,
            pid: 0,
        },
        lk_flags: 0,
        padding: 0,
    }
}

impl Fuse {
    /// Takes or drops (`lock_type` F_UNLCK) a POSIX lock on `start..=end`, without waiting. A
    /// lock is dropped whole: see `call_whole`
    pub(crate) fn setlk(
        &self,
        nodeid: u64,
        fh: u64,
        owner: u64,
        start: u64,
        end: u64,
        lock_type: i32,
    ) -> FuseResult<()> {
        let arg = lk_in(fh, owner, start, end, lock_type);
        let args = [arg.as_bytes()];
        if lock_type == F_UNLCK {
            self.call_whole(fuse_opcode::FUSE_SETLK, nodeid, &args)
        } else {
            self.call(fuse_opcode::FUSE_SETLK, nodeid, &args)
        }
        .map(drop)
    }

    /// The lock that would conflict with `lock_type` on `start..=end`; its type is F_UNLCK if none.
    /// Asked through `fh`, or without one through a cached handle
    pub(crate) fn getlk(
        &self,
        nodeid: u64,
        fh: Option<u64>,
        owner: u64,
        start: u64,
        end: u64,
        lock_type: i32,
    ) -> FuseResult<fuse_file_lock> {
        let cached = match fh {
            Some(_) => None,
            // Whichever the caller may open: testing a lock takes neither permission
            None => Some(
                self.acquire(nodeid, false)
                    .or_else(|_| self.acquire(nodeid, true))?,
            ),
        };
        let fh = fh
            .or(cached.as_ref().map(|cached| cached.file.fh))
            .unwrap_or(0);
        let arg = lk_in(fh, owner, start, end, lock_type);
        let out: fuse_lk_out =
            decode(&self.call(fuse_opcode::FUSE_GETLK, nodeid, &[arg.as_bytes()])?)?;
        Ok(out.lk)
    }

    /// Whether `owner` could take a read or write lock on `range`. Asked through `fh`, or
    /// without one through a cached handle. ENOSYS of a filesystem that takes locks, but does
    /// not tell of them
    pub(crate) fn test_lock(
        &self,
        nodeid: u64,
        fh: Option<u64>,
        owner: u64,
        range: ByteRange,
        write: bool,
    ) -> Result<(), LockError> {
        if !self.keeps_locks() {
            let lock_type = fcntl_type(write);
            match self.getlk(nodeid, fh, owner, range.start, range.end, lock_type) {
                Ok(found) => return unless_held(HeldLock::told_by(found)),
                // Locks are kept here only if setlk is missing too, which an unlock finds
                // out: as one who holds no lock, so that none is dropped
                Err(libc::ENOSYS) => {
                    let (start, end) = (range.start, range.end);
                    match self.setlk(nodeid, 0, NO_LOCK_OWNER, start, end, F_UNLCK) {
                        Err(libc::ENOSYS) => self.0.no_setlk.store(true, Ordering::Relaxed),
                        _ => return Err(libc::ENOSYS.into()),
                    }
                }
                Err(errno) => return Err(errno.into()),
            }
        }
        let locks = self.0.posix_locks.lock();
        unless_held(locks.conflict(nodeid, owner, range, write))
    }

    /// Takes a read or write lock on `range` for `owner`, in place of what it held of it,
    /// without waiting: through the filesystem, or in the table here if it has no setlk
    pub(crate) fn set_lock(
        &self,
        nodeid: u64,
        fh: u64,
        owner: u64,
        range: ByteRange,
        write: bool,
    ) -> Result<(), LockError> {
        if !self.keeps_locks() {
            let lock_type = fcntl_type(write);
            match self.setlk(nodeid, fh, owner, range.start, range.end, lock_type) {
                Ok(()) => return Ok(()),
                // A lock that another holds is in the way, as fcntl says it with either: but
                // EACCES may as well be the filesystem's refusal
                Err(errno @ (libc::EAGAIN | libc::EACCES)) => {
                    // Who holds it, if the filesystem says
                    let found =
                        self.getlk(nodeid, Some(fh), owner, range.start, range.end, lock_type);
                    return Err(match found.ok().and_then(HeldLock::told_by) {
                        Some(held) => LockError::Conflict(held),
                        None if errno == libc::EACCES => errno.into(),
                        // Else the range asked for
                        None => LockError::Conflict(HeldLock {
                            owner: 0,
                            range,
                            write: true,
                        }),
                    });
                }
                Err(libc::ENOSYS) => self.0.no_setlk.store(true, Ordering::Relaxed),
                Err(errno) => return Err(errno.into()),
            }
        }
        let mut locks = self.0.posix_locks.lock();
        locks
            .lock(nodeid, owner, range, write)
            .map_err(LockError::Conflict)
    }

    /// Drops what `owner` holds of `range`: through the filesystem, or from the table here if
    /// it has no setlk
    pub(crate) fn drop_lock(
        &self,
        nodeid: u64,
        fh: u64,
        owner: u64,
        range: ByteRange,
    ) -> FuseResult<()> {
        if !self.keeps_locks() {
            match self.setlk(nodeid, fh, owner, range.start, range.end, F_UNLCK) {
                Err(libc::ENOSYS) => self.0.no_setlk.store(true, Ordering::Relaxed),
                result => return result,
            }
        }
        self.0.posix_locks.lock().unlock(nodeid, owner, range);
        Ok(())
    }

    /// Whether locks are kept in the table here, where who holds them can be seen: the
    /// filesystem's cannot
    pub(crate) fn keeps_locks(&self) -> bool {
        self.0.no_setlk.load(Ordering::Relaxed)
    }

    /// Whether `owner` holds a lock on the node, of those kept here
    pub(crate) fn holds_kept_locks(&self, nodeid: u64, owner: u64) -> bool {
        self.0.posix_locks.lock().has_locks(nodeid, owner)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn the_lock_table_splits_and_conflicts() {
        let range = |start, end| ByteRange { start, end };
        let mut locks = LockTable::default();
        locks.lock(7, 1, range(0, 99), true).unwrap();
        // Another owner conflicts where the ranges overlap, and its own node only
        assert!(locks.conflict(7, 2, range(50, 60), false).is_some());
        assert!(locks.conflict(7, 1, range(50, 60), true).is_none());
        assert!(locks.conflict(7, 2, range(100, 200), true).is_none());
        assert!(locks.conflict(8, 2, range(50, 60), true).is_none());
        assert_eq!(locks.lock(7, 2, range(99, 99), false).unwrap_err().owner, 1);
        // Unlocking the middle leaves both ends
        locks.unlock(7, 1, range(40, 59));
        let remaining: Vec<_> = locks.0[&7].iter().map(|held| held.range).collect();
        assert_eq!(remaining, [range(0, 39), range(60, 99)]);
        assert!(locks.conflict(7, 2, range(40, 59), true).is_none());
        // Read locks share
        locks.lock(7, 2, range(40, 59), false).unwrap();
        locks.lock(7, 3, range(40, 59), false).unwrap();
        assert!(locks.lock(7, 3, range(40, 59), true).is_err());
        assert!(locks.has_locks(7, 3));
        // The node is forgotten with its last lock
        for owner in 1..=3 {
            locks.unlock(7, owner, ByteRange::WHOLE_FILE);
        }
        assert!(!locks.has_locks(7, 3));
        assert!(locks.0.is_empty());
    }
}
