//! Byte-range locks: LOCK, LOCKT and LOCKU, and the stateids of lock-owners, with TEST_STATEID
//! and FREE_STATEID.
//!
//! Locks go to the filesystem's setlk and getlk. For a filesystem that has neither, they are
//! kept in a table here.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Context;
use super::Error;
use super::Nfs4;
use super::OFFSET_MAX;
use super::Result;
use super::next_seqid;
use super::open::Handle;
use super::open::Open;
use super::proto::*;
use super::put_stateid;
use super::state::Owner;

// fcntl lock types, as FUSE carries them: c_short on macOS
#[allow(clippy::unnecessary_cast)]
const F_RDLCK: i32 = libc::F_RDLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_WRLCK: i32 = libc::F_WRLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_UNLCK: i32 = libc::F_UNLCK as i32;

/// The bytes a lock covers, from `start` to `end`, itself included, as FUSE has them
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ByteRange {
    start: u64,
    end: u64,
}

impl ByteRange {
    /// The whole of a file
    pub(super) const WHOLE_FILE: ByteRange = ByteRange {
        start: 0,
        end: OFFSET_MAX,
    };

    /// From NFS's offset and length, where a length of all ones is to the end of the file
    pub(super) fn new(offset: u64, length: u64) -> Result<Self> {
        if length == 0 {
            return Err(NFS4ERR_INVAL.into());
        }
        // Beyond what FUSE's signed offsets reach
        if offset > OFFSET_MAX {
            return Err(NFS4ERR_BAD_RANGE.into());
        }
        let end = if length == u64::MAX {
            OFFSET_MAX
        } else {
            // Past what FUSE's signed offsets reach is to the end, as all ones means
            let end = offset.checked_add(length - 1).ok_or(NFS4ERR_INVAL)?;
            end.min(OFFSET_MAX)
        };
        Ok(Self { start: offset, end })
    }

    fn overlaps(&self, other: &ByteRange) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}

/// What LOCK and LOCKU do to a range
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LockType {
    Read,
    Write,
    Unlock,
}

impl LockType {
    /// From an nfs_lock_type4: READ_LT and READW_LT, or WRITE_LT and WRITEW_LT. The blocking
    /// ones are not waited for
    fn decode(args: &mut Reader<'_>) -> Result<Self> {
        match args.u32()? {
            1 | 3 => Ok(LockType::Read),
            2 | 4 => Ok(LockType::Write),
            _ => Err(NFS4ERR_INVAL.into()),
        }
    }

    fn to_fcntl(self) -> i32 {
        match self {
            LockType::Read => F_RDLCK,
            LockType::Write => F_WRLCK,
            LockType::Unlock => F_UNLCK,
        }
    }

    /// The handle of `open` that this goes through: one that can read for a read lock, or
    /// write for a write lock, as fcntl takes a lock through a descriptor open for that, and
    /// else the last opened. A lock is not refused for its open's access, which RFC 8881
    /// leaves to the server: macOS sends a write lock through an open only for reading for
    /// flock(LOCK_EX), which flock(2) allows on a descriptor open only to read
    fn handle_of(self, open: &Open) -> &Arc<Handle> {
        let fitting = match self {
            LockType::Read => open.handle_for(false),
            LockType::Write => open.handle_for(true),
            LockType::Unlock => None,
        };
        fitting.unwrap_or_else(|| open.last_handle())
    }
}

/// The owner id that FUSE locks carry for one who holds no lock: those of lock-owners are
/// counted up, and do not reach it
const NO_OWNER: u64 = u64::MAX;

/// A lock-owner's locks on the file of an open, which its lock stateid stands for
#[derive(Debug)]
pub(super) struct LockState {
    pub(super) open: u64,
    /// The owner id FUSE locks carry
    pub(super) owner: u64,
    seqid: u32,
}

/// Who locks, as a LOCK names them: by the lock stateid they have, or for their first lock
/// through an open, by that open and their name
#[derive(Debug)]
enum Locker {
    Known(u64),
    New { open: u64, owner: Owner },
}

impl Locker {
    /// Decodes a locker4
    fn decode(args: &mut Reader<'_>, context: &Context) -> Result<Self> {
        let new_lock_owner = args.bool()?;
        if !new_lock_owner {
            let id = context.regular_stateid(args)?;
            // The lock seqid, which 4.1 does not check
            args.u32()?;
            return Ok(Locker::Known(id));
        }
        // The open and lock seqids, which 4.1 does not check, around the open's stateid
        args.u32()?;
        let open = context.regular_stateid(args)?;
        args.u32()?;
        let owner = Owner::decode(args, context)?;
        Ok(Locker::New { open, owner })
    }
}

/// Where a lock stateid's lock goes: the file, the FUSE handle of the open it is taken
/// through, and the owner id FUSE locks carry
#[derive(Debug)]
pub(super) struct LockTarget {
    node: u64,
    handle: Arc<Handle>,
    owner: u64,
}

/// A lock in the table kept here
#[derive(Debug, Clone, Copy)]
struct HeldLock {
    owner: u64,
    range: ByteRange,
    write: bool,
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

/// NFS4ERR_DENIED with its LOCK4denied: the conflicting lock, whose owner is only an id
fn lock_denied(range: ByteRange, write: bool, owner: u64) -> Error {
    let mut out = Vec::new();
    out.put_u64(range.start);
    out.put_u64(if range.end >= OFFSET_MAX {
        u64::MAX
    } else {
        range.end.saturating_sub(range.start) + 1
    });
    // WRITE_LT or READ_LT
    out.put_u32(if write { 2 } else { 1 });
    out.put_u64(0);
    out.put_opaque(&owner.to_be_bytes());
    Error::Denied(out)
}

impl Nfs4 {
    pub(super) fn lock(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        let node = self.regular_file(context)?;
        let lock_type = LockType::decode(args)?;
        // reclaim: there is nothing to reclaim
        args.bool()?;
        let offset = args.u64()?;
        let length = args.u64()?;
        let locker = Locker::decode(args, context)?;
        let range = ByteRange::new(offset, length)?;
        let (id, is_new) = self.lock_stateid(locker, node)?;
        let locked = self
            .lock_target(id, node, lock_type)
            .and_then(|target| self.change_lock(id, &target, range, lock_type));
        if locked.is_err() && is_new {
            self.forget_unused_lock_stateid(id);
        }
        put_stateid(out, locked?, id);
        context.stateid = Some(id);
        Ok(())
    }

    /// LOCKT: whether a lock could be taken, by an owner that need not be known
    pub(super) fn lockt(&self, args: &mut Reader<'_>, context: &Context) -> Result {
        let node = self.regular_file(context)?;
        let lock_type = LockType::decode(args)?;
        let offset = args.u64()?;
        let length = args.u64()?;
        let owner = Owner::decode(args, context)?;
        // One unknown here holds no lock: it is told apart from every owner that does, without
        // being kept
        // Asked through a handle its client has the file open with, as whoever asks does:
        // opening it anew would take permissions that testing a lock does not
        let (known_owner, handle) = {
            let state = self.state.lock();
            let mut opens = state.opens.values();
            let open =
                opens.find(|open| open.node == node && open.owner.clientid == owner.clientid);
            (
                state.lock_owners.get(&owner).copied(),
                open.map(|open| Arc::clone(lock_type.handle_of(open))),
            )
        };
        let fh = handle.as_ref().map(|handle| handle.file.fh);
        let owner = known_owner.unwrap_or(NO_OWNER);
        let range = ByteRange::new(offset, length)?;
        if !self.local_locks.load(Ordering::Relaxed) {
            let result = self.fuse.getlk(
                node,
                fh,
                owner,
                range.start,
                range.end,
                lock_type.to_fcntl(),
            );
            match result {
                Ok(found) if found.typ == F_UNLCK => return Ok(()),
                Ok(found) => {
                    let range = ByteRange {
                        start: found.start,
                        end: found.end,
                    };
                    return Err(lock_denied(range, found.typ == F_WRLCK, 0));
                }
                // Locks are kept here only if setlk is missing too, which an unlock finds
                // out: as one who holds no lock, so that none is dropped
                Err(libc::ENOSYS) => {
                    match self
                        .fuse
                        .setlk(node, 0, NO_OWNER, range.start, range.end, F_UNLCK)
                    {
                        Err(libc::ENOSYS) => self.local_locks.store(true, Ordering::Relaxed),
                        _ => return Err(NFS4ERR_NOTSUPP.into()),
                    }
                }
                Err(errno) => return Err(errno.into()),
            }
        }
        let write = lock_type == LockType::Write;
        match self
            .state
            .lock()
            .lock_table
            .conflict(node, owner, range, write)
        {
            Some(held) => Err(lock_denied(held.range, held.write, held.owner)),
            None => Ok(()),
        }
    }

    pub(super) fn locku(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        // The lock type and seqid, which 4.1 does not check
        args.u32()?;
        args.u32()?;
        let id = context.regular_stateid(args)?;
        let offset = args.u64()?;
        let length = args.u64()?;
        let target = self.lock_target(id, context.file()?, LockType::Unlock)?;
        let range = ByteRange::new(offset, length)?;
        let seqid = self.change_lock(id, &target, range, LockType::Unlock)?;
        put_stateid(out, seqid, id);
        context.stateid = Some(id);
        Ok(())
    }

    /// TEST_STATEID: which of some stateids are known
    pub(super) fn test_stateid(&self, args: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let count = args.u32()?;
        let mut statuses = Vec::new();
        for _ in 0..count {
            args.u32()?;
            let other = args.fixed(12)?;
            let id = u64::from_be_bytes(other[..8].try_into().expect("8 bytes"));
            let state = self.state.lock();
            let known_owner = other[8..] == [0; 4]
                && (state.opens.contains_key(&id) || state.locks.contains_key(&id));
            statuses.put_u32(if known_owner {
                NFS4_OK.0
            } else {
                NFS4ERR_BAD_STATEID.0
            });
        }
        out.put_u32(count);
        out.extend_from_slice(&statuses);
        Ok(())
    }

    /// FREE_STATEID, of a lock-owner's stateid.
    ///
    /// One that names no state is no error, as nothing is left to free. As a file is closed,
    /// the macOS client frees what it has for each lock-owner that asked for a lock through
    /// the open: the anonymous stateid, where no LOCK of that owner succeeded. Told
    /// NFS4ERR_BAD_STATEID, it recovers the state of the whole mount, which the close waits
    /// for and holds up
    pub(super) fn free_stateid(&self, args: &mut Reader<'_>, context: &Context) -> Result {
        let Some(id) = context.stateid(args)? else {
            return Ok(());
        };
        // The filesystem's locks cannot be seen to answer NFS4ERR_LOCKS_HELD: the lock-owner's
        // go with its stateid, rather than be left with no way to drop them
        if !self.local_locks.load(Ordering::Relaxed) {
            if let Some(target) = self.find_lock_target(id, LockType::Unlock) {
                let _ = self.set_lock(&target, ByteRange::WHOLE_FILE, LockType::Unlock);
            }
        }
        let mut state = self.state.lock();
        // Those kept here can be seen: the stateid goes only once it holds none
        let has_locks = state.locks.get(&id).is_some_and(|lock| {
            let node = state.opens.get(&lock.open).map_or(0, |open| open.node);
            state.lock_table.has_locks(node, lock.owner)
        });
        if has_locks {
            return Err(NFS4ERR_LOCKS_HELD.into());
        }
        if state.locks.remove(&id).is_some() {
            state.remove_unused_lock_owners();
        } else if state.opens.contains_key(&id) {
            // An open's is freed by CLOSE
            return Err(NFS4ERR_LOCKS_HELD.into());
        }
        Ok(())
    }

    /// Drops the locks that lock-owners took through an open, as a descriptor's go when it is
    /// closed
    pub(super) fn unlock_all(&self, open: &Open, lock_owners: &[u64]) {
        for &owner in lock_owners {
            let target = LockTarget {
                node: open.node,
                handle: Arc::clone(LockType::Unlock.handle_of(open)),
                owner,
            };
            let _ = self.set_lock(&target, ByteRange::WHOLE_FILE, LockType::Unlock);
        }
    }

    /// The id of the lock stateid that a LOCK names, and whether it was made for it: an
    /// existing one, or one for the first lock of a lock-owner through an open, which must be
    /// of `node`
    fn lock_stateid(&self, locker: Locker, node: u64) -> Result<(u64, bool)> {
        let (open, owner) = match locker {
            Locker::Known(id) => return Ok((id, false)),
            Locker::New { open, owner } => (open, owner),
        };
        let mut state = self.state.lock();
        if state.opens.get(&open).is_none_or(|open| open.node != node) {
            return Err(NFS4ERR_BAD_STATEID.into());
        }
        let owner = state.lock_owner_id(owner);
        let existing = state
            .locks
            .iter()
            .find(|(_, lock)| lock.open == open && lock.owner == owner)
            .map(|(id, _)| *id);
        if let Some(id) = existing {
            return Ok((id, false));
        }
        let id = state.next_id();
        let seqid = 0;
        state.locks.insert(id, LockState { open, owner, seqid });
        Ok((id, true))
    }

    /// Forgets a lock stateid made for a LOCK that then failed, which its client was never
    /// told of: unless a lock has been taken with it meanwhile
    fn forget_unused_lock_stateid(&self, id: u64) {
        let mut state = self.state.lock();
        if state.locks.get(&id).is_some_and(|lock| lock.seqid == 0) {
            state.locks.remove(&id);
            state.remove_unused_lock_owners();
        }
    }

    /// Where a lock of `lock_type` of the lock stateid `id` goes, which must be of `node`
    pub(super) fn lock_target(
        &self,
        id: u64,
        node: u64,
        lock_type: LockType,
    ) -> Result<LockTarget> {
        let target = self.find_lock_target(id, lock_type);
        Ok(target
            .filter(|target| target.node == node)
            .ok_or(NFS4ERR_BAD_STATEID)?)
    }

    /// Where a lock of `lock_type` of the lock stateid `id` goes, if there is one
    fn find_lock_target(&self, id: u64, lock_type: LockType) -> Option<LockTarget> {
        let state = self.state.lock();
        let lock = state.locks.get(&id)?;
        let open = state.opens.get(&lock.open)?;
        Some(LockTarget {
            node: open.node,
            handle: Arc::clone(lock_type.handle_of(open)),
            owner: lock.owner,
        })
    }

    /// Takes or drops a lock, through the filesystem, or in the table here if it has no setlk
    fn set_lock(&self, target: &LockTarget, range: ByteRange, lock_type: LockType) -> Result {
        let (node, fh, owner) = (target.node, target.handle.file.fh, target.owner);
        if !self.local_locks.load(Ordering::Relaxed) {
            let fcntl_type = lock_type.to_fcntl();
            match self
                .fuse
                .setlk(node, fh, owner, range.start, range.end, fcntl_type)
            {
                Ok(()) => return Ok(()),
                // A lock that another holds is in the way, as fcntl says it with either: but
                // of nothing dropped, and EACCES may as well be the filesystem's refusal
                Err(errno @ (libc::EAGAIN | libc::EACCES)) if lock_type != LockType::Unlock => {
                    // Who holds it, if the filesystem says
                    let conflict =
                        self.fuse
                            .getlk(node, Some(fh), owner, range.start, range.end, fcntl_type);
                    return Err(match conflict {
                        Ok(found) if found.typ != F_UNLCK => {
                            let range = ByteRange {
                                start: found.start,
                                end: found.end,
                            };
                            lock_denied(range, found.typ == F_WRLCK, 0)
                        }
                        _ if errno == libc::EACCES => errno.into(),
                        // Else the range asked for
                        _ => lock_denied(range, true, 0),
                    });
                }
                Err(libc::ENOSYS) => self.local_locks.store(true, Ordering::Relaxed),
                Err(errno) => return Err(errno.into()),
            }
        }
        let mut state = self.state.lock();
        let lock_table = &mut state.lock_table;
        match lock_type {
            LockType::Unlock => lock_table.unlock(node, owner, range),
            LockType::Read | LockType::Write => lock_table
                .lock(node, owner, range, lock_type == LockType::Write)
                .map_err(|held| lock_denied(held.range, held.write, held.owner))?,
        }
        Ok(())
    }

    /// Takes or drops a lock for the lock stateid `id`, whose seqid moves on: returns the new
    /// one, which LOCK and LOCKU answer with.
    ///
    /// A CLOSE in another request may end the open meanwhile, which drops the locks taken
    /// through it and forgets the stateid. A lock taken after that would be held with nothing
    /// left to drop it by: so it is dropped again, and the stateid is a bad one
    pub(super) fn change_lock(
        &self,
        id: u64,
        target: &LockTarget,
        range: ByteRange,
        lock_type: LockType,
    ) -> Result<u32> {
        self.set_lock(target, range, lock_type)?;
        let seqid = self.state.lock().locks.get_mut(&id).map(|lock| {
            lock.seqid = next_seqid(lock.seqid);
            lock.seqid
        });
        if seqid.is_none() {
            let _ = self.set_lock(target, ByteRange::WHOLE_FILE, LockType::Unlock);
        }
        Ok(seqid.ok_or(NFS4ERR_BAD_STATEID)?)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn ranges_are_inclusive_and_end_where_fuse_offsets_do() {
        let range =
            |offset, length| ByteRange::new(offset, length).map(|range| (range.start, range.end));
        assert_eq!(range(10, 5).unwrap(), (10, 14));
        assert_eq!(range(10, u64::MAX).unwrap(), (10, OFFSET_MAX));
        assert_eq!(range(10, u64::MAX - 20).unwrap(), (10, OFFSET_MAX));
        assert!(range(10, 0).is_err());
        assert!(range(OFFSET_MAX + 1, 1).is_err());
    }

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
