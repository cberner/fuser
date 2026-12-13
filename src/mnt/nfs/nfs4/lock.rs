//! Byte-range locks: LOCK, LOCKT and LOCKU, and the stateids of lock-owners, with TEST_STATEID
//! and FREE_STATEID.
//!
//! Locks are the filesystem's, or `Fuse`'s for a filesystem that has none: see
//! `Fuse::set_lock`.

use std::sync::Arc;

use super::super::fuse::ByteRange;
use super::super::fuse::HeldLock;
use super::super::fuse::LockError;
use super::super::fuse::NO_LOCK_OWNER;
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

/// The bytes that NFS's offset and length name, where a length of all ones is to the end of
/// the file
pub(super) fn byte_range(offset: u64, length: u64) -> Result<ByteRange> {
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
    Ok(ByteRange { start: offset, end })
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

/// NFS4ERR_DENIED with its LOCK4denied: the conflicting lock, whose owner is only an id
fn lock_denied(held: HeldLock) -> Error {
    let HeldLock {
        owner,
        range,
        write,
    } = held;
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

impl From<LockError> for Error {
    fn from(error: LockError) -> Self {
        match error {
            LockError::Conflict(held) => lock_denied(held),
            LockError::Errno(errno) => errno.into(),
        }
    }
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
        let range = byte_range(offset, length)?;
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
        // An id that no lock-owner's reaches
        let owner = known_owner.unwrap_or(NO_LOCK_OWNER);
        let range = byte_range(offset, length)?;
        let write = lock_type == LockType::Write;
        match self.fuse.test_lock(node, fh, owner, range, write) {
            // A filesystem that takes locks, but does not tell of them
            Err(LockError::Errno(libc::ENOSYS)) => Err(NFS4ERR_NOTSUPP.into()),
            tested => Ok(tested?),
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
        let range = byte_range(offset, length)?;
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
        if !self.fuse.keeps_locks() {
            if let Some(target) = self.find_lock_target(id, LockType::Unlock) {
                let _ = self.set_lock(&target, ByteRange::WHOLE_FILE, LockType::Unlock);
            }
        }
        let mut state = self.state.lock();
        // Those that `Fuse` keeps can be seen: the stateid goes only once it holds none. Asked
        // with the state locked: a LOCK that takes one after this finds its stateid gone, and
        // drops it again (see `change_lock`)
        let has_locks = state.locks.get(&id).is_some_and(|lock| {
            let node = state.opens.get(&lock.open).map_or(0, |open| open.node);
            self.fuse.holds_kept_locks(node, lock.owner)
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

    /// Takes or drops a lock
    fn set_lock(&self, target: &LockTarget, range: ByteRange, lock_type: LockType) -> Result {
        let (node, fh, owner) = (target.node, target.handle.file.fh, target.owner);
        match lock_type {
            LockType::Unlock => self.fuse.drop_lock(node, fh, owner, range)?,
            LockType::Read => self.fuse.set_lock(node, fh, owner, range, false)?,
            LockType::Write => self.fuse.set_lock(node, fh, owner, range, true)?,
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
            |offset, length| byte_range(offset, length).map(|range| (range.start, range.end));
        assert_eq!(range(10, 5).unwrap(), (10, 14));
        assert_eq!(range(10, u64::MAX).unwrap(), (10, OFFSET_MAX));
        assert_eq!(range(10, u64::MAX - 20).unwrap(), (10, OFFSET_MAX));
        assert!(range(10, 0).is_err());
        assert!(range(OFFSET_MAX + 1, 1).is_err());
    }
}
