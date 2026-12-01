//! Opens and byte-range locks, and their stateids: OPEN, OPEN_DOWNGRADE, CLOSE, LOCK, LOCKT,
//! LOCKU, TEST_STATEID and FREE_STATEID.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use super::super::fuse::S_IFDIR;
use super::super::fuse::S_IFMT;
use super::super::fuse::S_IFREG;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Ctx;
use super::Error;
use super::NFS4_OK;
use super::NFS4ERR_BAD_RANGE;
use super::NFS4ERR_BAD_STATEID;
use super::NFS4ERR_EXIST;
use super::NFS4ERR_INVAL;
use super::NFS4ERR_ISDIR;
use super::NFS4ERR_LOCKS_HELD;
use super::NFS4ERR_NO_GRACE;
use super::NFS4ERR_NOTSUPP;
use super::NFS4ERR_ROFS;
use super::NFS4ERR_STALE_CLIENTID;
use super::NFS4ERR_SYMLINK;
use super::Name;
use super::Nfs4;
use super::OFFSET_MAX;
use super::Result;
use super::attr::A_SIZE;
use super::attr::Sattr;
use super::attr::Settable;
use super::attr::put_bitmap;
use super::attr::setattr_in;
use super::attr::settable;
use super::name4;
use super::put_change_info;
use super::put_stateid;
use super::session::Client;
use super::session::Session;

// fcntl lock types, as FUSE carries them: c_short on macOS
#[allow(clippy::unnecessary_cast)]
const F_RDLCK: i32 = libc::F_RDLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_WRLCK: i32 = libc::F_WRLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_UNLCK: i32 = libc::F_UNLCK as i32;

/// An open: a FUSE file handle, for one open-owner and file
#[derive(Debug)]
pub(super) struct Open {
    pub(super) node: u64,
    pub(super) fh: u64,
    pub(super) flags: i32,
    /// The handles an upgrade replaced, released with the open, as I/O may still use them
    retired: Vec<(u64, i32)>,
    pub(super) owner: (u64, Vec<u8>),
    pub(super) seqid: u32,
}

/// A lock-owner's locks on the file of an open
#[derive(Debug)]
struct LockState {
    pub(super) open: u64,
    pub(super) owner: u64,
    pub(super) seqid: u32,
}

/// A byte-range lock in the table kept for filesystems without getlk and setlk
#[derive(Debug, Clone, Copy)]
struct Range {
    pub(super) owner: u64,
    start: u64,
    end: u64,
    pub(super) write: bool,
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) clients: HashMap<u64, Client>,
    pub(super) sessions: HashMap<[u8; 16], Session>,
    pub(super) opens: HashMap<u64, Open>,
    locks: HashMap<u64, LockState>,
    /// Lock-owners, by client and owner, as the owner ids FUSE locks carry
    lock_owners: HashMap<(u64, Vec<u8>), u64>,
    /// The locks kept here, by node, for filesystems without getlk and setlk
    ranges: HashMap<u64, Vec<Range>>,
    pub(super) next: u64,
    /// The mount's client: the first to look the export up, to which the server then belongs
    pub(super) bound: Option<u64>,
}

impl State {
    fn new_id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn lock_owner(&mut self, clientid: u64, owner: &[u8]) -> u64 {
        let key = (clientid, owner.to_vec());
        if let Some(&id) = self.lock_owners.get(&key) {
            return id;
        }
        let id = self.new_id();
        self.lock_owners.insert(key, id);
        id
    }

    /// Forgets an open, returning it with the lock-owners that held locks through it
    fn remove_open(&mut self, id: u64) -> Option<(Open, Vec<u64>)> {
        let open = self.opens.remove(&id)?;
        let owners = self
            .locks
            .values()
            .filter(|lock| lock.open == id)
            .map(|lock| lock.owner)
            .collect();
        self.locks.retain(|_, lock| lock.open != id);
        self.forget_unused_owners();
        Some((open, owners))
    }

    /// Forgets the lock-owners no lock stateid is for any more
    fn forget_unused_owners(&mut self) {
        let locks = &self.locks;
        self.lock_owners
            .retain(|_, id| locks.values().any(|lock| lock.owner == *id));
    }

    /// Forgets a client and everything it holds, returning the opens to release
    pub(super) fn drop_client(&mut self, clientid: u64) -> Vec<(Open, Vec<u64>)> {
        self.clients.remove(&clientid);
        self.sessions
            .retain(|_, session| session.clientid != clientid);
        let ids: Vec<u64> = self
            .opens
            .iter()
            .filter(|(_, open)| open.owner.0 == clientid)
            .map(|(id, _)| *id)
            .collect();
        let opens = ids.iter().filter_map(|id| self.remove_open(*id)).collect();
        let owners: Vec<u64> = self
            .lock_owners
            .iter()
            .filter(|((client, _), _)| *client == clientid)
            .map(|(_, id)| *id)
            .collect();
        self.lock_owners
            .retain(|(client, _), _| *client != clientid);
        for ranges in self.ranges.values_mut() {
            ranges.retain(|r| !owners.contains(&r.owner));
        }
        opens
    }
}

/// A lock's range as FUSE gives it: from `offset`, inclusive of `end`; a length of all ones is
/// to the end of the file
fn range(offset: u64, length: u64) -> Result<(u64, u64)> {
    if length == 0 {
        return Err(Error::Status(NFS4ERR_INVAL));
    }
    // Beyond what FUSE's signed offsets reach
    if offset > OFFSET_MAX {
        return Err(Error::Status(NFS4ERR_BAD_RANGE));
    }
    if length == u64::MAX {
        return Ok((offset, OFFSET_MAX));
    }
    let end = offset
        .checked_add(length - 1)
        .ok_or(Error::Status(NFS4ERR_INVAL))?;
    // Past what FUSE's signed offsets reach: to the end, as all ones means
    Ok((offset, end.min(OFFSET_MAX)))
}

/// LOCK4denied: the conflicting lock, with an owner that is only an id
pub(super) fn denied(start: u64, end: u64, write: bool, owner: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.put_u64(start);
    out.put_u64(if end >= i64::MAX as u64 {
        u64::MAX
    } else {
        end.saturating_sub(start) + 1
    });
    // WRITE_LT or READ_LT
    out.put_u32(if write { 2 } else { 1 });
    out.put_u64(0);
    out.put_opaque(&owner.to_be_bytes());
    out
}

/// The lock of another owner that `start..=end` would conflict with
fn conflict(ranges: &[Range], owner: u64, start: u64, end: u64, write: bool) -> Option<Range> {
    ranges
        .iter()
        .find(|r| r.owner != owner && r.start <= end && start <= r.end && (write || r.write))
        .copied()
}

/// Drops `owner`'s locks on `start..=end`, keeping what of them lies outside it
fn unlock_range(ranges: &mut Vec<Range>, owner: u64, start: u64, end: u64) {
    let mut kept = Vec::with_capacity(ranges.len());
    for r in ranges.drain(..) {
        if r.owner != owner || r.end < start || end < r.start {
            kept.push(r);
            continue;
        }
        if r.start < start {
            kept.push(Range {
                end: start - 1,
                ..r
            });
        }
        if end < r.end {
            kept.push(Range {
                start: end + 1,
                ..r
            });
        }
    }
    *ranges = kept;
}

impl Nfs4 {
    /// TEST_STATEID
    pub(super) fn test_stateid(&self, a: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let count = a.u32()?;
        let mut codes = Vec::new();
        for _ in 0..count {
            a.u32()?;
            let other = a.fixed(12)?;
            let id = u64::from_be_bytes(other[..8].try_into().expect("8 bytes"));
            let state = self.state.lock();
            let known = other[8..] == [0; 4]
                && (state.opens.contains_key(&id) || state.locks.contains_key(&id));
            codes.put_u32(if known { NFS4_OK } else { NFS4ERR_BAD_STATEID });
        }
        out.put_u32(count);
        out.extend_from_slice(&codes);
        Ok(())
    }

    /// FREE_STATEID, of a lock-owner's stateid
    pub(super) fn free_stateid(&self, a: &mut Reader<'_>, c: &Ctx) -> Result {
        let id = c.stateid(a)?.ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        // The filesystem's locks cannot be seen to answer NFS4ERR_LOCKS_HELD: the
        // lock-owner's go with its stateid, rather than be left with no way to drop them
        if !self.local_locks.load(Ordering::Relaxed) {
            if let Ok((node, fh, owner)) = self.lock_target(id) {
                let _ = self.set_lock(node, fh, owner, 0, OFFSET_MAX, None);
            }
        }
        let mut state = self.state.lock();
        // A lock-owner's stateid goes once it holds no locks: those kept here can be
        // seen, the filesystem's cannot
        let held = state.locks.get(&id).is_some_and(|lock| {
            let node = state.opens.get(&lock.open).map_or(0, |open| open.node);
            state
                .ranges
                .get(&node)
                .is_some_and(|ranges| ranges.iter().any(|r| r.owner == lock.owner))
        });
        if held {
            return Err(Error::Status(NFS4ERR_LOCKS_HELD));
        }
        let freed = state.locks.remove(&id);
        state.forget_unused_owners();
        if freed.is_none() {
            // An open's is freed by CLOSE
            return Err(Error::Status(if state.opens.contains_key(&id) {
                NFS4ERR_LOCKS_HELD
            } else {
                NFS4ERR_BAD_STATEID
            }));
        }
        Ok(())
    }

    /// OPEN_DOWNGRADE
    pub(super) fn open_downgrade(
        &self,
        a: &mut Reader<'_>,
        out: &mut Vec<u8>,
        c: &mut Ctx,
    ) -> Result {
        let id = c.stateid(a)?;
        a.u32()?;
        a.u32()?;
        a.u32()?;
        // The handle keeps the access it was opened with
        let mut state = self.state.lock();
        let open = id
            .and_then(|id| state.opens.get_mut(&id))
            .ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        open.seqid += 1;
        put_stateid(out, open.seqid, id.unwrap_or_default());
        c.stateid = id;
        Ok(())
    }

    /// CLOSE: the open's handles are released, and its locks dropped
    pub(super) fn close(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &mut Ctx) -> Result {
        a.u32()?;
        let id = c.stateid(a)?.ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        let (open, owners) = self
            .state
            .lock()
            .remove_open(id)
            .ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        self.unlock_all(&open, &owners);
        for &(fh, flags) in &open.retired {
            self.fuse.close_file(open.node, fh, flags);
        }
        c.stateid = None;
        self.fuse
            .close_file_checked(open.node, open.fh, open.flags)?;
        // The invalid stateid, as there is no open left
        put_stateid(out, u32::MAX, 0);
        Ok(())
    }

    /// The open behind a stateid, which must be of `node`; None for the special stateids, which
    /// use a handle kept here
    pub(super) fn open_of(&self, id: Option<u64>, node: u64) -> Result<Option<(u64, i32)>> {
        let Some(id) = id else {
            return Ok(None);
        };
        let state = self.state.lock();
        let open_id = state.locks.get(&id).map_or(id, |lock| lock.open);
        let open = state
            .opens
            .get(&open_id)
            .filter(|open| open.node == node)
            .ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        Ok(Some((open.fh, open.flags)))
    }

    /// The handles a file is open for writing through, which is where a filesystem may hold
    /// what was written
    pub(super) fn writable_handles(&self, node: u64) -> Vec<u64> {
        self.state
            .lock()
            .opens
            .values()
            .filter(|open| open.node == node && open.flags & libc::O_ACCMODE != libc::O_RDONLY)
            .map(|open| open.fh)
            .collect()
    }

    /// Releases the FUSE handles, and the locks, of opens no client holds any more
    pub(super) fn release(&self, opens: Vec<(Open, Vec<u64>)>) {
        for (open, owners) in opens {
            self.unlock_all(&open, &owners);
            for (fh, flags) in open.retired.iter().copied().chain([(open.fh, open.flags)]) {
                self.fuse.close_file(open.node, fh, flags);
            }
        }
    }

    /// Drops the locks that `owners` took through an open, as a descriptor's go when it is
    /// closed
    fn unlock_all(&self, open: &Open, owners: &[u64]) {
        for &owner in owners {
            let _ = self.set_lock(open.node, open.fh, owner, 0, OFFSET_MAX, None);
        }
    }

    pub(super) fn open(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &mut Ctx) -> Result {
        a.u32()?;
        // The access asked for, without the delegations it may want
        let access = a.u32()? & 3;
        // share_deny: no share reservations are kept
        a.u32()?;
        let clientid = c.client(a.u64()?);
        let owner = a.opaque()?.to_vec();
        // UNCHECKED4, GUARDED4, EXCLUSIVE4 or EXCLUSIVE4_1, with the attributes to create with.
        // The verifiers are not kept: a retransmission whose reply was not cached fails
        let create = match a.u32()? {
            0 => None,
            1 => Some(match a.u32()? {
                mode @ (0 | 1) => (mode, settable(a)?),
                2 => {
                    a.fixed(8)?;
                    (2, Settable::default())
                }
                3 => {
                    a.fixed(8)?;
                    (3, settable(a)?)
                }
                _ => return Err(Error::Garbage),
            }),
            _ => return Err(Error::Garbage),
        };
        // A name in the current directory, or None for the current file
        let name = match a.u32()? {
            // CLAIM_NULL
            0 => Some(name4(a.opaque()?, Name::Create)?),
            // CLAIM_PREVIOUS: there is no grace period to reclaim in
            1 => {
                a.u32()?;
                return Err(Error::Status(NFS4ERR_NO_GRACE));
            }
            // CLAIM_FH
            4 => None,
            // Claims of delegations, of which there are none
            2 | 5 => {
                c.stateid(a)?;
                return Err(Error::Status(NFS4ERR_BAD_STATEID));
            }
            3 | 6 => return Err(Error::Status(NFS4ERR_NOTSUPP)),
            _ => return Err(Error::Garbage),
        };
        if access == 0 {
            return Err(Error::Status(NFS4ERR_INVAL));
        }
        if self.read_only && (create.is_some() || access & 2 != 0) {
            return Err(Error::Status(NFS4ERR_ROFS));
        }
        let current = c.file()?;
        if !self.state.lock().clients.contains_key(&clientid) {
            return Err(Error::Status(NFS4ERR_STALE_CLIENTID));
        }
        let flags = match access {
            1 => libc::O_RDONLY,
            2 => libc::O_WRONLY,
            _ => libc::O_RDWR,
        };
        let found = match name {
            Some(name) => self
                .fuse
                .lookup(current, name)
                .map(|entry| (entry.nodeid, entry.attr)),
            None => self.fuse.getattr(current).map(|attr| (current, attr)),
        };
        // The file, and a handle already opened for it, as creating it opens one
        let (node, opened, attrset) = match (found, &create, name) {
            (Ok(_), Some((1..=3, _)), _) => return Err(Error::Status(NFS4ERR_EXIST)),
            (Ok((node, attr)), _, _) => {
                match attr.mode & S_IFMT {
                    S_IFREG => {}
                    S_IFDIR => return Err(Error::Status(NFS4ERR_ISDIR)),
                    0o120000 => return Err(Error::Status(NFS4ERR_SYMLINK)),
                    _ => return Err(Error::Status(NFS4ERR_INVAL)),
                }
                let mut attrset = [0; 3];
                if let Some((_, attrs)) = &create {
                    // An UNCHECKED4 create of what exists: only its size is set
                    if let Some(size) = attrs.sattr.size {
                        let sattr = Sattr {
                            size: Some(size),
                            ..Sattr::default()
                        };
                        if let Some(arg) = setattr_in(&sattr, false) {
                            self.fuse.setattr(node, &arg)?;
                        }
                        attrset[0] |= 1 << A_SIZE;
                    }
                }
                (node, None, attrset)
            }
            (Err(libc::ENOENT), Some((how, attrs)), Some(name)) => {
                let mode = attrs.sattr.mode.unwrap_or(0o644);
                let (entry, opened) = self.fuse.create_open(current, name, mode, *how != 0)?;
                // A new file is empty already: O_TRUNC's size 0 need not be set, which a
                // filesystem without setattr could not
                let mut sattr = attrs.sattr.clone();
                sattr.size = sattr.size.filter(|size| *size != 0);
                if let Some(arg) = setattr_in(&sattr, true) {
                    if let Err(errno) = self.fuse.setattr(entry.nodeid, &arg) {
                        if let Some((fh, flags)) = opened {
                            self.fuse.close_file(entry.nodeid, fh, flags);
                        }
                        return Err(Error::Errno(errno));
                    }
                }
                (entry.nodeid, opened, attrs.mask)
            }
            (Err(errno), _, _) => return Err(Error::Errno(errno)),
        };
        // Opens are told apart by their access alone, not by O_CREAT and the like
        let mut fresh = opened.map(|(fh, flags)| (fh, flags & libc::O_ACCMODE));
        let key = (clientid, owner);
        let union = |old: i32| {
            if old == flags || old == libc::O_RDWR {
                old
            } else {
                libc::O_RDWR
            }
        };
        // The owner's open of the file, made or upgraded to the access asked for. Decided under
        // the lock, which a handle is opened without: then decided again, as a CLOSE or OPEN by
        // the owner may have come meanwhile
        let id = loop {
            let mut state = self.state.lock();
            let found = state
                .opens
                .iter()
                .find(|(_, open)| open.node == node && open.owner == key)
                .map(|(id, open)| (*id, open.flags));
            let wanted = found.map_or(flags, |(_, old)| union(old));
            if let Some((id, old)) = found {
                if old == wanted {
                    if let Some(open) = state.opens.get_mut(&id) {
                        open.seqid += 1;
                    }
                    break id;
                }
            }
            // A handle with the access wanted: the one CREATE opened, or a new one
            let (fh, handle_flags) = match fresh {
                Some((fh, handle_flags))
                    if handle_flags == wanted || handle_flags == libc::O_RDWR =>
                {
                    fresh = None;
                    (fh, handle_flags)
                }
                _ => {
                    drop(state);
                    if let Some((fh, handle_flags)) = fresh.take() {
                        self.fuse.close_file(node, fh, handle_flags);
                    }
                    fresh = Some((self.fuse.open_file(node, wanted)?, wanted));
                    continue;
                }
            };
            match found {
                Some((id, _)) => {
                    let open = state.opens.get_mut(&id).expect("found under this lock");
                    // An upgrade: the old handle may still be reading or writing, so it is
                    // released with the open
                    open.retired.push((open.fh, open.flags));
                    open.fh = fh;
                    open.flags = handle_flags;
                    open.seqid += 1;
                    break id;
                }
                None => {
                    let id = state.new_id();
                    state.opens.insert(
                        id,
                        Open {
                            node,
                            fh,
                            flags: handle_flags,
                            retired: Vec::new(),
                            owner: key.clone(),
                            seqid: 1,
                        },
                    );
                    break id;
                }
            }
        };
        // A handle opened but not needed after all
        if let Some((fh, handle_flags)) = fresh {
            self.fuse.close_file(node, fh, handle_flags);
        }
        let seqid = self
            .state
            .lock()
            .opens
            .get(&id)
            .map_or(1, |open| open.seqid);
        c.current = Some(node);
        c.stateid = Some(id);
        put_stateid(out, seqid, id);
        put_change_info(out);
        // OPEN4_RESULT_LOCKTYPE_POSIX
        out.put_u32(4);
        put_bitmap(out, &attrset);
        // OPEN_DELEGATE_NONE
        out.put_u32(0);
        Ok(())
    }

    pub(super) fn lock(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &mut Ctx) -> Result {
        let locktype = a.u32()?;
        a.bool()?;
        let offset = a.u64()?;
        let length = a.u64()?;
        let lock_id = if a.bool()? {
            // A new lock-owner, for an open
            a.u32()?;
            let open_id = c.stateid(a)?.ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
            a.u32()?;
            let clientid = c.client(a.u64()?);
            let owner = a.opaque()?;
            let mut state = self.state.lock();
            if !state.opens.contains_key(&open_id) {
                return Err(Error::Status(NFS4ERR_BAD_STATEID));
            }
            let owner = state.lock_owner(clientid, owner);
            let existing = state
                .locks
                .iter()
                .find(|(_, lock)| lock.open == open_id && lock.owner == owner)
                .map(|(id, _)| *id);
            match existing {
                Some(id) => id,
                None => {
                    let id = state.new_id();
                    state.locks.insert(
                        id,
                        LockState {
                            open: open_id,
                            owner,
                            seqid: 0,
                        },
                    );
                    id
                }
            }
        } else {
            let id = c.stateid(a)?.ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
            a.u32()?;
            id
        };
        let (node, fh, owner) = self.lock_target(lock_id)?;
        let (start, end) = range(offset, length)?;
        // READ_LT and READW_LT; the others are write locks. Blocking ones are not waited for
        let write = !matches!(locktype, 1 | 3);
        self.set_lock(node, fh, owner, start, end, Some(write))?;
        let mut state = self.state.lock();
        let lock = state
            .locks
            .get_mut(&lock_id)
            .ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        lock.seqid += 1;
        put_stateid(out, lock.seqid, lock_id);
        c.stateid = Some(lock_id);
        Ok(())
    }

    pub(super) fn lockt(&self, a: &mut Reader<'_>, c: &Ctx) -> Result {
        let node = c.file()?;
        let locktype = a.u32()?;
        let offset = a.u64()?;
        let length = a.u64()?;
        let clientid = c.client(a.u64()?);
        let owner = a.opaque()?;
        // One unknown here holds no lock: it is told apart from every owner that does, without
        // being kept
        let owner = self
            .state
            .lock()
            .lock_owners
            .get(&(clientid, owner.to_vec()))
            .copied()
            .unwrap_or(u64::MAX);
        let (start, end) = range(offset, length)?;
        let write = !matches!(locktype, 1 | 3);
        if !self.local_locks.load(Ordering::Relaxed) {
            let typ = if write { F_WRLCK } else { F_RDLCK };
            match self.fuse.getlk(node, None, owner, start, end, typ) {
                Ok(lk) if lk.typ == F_UNLCK => return Ok(()),
                Ok(lk) => {
                    return Err(Error::Denied(denied(
                        lk.start,
                        lk.end,
                        lk.typ == F_WRLCK,
                        0,
                    )));
                }
                Err(libc::ENOSYS) => {
                    // Locks are kept here only if setlk is missing too, which unlocking
                    // nothing finds out without changing any lock
                    match self.fuse.setlk(node, 0, owner, start, end, F_UNLCK) {
                        Err(libc::ENOSYS) => self.local_locks.store(true, Ordering::Relaxed),
                        _ => return Err(Error::Status(NFS4ERR_NOTSUPP)),
                    }
                }
                Err(errno) => return Err(Error::Errno(errno)),
            }
        }
        let state = self.state.lock();
        match conflict(
            state.ranges.get(&node).map_or(&[][..], Vec::as_slice),
            owner,
            start,
            end,
            write,
        ) {
            Some(r) => Err(Error::Denied(denied(r.start, r.end, r.write, r.owner))),
            None => Ok(()),
        }
    }

    pub(super) fn locku(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &mut Ctx) -> Result {
        // The lock type and seqid, which 4.1 does not check
        a.u32()?;
        a.u32()?;
        let lock_id = c.stateid(a)?.ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        let offset = a.u64()?;
        let length = a.u64()?;
        let (node, fh, owner) = self.lock_target(lock_id)?;
        let (start, end) = range(offset, length)?;
        self.set_lock(node, fh, owner, start, end, None)?;
        let mut state = self.state.lock();
        let lock = state
            .locks
            .get_mut(&lock_id)
            .ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        lock.seqid += 1;
        put_stateid(out, lock.seqid, lock_id);
        c.stateid = Some(lock_id);
        Ok(())
    }

    /// The node, FUSE handle and FUSE lock owner of a lock stateid
    fn lock_target(&self, lock_id: u64) -> Result<(u64, u64, u64)> {
        let state = self.state.lock();
        let lock = state
            .locks
            .get(&lock_id)
            .ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        let open = state
            .opens
            .get(&lock.open)
            .ok_or(Error::Status(NFS4ERR_BAD_STATEID))?;
        Ok((open.node, open.fh, lock.owner))
    }

    /// Takes a lock (`write` Some), or drops one, through the filesystem or the table here
    fn set_lock(
        &self,
        node: u64,
        fh: u64,
        owner: u64,
        start: u64,
        end: u64,
        write: Option<bool>,
    ) -> Result {
        if !self.local_locks.load(Ordering::Relaxed) {
            let typ = match write {
                None => F_UNLCK,
                Some(true) => F_WRLCK,
                Some(false) => F_RDLCK,
            };
            match self.fuse.setlk(node, fh, owner, start, end, typ) {
                Ok(()) => return Ok(()),
                Err(libc::EAGAIN | libc::EACCES) => {
                    // Who holds it, if the filesystem says; else the range asked for
                    let lk = self.fuse.getlk(node, Some(fh), owner, start, end, typ);
                    let (start, end, write) = lk.map_or((start, end, true), |lk| {
                        (lk.start, lk.end, lk.typ == F_WRLCK)
                    });
                    return Err(Error::Denied(denied(start, end, write, 0)));
                }
                Err(libc::ENOSYS) => self.local_locks.store(true, Ordering::Relaxed),
                Err(errno) => return Err(Error::Errno(errno)),
            }
        }
        let mut state = self.state.lock();
        let ranges = state.ranges.entry(node).or_default();
        if let Some(write) = write {
            if let Some(r) = conflict(ranges, owner, start, end, write) {
                return Err(Error::Denied(denied(r.start, r.end, r.write, r.owner)));
            }
        }
        unlock_range(ranges, owner, start, end);
        if let Some(write) = write {
            ranges.push(Range {
                owner,
                start,
                end,
                write,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn lock_ranges() {
        let mut ranges = vec![Range {
            owner: 1,
            start: 0,
            end: 99,
            write: true,
        }];
        assert!(conflict(&ranges, 2, 50, 60, false).is_some());
        assert!(conflict(&ranges, 1, 50, 60, true).is_none());
        assert!(conflict(&ranges, 2, 100, 200, true).is_none());
        unlock_range(&mut ranges, 1, 40, 59);
        assert_eq!(
            ranges.iter().map(|r| (r.start, r.end)).collect::<Vec<_>>(),
            [(0, 39), (60, 99)]
        );
        assert!(conflict(&ranges, 2, 40, 59, true).is_none());
        assert_eq!(range(10, u64::MAX).unwrap(), (10, i64::MAX as u64));
        assert_eq!(range(10, 5).unwrap(), (10, 14));
        assert!(range(10, 0).is_err());
    }
}
