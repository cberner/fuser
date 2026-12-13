//! Opens: OPEN, OPEN_DOWNGRADE, CLOSE and DELEGRETURN.
//!
//! An open is held for one open-owner and file, with the FUSE file handles its OPENs opened.
//! An owner that opens a file again, for access that none of them has, has the file opened
//! for just that access, as open(2) would: a client sends one open-owner's OPENs for all of a
//! user's processes, and a filesystem may refuse to open a file for both reading and writing
//! where it allows each. No share reservations are kept, and no delegations given.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use log::warn;

use super::super::fuse::Fuse;
use super::super::fuse::FuseResult;
use super::super::fuse::OpenFile;
use super::super::fuse::S_IFMT;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Context;
use super::Error;
use super::Nfs4;
use super::Result;
use super::attr::Bitmap;
use super::attr::FATTR4_SIZE;
use super::attr::NewAttrs;
use super::attr::SetAttrArgs;
use super::check_regular;
use super::names::NameUse;
use super::names::checked_name;
use super::next_seqid;
use super::proto::*;
use super::put_change_info;
use super::put_stateid;
use super::state::EndedOpen;
use super::state::Owner;
use super::state::State;

// The bits of share_access that say what an open is for; the others are about delegations
const OPEN4_SHARE_ACCESS_READ: u32 = 1;
const OPEN4_SHARE_ACCESS_WRITE: u32 = 2;
const OPEN4_SHARE_ACCESS_BOTH: u32 = 3;

// createmode4
const UNCHECKED4: u32 = 0;
const GUARDED4: u32 = 1;
const EXCLUSIVE4: u32 = 2;
const EXCLUSIVE4_1: u32 = 3;

// open_claim_type4
const CLAIM_NULL: u32 = 0;
const CLAIM_PREVIOUS: u32 = 1;
const CLAIM_DELEGATE_CUR: u32 = 2;
const CLAIM_DELEGATE_PREV: u32 = 3;
const CLAIM_FH: u32 = 4;
const CLAIM_DELEG_CUR_FH: u32 = 5;
const CLAIM_DELEG_PREV_FH: u32 = 6;

/// Locks of the open's stateid are POSIX ones
const OPEN4_RESULT_LOCKTYPE_POSIX: u32 = 4;
/// A file removed while open stays open: its handle is kept until CLOSE, and the filesystem is
/// to keep the file for it, and give its id to no other node, until the handle is released (see
/// the module docs). So a client removes an open file, or renames another over it, as the
/// kernel would, rather than first rename it to a hidden ".nfs" name that it removes once the
/// file is closed. A restart, which RFC 8881 has it kept through too, ends the mount here
const OPEN4_RESULT_PRESERVE_UNLINKED: u32 = 8;
const OPEN_DELEGATE_NONE: u32 = 0;

/// A FUSE file handle of an open, shared with the calls that are using it. It is closed when
/// the last of them lets go of it, as a file is when its last descriptor goes: so a call that
/// found the handle may go on using it, though a CLOSE has ended its open meanwhile
#[derive(Debug)]
pub(super) struct Handle {
    fuse: Fuse,
    node: u64,
    pub(super) file: OpenFile,
    /// CLOSE has flushed it, and waited for the filesystem to answer
    flushed: AtomicBool,
}

impl Handle {
    fn new(fuse: &Fuse, node: u64, file: OpenFile) -> Arc<Self> {
        Arc::new(Self {
            fuse: fuse.clone(),
            node,
            file,
            flushed: AtomicBool::new(false),
        })
    }

    /// Flushes the file, as close(2) does, which is when a filesystem reports a write it
    /// could not complete
    fn flush(&self) -> FuseResult<()> {
        self.flushed.store(true, Ordering::Relaxed);
        self.fuse.flush_file(self.node, self.file)
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if *self.flushed.get_mut() {
            self.fuse.release_file(self.node, self.file);
        } else {
            // There is no one to tell how the flush went
            self.fuse.close_file_no_wait(self.node, self.file);
        }
    }
}

/// An open: the FUSE file handles of one open-owner and file
#[derive(Debug)]
pub(super) struct Open {
    pub(super) node: u64,
    /// One for each OPEN that asked for access that none of the others had, opened for just
    /// that access, or for both by the OPEN that created the file: one at least, three at most,
    /// the last opened last. Kept until the open ends: what was written through one is synced
    /// and flushed through it
    handles: Vec<Arc<Handle>>,
    pub(super) owner: Owner,
    seqid: u32,
}

impl Open {
    /// Every handle it holds
    fn handles(&self) -> impl Iterator<Item = &Arc<Handle>> {
        self.handles.iter()
    }

    /// The handle to read, or with `write` to write, through: the last opened that can
    pub(super) fn handle_for(&self, write: bool) -> Option<&Arc<Handle>> {
        let can = |handle: &&Arc<Handle>| match write {
            true => handle.file.writable(),
            false => handle.file.readable(),
        };
        self.handles.iter().rev().find(can)
    }

    /// The handle last opened
    pub(super) fn last_handle(&self) -> &Arc<Handle> {
        self.handles.last().expect("an open has a handle")
    }
}

/// Whether a handle opened with `flags` has all the access of `wanted`
fn has_access(flags: i32, wanted: i32) -> bool {
    flags == wanted || flags == libc::O_RDWR
}

/// How OPEN makes a file that is not there
#[derive(Debug)]
struct CreateArgs {
    /// Whether to fail if the file is there, as all but UNCHECKED4 do, rather than open it
    exclusive: bool,
    setattr: SetAttrArgs,
}

/// OPEN's arguments
#[derive(Debug)]
struct OpenArgs<'a> {
    /// OPEN4_SHARE_ACCESS_READ, _WRITE or _BOTH
    access: u32,
    owner: Owner,
    create: Option<CreateArgs>,
    /// The name to open in the current directory; None to open the current file
    name: Option<&'a [u8]>,
}

impl<'a> OpenArgs<'a> {
    fn decode(args: &mut Reader<'a>, context: &Context) -> Result<Self> {
        // The seqid, which 4.1 does not check
        args.u32()?;
        let access = args.u32()? & OPEN4_SHARE_ACCESS_BOTH;
        // share_deny: no share reservations are kept
        args.u32()?;
        let owner = Owner::decode(args, context)?;
        // The verifiers of exclusive creates are not kept: a retransmission whose reply was
        // not cached fails
        let create = match args.u32()? {
            0 => None,
            1 => {
                let mode = args.u32()?;
                let setattr = match mode {
                    UNCHECKED4 | GUARDED4 => SetAttrArgs::decode(args)?,
                    EXCLUSIVE4 => {
                        args.fixed(8)?;
                        SetAttrArgs::default()
                    }
                    EXCLUSIVE4_1 => {
                        args.fixed(8)?;
                        SetAttrArgs::decode(args)?
                    }
                    _ => return Err(Error::BadXdr),
                };
                let exclusive = mode != UNCHECKED4;
                Some(CreateArgs { exclusive, setattr })
            }
            _ => return Err(Error::BadXdr),
        };
        // "." and ".." are there, for a create that fails if its file is, and directories
        let name_use = match create {
            Some(CreateArgs {
                exclusive: true, ..
            }) => NameUse::Create,
            _ => NameUse::Open,
        };
        let name = match args.u32()? {
            CLAIM_NULL => Some(checked_name(args.opaque()?, name_use)?),
            CLAIM_FH => None,
            // There is no grace period to reclaim in
            CLAIM_PREVIOUS => {
                args.u32()?;
                return Err(NFS4ERR_NO_GRACE.into());
            }
            // Claims of delegations, of which there are none
            CLAIM_DELEGATE_CUR | CLAIM_DELEG_CUR_FH => {
                context.stateid(args)?;
                return Err(NFS4ERR_BAD_STATEID.into());
            }
            CLAIM_DELEGATE_PREV | CLAIM_DELEG_PREV_FH => return Err(NFS4ERR_NOTSUPP.into()),
            _ => return Err(Error::BadXdr),
        };
        Ok(Self {
            access,
            owner,
            create,
            name,
        })
    }
}

/// The file an OPEN names
#[derive(Debug)]
struct OpenTarget {
    node: u64,
    /// The handle that creating it opened
    created_handle: Option<Arc<Handle>>,
    /// The size to give it once it is open, if the OPEN truncates a file that was there
    truncate: Option<u64>,
    /// The attributes the OPEN sets on it
    attrset: Bitmap,
}

/// Gives `owner` an open of `node` with the access of `flags`, besides what it has the file
/// open for already: a new open, or the one it has, with a handle for that access added if
/// none of its handles has it. Returns the open's id and seqid.
///
/// A new open takes `new_handle` as its handle, and so does one that has none with the access
/// asked for. Where that is missing or lacks the access, this fails with the flags to open one
/// with: those asked for, as open(2) asks, rather than both reading and writing, which the
/// filesystem may refuse where it allows each.
///
/// Unless the filesystem answered the handle with FOPEN_KEEP_CACHE, clients are to drop what
/// they cached of the file's data, as the kernel does when a file is opened.
fn try_grant_open(
    state: &mut State,
    node: u64,
    owner: &Owner,
    flags: i32,
    new_handle: &mut Option<Arc<Handle>>,
) -> std::result::Result<(u64, u32), i32> {
    let mut take_handle = || {
        new_handle
            .take_if(|handle| has_access(handle.file.flags, flags))
            .ok_or(flags)
    };
    let existing = state
        .opens
        .iter_mut()
        .find(|(_, open)| open.node == node && open.owner == *owner);
    let Some((id, open)) = existing else {
        let handle = take_handle()?;
        let keeps_cache = handle.file.keeps_cache();
        let id = state.next_id();
        let open = Open {
            node,
            handles: vec![handle],
            owner: owner.clone(),
            seqid: 1,
        };
        state.opens.insert(id, open);
        if !keeps_cache {
            state.drop_cached_data(node);
        }
        return Ok((id, 1));
    };
    let held = open
        .handles
        .iter()
        .rev()
        .find(|handle| has_access(handle.file.flags, flags));
    let keeps_cache = match held {
        Some(handle) => handle.file.keeps_cache(),
        None => {
            let handle = take_handle()?;
            let keeps_cache = handle.file.keeps_cache();
            open.handles.push(handle);
            keeps_cache
        }
    };
    open.seqid = next_seqid(open.seqid);
    let granted = (*id, open.seqid);
    if !keeps_cache {
        state.drop_cached_data(node);
    }
    Ok(granted)
}

impl Nfs4 {
    pub(super) fn open(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        let args = OpenArgs::decode(args, context)?;
        let flags = match args.access {
            OPEN4_SHARE_ACCESS_READ => libc::O_RDONLY,
            OPEN4_SHARE_ACCESS_WRITE => libc::O_WRONLY,
            OPEN4_SHARE_ACCESS_BOTH => libc::O_RDWR,
            _ => return Err(NFS4ERR_INVAL.into()),
        };
        if self.read_only && (args.create.is_some() || flags != libc::O_RDONLY) {
            return Err(NFS4ERR_ROFS.into());
        }
        let current = context.file()?;
        if !self.state.lock().clients.contains_key(&args.owner.clientid) {
            return Err(NFS4ERR_STALE_CLIENTID.into());
        }
        let OpenTarget {
            node,
            created_handle,
            truncate,
            attrset,
        } = self.resolve_target(current, &args)?;
        let (id, seqid) = self.grant_open(node, &args.owner, flags, created_handle)?;
        if seqid == 1 {
            context.new_opens.push(id);
        }
        if let Some(size) = truncate {
            self.truncate_after_open(node, id, size)?;
        }
        context.current = Some(node);
        context.stateid = Some(id);
        put_stateid(out, seqid, id);
        put_change_info(out);
        out.put_u32(OPEN4_RESULT_LOCKTYPE_POSIX | OPEN4_RESULT_PRESERVE_UNLINKED);
        attrset.put(out);
        out.put_u32(OPEN_DELEGATE_NONE);
        Ok(())
    }

    /// OPEN_DOWNGRADE: the handles keep the access they were opened with. An open that gives
    /// up writing is flushed, as closing the descriptor that wrote would have it: a client
    /// downgrades, rather than close, where its user has the file open still to read
    pub(super) fn open_downgrade(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        let id = context.regular_stateid(args)?;
        // The seqid, which 4.1 does not check
        args.u32()?;
        let access = args.u32()? & OPEN4_SHARE_ACCESS_BOTH;
        // share_deny: no share reservations are kept
        args.u32()?;
        if access == 0 {
            return Err(NFS4ERR_INVAL.into());
        }
        let node = context.file()?;
        let written_through: Vec<Arc<Handle>> = {
            let mut state = self.state.lock();
            let open = state.opens.get_mut(&id).filter(|open| open.node == node);
            let open = open.ok_or(NFS4ERR_BAD_STATEID)?;
            open.seqid = next_seqid(open.seqid);
            put_stateid(out, open.seqid, id);
            let writable = open.handles().filter(|handle| handle.file.writable());
            if access & OPEN4_SHARE_ACCESS_WRITE == 0 {
                writable.cloned().collect()
            } else {
                Vec::new()
            }
        };
        context.stateid = Some(id);
        // Not as the last flush of a handle, which CLOSE is yet to make
        for handle in written_through {
            if let Err(errno) = self.fuse.flush_file(node, handle.file) {
                warn!("NFSv4 OPEN_DOWNGRADE: flushing node {node}: errno {errno}");
            }
        }
        Ok(())
    }

    /// CLOSE: the open's handles are closed, and the locks taken through it dropped.
    ///
    /// What the filesystem answers the flush with does not reach close(2), as it does under
    /// the kernel: the open has ended, and a client told that its CLOSE failed goes on counting
    /// the file as open, with a stateid that is no more. A filesystem is to report a write it
    /// could not complete when the client commits, which it does before it closes: fsync
    pub(super) fn close(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        // The seqid, which 4.1 does not check
        args.u32()?;
        let id = context.regular_stateid(args)?;
        let node = context.file()?;
        let ended = {
            let mut state = self.state.lock();
            // The open of the current file
            if state.opens.get(&id).is_none_or(|open| open.node != node) {
                return Err(NFS4ERR_BAD_STATEID.into());
            }
            state.end_open(id)
        };
        let EndedOpen { open, lock_owners } = ended.ok_or(NFS4ERR_BAD_STATEID)?;
        self.unlock_all(&open, &lock_owners);
        context.stateid = None;
        // Answered once the filesystem has flushed the file through each handle that wrote
        // it. Every handle is released once the COMPOUND is done, or once a call still using
        // it is done
        for handle in open.handles() {
            if let Err(errno) = handle.flush() {
                warn!("NFSv4 CLOSE: flushing node {node}: errno {errno}");
            }
        }
        context.closed.push(open);
        // The invalid stateid, as there is no open left
        put_stateid(out, u32::MAX, 0);
        Ok(())
    }

    /// DELEGRETURN, of a delegation, none of which was given
    pub(super) fn delegreturn(&self, args: &mut Reader<'_>, context: &Context) -> Result {
        context.stateid(args)?;
        Err(NFS4ERR_BAD_STATEID.into())
    }

    /// The handle to read, or with `write` to write, through of the open that a stateid names,
    /// its own or that of a lock-owner's through it, which must be of `node`: see
    /// [`Open::handle_for`]. None for the special stateids, which name no open, and where the
    /// open has no such handle: what is asked is then done as without an open, rather than
    /// refused, as macOS's client names its user's open whatever that open's access
    pub(super) fn open_handle(
        &self,
        id: Option<u64>,
        node: u64,
        write: bool,
    ) -> Result<Option<Arc<Handle>>> {
        let Some(id) = id else {
            return Ok(None);
        };
        let state = self.state.lock();
        let open = state.locks.get(&id).map_or(id, |lock| lock.open);
        let open = state
            .opens
            .get(&open)
            .filter(|open| open.node == node)
            .ok_or(NFS4ERR_BAD_STATEID)?;
        Ok(open.handle_for(write).cloned())
    }

    /// The handles a file is open for writing through: any of them may hold what was written
    /// through it
    pub(super) fn writable_handles(&self, node: u64) -> Vec<Arc<Handle>> {
        let state = self.state.lock();
        let opens = state.opens.values().filter(|open| open.node == node);
        opens
            .flat_map(Open::handles)
            .filter(|handle| handle.file.writable())
            .cloned()
            .collect()
    }

    /// Drops the locks of opens whose client is gone, and with the opens their handles, which
    /// closes them
    pub(super) fn release_opens(&self, ended: Vec<EndedOpen>) {
        for EndedOpen { open, lock_owners } in ended {
            self.unlock_all(&open, &lock_owners);
        }
    }

    /// Ends the session, as `Fuse::shutdown` does, once what clients left open is closed, as
    /// after an unmount by force: so that the filesystem sees its files flushed and released
    /// before it is destroyed. Nothing waits for the session, which may not be running: the
    /// locks taken through the opens are left to go with it
    pub(crate) fn shutdown(&self) {
        let left_open: Vec<Open> = {
            let mut state = self.state.lock();
            state.shut_down = true;
            state.locks.clear();
            state.lock_owners.clear();
            state.opens.drain().map(|(_, open)| open).collect()
        };
        // Which closes each handle, but for one that a call is still using: it is closed by
        // that call, once done
        drop(left_open);
        self.fuse.shutdown();
    }

    /// Finds the file an OPEN names, or makes it, if it is not there and the OPEN creates
    fn resolve_target(&self, current: u64, args: &OpenArgs<'_>) -> Result<OpenTarget> {
        let unchecked = matches!(
            args.create,
            Some(CreateArgs {
                exclusive: false,
                ..
            })
        );
        match self.find_or_create(current, args) {
            // Someone else made the file after it was looked up, which under FUSE the kernel
            // keeps from happening: it locks the directory before it looks, and `Fuse` only
            // to make the file. A create that takes a file that is there opens theirs, found
            // by looking again
            Err(Error::Errno(libc::EEXIST)) if unchecked => self.find_or_create(current, args),
            target => target,
        }
    }

    /// Looks the file an OPEN names up, and makes it if it is not there and the OPEN creates
    fn find_or_create(&self, current: u64, args: &OpenArgs<'_>) -> Result<OpenTarget> {
        let found = match args.name {
            Some(name) => self
                .fuse
                .lookup(current, name)
                .map(|entry| (entry.nodeid, entry.attr.mode)),
            // No name is missing here: a file that is not there is one its handle outlived
            None => match self.fuse.getattr(current) {
                Ok(attr) => Ok((current, attr.mode)),
                Err(libc::ENOENT) => return Err(NFS4ERR_STALE.into()),
                Err(errno) => Err(errno),
            },
        };
        match (found, &args.create, args.name) {
            (
                Ok(_),
                Some(CreateArgs {
                    exclusive: true, ..
                }),
                _,
            ) => Err(NFS4ERR_EXIST.into()),
            (Ok((node, mode)), create, _) => {
                check_regular(mode & S_IFMT)?;
                // Of what a create would have set on a new file, one that is there gets
                // nothing but the size 0: this is how it is truncated
                let asked_size = create.as_ref().and_then(|create| create.setattr.attrs.size);
                let truncate = asked_size.filter(|size| *size == 0);
                let attrset = match truncate {
                    Some(_) => Bitmap::from_attrs(&[FATTR4_SIZE]),
                    None => Bitmap::default(),
                };
                Ok(OpenTarget {
                    node,
                    created_handle: None,
                    truncate,
                    attrset,
                })
            }
            (Err(libc::ENOENT), Some(create), Some(name)) => {
                self.create_file(current, name, create)
            }
            (Err(errno), _, _) => Err(errno.into()),
        }
    }

    /// Makes the file an OPEN creates, which leaves it open
    fn create_file(&self, dir: u64, name: &[u8], create: &CreateArgs) -> Result<OpenTarget> {
        let mode = create.setattr.attrs.mode.unwrap_or(0o644);
        let (entry, created_handle) = self.fuse.create_open(dir, name, mode, create.exclusive)?;
        let node = entry.nodeid;
        let created_handle = created_handle.map(|file| Handle::new(&self.fuse, node, file));
        // A new file is empty already: the size 0 of O_TRUNC is not set, which a filesystem
        // without setattr could not do
        let attrset = self.set_created_attrs(&entry, &create.setattr);
        Ok(OpenTarget {
            node,
            created_handle,
            truncate: None,
            attrset,
        })
    }

    /// Truncates a file that an OPEN has just opened: only then, as open(2) with O_TRUNC does,
    /// so that a file whose open is refused keeps what it holds. Through the open's handle, as
    /// ftruncate. Should it fail, so does the OPEN, and an open it made is ended, as its
    /// client never learns of it: unless another OPEN has been given the same one meanwhile
    fn truncate_after_open(&self, node: u64, id: u64, size: u64) -> Result {
        let attrs = NewAttrs {
            size: Some(size),
            ..NewAttrs::default()
        };
        let truncated = self
            .open_handle(Some(id), node, true)
            .and_then(|open| self.set_attrs(node, &attrs, open.as_deref()));
        if truncated.is_err() {
            self.end_new_opens(&[id]);
        }
        truncated
    }

    /// Ends those of the opens `ids` that their client never learned of: an OPEN that made one
    /// was not answered, and no other OPEN has been given it since, which would have counted
    /// its seqid up. Their handles are closed, and the locks taken through them dropped
    pub(super) fn end_new_opens(&self, ids: &[u64]) {
        let mut ended = Vec::new();
        {
            let mut state = self.state.lock();
            for id in ids {
                if state.opens.get(id).is_some_and(|open| open.seqid == 1) {
                    ended.extend(state.end_open(*id));
                }
            }
        }
        self.release_opens(ended);
    }

    /// Gives an owner its open of a file, as [`try_grant_open`] does, with `new_handle` the handle it may
    /// have already. Returns the open's id and seqid
    fn grant_open(
        &self,
        node: u64,
        owner: &Owner,
        flags: i32,
        mut new_handle: Option<Arc<Handle>>,
    ) -> Result<(u64, u32)> {
        // A handle is opened without the lock held, and what to grant then decided again, as
        // the owner's CLOSE or another OPEN may have come meanwhile
        let granted = loop {
            let mut state = self.state.lock();
            // The handle opened meanwhile is closed as it is dropped here: an open made now
            // would outlast the session
            if state.shut_down {
                return Err(Error::Errno(libc::ENOTCONN));
            }
            // Or its client gone, with the opens it had: one made now would be held by none
            if !state.clients.contains_key(&owner.clientid) {
                return Err(NFS4ERR_STALE_CLIENTID.into());
            }
            let flags_needed = match try_grant_open(&mut state, node, owner, flags, &mut new_handle)
            {
                Ok(granted) => break granted,
                Err(flags_needed) => flags_needed,
            };
            drop(state);
            // In place of one that does not fit, which is closed
            let file = self.fuse.open_file(node, flags_needed)?;
            new_handle = Some(Handle::new(&self.fuse, node, file));
        };
        // A handle opened but not needed after all is closed as it is dropped here
        Ok(granted)
    }
}
