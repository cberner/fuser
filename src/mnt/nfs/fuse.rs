//! The FUSE side of the NFS server: what the FUSE kernel module would send the session.
//!
//! Requests are queued on a [`Transport`] and their replies awaited, blocking the calling
//! thread. Node ids are never forgotten: NFS has no counterpart to `FUSE_FORGET`, and a
//! forgotten id could be given to a new file that old handles would then name.
//!
//! A filesystem counts on what the kernel module does besides sending requests, so that is
//! done here too. What the filesystem said it does not have (ENOSYS) is not asked for again.
//! A node is locked, as the kernel locks its inode, while a request writes, syncs or lists it,
//! changes its attributes or entries, or renames, links or removes it: such requests on one
//! node reach the filesystem one at a time, unless it orders them itself (see `Fuse::lock_node`
//! and `Fuse::entry_node`). The entries of a sticky directory are kept from other users, a
//! directory is not moved below itself, and nothing more is asked of the entries of one once it
//! is removed, as the kernel marks it dead (see `Fuse::note_removed`). Nor is a node linked once
//! the filesystem answers that it is a directory, or has no links (see `Fuse::link`).
//! Set-user-ID and set-group-ID bits are taken away as INIT settled. An answer the kernel
//! would not take is an error. Where these go by a file's attributes, they go by those last
//! answered here, as the kernel goes by its cache.

mod handles;
mod listings;

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use parking_lot::Condvar;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

use super::transport::Caller;
use super::transport::Invalidated;
use super::transport::Transport;
use crate::SessionACL;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::flags::fopen_flags::FopenFlags;
use crate::ll::flags::init_flags::InitFlags;
use crate::ll::flags::write_flags::WriteFlags;
use crate::ll::fuse_abi::FUSE_KERNEL_MINOR_VERSION;
use crate::ll::fuse_abi::FUSE_KERNEL_VERSION;
use crate::ll::fuse_abi::fuse_access_in;
use crate::ll::fuse_abi::fuse_attr;
use crate::ll::fuse_abi::fuse_attr_out;
use crate::ll::fuse_abi::fuse_create_in;
use crate::ll::fuse_abi::fuse_dirent;
use crate::ll::fuse_abi::fuse_entry_out;
use crate::ll::fuse_abi::fuse_file_lock;
use crate::ll::fuse_abi::fuse_flush_in;
use crate::ll::fuse_abi::fuse_fsync_in;
use crate::ll::fuse_abi::fuse_getattr_in;
use crate::ll::fuse_abi::fuse_init_in;
use crate::ll::fuse_abi::fuse_kstatfs;
use crate::ll::fuse_abi::fuse_link_in;
use crate::ll::fuse_abi::fuse_lk_in;
use crate::ll::fuse_abi::fuse_lk_out;
use crate::ll::fuse_abi::fuse_mkdir_in;
use crate::ll::fuse_abi::fuse_mknod_in;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_open_in;
use crate::ll::fuse_abi::fuse_open_out;
use crate::ll::fuse_abi::fuse_out_header;
use crate::ll::fuse_abi::fuse_read_in;
use crate::ll::fuse_abi::fuse_release_in;
use crate::ll::fuse_abi::fuse_rename_in;
use crate::ll::fuse_abi::fuse_setattr_in;
use crate::ll::fuse_abi::fuse_statfs_out;
use crate::ll::fuse_abi::fuse_write_in;
use crate::ll::fuse_abi::fuse_write_out;
use handles::EvictedHandle;
use handles::HandleCache;
use handles::HandleGuard;
use listings::ListingCache;

/// FUSE's node id of the root
pub(crate) const ROOT: u64 = 1;
/// The largest read sent as one FUSE request, as Linux's default `max_pages` allows
pub(crate) const MAX_READ: u32 = 128 * 1024;
/// How much of a directory one `FUSE_READDIR` asks for
pub(crate) const READDIR_SIZE: u32 = 64 * 1024;
/// The longest name the kernel takes of a listing: FUSE_NAME_MAX
const DIRENT_NAME_MAX: usize = 1024;
/// How long an open file handle stays cached for further reads and writes once unused
pub(crate) const HANDLE_IDLE: Duration = Duration::from_secs(2);
/// How long a listing's directory handle is kept for its next READDIR once unused: a client
/// reads on as its application reads the directory, which may take its time
const LISTING_IDLE: Duration = Duration::from_secs(60);

// File types in a mode, as FUSE carries them on every platform: libc's are as wide as mode_t
pub(crate) const S_IFMT: u32 = 0o170000;
pub(crate) const S_IFIFO: u32 = 0o010000;
pub(crate) const S_IFCHR: u32 = 0o020000;
pub(crate) const S_IFDIR: u32 = 0o040000;
pub(crate) const S_IFBLK: u32 = 0o060000;
pub(crate) const S_IFREG: u32 = 0o100000;
pub(crate) const S_IFLNK: u32 = 0o120000;
pub(crate) const S_IFSOCK: u32 = 0o140000;
const S_ISUID: u32 = 0o4000;
const S_ISGID: u32 = 0o2000;
const S_ISVTX: u32 = 0o1000;
const S_IXGRP: u32 = 0o0010;

// The fcntl lock type that drops a lock, as FUSE carries it: c_short on macOS
#[allow(clippy::unnecessary_cast)]
const F_UNLCK: i32 = libc::F_UNLCK as i32;

/// A FUSE error: the errno the filesystem replied with
pub(crate) type FuseResult<T> = Result<T, i32>;

thread_local! {
    /// Whom the NFS call being answered on this thread was made by
    static CALLER: Cell<Option<Caller>> = const { Cell::new(None) };
    /// The NFS call being answered on this thread, which its client may give up on
    static CALL: RefCell<Option<Arc<PendingCall>>> = const { RefCell::new(None) };
}

/// An NFS call being answered, which its client may give up on: see `Fuse::give_up`
#[derive(Debug, Default)]
pub(crate) struct PendingCall(Mutex<CallProgress>);

impl PendingCall {
    /// Whether its client gave up on it, so that it should begin nothing more
    pub(crate) fn is_given_up(&self) -> bool {
        self.0.lock().given_up
    }

    /// Notes that its client gave up on it, as `Fuse::give_up` does before it wakes those that
    /// wait for a lock: for a test of one that something else wakes first
    #[cfg(test)]
    pub(crate) fn note_given_up(&self) {
        self.0.lock().given_up = true;
    }
}

#[derive(Debug, Default)]
struct CallProgress {
    given_up: bool,
    /// The FUSE request it waits for the reply to, if any
    waiting_for: Option<u64>,
    /// The request last interrupted, which is not interrupted again
    interrupted: Option<u64>,
}

/// Runs `answer` with the FUSE requests it makes counted as those of `call`
pub(crate) fn within_call<T>(call: Arc<PendingCall>, answer: impl FnOnce() -> T) -> T {
    let previous = CALL.replace(Some(call));
    let result = answer();
    CALL.set(previous);
    result
}

/// Whether the client gave up on the NFS call being answered on this thread
pub(crate) fn is_call_given_up() -> bool {
    CALL.with_borrow(|call| call.as_ref().is_some_and(|call| call.is_given_up()))
}

/// Runs `answer` with the FUSE requests it makes carrying `caller`: whom the NFS call being
/// answered was made by. Requests made outside any call carry the mounting user
pub(crate) fn as_caller<T>(caller: Caller, answer: impl FnOnce() -> T) -> T {
    let previous = CALLER.replace(Some(caller));
    let result = answer();
    CALLER.set(previous);
    result
}

/// A file handle the filesystem opened
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OpenFile {
    pub(crate) fh: u64,
    /// The access it was opened for: O_RDONLY, O_WRONLY or O_RDWR
    pub(crate) flags: i32,
    /// Opened with FOPEN_DIRECT_IO: a short read is then not the end of the file
    direct_io: bool,
    /// Opened with FOPEN_KEEP_CACHE: what was cached of the file's data still holds
    keep_cache: bool,
}

impl OpenFile {
    pub(crate) fn readable(&self) -> bool {
        self.flags != libc::O_WRONLY
    }

    pub(crate) fn writable(&self) -> bool {
        self.flags != libc::O_RDONLY
    }

    /// Whether what was cached of the file's data holds through this open. Unless the
    /// filesystem says so, the kernel drops it when a file is opened
    pub(crate) fn keeps_cache(&self) -> bool {
        self.keep_cache
    }
}

/// A directory entry, and the cookie that resumes the listing after it
#[derive(Debug)]
pub(crate) struct DirEntry {
    pub(crate) name: Vec<u8>,
    pub(crate) cookie: u64,
}

/// What the kernel knows of a node from its inode, of one that the filesystem answered was not a
/// regular file: see `Fuse::note_node`
#[derive(Debug, Clone, Copy)]
struct KnownNode {
    /// Of `S_IFMT`: a regular file's only where the node was known as another type
    file_type: u32,
    /// The directory that the last entry answered of it is in, unless only attributes were
    /// answered of it since it became of this type: of a directory, its parent, for "..",
    /// which FUSE filesystems need not answer
    dir: Option<u64>,
    /// The `unique` of the request whose answer this is, or the last one sent once the request
    /// that made, moved or removed an entry of it was answered: see `Answer`. Of a directory
    /// noted removed, the last one sent once that was, whatever attributes were answered since
    sent: u64,
    /// Of a directory: removed, by RMDIR or by a RENAME over it, so that nothing more is asked of
    /// its entries: see `Fuse::note_removed`
    removed: bool,
    /// Of a directory being removed, by an RMDIR or a RENAME over it sent with its lock held, or
    /// removed so: how, so that an answer to a request sent since it began that shows its id
    /// given to a new node is taken for that node's, whether noted before the removal is or
    /// after: see `Fuse::note_node`
    removal: Option<Removal>,
    /// How often a directory with this id went: counted as its removal was noted, or as an
    /// answer showed the id given to another node, should that come first (see
    /// `Fuse::note_node`). Kept on for the nodes given the id since, so that a listing tells
    /// whether its directory went since it began: see `Listing::read`
    removals: u64,
}

/// How a directory is being removed, or was: see `KnownNode::removal`
#[derive(Debug, Clone, Copy)]
struct Removal {
    /// The directory that it was found in to be removed, locked until the removal is noted
    dir: u64,
    /// The `unique` of the request sent last once `dir` was locked: as nothing moves the
    /// directory out of `dir` meanwhile, a request sent since finds it there alone
    locked: u64,
}

/// An answer of the filesystem's that says what a node is: see `Fuse::note_node`
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// Its attributes, which do not say where it is, answered to the request `sent`
    Attributes { sent: u64 },
    /// An entry of it in `dir`, answered to the LOOKUP `sent`
    Found { dir: u64, sent: u64 },
    /// An entry of it in `dir` made, or moved there, by a request that had `dir` locked: so of
    /// the node that has the id now. A request sent before this was answered may have been
    /// answered from the node that had the id before, whatever order they were read in
    Made { dir: u64 },
}

#[derive(Debug)]
struct Inner {
    transport: Arc<Transport>,
    /// The mounting user, whom requests made outside any NFS call carry
    caller: Caller,
    /// Whose requests the session answers: see `Fuse::session_answers`
    acl: SessionACL,
    /// What INIT settled, once it has been answered
    init_settings: Mutex<Option<InitSettings>>,
    initialized: Condvar,
    /// File handles cached for reads and writes made without an open
    handles: HandleCache,
    /// Directory handles kept from one READDIR of a listing to the next: see `Fuse::listing`
    listings: ListingCache,
    /// What is known of each node that the filesystem answered was not a regular file: see
    /// `Fuse::note_node`
    nodes: Mutex<HashMap<u64, KnownNode>>,
    /// What requests have locked: see `Fuse::lock_nodes` and `Fuse::start_moving`
    locks: Mutex<Locks>,
    /// Signalled when a lock is let go, or a call is given up on, for those waiting for one
    unlocked: Condvar,
    /// The directories last seen with the sticky bit, and the owner of each: see
    /// `Fuse::check_sticky`
    sticky: Mutex<HashMap<u64, u32>>,
    /// The files last seen with a set-user-ID or set-group-ID bit, which a change to them may
    /// take away: see `KillPriv::Kernel`
    privileged: Mutex<HashSet<u64>>,
    /// How often writes made without an open may have been lost: see `Fuse::writes_lost`
    writes_lost: AtomicU64,
    /// The filesystem answered FSYNC with ENOSYS, so it is not sent again, as the kernel does
    no_fsync: AtomicBool,
    /// The same for ACCESS, FLUSH and CREATE
    no_access: AtomicBool,
    no_flush: AtomicBool,
    no_create: AtomicBool,
}

/// What requests have locked, under one mutex, so that whoever waits for any of it is woken alike
#[derive(Debug, Default)]
struct Locks {
    /// The nodes locked by the requests that are writing, syncing, changing, listing, renaming,
    /// linking or removing them: see `Fuse::lock_nodes`
    nodes: HashSet<u64>,
    /// A rename is moving an entry from one directory to another: see `Fuse::start_moving`
    moving: bool,
    /// How many requests wait for what is locked, for tests to tell when one does
    #[cfg(test)]
    waiting: usize,
}

/// What the session's answer to INIT settled
#[derive(Debug, Clone, Copy)]
struct InitSettings {
    /// The largest write to send as one request
    max_write: u32,
    kill_priv: KillPriv,
    /// The filesystem orders the requests on a node itself: see `Fuse::lock_node`
    node_rwlock: bool,
    /// The filesystem is case-insensitive: see `CASE_INSENSITIVE`
    case_insensitive: bool,
}

/// What a filesystem asks for at INIT to order the requests on a node itself: macFUSE's
/// `FUSE_NODE_RWLOCK`, which tells the kernel to stop. Linux's FUSE has no such capability
#[cfg(target_os = "macos")]
const NODE_RWLOCK: InitFlags = InitFlags::FUSE_NODE_RWLOCK;
#[cfg(not(target_os = "macos"))]
const NODE_RWLOCK: InitFlags = InitFlags::empty();

/// What a filesystem asks for at INIT to be presented as case-insensitive, as one over a
/// default APFS volume is: macFUSE's `FUSE_CASE_INSENSITIVE`. The client is told so, and then
/// asks to rename between two names of one node, which may differ only in case: see
/// `Fuse::rename`. Elsewhere, where this side is built only for its tests, the same bit stands
/// in: `FUSE_SETXATTR_EXT`, which changes only requests that this side does not send
#[cfg(target_os = "macos")]
pub(crate) const CASE_INSENSITIVE: InitFlags = InitFlags::FUSE_CASE_INSENSITIVE;
#[cfg(not(target_os = "macos"))]
pub(crate) const CASE_INSENSITIVE: InitFlags = InitFlags::FUSE_SETXATTR_EXT;

/// Who takes a file's set-user-ID and set-group-ID bits away when a write, a new size or a
/// new owner calls for it, as INIT settles for the kernel too
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillPriv {
    /// This side, by setting the mode without them: the filesystem asked for neither
    /// capability below
    Kernel,
    /// The filesystem, at each such change, unasked: `FUSE_HANDLE_KILLPRIV`
    #[cfg_attr(
        target_os = "macos",
        expect(dead_code, reason = "not offered on macOS")
    )]
    Filesystem,
    /// The filesystem, at those a request tells it to: `FUSE_HANDLE_KILLPRIV_V2`
    #[cfg_attr(
        target_os = "macos",
        expect(dead_code, reason = "not offered on macOS")
    )]
    WhenTold,
}

impl KillPriv {
    /// The capabilities offered to the filesystem: none on macOS, whose FUSE has neither, so
    /// that this side always takes privileges away there
    #[cfg(not(target_os = "macos"))]
    const OFFERED: InitFlags =
        InitFlags::FUSE_HANDLE_KILLPRIV.union(InitFlags::FUSE_HANDLE_KILLPRIV_V2);
    #[cfg(target_os = "macos")]
    const OFFERED: InitFlags = InitFlags::empty();

    /// What the filesystem chose, from the flags it answered INIT with
    #[cfg(target_os = "macos")]
    fn from_init_flags(_flags: InitFlags) -> Self {
        Self::Kernel
    }

    /// What the filesystem chose, from the flags it answered INIT with
    #[cfg(not(target_os = "macos"))]
    fn from_init_flags(flags: InitFlags) -> Self {
        if flags.contains(InitFlags::FUSE_HANDLE_KILLPRIV_V2) {
            Self::WhenTold
        } else if flags.contains(InitFlags::FUSE_HANDLE_KILLPRIV) {
            Self::Filesystem
        } else {
            Self::Kernel
        }
    }
}

/// The FUSE "kernel" side of a session
#[derive(Debug, Clone)]
pub(crate) struct Fuse(Arc<Inner>);

/// The connection: INIT, requests and their replies, and the end
impl Fuse {
    /// The kernel's side of a session whose requests are `caller`'s unless an NFS call names
    /// another, and which answers those that `acl` admits
    pub(crate) fn new(transport: Arc<Transport>, caller: Caller, acl: SessionACL) -> Self {
        Self(Arc::new(Inner {
            transport,
            caller,
            acl,
            init_settings: Mutex::new(None),
            initialized: Condvar::new(),
            handles: HandleCache::default(),
            listings: ListingCache::default(),
            nodes: Mutex::default(),
            locks: Mutex::default(),
            unlocked: Condvar::new(),
            sticky: Mutex::default(),
            privileged: Mutex::default(),
            writes_lost: AtomicU64::new(0),
            no_fsync: AtomicBool::new(false),
            no_access: AtomicBool::new(false),
            no_flush: AtomicBool::new(false),
            no_create: AtomicBool::new(false),
        }))
    }

    /// Queues `FUSE_INIT`, which must be the first request. `finish_init` takes the reply
    pub(crate) fn start_init(&self) -> FuseResult<mpsc::Receiver<Vec<u8>>> {
        // Not FUSE_RENAME_SWAP, so renames use the plain layout. Locks are asked of the
        // filesystem whether or not it asks for them here
        let offered = InitFlags::FUSE_BIG_WRITES
            | InitFlags::FUSE_POSIX_LOCKS
            | KillPriv::OFFERED
            | NODE_RWLOCK
            | CASE_INSENSITIVE;
        let (flags, flags2) = offered.pair();
        let arg = fuse_init_in {
            major: FUSE_KERNEL_VERSION,
            minor: FUSE_KERNEL_MINOR_VERSION,
            max_readahead: super::MAX_IO,
            flags,
            flags2,
            unused: [0; 11],
        };
        self.0
            .transport
            .submit(fuse_opcode::FUSE_INIT, 0, self.0.caller, &[arg.as_bytes()])
            .map(|(_, reply)| reply)
            .map_err(|errno| errno as i32)
    }

    /// Waits for the session to answer `FUSE_INIT`, which settles how requests are made
    pub(crate) fn finish_init(&self, reply: &mpsc::Receiver<Vec<u8>>) -> FuseResult<()> {
        let reply = reply.recv().map_err(|_| libc::ENOTCONN)?;
        let body = parse_reply(&reply)?;
        // fuse_init_out's flags and max_write, where every layout since ABI 7.5 has them
        let field = |at: usize| {
            let bytes = body.get(at..at + 4)?;
            Some(u32::from_ne_bytes(bytes.try_into().expect("4 bytes")))
        };
        let flags = InitFlags::from_bits_retain(field(12).unwrap_or(0).into());
        let init_settings = InitSettings {
            max_write: field(20).unwrap_or(4096).clamp(4096, super::MAX_IO),
            kill_priv: KillPriv::from_init_flags(flags & KillPriv::OFFERED),
            node_rwlock: flags.intersects(NODE_RWLOCK),
            case_insensitive: flags.intersects(CASE_INSENSITIVE),
        };
        *self.0.init_settings.lock() = Some(init_settings);
        self.0.initialized.notify_all();
        log::debug!("FUSE session initialized: {init_settings:?}");
        Ok(())
    }

    /// What INIT settled, known once it has been answered
    fn init_settings(&self) -> FuseResult<InitSettings> {
        let mut init_settings = self.0.init_settings.lock();
        loop {
            if let Some(init_settings) = *init_settings {
                return Ok(init_settings);
            }
            if self.0.transport.is_closed() {
                return Err(libc::ENOTCONN);
            }
            self.0
                .initialized
                .wait_for(&mut init_settings, Duration::from_millis(100));
        }
    }

    /// Whether the filesystem asked at INIT to be case-insensitive: see `CASE_INSENSITIVE`
    pub(crate) fn is_case_insensitive(&self) -> FuseResult<bool> {
        Ok(self.init_settings()?.case_insensitive)
    }

    /// Whom requests are made as: the caller of the NFS call being answered, if any
    fn caller(&self) -> Caller {
        CALLER.get().unwrap_or(self.0.caller)
    }

    /// Sends one request and waits for its reply, returning what follows `fuse_out_header`.
    /// Within a call its client has given up on, it is sent all the same, but interrupted from
    /// the start, as the kernel interrupts a request made while a signal is pending: see
    /// `give_up`. Not so with `call_whole`
    fn call(&self, opcode: fuse_opcode, nodeid: u64, args: &[&[u8]]) -> FuseResult<Vec<u8>> {
        self.call_numbered(opcode, nodeid, args)
            .map(|(_, reply)| reply)
    }

    /// `call`, for a request that the filesystem must see whole, as it drops a lock or flushes
    /// a file: what an operation sends to undo or end what it did, as CLOSE does. It is never
    /// interrupted, even within a call its client has given up on, so that a filesystem that
    /// acts on interrupts leaves no lock behind, nor a file unflushed. Nor is a release, which
    /// no call waits for
    fn call_whole(&self, opcode: fuse_opcode, nodeid: u64, args: &[&[u8]]) -> FuseResult<Vec<u8>> {
        let call = CALL.take();
        let reply = self.call(opcode, nodeid, args);
        CALL.set(call);
        reply
    }

    /// `call`, returning also the request's `unique`: the session reads requests in the order
    /// of theirs
    fn call_numbered(
        &self,
        opcode: fuse_opcode,
        nodeid: u64,
        args: &[&[u8]],
    ) -> FuseResult<(u64, Vec<u8>)> {
        let submit = |interrupted| {
            self.0
                .transport
                .submit_interrupted(opcode, nodeid, self.caller(), args, interrupted)
                .map_err(|errno| errno as i32)
        };
        // Sent though the call was given up on, as an operation begun finishes: COMPOUND
        // begins no more operations
        let call = CALL.with_borrow(Clone::clone);
        let (unique, receiver) = match &call {
            Some(call) => {
                let mut progress = call.0.lock();
                // Interrupted from the start should the call have been given up on already,
                // else by `give_up` should it be: under this lock either way, so that none is
                // missed, nor any interrupted twice
                let (unique, receiver) = submit(progress.given_up)?;
                progress.waiting_for = Some(unique);
                if progress.given_up {
                    progress.interrupted = Some(unique);
                }
                (unique, receiver)
            }
            None => submit(false)?,
        };
        // Dropped without a reply once the connection has closed
        let reply = receiver.recv().map_err(|_| libc::EIO);
        if let Some(call) = &call {
            call.0.lock().waiting_for = None;
        }
        parse_reply(&reply?).map(|reply| (unique, reply.to_vec()))
    }

    /// Notes that the client gave up on `call`, which then begins no more operations, and has
    /// the request it waits for interrupted, as the kernel does when the process waiting for
    /// one is interrupted, and each that it sends from then on: see `call`. Should it wait for
    /// a lock, or for a listing's handle, instead, it stops: see `wait_while` and
    /// `ListingCache::take`. Told again, as it may be by the request sent in its place, it
    /// interrupts no request twice
    pub(crate) fn give_up(&self, call: &PendingCall) {
        let mut progress = call.0.lock();
        let told = std::mem::replace(&mut progress.given_up, true);
        let unique = progress.waiting_for;
        if let Some(unique) = unique.filter(|&unique| progress.interrupted != Some(unique)) {
            progress.interrupted = Some(unique);
            self.0.transport.interrupt(unique);
        }
        drop(progress);
        if told {
            return;
        }
        self.0.listings.wake();
        // Under the lock that waiters check the call under, so that none misses this
        let _locks = self.0.locks.lock();
        self.0.unlocked.notify_all();
    }

    /// What notifications invalidated since this was last asked
    pub(crate) fn take_invalidated(&self) -> Invalidated {
        self.0.transport.take_invalidated()
    }

    /// Queues a request whose reply does not matter
    fn send_no_reply(&self, opcode: fuse_opcode, nodeid: u64, args: &[&[u8]]) {
        let _ = self.0.transport.submit(opcode, nodeid, self.caller(), args);
    }

    /// Releases every cached file handle, and every directory handle but one that the
    /// filesystem is opening or reading through right now (see `close_listings`), as closing
    /// every descriptor would, and closes the connection. No `FUSE_DESTROY` is sent: the session
    /// destroys the filesystem as it ends, once each of its threads has returned from the last
    /// request it read. Nothing here waits for the session, which may not be running
    pub(crate) fn shutdown(&self) {
        if self.0.transport.is_closed() {
            return;
        }
        for EvictedHandle { node, file } in self.0.handles.close() {
            self.close_file_no_wait(node, file);
        }
        self.close_listings();
        self.0.transport.close();
    }

    /// Releases the handles of listings, and keeps none from then on, as `shutdown` does before
    /// it closes the connection: all but one that the filesystem is opening or reading through
    /// right now, which its READDIR releases once done, too late should the connection have
    /// closed by then (see `ListingCache::close`)
    pub(crate) fn close_listings(&self) {
        self.0.listings.close(self.release_listed());
    }
}

/// A request's lock on the nodes it is writing, syncing, changing, listing, renaming, linking
/// or removing, until dropped
#[derive(Debug)]
struct NodeLock<'a> {
    fuse: &'a Fuse,
    /// The nodes locked, one perhaps more than once
    nodes: Vec<u64>,
}

impl NodeLock<'_> {
    /// Locks those of `nodes` that this does not hold yet, should no other request have any of
    /// them locked. Else locks none, and returns false, as no request waits for a node while it
    /// holds one (see `Fuse::lock_nodes`): the caller is to drop this, lock these along with the
    /// rest, and look up anew the entries it locks them for
    fn lock_also(&mut self, nodes: &[u64]) -> bool {
        let new: Vec<u64> = nodes
            .iter()
            .copied()
            .filter(|node| !self.nodes.contains(node))
            .collect();
        let mut locks = self.fuse.0.locks.lock();
        if new.iter().any(|node| locks.nodes.contains(node)) {
            return false;
        }
        locks.nodes.extend(&new);
        self.nodes.extend(new);
        true
    }
}

impl Drop for NodeLock<'_> {
    fn drop(&mut self) {
        let mut locks = self.fuse.0.locks.lock();
        for node in &self.nodes {
            locks.nodes.remove(node);
        }
        drop(locks);
        self.fuse.0.unlocked.notify_all();
    }
}

/// A rename's turn to move an entry from one directory to another, until dropped: see
/// `Fuse::start_moving`
#[derive(Debug)]
struct Moving<'a> {
    fuse: &'a Fuse,
}

impl Drop for Moving<'_> {
    fn drop(&mut self) {
        self.fuse.0.locks.lock().moving = false;
        self.fuse.0.unlocked.notify_all();
    }
}

/// Locks, which order the requests on a node as the kernel's lock of its inode does
impl Fuse {
    /// Locks a directory for a request that changes its entries: see `lock_dirs`
    fn lock_dir(&self, dir: u64) -> FuseResult<NodeLock<'_>> {
        self.lock_dirs(&[dir], &[])
    }

    /// Locks `dirs` for a request that changes their entries, along with `entries`, the nodes
    /// of the entries that it renames, links or removes (see `entry_node`): see `lock_nodes`.
    /// The directories must not have been removed (see `check_dir`), which is checked again
    /// once they are locked, as a request that removes a directory locks it
    fn lock_dirs(&self, dirs: &[u64], entries: &[u64]) -> FuseResult<NodeLock<'_>> {
        let lock = self.lock_nodes(&[dirs, entries].concat())?;
        for dir in dirs {
            self.check_dir(*dir)?;
        }
        Ok(lock)
    }

    /// Locks `nodes`, some perhaps the same, once no other request has any of them locked, as
    /// the kernel locks their inodes. So the filesystem is asked to change a directory's
    /// entries by one request at a time, and what was checked of an entry before asking still
    /// holds when it is asked. No request waits for a node while it holds one, so that none
    /// waits for another that waits for it: what a request finds it is to lock once it holds
    /// nodes, it locks only if it is free (see `NodeLock::lock_also`). A rename that moves an
    /// entry to another directory waits for nodes in its turn to move, though (see
    /// `start_moving`), which no request that holds a node waits for. A call its client gives
    /// up on stops waiting: see `wait_while`
    fn lock_nodes(&self, nodes: &[u64]) -> FuseResult<NodeLock<'_>> {
        let mut locks = self.0.locks.lock();
        self.wait_while(&mut locks, |locks| {
            nodes.iter().any(|node| locks.nodes.contains(node))
        })?;
        locks.nodes.extend(nodes);
        let nodes = nodes.to_vec();
        Ok(NodeLock { fuse: self, nodes })
    }

    /// Locks a node for a request that writes or syncs it, changes its attributes or lists its
    /// entries, as the kernel locks an inode for write(2), fsync(2), a change of attributes or
    /// getdents(2). Filesystems count on it: one that records a file's size as it writes would
    /// otherwise lose some. Unless the filesystem orders these itself, as it may say at INIT
    /// with `NODE_RWLOCK`: they then reach it as they come, and nothing is locked
    fn lock_node(&self, node: u64) -> FuseResult<Option<NodeLock<'_>>> {
        if self.init_settings()?.node_rwlock {
            return Ok(None);
        }
        self.lock_nodes(&[node]).map(Some)
    }

    /// Locks a node as `lock_node` does, should no other request have it locked: else fails
    /// with EBUSY, rather than wait
    fn try_lock_node(&self, node: u64) -> FuseResult<Option<NodeLock<'_>>> {
        if self.init_settings()?.node_rwlock {
            return Ok(None);
        }
        if !self.0.locks.lock().nodes.insert(node) {
            return Err(libc::EBUSY);
        }
        let nodes = vec![node];
        Ok(Some(NodeLock { fuse: self, nodes }))
    }

    /// The node of an entry that a request renames, links or removes, should the request lock
    /// it along with the directories, as the kernel locks the entry's inode: whatever its type.
    /// Where the filesystem orders the requests on a node itself, only a directory's, whose
    /// changes of entries are still locked: a file is not, as for a write (see `lock_node`)
    fn entry_node(&self, node: u64, is_dir: bool) -> FuseResult<Option<u64>> {
        let locked = is_dir || !self.init_settings()?.node_rwlock;
        Ok(locked.then_some(node))
    }

    /// Waits for no other rename to be moving an entry from one directory to another, then
    /// takes the turn to: one at a time, as the kernel has it, so that two cannot move
    /// directories into each other. A call its client gives up on stops waiting: see
    /// `wait_while`
    fn start_moving(&self) -> FuseResult<Moving<'_>> {
        let mut locks = self.0.locks.lock();
        self.wait_while(&mut locks, |locks| locks.moving)?;
        locks.moving = true;
        Ok(Moving { fuse: self })
    }

    /// Waits while `busy` holds of `locks`. A call its client gives up on stops waiting, and
    /// fails with EINTR, so as to keep no thread that answers the client from others. It is
    /// told as soon as the next request on its slot is read, even with every thread waiting,
    /// unless that has the same sequence id: then once a thread takes it up (see
    /// `Nfs4::place_request`). Whether it was given up on is checked each time the wait ends,
    /// before what is waited for: that may have been let go just as it was
    fn wait_while(
        &self,
        locks: &mut MutexGuard<'_, Locks>,
        busy: impl Fn(&Locks) -> bool,
    ) -> FuseResult<()> {
        let call = CALL.with_borrow(Clone::clone);
        let given_up = || call.as_ref().is_some_and(|call| call.is_given_up());
        while busy(locks) {
            if given_up() {
                return Err(libc::EINTR);
            }
            #[cfg(test)]
            {
                locks.waiting += 1;
            }
            self.0.unlocked.wait(locks);
            #[cfg(test)]
            {
                locks.waiting -= 1;
            }
            if given_up() {
                return Err(libc::EINTR);
            }
        }
        Ok(())
    }
}

/// Names
impl Fuse {
    /// Sends a request that is answered with an entry in `dir`, noting the node's type: a LOOKUP,
    /// or one that makes the entry, with `dir` locked, of a node of the type `made`. An entry of
    /// another type fails with EIO, as the kernel fails it, and is not noted
    fn call_for_entry(
        &self,
        opcode: fuse_opcode,
        dir: u64,
        made: Option<u32>,
        args: &[&[u8]],
    ) -> FuseResult<fuse_entry_out> {
        let (sent, reply) = self.call_numbered(opcode, dir, args)?;
        let entry: fuse_entry_out = decode(&reply)?;
        check_entry(&entry, made.is_none())?;
        let answer = match made {
            None => Answer::Found { dir, sent },
            Some(file_type) if entry.attr.mode & S_IFMT == file_type => Answer::Made { dir },
            Some(_) => return Err(libc::EIO),
        };
        self.note_node(entry.nodeid, &entry.attr, answer);
        self.track_attr(entry.nodeid, &entry.attr);
        Ok(entry)
    }

    /// Notes the type of a node that the filesystem answered an entry or attributes of, and the
    /// directory that an entry of it is in. The type answered to the request sent last holds, as
    /// the kernel takes a node whose type changed for a new one: a filesystem may give a removed
    /// node's id to a new node of another type. Answers are noted in any order, as threads come
    /// to them, so one to a request sent before that of the answer noted, which may be of the
    /// node that had the id before, is not taken, as the kernel takes no attributes older than
    /// those it has. An entry made or moved counts as answered to the request sent last when it
    /// is noted, as does a directory's removal: see `Answer::Made` and `note_removed`. A
    /// directory goes for its listings once an answer shows its id given to another node: one of
    /// another type, or, once the directory began to be removed, an entry made, or one in another
    /// directory than the one it was removed from, to a request sent since that was locked for the
    /// removal, whether noted before the removal is or after (see `Removal`). Such an answer counts
    /// as answered to the request sent last too, as one sent before may have been answered from the
    /// directory, or, once the removal is noted, as answered to its own request or as the removal,
    /// whichever was sent later. So a READDIR of the new node, begun since, reads it
    fn note_node(&self, nodeid: u64, attr: &fuse_attr, answer: Answer) {
        if nodeid == ROOT {
            return;
        }
        let (dir, sent) = match answer {
            Answer::Attributes { sent } => (None, sent),
            Answer::Found { dir, sent } => (Some(dir), sent),
            Answer::Made { dir } => (Some(dir), self.0.transport.last_unique()),
        };
        let file_type = attr.mode & S_IFMT;
        let mut nodes = self.0.nodes.lock();
        let known = nodes.get(&nodeid).copied();
        // Once the directory with the id began to be removed, an answer to a request sent since
        // the directory it was found in to be removed was locked shows the id given to another
        // node if it is of another type, an entry made, or one in another directory than that:
        // nothing moves the directory out of it meanwhile, whatever was known of where it was,
        // and a request sent before the removal may be answered after it. Of a directory that is
        // not being removed, an entry made or found elsewhere may be its own, as before its MKDIR
        // is noted, or once the filesystem moved it
        let gone = known.is_some_and(|known| {
            known.removal.is_some_and(|removal| {
                let elsewhere = match answer {
                    Answer::Attributes { .. } => false,
                    Answer::Found { dir, .. } => dir != removal.dir,
                    Answer::Made { .. } => true,
                };
                sent > removal.locked && (known.file_type != file_type || elsewhere)
            })
        });
        let made = matches!(answer, Answer::Made { .. });
        if !made && !gone && known.is_some_and(|known| sent <= known.sent) {
            return;
        }
        // A regular file is recorded only over a record of another type, to tell the answers to
        // requests sent before by: NFS forgets no node, so a record of every file would be kept
        // for good
        if file_type == S_IFREG && known.is_none() {
            return;
        }
        // Attributes do not say where a node is, nor whether it was removed: what was known
        // holds, unless it is another node. Of a directory noted removed, so does when that was,
        // as they may be of the removed one: an entry of it is of a new one given its id, as it
        // answers a request sent since, whatever was noted first. The id's count of removals is
        // kept, and counts the directory's going once: as it is noted removed, or as it is
        // replaced, whichever comes first
        let replaced = known.is_some_and(|known| {
            known.file_type == S_IFDIR && !known.removed && (known.file_type != file_type || gone)
        });
        let node = match known {
            Some(known) if known.file_type == file_type && dir.is_none() => KnownNode {
                sent: if known.removed { known.sent } else { sent },
                ..known
            },
            _ => KnownNode {
                file_type,
                dir,
                sent: match known {
                    // None sent since the removal was noted can have been answered from the
                    // directory, and those sent before are older than the removal
                    Some(known) if gone && known.removed => sent.max(known.sent),
                    _ if gone => self.0.transport.last_unique(),
                    _ => sent,
                },
                removed: false,
                removal: known
                    .filter(|known| !known.removed && !replaced)
                    .and_then(|known| known.removal),
                removals: known.map_or(0, |known| known.removals) + u64::from(replaced),
            },
        };
        nodes.insert(nodeid, node);
        if replaced {
            // With `nodes` still locked, as in `note_removed`
            self.release_listings(nodeid);
        }
        drop(nodes);
    }

    /// Marks the directory `node` as being removed, by an RMDIR or a RENAME over it about to be
    /// sent with its lock held, until `note_removed`, or `not_removed` should the request fail:
    /// see `KnownNode::removal`
    fn removing(&self, node: u64, removal: Removal) {
        let mut nodes = self.0.nodes.lock();
        let known = nodes.get_mut(&node);
        if let Some(known) = known.filter(|known| known.file_type == S_IFDIR && !known.removed) {
            known.removal = Some(removal);
        }
    }

    /// The request that was to remove the directory `node` failed: see `removing`
    fn not_removed(&self, node: u64) {
        let mut nodes = self.0.nodes.lock();
        if let Some(known) = nodes.get_mut(&node).filter(|known| !known.removed) {
            known.removal = None;
        }
    }

    /// Notes that the filesystem removed the directory `node`, by an RMDIR or a RENAME over it,
    /// sent while it was marked as being removed: see `removing`. The kernel marks a directory
    /// dead as it removes it, and asks nothing more of its entries: `check_dir` refuses it
    /// likewise. The removal counts as answered to the request sent last, so that only an entry
    /// answered to a request sent since takes its id for a new directory, or one that shows the
    /// id given to another node, to a request sent since the directory it was removed from was
    /// locked for that (see `note_node`). The id's removals are counted, and the handles of its
    /// listings released, as no client reads the directory on, at once under the lock that READDIRs
    /// check the directory under: a READDIR that began before reads nothing more, even one too late
    /// for the release to find, and one that begins after takes none of them (see `Listing::read`).
    /// Unless an answer showed the id given to another node meanwhile: that counted the removal,
    /// and released the handles, then, and the id's record and listings are the other node's since
    fn note_removed(&self, node: u64) {
        let mut nodes = self.0.nodes.lock();
        let removing = |known: &&mut KnownNode| !known.removed && known.removal.is_some();
        let Some(known) = nodes.get_mut(&node).filter(removing) else {
            return;
        };
        known.removed = true;
        known.removals += 1;
        known.sent = self.0.transport.last_unique();
        // With `nodes` still locked
        self.release_listings(node);
        drop(nodes);
    }

    /// Sends a request that makes an entry in `dir`, which is locked meanwhile, of a node of the
    /// type `file_type`
    fn make_entry(
        &self,
        opcode: fuse_opcode,
        dir: u64,
        file_type: u32,
        args: &[&[u8]],
    ) -> FuseResult<fuse_entry_out> {
        self.check_dir(dir)?;
        let _lock = self.lock_dir(dir)?;
        self.call_for_entry(opcode, dir, Some(file_type), args)
    }

    /// Looks `name` up in `dir`, which must be a directory that was not removed: see
    /// `check_dir`. It is not locked, as the kernel locks a directory for lookups only as one
    /// that they share. So a lookup that comes as the directory is being removed may still
    /// reach the filesystem, which then finds nothing in it
    pub(crate) fn lookup(&self, dir: u64, name: &[u8]) -> FuseResult<fuse_entry_out> {
        self.check_dir(dir)?;
        self.call_for_entry(fuse_opcode::FUSE_LOOKUP, dir, None, &[name, b"\0"])
    }

    /// Whether the node is a directory: the root, or one the filesystem answered was one (see
    /// `note_node`)
    pub(crate) fn is_dir(&self, nodeid: u64) -> bool {
        self.file_type(nodeid) == S_IFDIR
    }

    /// The node's type, of `S_IFMT`, as the filesystem answered it, in an entry or with
    /// attributes, to the request sent last: see `note_node`. The kernel asks a filesystem for
    /// data, locks and a size of regular files alone, and for the target of symlinks alone, by
    /// the type its inode has. A node nothing was answered of, which only a handle a client made
    /// up could name, is taken for a regular file
    pub(crate) fn file_type(&self, nodeid: u64) -> u32 {
        if nodeid == ROOT {
            return S_IFDIR;
        }
        let known = self.0.nodes.lock().get(&nodeid).copied();
        known.map_or(S_IFREG, |known| known.file_type)
    }

    /// Fails with ENOTDIR unless the node is a directory, and with ESTALE if it was removed (see
    /// `note_removed`): the filesystem is asked of the entries of directories only, and not of
    /// removed ones, as the kernel asks. The kernel's error would be ENOENT, which a client
    /// takes for a name that is not there: a removed directory's handle is stale, rather
    fn check_dir(&self, nodeid: u64) -> FuseResult<()> {
        if nodeid == ROOT {
            return Ok(());
        }
        let known = self.0.nodes.lock().get(&nodeid).copied();
        match known.filter(|known| known.file_type == S_IFDIR) {
            Some(known) if known.removed => Err(libc::ESTALE),
            Some(_) => Ok(()),
            None => Err(libc::ENOTDIR),
        }
    }

    /// How often a directory with the id `dir` went: see `KnownNode::removals`
    fn removals(&self, dir: u64) -> u64 {
        let known = self.0.nodes.lock().get(&dir).copied();
        known.map_or(0, |known| known.removals)
    }

    /// The directory that a directory's entry is in, as noted from what the filesystem answered
    /// (see `note_node`): its "..", which the filesystem is not asked for, as the kernel does not
    /// ask. The root is its own. A removed directory keeps the one it was removed from, as the
    /// kernel's does
    pub(crate) fn parent(&self, dir: u64) -> FuseResult<u64> {
        if dir == ROOT {
            return Ok(ROOT);
        }
        let known = self.0.nodes.lock().get(&dir).copied();
        match known {
            // The one it was removed from, which what was known of where it was may not be: as
            // where the answer to the removal's own LOOKUP was not taken, a GETATTR sent after it
            // noted first
            Some(KnownNode {
                file_type: S_IFDIR,
                removed: true,
                removal: Some(removal),
                ..
            }) => Ok(removal.dir),
            Some(KnownNode {
                file_type: S_IFDIR,
                dir: Some(parent),
                ..
            }) => Ok(parent),
            // A directory by its attributes alone, which took the id of a node of another type:
            // where it is is not known, and a handle of that node, which is gone, names it too
            Some(KnownNode {
                file_type: S_IFDIR,
                dir: None,
                ..
            }) => Err(libc::ENOENT),
            _ => Err(libc::ENOTDIR),
        }
    }

    /// Whether `dir` is `ancestor`, or may be somewhere below it, by the parents recorded. Where
    /// a directory's parent is not known, it may be: so no move that might put a directory below
    /// itself is let through
    fn is_within(&self, dir: u64, ancestor: u64) -> bool {
        let nodes = self.0.nodes.lock();
        let mut dir = dir;
        // No more steps than there are nodes, should the parents recorded go round
        for _ in 0..=nodes.len() {
            if dir == ancestor {
                return true;
            }
            if dir == ROOT {
                return false;
            }
            match nodes.get(&dir) {
                Some(KnownNode {
                    file_type: S_IFDIR,
                    dir: Some(parent),
                    ..
                }) => dir = *parent,
                _ => return true,
            }
        }
        true
    }

    /// Whether the caller may remove or rename the entry of `dir` whose attributes are
    /// `entry`. In a directory with the sticky bit only root may, the directory's owner and
    /// the entry's. The kernel checks so before it asks the filesystem, which may count on
    /// it. The directory must be locked, for the entry to stay the one checked
    fn check_sticky(&self, dir: u64, entry: &fuse_attr) -> FuseResult<()> {
        let Some(dir_owner) = self.0.sticky.lock().get(&dir).copied() else {
            return Ok(());
        };
        let uid = self.caller().uid;
        if uid == 0 || uid == dir_owner || uid == entry.uid {
            Ok(())
        } else {
            Err(libc::EPERM)
        }
    }

    pub(crate) fn mkdir(&self, dir: u64, name: &[u8], mode: u32) -> FuseResult<fuse_entry_out> {
        let arg = fuse_mkdir_in { mode, umask: 0 };
        let args = [arg.as_bytes(), name, b"\0"];
        self.make_entry(fuse_opcode::FUSE_MKDIR, dir, S_IFDIR, &args)
    }

    pub(crate) fn symlink(
        &self,
        dir: u64,
        name: &[u8],
        target: &[u8],
    ) -> FuseResult<fuse_entry_out> {
        let args = [name, b"\0", target, b"\0"];
        self.make_entry(fuse_opcode::FUSE_SYMLINK, dir, S_IFLNK, &args)
    }

    /// Makes a node of the type in `mode`: a regular file, or a special one
    pub(crate) fn mknod(
        &self,
        dir: u64,
        name: &[u8],
        mode: u32,
        rdev: u32,
    ) -> FuseResult<fuse_entry_out> {
        let arg = fuse_mknod_in {
            mode,
            rdev,
            umask: 0,
            padding: 0,
        };
        let args = [arg.as_bytes(), name, b"\0"];
        self.make_entry(fuse_opcode::FUSE_MKNOD, dir, mode & S_IFMT, &args)
    }

    /// Makes `name` in `dir` another name of `nodeid`, which a directory cannot have, and which
    /// is to stay of its type. The node is locked along with the directory (see `entry_node`),
    /// and its attributes asked for then, whose type it is taken for: while the locks were
    /// waited for, the node may have been removed, and its id given to another, even one that
    /// nothing here noted, as one the filesystem made itself. A directory fails with EPERM, and
    /// a node without links, as no name leads to it any more, with ENOENT, as the kernel refuses
    /// to link such an inode, which a filesystem may free
    pub(crate) fn link(&self, nodeid: u64, dir: u64, name: &[u8]) -> FuseResult<fuse_entry_out> {
        if self.is_dir(nodeid) {
            return Err(libc::EPERM);
        }
        self.check_dir(dir)?;
        let file = self.entry_node(nodeid, false)?;
        let _lock = self.lock_dirs(&[dir], file.as_slice())?;
        let attr = self.getattr(nodeid)?;
        let file_type = attr.mode & S_IFMT;
        if file_type == S_IFDIR {
            return Err(libc::EPERM);
        }
        if attr.nlink == 0 {
            return Err(libc::ENOENT);
        }
        let arg = fuse_link_in { oldnodeid: nodeid };
        let args = [arg.as_bytes(), name, b"\0"];
        self.call_for_entry(fuse_opcode::FUSE_LINK, dir, Some(file_type), &args)
    }

    /// Removes the entry `name` of `dir`, if the caller may: see `check_sticky`. It is looked
    /// up for that, and to tell a directory, which FUSE removes with RMDIR, from a file. Its
    /// node is locked along with the directory (see `entry_node`), and a directory noted removed
    /// once it is: see `note_removed`
    pub(crate) fn remove(&self, dir: u64, name: &[u8]) -> FuseResult<()> {
        self.check_dir(dir)?;
        // The entry's node as last looked up, to lock along with the directory
        let mut entries = Vec::new();
        loop {
            let mut lock = self.lock_dirs(&[dir], &entries)?;
            let locked = self.0.transport.last_unique();
            let entry = self.lookup(dir, name)?;
            self.check_sticky(dir, &entry.attr)?;
            let is_dir = entry.attr.mode & S_IFMT == S_IFDIR;
            entries = Vec::from_iter(self.entry_node(entry.nodeid, is_dir)?);
            if !lock.lock_also(&entries) {
                continue;
            }
            let opcode = if is_dir {
                fuse_opcode::FUSE_RMDIR
            } else {
                fuse_opcode::FUSE_UNLINK
            };
            let removed = is_dir.then_some((entry.nodeid, Removal { dir, locked }));
            self.call_removing(removed, opcode, dir, &[name, b"\0"])?;
            return Ok(());
        }
    }

    /// Sends a request that may remove the directory `removed`, an RMDIR or a RENAME over it,
    /// with the directory locked, and the one it is in, as the `Removal` says: marked as being
    /// removed meanwhile, and noted removed once it is (see `removing` and `note_removed`)
    fn call_removing(
        &self,
        removed: Option<(u64, Removal)>,
        opcode: fuse_opcode,
        nodeid: u64,
        args: &[&[u8]],
    ) -> FuseResult<Vec<u8>> {
        if let Some((removed, removal)) = removed {
            self.removing(removed, removal);
        }
        let reply = self.call(opcode, nodeid, args);
        if let Some((removed, _)) = removed {
            match reply {
                Ok(_) => self.note_removed(removed),
                Err(_) => self.not_removed(removed),
            }
        }
        reply
    }

    /// Renames `from` in `from_dir` to `to` in `to_dir`, once checked as the kernel checks
    /// before it asks the filesystem: both are directories, a directory is not moved into
    /// itself or below, and what is renamed replaces only its like, a directory a directory and
    /// anything else anything but one. Two names of the same node are left as they are, unless
    /// the filesystem is case-insensitive (see `CASE_INSENSITIVE`) and they are not the same
    /// name in the same directory: as macOS's kernel does, the filesystem is then asked to
    /// rename, which replaces nothing. A directory with the sticky bit lets its entries go only
    /// to those it should. A directory moved to another one has its parent recorded anew, for
    /// "..". The node renamed, and one replaced, are locked along with the directories (see
    /// `entry_node`), and a directory replaced noted removed: see `note_removed`
    pub(crate) fn rename(
        &self,
        from_dir: u64,
        from: &[u8],
        to_dir: u64,
        to: &[u8],
    ) -> FuseResult<()> {
        self.check_dir(from_dir)?;
        self.check_dir(to_dir)?;
        let moves = from_dir != to_dir;
        let _moving = moves.then(|| self.start_moving()).transpose()?;
        // The nodes of the entries as last looked up, to lock along with the directories
        let mut entries = Vec::new();
        loop {
            let mut lock = self.lock_dirs(&[from_dir, to_dir], &entries)?;
            let locked = self.0.transport.last_unique();
            let source = self.lookup(from_dir, from)?;
            let is_dir = |attr: &fuse_attr| attr.mode & S_IFMT == S_IFDIR;
            let moved_dir = (moves && is_dir(&source.attr)).then_some(source.nodeid);
            if moved_dir.is_some_and(|moved_dir| self.is_within(to_dir, moved_dir)) {
                return Err(libc::EINVAL);
            }
            // What the rename would replace is removed by it
            let replaced = match self.lookup(to_dir, to) {
                Ok(replaced) => Some(replaced),
                Err(libc::ENOENT) => None,
                Err(errno) => return Err(errno),
            };
            // Two names of one node: the kernel leaves them as they are, as POSIX has it, unless
            // the filesystem is case-insensitive, when one may be the other in another case:
            // macOS's then asks the filesystem, unless they are the same name in the same
            // directory, and nothing is replaced
            let same_node = replaced
                .as_ref()
                .is_some_and(|replaced| replaced.nodeid == source.nodeid);
            if same_node && (!self.is_case_insensitive()? || (from_dir == to_dir && from == to)) {
                return Ok(());
            }
            self.check_sticky(from_dir, &source.attr)?;
            if let Some(replaced) = &replaced {
                match (is_dir(&source.attr), is_dir(&replaced.attr)) {
                    (true, false) => return Err(libc::ENOTDIR),
                    (false, true) => return Err(libc::EISDIR),
                    _ => self.check_sticky(to_dir, &replaced.attr)?,
                }
            }
            let replaced = replaced.filter(|_| !same_node);
            entries.clear();
            for entry in std::iter::once(&source).chain(&replaced) {
                entries.extend(self.entry_node(entry.nodeid, is_dir(&entry.attr))?);
            }
            if !lock.lock_also(&entries) {
                continue;
            }
            let arg = fuse_rename_in { newdir: to_dir };
            let removal = Removal {
                dir: to_dir,
                locked,
            };
            let removed = replaced
                .filter(|replaced| is_dir(&replaced.attr))
                .map(|replaced| (replaced.nodeid, removal));
            self.call_removing(
                removed,
                fuse_opcode::FUSE_RENAME,
                from_dir,
                &[arg.as_bytes(), from, b"\0", to, b"\0"],
            )?;
            if let Some(moved_dir) = moved_dir {
                let moved = Answer::Made { dir: to_dir };
                self.note_node(moved_dir, &source.attr, moved);
            }
            return Ok(());
        }
    }

    /// The target of a symbolic link
    pub(crate) fn readlink(&self, nodeid: u64) -> FuseResult<Vec<u8>> {
        self.call(fuse_opcode::FUSE_READLINK, nodeid, &[])
    }
}

/// Attributes
impl Fuse {
    pub(crate) fn getattr(&self, nodeid: u64) -> FuseResult<fuse_attr> {
        let arg = fuse_getattr_in::new_zeroed();
        let (sent, reply) =
            self.call_numbered(fuse_opcode::FUSE_GETATTR, nodeid, &[arg.as_bytes()])?;
        let out: fuse_attr_out = decode(&reply)?;
        check_attr(&out.attr)?;
        self.note_node(nodeid, &out.attr, Answer::Attributes { sent });
        self.track_attr(nodeid, &out.attr);
        Ok(out.attr)
    }

    /// Sets attributes, with the node locked: see `lock_node`. A change of owner, or of size by
    /// anyone but root, takes a file's privileges away, unless it sets the mode itself, which
    /// is then the one the file is to have
    pub(crate) fn setattr(&self, nodeid: u64, mut arg: fuse_setattr_in) -> FuseResult<fuse_attr> {
        let _lock = self.lock_node(nodeid)?;
        let valid = FattrFlags::from_bits_retain(arg.valid);
        let chown = valid.intersects(FattrFlags::FATTR_UID | FattrFlags::FATTR_GID);
        let truncate = valid.contains(FattrFlags::FATTR_SIZE) && self.caller().uid != 0;
        if (chown || truncate) && !valid.contains(FattrFlags::FATTR_MODE) {
            match self.init_settings()?.kill_priv {
                // The mode without them is set along with the change, as the kernel does
                KillPriv::Kernel => {
                    if let Some(mode) = self.without_privileges(nodeid)? {
                        arg.valid |= FattrFlags::FATTR_MODE.bits();
                        arg.mode = mode;
                    }
                }
                KillPriv::Filesystem => {}
                // A directory's set-group-ID bit is no privilege, and a new owner leaves it
                KillPriv::WhenTold => {
                    if truncate || !self.is_dir(nodeid) {
                        arg.valid |= FattrFlags::FATTR_KILL_SUIDGID.bits();
                    }
                }
            }
        }
        self.send_setattr(nodeid, &arg)
    }

    fn send_setattr(&self, nodeid: u64, arg: &fuse_setattr_in) -> FuseResult<fuse_attr> {
        let (sent, reply) =
            self.call_numbered(fuse_opcode::FUSE_SETATTR, nodeid, &[arg.as_bytes()])?;
        let out: fuse_attr_out = decode(&reply)?;
        check_attr(&out.attr)?;
        self.note_node(nodeid, &out.attr, Answer::Attributes { sent });
        self.track_attr(nodeid, &out.attr);
        Ok(out.attr)
    }

    /// Notes what later checks need of attributes the filesystem just answered with: whether
    /// a file has privileges that a change to it may take away, and whether a directory has
    /// the sticky bit, and whose it is. The kernel has these in its cache of attributes
    fn track_attr(&self, nodeid: u64, attr: &fuse_attr) {
        let file_type = attr.mode & S_IFMT;
        let privileged = file_type == S_IFREG && attr.mode & (S_ISUID | S_ISGID) != 0;
        let mut known = self.0.privileged.lock();
        if privileged {
            known.insert(nodeid);
        } else if !known.is_empty() {
            known.remove(&nodeid);
        }
        drop(known);
        let mut sticky = self.0.sticky.lock();
        if file_type == S_IFDIR && attr.mode & S_ISVTX != 0 {
            sticky.insert(nodeid, attr.uid);
        } else if !sticky.is_empty() {
            sticky.remove(&nodeid);
        }
    }

    /// The mode of a file without the privileges that a change by the caller takes away: its
    /// set-user-ID bit, and its set-group-ID bit if the file is group-executable, or the
    /// caller neither root nor of its group. None if it has none of these, which is so of all
    /// but the files last seen with such a bit
    fn without_privileges(&self, nodeid: u64) -> FuseResult<Option<u32>> {
        if !self.0.privileged.lock().contains(&nodeid) {
            return Ok(None);
        }
        // Asked anew, as what was seen may have changed since
        let attr = self.getattr(nodeid)?;
        let caller = self.caller();
        let outside_group = caller.uid != 0 && caller.gid != attr.gid;
        let mut cleared = attr.mode & S_ISUID;
        if attr.mode & S_IXGRP != 0 || outside_group {
            cleared |= attr.mode & S_ISGID;
        }
        let regular = attr.mode & S_IFMT == S_IFREG;
        Ok((regular && cleared != 0).then_some(attr.mode & 0o7777 & !cleared))
    }

    /// Has a write by the caller take the file's privileges away, unless the caller is root.
    /// Returns the flags the write is to carry.
    ///
    /// Left to this side, that is a change of mode made as the caller, which a filesystem may
    /// refuse one who is not the file's owner, failing the write: as with the kernel, it must
    /// take the task on in INIT to tell the two apart
    fn kill_priv_for_write(&self, nodeid: u64, kill_priv: KillPriv) -> FuseResult<WriteFlags> {
        if self.caller().uid == 0 {
            return Ok(WriteFlags::empty());
        }
        match kill_priv {
            KillPriv::Kernel => {
                if let Some(mode) = self.without_privileges(nodeid)? {
                    let mut arg = fuse_setattr_in::new_zeroed();
                    arg.valid = FattrFlags::FATTR_MODE.bits();
                    arg.mode = mode;
                    self.send_setattr(nodeid, &arg)?;
                }
                Ok(WriteFlags::empty())
            }
            KillPriv::Filesystem => Ok(WriteFlags::empty()),
            KillPriv::WhenTold => Ok(WriteFlags::FUSE_WRITE_KILL_SUIDGID),
        }
    }

    pub(crate) fn statfs(&self, nodeid: u64) -> FuseResult<fuse_kstatfs> {
        let out: fuse_statfs_out = decode(&self.call(fuse_opcode::FUSE_STATFS, nodeid, &[])?)?;
        Ok(out.st)
    }

    /// Whether the filesystem grants the caller `mask` (R_OK, W_OK or X_OK) on a node, through
    /// FUSE_ACCESS. A filesystem without it grants everything, and is not asked again, as the
    /// kernel does: to those whose requests the session answers, as it is the session that
    /// refuses the others, before the filesystem is asked
    pub(crate) fn access(&self, nodeid: u64, mask: i32) -> FuseResult<bool> {
        if self.0.no_access.load(Ordering::Relaxed) {
            return Ok(self.session_answers(self.caller()));
        }
        let arg = fuse_access_in { mask, padding: 0 };
        match self.call(fuse_opcode::FUSE_ACCESS, nodeid, &[arg.as_bytes()]) {
            Ok(_) => Ok(true),
            Err(libc::EACCES | libc::EPERM | libc::EROFS) => Ok(false),
            Err(libc::ENOSYS) => {
                self.0.no_access.store(true, Ordering::Relaxed);
                Ok(true)
            }
            Err(errno) => Err(errno),
        }
    }

    /// Whether the session answers what `caller` asks of the filesystem, rather than refuse
    /// it: anyone's requests, or only its owner's, and perhaps root's
    fn session_answers(&self, caller: Caller) -> bool {
        let is_owner = caller.uid == self.0.caller.uid;
        match self.0.acl {
            SessionACL::All => true,
            SessionACL::RootAndOwner => is_owner || caller.uid == 0,
            SessionACL::Owner => is_owner,
        }
    }
}

/// Opening and closing files
impl Fuse {
    /// Opens a file, or with `FUSE_OPENDIR` a directory, for the access `flags` name
    fn open(&self, opcode: fuse_opcode, nodeid: u64, flags: i32) -> FuseResult<OpenFile> {
        let arg = fuse_open_in {
            flags,
            open_flags: 0,
        };
        let out: fuse_open_out = decode(&self.call(opcode, nodeid, &[arg.as_bytes()])?)?;
        Ok(OpenFile::new(&out, flags))
    }

    /// Opens a file for O_RDONLY, O_WRONLY or O_RDWR, for the caller to close
    pub(crate) fn open_file(&self, nodeid: u64, flags: i32) -> FuseResult<OpenFile> {
        self.open(fuse_opcode::FUSE_OPEN, nodeid, flags)
    }

    /// Creates a regular file, returning the handle `FUSE_CREATE` opened, to read and write,
    /// for the caller to close. None if the filesystem has no CREATE, and MKNOD made the file
    pub(crate) fn create_open(
        &self,
        dir: u64,
        name: &[u8],
        mode: u32,
        exclusive: bool,
    ) -> FuseResult<(fuse_entry_out, Option<OpenFile>)> {
        self.check_dir(dir)?;
        let mode = S_IFREG | (mode & 0o7777);
        if self.0.no_create.load(Ordering::Relaxed) {
            return Ok((self.mknod(dir, name, mode, 0)?, None));
        }
        let mut flags = libc::O_RDWR | libc::O_CREAT;
        if exclusive {
            flags |= libc::O_EXCL;
        }
        let arg = fuse_create_in {
            flags,
            mode,
            umask: 0,
            open_flags: 0,
        };
        // Noted with the directory locked, as what made the entry. Unlocked once answered:
        // `mknod`, which may follow, locks the directory itself
        let created = self.lock_dir(dir).and_then(|_lock| {
            let args = [arg.as_bytes(), name, b"\0"];
            let reply = self.call(fuse_opcode::FUSE_CREATE, dir, &args)?;
            let entry: fuse_entry_out = decode(&reply)?;
            let open: fuse_open_out =
                decode(reply.get(size_of::<fuse_entry_out>()..).unwrap_or_default())?;
            let opened = OpenFile::new(&open, libc::O_RDWR);
            // As the kernel has it, what CREATE makes is a regular file. The handle opened with
            // anything else, or with an entry the kernel would not take, is released, under the
            // node id answered, which the kernel leaves open
            if check_entry(&entry, false).is_err() || entry.attr.mode & S_IFMT != S_IFREG {
                self.release_file(entry.nodeid, opened);
                return Err(libc::EIO);
            }
            self.note_node(entry.nodeid, &entry.attr, Answer::Made { dir });
            self.track_attr(entry.nodeid, &entry.attr);
            Ok((entry, Some(opened)))
        });
        match created {
            // As the kernel does, and without asking again
            Err(libc::ENOSYS) => {
                self.0.no_create.store(true, Ordering::Relaxed);
                Ok((self.mknod(dir, name, mode, 0)?, None))
            }
            created => created,
        }
    }

    /// Closes a file, as close(2) does: flushed, then released. Returns what the flush answered
    #[cfg(test)]
    pub(crate) fn close_file(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        let flushed = self.flush_file(nodeid, file);
        self.release_file(nodeid, file);
        flushed
    }

    /// Flushes a file that could be written through `file`, the first half of closing it.
    /// What the filesystem answers is how it reports a write it could not complete. One
    /// without FLUSH is not asked again, as the kernel does. Whole: see `call_whole`
    pub(crate) fn flush_file(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        if !file.writable() || self.0.no_flush.load(Ordering::Relaxed) {
            return Ok(());
        }
        let arg = flush_in(file);
        match self.call_whole(fuse_opcode::FUSE_FLUSH, nodeid, &[arg.as_bytes()]) {
            Ok(_) => Ok(()),
            Err(libc::ENOSYS) => {
                self.0.no_flush.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(errno) => Err(errno),
        }
    }

    /// Releases a file's handle, the second half of closing it, after which it is not used
    pub(crate) fn release_file(&self, nodeid: u64, file: OpenFile) {
        self.release(fuse_opcode::FUSE_RELEASE, nodeid, file);
    }

    /// Closes a file without waiting for the flush, where there is no one to tell how it went.
    /// The handle is still released only once the filesystem has answered the flush
    pub(crate) fn close_file_no_wait(&self, nodeid: u64, file: OpenFile) {
        if !file.writable() || self.0.no_flush.load(Ordering::Relaxed) {
            return self.release_file(nodeid, file);
        }
        let flush = flush_in(file);
        let release = release_in(file);
        let _ = self.0.transport.submit_in_turn(
            self.caller(),
            (fuse_opcode::FUSE_FLUSH, nodeid, flush.as_bytes()),
            (fuse_opcode::FUSE_RELEASE, nodeid, release.as_bytes()),
        );
    }

    /// Posts the release of a file's handle, or with `FUSE_RELEASEDIR` a directory's
    fn release(&self, opcode: fuse_opcode, nodeid: u64, file: OpenFile) {
        let arg = release_in(file);
        self.send_no_reply(opcode, nodeid, &[arg.as_bytes()]);
    }
}

/// Reading and writing through cached handles, for I/O that names no open
impl Fuse {
    /// A file handle that can read, or write, the node as the caller: a cached one, or a new
    /// one, which is then cached
    fn acquire(&self, nodeid: u64, write: bool) -> FuseResult<HandleGuard<'_>> {
        let caller = self.caller();
        let owner = (caller.uid, caller.gid);
        if let Some(handle) = self.0.handles.find(nodeid, owner, write) {
            return Ok(handle);
        }
        let flags = if write {
            libc::O_WRONLY
        } else {
            libc::O_RDONLY
        };
        let file = self.open_file(nodeid, flags)?;
        self.0.handles.insert(nodeid, owner, file).map_err(|file| {
            // Shut down meanwhile
            self.close_file_no_wait(nodeid, file);
            libc::ENOTCONN
        })
    }

    /// Closes the cached handles that went unused for `idle`. One written through and not synced
    /// since is synced first: the COMMIT its client may yet send could no longer reach it. One
    /// whose node a request has locked is left for a later round, rather than have the others
    /// wait for that request, which may take its time
    pub(crate) fn release_idle(&self, idle: Duration) {
        // Cached until synced, so that a COMMIT that comes meanwhile still finds the handle, and
        // is not answered before the filesystem has synced through it
        for handle in self.0.handles.idle_dirty(idle) {
            let node = handle.node;
            // Marked synced only once locked, so that one left for a later round is synced then
            let Ok(_lock) = self.try_lock_node(node) else {
                continue;
            };
            handle.set_dirty(false);
            if let Err(errno) = self.fsync_locked(node, handle.file) {
                // Counted before the handle is let go, and a COMMIT can pass it by
                self.0.writes_lost.fetch_add(1, Ordering::SeqCst);
                log::warn!("Syncing node {node} before releasing its handle: errno {errno}");
            }
            // Unless used meanwhile: it is then left for a later round
            if let Some(EvictedHandle { node, file }) = handle.evict() {
                self.close_file_no_wait(node, file);
            }
        }
        for EvictedHandle { node, file } in self.0.handles.evict_idle(idle) {
            self.close_file_no_wait(node, file);
        }
    }

    /// How many requests wait for a node to be unlocked, or for a rename to move its entry,
    /// right now
    #[cfg(test)]
    pub(crate) fn lock_waiters(&self) -> usize {
        self.0.locks.lock().waiting
    }

    /// How many READDIRs wait for the handle of a listing right now
    #[cfg(test)]
    pub(crate) fn listing_waiters(&self) -> usize {
        self.0.listings.waiting()
    }

    /// How many reads, writes and syncs are using the node's cached handles right now
    #[cfg(test)]
    pub(crate) fn handle_users(&self, nodeid: u64) -> u32 {
        self.0.handles.users(nodeid)
    }

    /// How often a handle written through was let go although the filesystem failed to sync
    /// it, so that what was written may not last, and no later sync could tell
    pub(crate) fn writes_lost(&self) -> u64 {
        self.0.writes_lost.load(Ordering::SeqCst)
    }

    /// Runs `release_idle` and `release_idle_listings` periodically, until the connection
    /// closes
    pub(crate) fn run_idle_sweep(&self) {
        while !self.0.transport.is_closed() {
            std::thread::sleep(HANDLE_IDLE / 2);
            self.release_idle(HANDLE_IDLE);
            self.release_idle_listings(LISTING_IDLE);
        }
    }

    /// Reads up to `count` bytes. Returns the data and whether it ends at the end of the file
    pub(crate) fn read(&self, nodeid: u64, offset: u64, count: u32) -> FuseResult<(Vec<u8>, bool)> {
        let handle = self.acquire(nodeid, false)?;
        self.read_with(nodeid, handle.file, offset, count)
    }

    /// Writes all of `data`
    pub(crate) fn write(&self, nodeid: u64, offset: u64, data: &[u8]) -> FuseResult<()> {
        self.write_cached(nodeid, offset, data).map(drop)
    }

    /// Writes all of `data` and has the filesystem make it durable. Synced through the handle
    /// it was written through, as another cached for the node need not reach it
    pub(crate) fn write_synced(&self, nodeid: u64, offset: u64, data: &[u8]) -> FuseResult<()> {
        let handle = self.write_cached(nodeid, offset, data)?;
        self.fsync_cached_handle(nodeid, &handle)
    }

    /// Writes all of `data` through a cached handle, which is returned still in use
    fn write_cached(&self, nodeid: u64, offset: u64, data: &[u8]) -> FuseResult<HandleGuard<'_>> {
        let handle = self.acquire(nodeid, true)?;
        let write_result = self.write_with(nodeid, handle.file, offset, data);
        // Even if it failed, as some of it may have been written
        handle.set_dirty(true);
        write_result.map(|()| handle)
    }

    /// Has the filesystem make what was written to the node durable, through a handle that
    /// wrote to it if one is cached
    pub(crate) fn fsync(&self, nodeid: u64) -> FuseResult<()> {
        if self.0.no_fsync.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Whichever the caller may open: syncing takes neither permission, and a file is not
        // opened for writing where it need not be
        let handle = self
            .acquire(nodeid, false)
            .or_else(|_| self.acquire(nodeid, true))?;
        self.fsync_cached_handle(nodeid, &handle)
    }

    /// Syncs the node through every cached handle that can write it, which is where the
    /// filesystem may hold what was written without an open. False if none is cached
    pub(crate) fn fsync_cached(&self, nodeid: u64) -> FuseResult<bool> {
        let handles = self.0.handles.writable_handles(nodeid);
        for handle in &handles {
            self.fsync_cached_handle(nodeid, handle)?;
        }
        Ok(!handles.is_empty())
    }

    /// Syncs the node through a cached handle, which then holds nothing unsynced but what is
    /// written meanwhile
    fn fsync_cached_handle(&self, nodeid: u64, handle: &HandleGuard<'_>) -> FuseResult<()> {
        handle.set_dirty(false);
        self.fsync_with(nodeid, handle.file)
            .inspect_err(|_| handle.set_dirty(true))
    }
}

/// Reading, writing and locking through an open file
impl Fuse {
    /// Reads up to `count` bytes through `file`, splitting the read into FUSE-sized requests.
    /// Returns the data and whether it ends at the end of the file
    pub(crate) fn read_with(
        &self,
        nodeid: u64,
        file: OpenFile,
        offset: u64,
        count: u32,
    ) -> FuseResult<(Vec<u8>, bool)> {
        let mut data = Vec::new();
        while data.len() < count as usize {
            let request_size = (count - data.len() as u32).min(MAX_READ);
            let mut arg = fuse_read_in::new_zeroed();
            arg.fh = file.fh;
            arg.offset = offset.saturating_add(data.len() as u64);
            arg.size = request_size;
            arg.flags = file.flags;
            let chunk = self.call(fuse_opcode::FUSE_READ, nodeid, &[arg.as_bytes()])?;
            data.extend_from_slice(&chunk[..chunk.len().min(request_size as usize)]);
            // Short reads mean the end of the file, as for the kernel without direct_io. With
            // it, only an empty one does
            if chunk.is_empty() || (chunk.len() < request_size as usize && !file.direct_io) {
                return Ok((data, true));
            }
        }
        Ok((data, false))
    }

    /// Writes all of `data` through `file`, splitting it to the session's `max_write`, with the
    /// node locked throughout, as for one write(2): see `lock_node`
    pub(crate) fn write_with(
        &self,
        nodeid: u64,
        file: OpenFile,
        offset: u64,
        data: &[u8],
    ) -> FuseResult<()> {
        let InitSettings {
            max_write,
            kill_priv,
            ..
        } = self.init_settings()?;
        let _lock = self.lock_node(nodeid)?;
        let write_flags = self.kill_priv_for_write(nodeid, kill_priv)?;
        let max_write = max_write as usize;
        let mut written = 0;
        while written < data.len() {
            let chunk = &data[written..data.len().min(written + max_write)];
            let mut arg = fuse_write_in::new_zeroed();
            arg.fh = file.fh;
            arg.offset = i64::try_from(offset + written as u64).map_err(|_| libc::EFBIG)?;
            arg.size = chunk.len() as u32;
            arg.write_flags = write_flags.bits();
            arg.flags = file.flags;
            let out: fuse_write_out =
                decode(&self.call(fuse_opcode::FUSE_WRITE, nodeid, &[arg.as_bytes(), chunk])?)?;
            if out.size == 0 {
                return Err(libc::EIO);
            }
            written += (out.size as usize).min(chunk.len());
        }
        Ok(())
    }

    /// Syncs a file through `file`, as fsync(2) on a descriptor does, with the node locked: see
    /// `lock_node`
    pub(crate) fn fsync_with(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        if self.0.no_fsync.load(Ordering::Relaxed) {
            return Ok(());
        }
        let _lock = self.lock_node(nodeid)?;
        self.fsync_locked(nodeid, file)
    }

    /// `fsync_with`, with the node locked by the caller
    fn fsync_locked(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        if self.0.no_fsync.load(Ordering::Relaxed) {
            return Ok(());
        }
        let mut arg = fuse_fsync_in::new_zeroed();
        arg.fh = file.fh;
        match self.call(fuse_opcode::FUSE_FSYNC, nodeid, &[arg.as_bytes()]) {
            Ok(_) => Ok(()),
            Err(libc::ENOSYS) => {
                self.0.no_fsync.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(errno) => Err(errno),
        }
    }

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
}

/// A listing of a directory, which a READDIR reads through an open of it: a new one, or the
/// one kept since the listing's last READDIR. Released once dropped, unless kept
#[derive(Debug)]
pub(crate) struct Listing<'a> {
    fuse: &'a Fuse,
    dir: u64,
    /// The cookie verifier that names it to its client
    pub(crate) id: u64,
    /// None where the filesystem has no opendir
    opened: Option<OpenFile>,
    keep: bool,
    /// The removals of its directory's id counted as it began: see `read`
    removals: u64,
}

impl Listing<'_> {
    /// Lists the directory from `cookie` on, while `accept` accepts each entry's name. Returns
    /// the entries, "." and ".." among them where the filesystem lists them, and whether they
    /// reach the end. The directory is locked meanwhile, as for getdents(2): see `lock_node`.
    /// One removed since the listing began fails with ESTALE once locked, as the kernel reads
    /// nothing of a dead directory, so that no handle of it is kept, even should the filesystem
    /// have given its id to a new directory since, or with ENOTDIR, should it have given the id
    /// to a node of another type: see `Fuse::check_dir`, `Fuse::note_node` and
    /// `Fuse::note_removed`. Once shut down, fails with ENOTCONN, asking nothing: see
    /// `ListingCache::close`
    pub(crate) fn read(
        &self,
        cookie: u64,
        accept: impl FnMut(&[u8]) -> bool,
    ) -> FuseResult<(Vec<DirEntry>, bool)> {
        let (fuse, dir) = (self.fuse, self.dir);
        let _lock = fuse.lock_node(dir)?;
        fuse.check_dir(dir)?;
        if fuse.removals(dir) != self.removals {
            return Err(libc::ESTALE);
        }
        let reading = self.opened.map(|_| fuse.0.listings.reading(self.id));
        let _reading = reading.transpose()?;
        fuse.read_dir_with(dir, self.opened, cookie, accept)
    }

    /// Keeps the handle once dropped, for the listing's next READDIR: see `Fuse::listing`
    pub(crate) fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for Listing<'_> {
    fn drop(&mut self) {
        if self.opened.is_none() {
            return;
        }
        let release = self.fuse.release_listed();
        self.fuse.0.listings.done(self.id, self.keep, release);
    }
}

/// Directories
impl Fuse {
    /// The listing of `dir` that a client names by `verifier`, for a READDIR to read through.
    /// Through the kernel, one open serves every read of a directory stream, so a filesystem's
    /// offsets need hold within that open alone. So a listing's handle is kept from one READDIR
    /// to the next, and past its end, as a client reads a listing again from where its
    /// application has got to once it drops what it cached of it. A client keeps one verifier
    /// for each directory, that of the READDIR reply it took last: a handle is kept until a
    /// listing of its directory begun since is kept in its place (see `ListingCache::done`),
    /// the directory is removed, or its id given to another node (see `KnownNode::removals`),
    /// the handle goes unused for `LISTING_IDLE`, or 64 others read through more recently are
    /// kept. A listing whose handle is no longer kept, is in use by another READDIR (see
    /// `ListingCache::take`), or was opened by another user, is read through a new open, from
    /// the same offset, which must then hold from one open to the next, as for any NFS export. A
    /// verifier of 0, with which a listing starts, names none
    pub(crate) fn listing(&self, dir: u64, verifier: u64) -> FuseResult<Listing<'_>> {
        self.check_dir(dir)?;
        let removals = self.removals(dir);
        let caller = self.caller();
        let owner = (caller.uid, caller.gid);
        let call = CALL.with_borrow(Clone::clone);
        let listings = &self.0.listings;
        let kept = match verifier {
            0 => None,
            verifier => listings.take(verifier, dir, owner, &call)?,
        };
        let (id, opened) = match kept {
            Some(file) => (verifier, Some(file)),
            None => match self.open(fuse_opcode::FUSE_OPENDIR, dir, libc::O_RDONLY) {
                Ok(file) => {
                    let id = listings.insert(dir, owner, file, call).map_err(|file| {
                        // Shut down meanwhile
                        self.release(fuse_opcode::FUSE_RELEASEDIR, dir, file);
                        libc::ENOTCONN
                    })?;
                    (id, Some(file))
                }
                // As the kernel does, carry on without opening
                Err(libc::ENOSYS) => (listings.new_id(), None),
                Err(errno) => return Err(errno),
            },
        };
        Ok(Listing {
            fuse: self,
            dir,
            id,
            opened,
            keep: false,
            removals,
        })
    }

    /// Lists the directory through a new open of it, as `Listing::read` does
    #[cfg(test)]
    pub(crate) fn read_dir(
        &self,
        dir: u64,
        cookie: u64,
        accept: impl FnMut(&[u8]) -> bool,
    ) -> FuseResult<(Vec<DirEntry>, bool)> {
        self.listing(dir, 0)?.read(cookie, accept)
    }

    /// Releases the handles kept for listings that went unused for `idle`
    pub(crate) fn release_idle_listings(&self, idle: Duration) {
        self.0.listings.evict_idle(idle, self.release_listed());
    }

    /// Releases the handles of the listings of `dir`, which was removed, or whose id went to
    /// another node, as no client reads it on: those kept, and those that READDIRs read through
    /// once they are done
    fn release_listings(&self, dir: u64) {
        self.0.listings.release_dir(dir, self.release_listed());
    }

    /// Releases each directory handle that the listings let go, as they hand it over: before
    /// they are unlocked, so that `close_listings` finds each one kept or released
    fn release_listed(&self) -> impl Fn(EvictedHandle) + '_ {
        |EvictedHandle { node, file }| self.release(fuse_opcode::FUSE_RELEASEDIR, node, file)
    }

    /// `Listing::read`, through `opened`, with the directory locked
    fn read_dir_with(
        &self,
        dir: u64,
        opened: Option<OpenFile>,
        cookie: u64,
        mut accept: impl FnMut(&[u8]) -> bool,
    ) -> FuseResult<(Vec<DirEntry>, bool)> {
        let mut entries = Vec::new();
        let mut offset = cookie;
        let result = 'pages: loop {
            let mut arg = fuse_read_in::new_zeroed();
            arg.fh = opened.map_or(0, |opened| opened.fh);
            arg.offset = offset;
            arg.size = READDIR_SIZE;
            arg.flags = libc::O_RDONLY;
            let data = match self.call(fuse_opcode::FUSE_READDIR, dir, &[arg.as_bytes()]) {
                Ok(data) => data,
                Err(errno) => break Err(errno),
            };
            let start = offset;
            let mut remaining = &data[..];
            while let Ok((dirent, after)) = fuse_dirent::read_from_prefix(remaining) {
                let Some(name) = after.get(..dirent.namelen as usize) else {
                    break;
                };
                // As the kernel has it: a listing with a name that no entry could have is none
                let is_name = !name.is_empty()
                    && name.len() <= DIRENT_NAME_MAX
                    && !name.contains(&b'/')
                    && !name.contains(&0);
                if !is_name {
                    break 'pages Err(libc::EIO);
                }
                if !accept(name) {
                    break 'pages Ok(false);
                }
                entries.push(DirEntry {
                    name: name.to_vec(),
                    cookie: dirent.off,
                });
                offset = dirent.off;
                // Each entry is padded to 8 bytes
                let entry_size = (size_of::<fuse_dirent>() + name.len()).next_multiple_of(8);
                remaining = remaining.get(entry_size..).unwrap_or_default();
            }
            // The end, or no progress, which would otherwise loop forever
            if offset == start {
                break Ok(true);
            }
        };
        result.map(|eof| (entries, eof))
    }
}

impl OpenFile {
    /// What an open for `flags` was answered with
    fn new(out: &fuse_open_out, flags: i32) -> Self {
        Self {
            fh: out.fh,
            flags: flags & libc::O_ACCMODE,
            direct_io: out.open_flags & FopenFlags::FOPEN_DIRECT_IO.bits() != 0,
            keep_cache: out.open_flags & FopenFlags::FOPEN_KEEP_CACHE.bits() != 0,
        }
    }
}

fn flush_in(file: OpenFile) -> fuse_flush_in {
    let mut arg = fuse_flush_in::new_zeroed();
    arg.fh = file.fh;
    arg
}

fn release_in(file: OpenFile) -> fuse_release_in {
    let mut arg = fuse_release_in::new_zeroed();
    arg.fh = file.fh;
    arg.flags = file.flags;
    arg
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

/// Checks a reply's header, returning what follows it, or the error it carries: an errno,
/// negated. As the kernel has it, any other is no answer
fn parse_reply(reply: &[u8]) -> FuseResult<&[u8]> {
    let (header, body) = fuse_out_header::read_from_prefix(reply).map_err(|_| libc::EIO)?;
    match header.error {
        0 => Ok(body),
        error @ -511..=-1 => Err(-error),
        _ => Err(libc::EIO),
    }
}

/// Checks an entry the filesystem answered with, as the kernel does. A lookup may be answered
/// with no node id, for a name that is not there. Anything else has one, and nothing is the
/// root, which has no name
fn check_entry(entry: &fuse_entry_out, is_lookup: bool) -> FuseResult<()> {
    match entry.nodeid {
        0 if is_lookup => Err(libc::ENOENT),
        0 | ROOT => Err(libc::EIO),
        _ => check_attr(&entry.attr),
    }
}

/// Checks attributes the filesystem answered with, as the kernel does: a file is of one of the
/// types there are, and no larger than FUSE's signed offsets reach
fn check_attr(attr: &fuse_attr) -> FuseResult<()> {
    let is_file_type = matches!(
        attr.mode & S_IFMT,
        S_IFREG | S_IFDIR | S_IFLNK | S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK
    );
    if is_file_type && attr.size <= i64::MAX as u64 {
        Ok(())
    } else {
        Err(libc::EIO)
    }
}

fn decode<T: FromBytes>(body: &[u8]) -> FuseResult<T> {
    T::read_from_prefix(body)
        .map(|(value, _)| value)
        .map_err(|_| libc::EIO)
}
