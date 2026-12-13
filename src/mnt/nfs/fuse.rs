//! The FUSE side of the NFS server: what the FUSE kernel module would send the session.
//!
//! Requests are queued on a [`Transport`] and their replies awaited, blocking the calling
//! thread. Node ids are never forgotten: NFS has no counterpart to `FUSE_FORGET`, and a
//! forgotten id could be given to a new file that old handles would then name.
//!
//! A filesystem counts on what the kernel module does besides sending requests, so that is
//! done here too. What the filesystem said it does not have (ENOSYS) is not asked for again,
//! and locks that it does not have are kept here (see `Fuse::set_lock`).
//! A node is locked, as the kernel locks its inode, while a request writes, syncs or lists it,
//! changes its attributes or entries, or renames, links or removes it: such requests on one
//! node reach the filesystem one at a time, unless it orders them itself (see `Fuse::lock_node`
//! and `Fuse::entry_node`). The entries of a sticky directory are kept from other users, a
//! directory is not moved below itself, and nothing more is asked of the entries of one once it
//! is removed, as the kernel marks it dead (see `Fuse::note_removed`). Nor is a node linked once
//! the filesystem answers that it is a directory, or has no links (see `Fuse::link`).
//! Set-user-ID and set-group-ID bits are taken away by a change of mode, as macFUSE lets no
//! filesystem take that on. An answer the kernel would not take is an error. Where these go by
//! a file's attributes, they go by those last answered here, as the kernel goes by its cache.
//!
//! The connection is here: INIT, requests and their replies, and the end. What is asked through
//! it is in `names`, `attr`, `files`, `posix_locks`, `cached` and `dirs`, with what they share
//! in `nodes` and `locks`, and the handles kept between requests in `handles` and `listings`.

mod attr;
mod cached;
mod dirs;
mod files;
mod handles;
mod listings;
mod locks;
mod names;
mod nodes;
mod posix_locks;

use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc;
use std::time::Duration;

use parking_lot::Condvar;
use parking_lot::Mutex;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

use super::transport::Caller;
use super::transport::Invalidated;
use super::transport::Transport;
use crate::SessionACL;
use crate::ll::flags::fopen_flags::FopenFlags;
use crate::ll::flags::init_flags::InitFlags;
use crate::ll::fuse_abi::FUSE_KERNEL_MINOR_VERSION;
use crate::ll::fuse_abi::FUSE_KERNEL_VERSION;
use crate::ll::fuse_abi::fuse_attr;
use crate::ll::fuse_abi::fuse_entry_out;
use crate::ll::fuse_abi::fuse_flush_in;
use crate::ll::fuse_abi::fuse_init_in;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_open_out;
use crate::ll::fuse_abi::fuse_out_header;
use crate::ll::fuse_abi::fuse_release_in;
pub(crate) use dirs::Listing;
use handles::EvictedHandle;
use handles::HandleCache;
use listings::ListingCache;
use locks::Locks;
use nodes::KnownNode;
pub(crate) use posix_locks::ByteRange;
pub(crate) use posix_locks::HeldLock;
pub(crate) use posix_locks::LockError;
use posix_locks::LockTable;
pub(crate) use posix_locks::NO_LOCK_OWNER;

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
    /// The nodes seen with a mode bit that a check goes by, each with the `unique` of the
    /// request sent last when it was: a directory with the sticky bit (see
    /// `Fuse::check_sticky`), or a file with a set-user-ID or set-group-ID bit, which a change
    /// to it may take away (see `Fuse::without_privileges`). Noted by `Fuse::track_attr`
    special_modes: Mutex<HashMap<u64, u64>>,
    /// How often writes made without an open may have been lost: see `Fuse::writes_lost`
    writes_lost: AtomicU64,
    /// The filesystem answered FSYNC with ENOSYS, so it is not sent again, as the kernel does
    no_fsync: AtomicBool,
    /// The same for ACCESS, FLUSH and CREATE
    no_access: AtomicBool,
    no_flush: AtomicBool,
    no_create: AtomicBool,
    /// The filesystem answered SETLK with ENOSYS, so POSIX locks are kept in the table here:
    /// see `Fuse::set_lock`
    no_setlk: AtomicBool,
    posix_locks: Mutex<LockTable>,
}

/// What the session's answer to INIT settled
#[derive(Debug, Clone, Copy)]
struct InitSettings {
    /// The largest write to send as one request
    max_write: u32,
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
            special_modes: Mutex::default(),
            writes_lost: AtomicU64::new(0),
            no_fsync: AtomicBool::new(false),
            no_access: AtomicBool::new(false),
            no_flush: AtomicBool::new(false),
            no_create: AtomicBool::new(false),
            no_setlk: AtomicBool::new(false),
            posix_locks: Mutex::default(),
        }))
    }

    /// Queues `FUSE_INIT`, which must be the first request. `finish_init` takes the reply
    pub(crate) fn start_init(&self) -> FuseResult<mpsc::Receiver<Vec<u8>>> {
        // Not FUSE_RENAME_SWAP, so renames use the plain layout. Locks are asked of the
        // filesystem whether or not it asks for them here. Nor FUSE_HANDLE_KILLPRIV or its V2,
        // which macFUSE has not: see `without_privileges`
        let offered = InitFlags::FUSE_BIG_WRITES
            | InitFlags::FUSE_POSIX_LOCKS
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
