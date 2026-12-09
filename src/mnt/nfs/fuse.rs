//! The FUSE side of the NFS server: what the FUSE kernel module would send the session.
//!
//! Requests are queued on a [`Transport`] and their replies awaited, blocking the calling
//! thread. Node ids are never forgotten: NFS has no counterpart to `FUSE_FORGET`, and a
//! forgotten id could be given to a new file that old handles would then name.
//!
//! A filesystem counts on what the kernel module does besides sending requests, so that is
//! done here too. What the filesystem said it does not have (ENOSYS) is not asked for again.
//! A directory is locked while a request changes its entries. The entries of a sticky
//! directory are kept from other users, and a directory is not moved below itself.
//! Set-user-ID and set-group-ID bits are taken away as INIT settled. An answer the kernel
//! would not take is an error. Where these go by a file's attributes, they go by those last
//! answered here, as the kernel goes by its cache.

mod handles;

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
}

#[derive(Debug, Default)]
struct CallProgress {
    given_up: bool,
    /// The FUSE request it waits for the reply to, if any
    waiting_for: Option<u64>,
}

/// Runs `answer` with the FUSE requests it makes counted as those of `call`
pub(crate) fn within_call<T>(call: Arc<PendingCall>, answer: impl FnOnce() -> T) -> T {
    let previous = CALL.replace(Some(call));
    let result = answer();
    CALL.set(previous);
    result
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
    /// The parent of each directory looked up, for "..", which FUSE filesystems need not answer
    parents: Mutex<HashMap<u64, u64>>,
    /// The type of each node an entry was answered for that is neither a directory nor a
    /// regular file: what the kernel knows of a node from its inode. See `Fuse::file_type`
    special: Mutex<HashMap<u64, u32>>,
    /// The directories locked by the requests that are changing their entries: see
    /// `Fuse::lock_dirs`
    locked_dirs: Mutex<HashSet<u64>>,
    /// Signalled when a directory is unlocked, for those waiting to lock it
    dir_unlocked: Condvar,
    /// Held while a rename moves a name from one directory to another: one at a time, as the
    /// kernel has it, so that two cannot move directories into each other
    moving: Mutex<()>,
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

/// What the session's answer to INIT settled
#[derive(Debug, Clone, Copy)]
struct InitSettings {
    /// The largest write to send as one request
    max_write: u32,
    kill_priv: KillPriv,
}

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
            parents: Mutex::default(),
            special: Mutex::default(),
            locked_dirs: Mutex::default(),
            dir_unlocked: Condvar::new(),
            moving: Mutex::default(),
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
        let offered = InitFlags::FUSE_BIG_WRITES | InitFlags::FUSE_POSIX_LOCKS | KillPriv::OFFERED;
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

    /// Whom requests are made as: the caller of the NFS call being answered, if any
    fn caller(&self) -> Caller {
        CALLER.get().unwrap_or(self.0.caller)
    }

    /// Sends one request and waits for its reply, returning what follows `fuse_out_header`.
    /// Within a call its client has given up on, none is sent: the call fails with EINTR, as
    /// a system call that a signal interrupted does
    fn call(&self, opcode: fuse_opcode, nodeid: u64, args: &[&[u8]]) -> FuseResult<Vec<u8>> {
        let submit = || {
            self.0
                .transport
                .submit(opcode, nodeid, self.caller(), args)
                .map_err(|errno| errno as i32)
        };
        // Sent though the call was given up on: what an operation begun must do, such as undo
        // a lock it took, still reaches the filesystem. COMPOUND begins no more operations
        let call = CALL.with_borrow(Clone::clone);
        let receiver = match &call {
            Some(call) => {
                let mut progress = call.0.lock();
                let (unique, receiver) = submit()?;
                progress.waiting_for = Some(unique);
                receiver
            }
            None => submit()?.1,
        };
        // Dropped without a reply once the connection has closed
        let reply = receiver.recv().map_err(|_| libc::EIO);
        if let Some(call) = &call {
            call.0.lock().waiting_for = None;
        }
        parse_reply(&reply?).map(<[u8]>::to_vec)
    }

    /// Notes that the client gave up on `call`, which then begins no more operations, and has
    /// the request it waits for interrupted, as the kernel does when the process waiting for
    /// one is interrupted
    pub(crate) fn give_up(&self, call: &PendingCall) {
        let mut progress = call.0.lock();
        progress.given_up = true;
        if let Some(unique) = progress.waiting_for {
            self.0.transport.interrupt(unique);
        }
    }

    /// What notifications invalidated since this was last asked
    pub(crate) fn take_invalidated(&self) -> Invalidated {
        self.0.transport.take_invalidated()
    }

    /// Queues a request whose reply does not matter
    fn send_no_reply(&self, opcode: fuse_opcode, nodeid: u64, args: &[&[u8]]) {
        let _ = self.0.transport.submit(opcode, nodeid, self.caller(), args);
    }

    /// Releases every cached file handle, as closing every descriptor would, and closes the
    /// connection. No `FUSE_DESTROY` is sent: the session destroys the filesystem as it ends,
    /// once each of its threads has returned from the last request it read. Nothing here waits
    /// for the session, which may not be running
    pub(crate) fn shutdown(&self) {
        if self.0.transport.is_closed() {
            return;
        }
        for EvictedHandle { node, file } in self.0.handles.close() {
            self.close_file_no_wait(node, file);
        }
        self.0.transport.close();
    }
}

/// A request's lock on the directories whose entries it is changing, until dropped
#[derive(Debug)]
struct DirLock<'a> {
    fuse: &'a Fuse,
    dirs: [u64; 2],
}

impl Drop for DirLock<'_> {
    fn drop(&mut self) {
        let mut locked = self.fuse.0.locked_dirs.lock();
        for dir in self.dirs {
            locked.remove(&dir);
        }
        drop(locked);
        self.fuse.0.dir_unlocked.notify_all();
    }
}

/// Names
impl Fuse {
    /// Locks a directory for a request that changes its entries: see `lock_dirs`
    fn lock_dir(&self, dir: u64) -> DirLock<'_> {
        self.lock_dirs(dir, dir)
    }

    /// Locks two directories, which may be the same one, for a request that changes their
    /// entries, once no other request has either locked. The kernel locks them likewise. So
    /// the filesystem is asked to change a directory's entries by one request at a time, and
    /// what was checked of an entry before asking still holds when it is asked
    fn lock_dirs(&self, first: u64, second: u64) -> DirLock<'_> {
        let dirs = [first, second];
        let mut locked = self.0.locked_dirs.lock();
        while dirs.iter().any(|dir| locked.contains(dir)) {
            self.0.dir_unlocked.wait(&mut locked);
        }
        locked.extend(dirs);
        DirLock { fuse: self, dirs }
    }

    /// Sends a request that is answered with an entry, recording a directory's parent, or the
    /// type of a node that is not a regular file
    fn call_for_entry(
        &self,
        opcode: fuse_opcode,
        dir: u64,
        args: &[&[u8]],
    ) -> FuseResult<fuse_entry_out> {
        let is_lookup = matches!(opcode, fuse_opcode::FUSE_LOOKUP);
        let entry: fuse_entry_out = decode(&self.call(opcode, dir, args)?)?;
        check_entry(&entry, is_lookup)?;
        match entry.attr.mode & S_IFMT {
            S_IFDIR => {
                self.0.parents.lock().insert(entry.nodeid, dir);
            }
            S_IFREG => {}
            file_type => {
                self.0.special.lock().insert(entry.nodeid, file_type);
            }
        }
        self.track_attr(entry.nodeid, &entry.attr);
        Ok(entry)
    }

    /// Sends a request that makes an entry in `dir`, which is locked meanwhile
    fn make_entry(
        &self,
        opcode: fuse_opcode,
        dir: u64,
        args: &[&[u8]],
    ) -> FuseResult<fuse_entry_out> {
        self.check_dir(dir)?;
        let _lock = self.lock_dir(dir);
        self.call_for_entry(opcode, dir, args)
    }

    pub(crate) fn lookup(&self, dir: u64, name: &[u8]) -> FuseResult<fuse_entry_out> {
        self.check_dir(dir)?;
        self.call_for_entry(fuse_opcode::FUSE_LOOKUP, dir, &[name, b"\0"])
    }

    /// Whether the node is a directory: the root, or one an entry was answered for
    pub(crate) fn is_dir(&self, nodeid: u64) -> bool {
        nodeid == ROOT || self.0.parents.lock().contains_key(&nodeid)
    }

    /// The node's type, of `S_IFMT`, as the entry it was found by gave it. The kernel asks a
    /// filesystem for data, locks and a size of regular files alone, and for the target of
    /// symlinks alone, by the type its inode has. A node no entry was answered for, which
    /// only a handle a client made up could name, is taken for a regular file
    pub(crate) fn file_type(&self, nodeid: u64) -> u32 {
        if self.is_dir(nodeid) {
            return S_IFDIR;
        }
        let special = self.0.special.lock().get(&nodeid).copied();
        special.unwrap_or(S_IFREG)
    }

    /// Fails with ENOTDIR unless the node is a directory: the filesystem is asked of the
    /// entries of directories only, as the kernel asks
    fn check_dir(&self, nodeid: u64) -> FuseResult<()> {
        if self.is_dir(nodeid) {
            Ok(())
        } else {
            Err(libc::ENOTDIR)
        }
    }

    /// The directory that a directory was last looked up in: its "..", which the filesystem
    /// is not asked for, as the kernel does not ask. The root is its own
    pub(crate) fn parent(&self, dir: u64) -> FuseResult<u64> {
        if dir == ROOT {
            return Ok(ROOT);
        }
        let parent = self.0.parents.lock().get(&dir).copied();
        parent.ok_or(libc::ENOTDIR)
    }

    /// Whether `dir` is `ancestor` or somewhere below it, by the parents recorded
    fn is_within(&self, dir: u64, ancestor: u64) -> bool {
        let parents = self.0.parents.lock();
        let mut dir = dir;
        // No more steps than there are directories, should the parents recorded go round
        for _ in 0..=parents.len() {
            if dir == ancestor {
                return true;
            }
            match parents.get(&dir) {
                Some(parent) => dir = *parent,
                None => return false,
            }
        }
        false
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
        self.make_entry(fuse_opcode::FUSE_MKDIR, dir, &[arg.as_bytes(), name, b"\0"])
    }

    pub(crate) fn symlink(
        &self,
        dir: u64,
        name: &[u8],
        target: &[u8],
    ) -> FuseResult<fuse_entry_out> {
        self.make_entry(
            fuse_opcode::FUSE_SYMLINK,
            dir,
            &[name, b"\0", target, b"\0"],
        )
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
        self.make_entry(fuse_opcode::FUSE_MKNOD, dir, &[arg.as_bytes(), name, b"\0"])
    }

    /// Makes `name` in `dir` another name of `nodeid`, which a directory cannot have
    pub(crate) fn link(&self, nodeid: u64, dir: u64, name: &[u8]) -> FuseResult<fuse_entry_out> {
        if self.is_dir(nodeid) {
            return Err(libc::EPERM);
        }
        let arg = fuse_link_in { oldnodeid: nodeid };
        self.make_entry(fuse_opcode::FUSE_LINK, dir, &[arg.as_bytes(), name, b"\0"])
    }

    /// Removes the entry `name` of `dir`, if the caller may: see `check_sticky`. It is looked
    /// up for that, and to tell a directory, which FUSE removes with RMDIR, from a file
    pub(crate) fn remove(&self, dir: u64, name: &[u8]) -> FuseResult<()> {
        self.check_dir(dir)?;
        let _lock = self.lock_dir(dir);
        let entry = self.lookup(dir, name)?;
        self.check_sticky(dir, &entry.attr)?;
        let opcode = match entry.attr.mode & S_IFMT {
            S_IFDIR => fuse_opcode::FUSE_RMDIR,
            _ => fuse_opcode::FUSE_UNLINK,
        };
        self.call(opcode, dir, &[name, b"\0"]).map(drop)
    }

    /// Renames `from` in `from_dir` to `to` in `to_dir`, once checked as the kernel checks
    /// before it asks the filesystem: both are directories, a directory is not moved into
    /// itself or below, and what is renamed replaces only its like, a directory a directory and
    /// anything else anything but one. Two names of the same node are left as they are. A
    /// directory with the sticky bit lets its entries go only to those it should. A directory
    /// moved to another one has its parent recorded anew, for ".."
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
        let _moving = moves.then(|| self.0.moving.lock());
        let _lock = self.lock_dirs(from_dir, to_dir);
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
        if replaced
            .as_ref()
            .is_some_and(|replaced| replaced.nodeid == source.nodeid)
        {
            return Ok(());
        }
        self.check_sticky(from_dir, &source.attr)?;
        if let Some(replaced) = replaced {
            match (is_dir(&source.attr), is_dir(&replaced.attr)) {
                (true, false) => return Err(libc::ENOTDIR),
                (false, true) => return Err(libc::EISDIR),
                _ => self.check_sticky(to_dir, &replaced.attr)?,
            }
        }
        let arg = fuse_rename_in { newdir: to_dir };
        self.call(
            fuse_opcode::FUSE_RENAME,
            from_dir,
            &[arg.as_bytes(), from, b"\0", to, b"\0"],
        )?;
        if let Some(moved_dir) = moved_dir {
            self.0.parents.lock().insert(moved_dir, to_dir);
        }
        Ok(())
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
        let out: fuse_attr_out =
            decode(&self.call(fuse_opcode::FUSE_GETATTR, nodeid, &[arg.as_bytes()])?)?;
        check_attr(&out.attr)?;
        self.track_attr(nodeid, &out.attr);
        Ok(out.attr)
    }

    /// Sets attributes. A change of owner, or of size by anyone but root, takes a file's
    /// privileges away, unless it sets the mode itself, which is then the one the file is to
    /// have
    pub(crate) fn setattr(&self, nodeid: u64, mut arg: fuse_setattr_in) -> FuseResult<fuse_attr> {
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
        let out: fuse_attr_out =
            decode(&self.call(fuse_opcode::FUSE_SETATTR, nodeid, &[arg.as_bytes()])?)?;
        check_attr(&out.attr)?;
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
        // Unlocked once answered: `mknod`, which may follow, locks the directory itself
        let created = {
            let _lock = self.lock_dir(dir);
            self.call(
                fuse_opcode::FUSE_CREATE,
                dir,
                &[arg.as_bytes(), name, b"\0"],
            )
        };
        match created {
            Ok(reply) => {
                let entry: fuse_entry_out = decode(&reply)?;
                check_entry(&entry, false)?;
                self.track_attr(entry.nodeid, &entry.attr);
                let open: fuse_open_out =
                    decode(reply.get(size_of::<fuse_entry_out>()..).unwrap_or_default())?;
                Ok((entry, Some(OpenFile::new(&open, libc::O_RDWR))))
            }
            // As the kernel does, and without asking again
            Err(libc::ENOSYS) => {
                self.0.no_create.store(true, Ordering::Relaxed);
                Ok((self.mknod(dir, name, mode, 0)?, None))
            }
            Err(errno) => Err(errno),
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
    /// without FLUSH is not asked again, as the kernel does
    pub(crate) fn flush_file(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
        if !file.writable() || self.0.no_flush.load(Ordering::Relaxed) {
            return Ok(());
        }
        let arg = flush_in(file);
        match self.call(fuse_opcode::FUSE_FLUSH, nodeid, &[arg.as_bytes()]) {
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
    /// since is synced first: the COMMIT its client may yet send could no longer reach it
    pub(crate) fn release_idle(&self, idle: Duration) {
        // Cached until synced, so that a COMMIT that comes meanwhile still finds the handle, and
        // is not answered before the filesystem has synced through it
        for handle in self.0.handles.idle_dirty(idle) {
            let node = handle.node;
            handle.set_dirty(false);
            if let Err(errno) = self.fsync_with(node, handle.file) {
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

    /// How often a handle written through was let go although the filesystem failed to sync
    /// it, so that what was written may not last, and no later sync could tell
    pub(crate) fn writes_lost(&self) -> u64 {
        self.0.writes_lost.load(Ordering::SeqCst)
    }

    /// Runs `release_idle` periodically, until the connection closes
    pub(crate) fn run_idle_sweep(&self) {
        while !self.0.transport.is_closed() {
            std::thread::sleep(HANDLE_IDLE / 2);
            self.release_idle(HANDLE_IDLE);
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

    /// Writes all of `data` through `file`, splitting it to the session's `max_write`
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
        } = self.init_settings()?;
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

    /// Syncs a file through `file`, as fsync(2) on a descriptor does
    pub(crate) fn fsync_with(&self, nodeid: u64, file: OpenFile) -> FuseResult<()> {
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

    /// Takes or drops (`lock_type` F_UNLCK) a POSIX lock on `start..=end`, without waiting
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
        self.call(fuse_opcode::FUSE_SETLK, nodeid, &[arg.as_bytes()])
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

/// Directories
impl Fuse {
    /// Lists the directory from `cookie` on, while `accept` accepts each entry's name. Returns
    /// the entries, "." and ".." among them where the filesystem lists them, and whether they
    /// reach the end. The directory is opened for each listing, as NFS calls are stateless: a
    /// filesystem's offsets must hold from one open to the next, as for any NFS export
    pub(crate) fn read_dir(
        &self,
        dir: u64,
        cookie: u64,
        mut accept: impl FnMut(&[u8]) -> bool,
    ) -> FuseResult<(Vec<DirEntry>, bool)> {
        self.check_dir(dir)?;
        let opened = match self.open(fuse_opcode::FUSE_OPENDIR, dir, libc::O_RDONLY) {
            Ok(opened) => Some(opened),
            // As the kernel does, carry on without opening
            Err(libc::ENOSYS) => None,
            Err(errno) => return Err(errno),
        };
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
        if let Some(opened) = opened {
            self.release(fuse_opcode::FUSE_RELEASEDIR, dir, opened);
        }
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
