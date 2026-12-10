//! A session over the in-process transport, with an in-memory filesystem behind it, for the
//! tests here of what the FUSE side sends it, and those of the NFS server.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use parking_lot::Condvar;
use parking_lot::Mutex;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

use super::fuse::CASE_INSENSITIVE;
use super::fuse::Fuse;
use super::fuse::OpenFile;
use super::fuse::PendingCall;
use super::fuse::ROOT;
use super::fuse::S_IFDIR;
use super::fuse::S_IFIFO;
use super::fuse::S_IFLNK;
use super::fuse::S_IFMT;
use super::fuse::S_IFREG;
use super::fuse::as_caller;
use super::fuse::within_call;
use super::transport::Caller;
use super::transport::Transport;
use crate::AccessFlags;
use crate::BackgroundSession;
use crate::Config;
use crate::Errno;
use crate::FileAttr;
use crate::FileHandle;
use crate::FileType;
use crate::Filesystem;
use crate::FopenFlags;
use crate::Generation;
use crate::INodeNo;
use crate::InitFlags;
use crate::KernelConfig;
use crate::LockOwner;
use crate::OpenFlags;
use crate::Owner;
use crate::RenameFlags;
use crate::ReplyAttr;
use crate::ReplyCreate;
use crate::ReplyData;
use crate::ReplyDirectory;
use crate::ReplyEmpty;
use crate::ReplyEntry;
use crate::ReplyOpen;
use crate::ReplyStatfs;
use crate::ReplyWrite;
use crate::Request;
use crate::RequestId;
use crate::Session;
use crate::SessionACL;
use crate::TimeOrNow;
use crate::WriteFlags;
use crate::channel::Channel;
use crate::dev_fuse::DevFuse;
use crate::interrupt::PARKED_FOR;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::fuse_abi::fuse_entry_out;
use crate::ll::fuse_abi::fuse_mkdir_in;
use crate::ll::fuse_abi::fuse_mknod_in;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_out_header;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::ll::fuse_abi::fuse_rename_in;
use crate::ll::fuse_abi::fuse_setattr_in;

const TTL: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct Node {
    attr: FileAttr,
    parent: u64,
    data: Vec<u8>,
    children: BTreeMap<OsString, u64>,
    target: OsString,
    /// Opened with FOPEN_DIRECT_IO, and read at most `DIRECT_READ` bytes at a time
    direct: bool,
    /// Opened with FOPEN_KEEP_CACHE
    keep_cache: bool,
}

/// What a direct I/O file's reads return at most, as such a filesystem may
const DIRECT_READ: usize = 1000;

/// What the tests look at after the session has the filesystem
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// File handles open now
    pub(crate) open: AtomicU64,
    /// The largest write received
    pub(crate) largest_write: AtomicU64,
    pub(crate) reads: AtomicU64,
    pub(crate) writes: AtomicU64,
    pub(crate) fsyncs: AtomicU64,
    /// Lookups yet to miss a name that is there, as one just before the name was made would
    pub(crate) missing_lookups: AtomicU64,
    /// The file handles synced
    pub(crate) synced: Mutex<Vec<u64>>,
    /// Whether writes, syncs and attribute changes are left unanswered once done, as those of a
    /// filesystem that takes its time are, until `answer_held_writes`, `answer_held_fsyncs`
    /// and `answer_held_setattrs`
    pub(crate) hold_writes: AtomicBool,
    pub(crate) held_writes: Mutex<Vec<(ReplyWrite, u32)>>,
    pub(crate) hold_fsyncs: AtomicBool,
    pub(crate) held_fsyncs: Mutex<Vec<ReplyEmpty>>,
    pub(crate) hold_setattrs: AtomicBool,
    pub(crate) held_setattrs: Mutex<Vec<(ReplyAttr, FileAttr)>>,
    /// Whether opens are answered two at a time, as two made at once may be: the first once
    /// the second has come, and with file handles that differ
    pub(crate) paired_opens: AtomicBool,
    /// Whether opens are answered with a file handle for the node and access opened: see
    /// `handle_by_access`
    pub(crate) handles_by_access: AtomicBool,
    /// Whether opens to both read and write are refused, as by a filesystem that opens a file
    /// for one or the other
    pub(crate) refuse_read_write: AtomicBool,
    /// The file handle of each read and write
    pub(crate) io_handles: Mutex<Vec<u64>>,
    /// Whether setlk is answered, by a filesystem that then has locks but not getlk
    pub(crate) setlk: AtomicBool,
    /// The file handle and lock type of each setlk answered
    pub(crate) setlks: Mutex<Vec<(u64, i32)>>,
    /// The owners whose locks setlk was asked to drop
    pub(crate) unlocked: Mutex<Vec<u64>>,
    /// Flushes yet to fail, as those of a filesystem that could not complete a write do
    pub(crate) failing_flushes: AtomicU64,
    /// The flushes, FUSE_CREATE requests and attribute changes that came
    pub(crate) flushes: AtomicU64,
    pub(crate) creates: AtomicU64,
    pub(crate) setattrs: AtomicU64,
    /// The renames, links and removals that came
    pub(crate) name_changes: AtomicU64,
    /// The links of a directory that came, which the kernel never asks for
    pub(crate) dir_links: AtomicU64,
    /// Whether `access`, `flush` and `create` are answered as by a filesystem without them
    pub(crate) no_access: AtomicBool,
    pub(crate) no_flush: AtomicBool,
    pub(crate) no_create: AtomicBool,
    /// Whether interrupts are taken, as by a filesystem that acts on them, rather than refused
    /// as by one without `interrupt`, which has no more sent
    pub(crate) takes_interrupts: AtomicBool,
    /// Whether syncs are left unanswered until interrupted, then fail with EINTR, as those of a
    /// filesystem that ends a request only then: the syncs so left, by request
    pub(crate) interruptible_fsyncs: AtomicBool,
    pub(crate) fsyncs_until_interrupted: Mutex<Vec<(RequestId, ReplyEmpty)>>,
    /// Attribute changes yet to be refused, as those the caller may not make are
    pub(crate) failing_setattrs: AtomicU64,
    /// What setlk fails with, if not zero
    pub(crate) setlk_error: AtomicI32,
    /// The uid of each request for attributes, if it had one
    pub(crate) getattr_uids: Mutex<Vec<Option<u32>>>,
    /// Whether a directory is listed as "." without end, as by a filesystem gone wrong
    pub(crate) endless_listing: AtomicBool,
    /// Whether a directory is listed as it was when it was opened, at offsets into what it held
    /// then, as by a filesystem that keeps a listing with its handle, as libfuse's high-level
    /// API does
    pub(crate) snapshot_listings: AtomicBool,
    /// How often a directory was opened
    pub(crate) dirs_opened: AtomicU64,
    /// Directory handles open now
    pub(crate) open_dirs: AtomicU64,
    /// How often a directory's entries were asked for
    pub(crate) readdirs: AtomicU64,
    /// Whether directory listings are left unanswered once read, until `answer_held_readdirs`
    pub(crate) hold_readdirs: AtomicBool,
    pub(crate) held_readdirs: Mutex<Vec<ReplyDirectory>>,
    /// Whether opens of directories are left unanswered once done, until
    /// `answer_held_opendirs`, each with the handle it is to be answered with
    pub(crate) hold_opendirs: AtomicBool,
    pub(crate) held_opendirs: Mutex<Vec<(ReplyOpen, u64)>>,
    /// Whether files are answered to be larger than FUSE's offsets reach, as by such a one
    pub(crate) oversized: AtomicBool,
    /// Whether statfs panics, as a filesystem with a bug does
    pub(crate) panicking_statfs: AtomicBool,
    /// How often a file was opened to be written
    pub(crate) write_opens: AtomicU64,
    /// Syncs yet to fail likewise
    pub(crate) failing_fsyncs: AtomicU64,
    /// Size changes that came with a file handle, as ftruncate's do
    pub(crate) truncates_with_handle: AtomicU64,
    /// Requests that told the filesystem to take a file's privileges away
    pub(crate) kill_requests: AtomicU64,
    /// Changes of nothing but the mode, as chmod's are
    pub(crate) chmods: AtomicU64,
    /// The node id that entries are answered with in place of their own, as a filesystem gone
    /// wrong might
    pub(crate) entry_node: Mutex<Option<u64>>,
    /// What getattr fails with, if not zero: any number, as such a filesystem might
    pub(crate) getattr_error: AtomicI32,
    /// Whether reads are left unanswered, as those of a filesystem that takes its time are,
    /// until `answer_held_reads`
    pub(crate) hold_reads: AtomicBool,
    /// The reads left unanswered, each with the data it is to be answered with
    pub(crate) held_reads: Mutex<Vec<(ReplyData, Vec<u8>)>>,
    /// The name whose next lookup is left unanswered likewise, until `answer_held_lookup`
    pub(crate) held_name: Mutex<Option<OsString>>,
    /// The lookup left unanswered, with what it is to be answered with
    pub(crate) held_lookup: Mutex<Option<(ReplyEntry, Result<FileAttr, Errno>)>>,
    /// The node whose next getattr is left unanswered likewise, until `answer_held_getattr`
    pub(crate) held_getattr_node: Mutex<Option<u64>>,
    /// The getattr left unanswered, with the attributes the node had when asked
    pub(crate) held_getattr: Mutex<Option<(ReplyAttr, FileAttr)>>,
    /// The name whose next lookup waits in the filesystem, on the thread that took it, until
    /// `gate_open`, and is answered from what the filesystem holds then: as by a filesystem that
    /// answers requests in any order, so that one sent before another is answered after it
    pub(crate) gated_name: Mutex<Option<OsString>>,
    /// Whether the lookup of `gated_name` waits
    pub(crate) gated: AtomicBool,
    pub(crate) gate_open: AtomicBool,
    /// Whether flushes are left unanswered likewise, until `answer_held_flushes`
    pub(crate) hold_flushes: AtomicBool,
    pub(crate) held_flushes: Mutex<Vec<ReplyEmpty>>,
    /// Whether removals of directories are left unanswered once done, until
    /// `answer_held_rmdirs`
    pub(crate) hold_rmdirs: AtomicBool,
    pub(crate) held_rmdirs: Mutex<Vec<ReplyEmpty>>,
    /// Whether directories made are left unanswered once made likewise, until
    /// `answer_held_mkdirs`, each with the attributes it is to be answered with
    pub(crate) hold_mkdirs: AtomicBool,
    pub(crate) held_mkdirs: Mutex<Vec<(ReplyEntry, FileAttr)>>,
    /// Whether a flush takes a while, as one with data to write out does
    pub(crate) slow_flushes: AtomicBool,
    /// Each file handle that a flush was done with, and with `true` each one released
    pub(crate) closes: Mutex<Vec<(u64, bool)>>,
    pub(crate) destroyed: AtomicBool,
    /// The file handles that were open when the filesystem was destroyed
    pub(crate) open_when_destroyed: AtomicU64,
    /// And the directory handles
    pub(crate) open_dirs_when_destroyed: AtomicU64,
    /// Whether the id of a node removed goes to the next node made, the last removed first, as
    /// by a filesystem that frees ids as it removes nodes rather than once they are forgotten.
    /// Tests remove a file so only once its handles are released, as the module docs ask
    pub(crate) reuse_ids: AtomicBool,
    /// A node, and the type it has once its attributes are next asked for or changed, as when
    /// another program replaces a passthrough's file with one of another type, which the
    /// backing filesystem gives the same inode number
    pub(crate) retyped: Mutex<Option<(u64, FileType)>>,
    /// The type of the nodes made, and that links are answered with, in place of the one
    /// asked for, as a filesystem gone wrong might have
    pub(crate) created_kind: Mutex<Option<FileType>>,
}

impl Counters {
    /// Waits for `count` reads to be held, failing should they not be within 10 seconds
    pub(crate) fn wait_for_held_reads(&self, count: usize) {
        wait_until("reads held", || self.held_reads.lock().len() >= count);
    }

    /// Answers the reads held so far
    pub(crate) fn answer_held_reads(&self) {
        for (reply, data) in self.held_reads.lock().drain(..) {
            reply.data(&data);
        }
    }

    /// Waits for the lookup of `held_name` to be held, failing should none be within 10 seconds
    pub(crate) fn wait_for_held_lookup(&self) {
        wait_until("a lookup held", || self.held_lookup.lock().is_some());
    }

    /// Answers the lookup held
    pub(crate) fn answer_held_lookup(&self) {
        let (reply, found) = self.held_lookup.lock().take().expect("a lookup held");
        answer_lookup(reply, found);
    }

    /// Waits for the getattr of `held_getattr_node` to be held, failing should none be within 10
    /// seconds
    pub(crate) fn wait_for_held_getattr(&self) {
        wait_until("a getattr held", || self.held_getattr.lock().is_some());
    }

    /// Answers the getattr held
    pub(crate) fn answer_held_getattr(&self) {
        let (reply, attr) = self.held_getattr.lock().take().expect("a getattr held");
        reply.attr(&TTL, &attr);
    }

    /// Waits for `count` flushes to be held, failing should they not be within 10 seconds
    pub(crate) fn wait_for_held_flushes(&self, count: usize) {
        wait_until("flushes held", || self.held_flushes.lock().len() >= count);
    }

    /// Answers the flushes held so far
    pub(crate) fn answer_held_flushes(&self) {
        let held = std::mem::take(&mut *self.held_flushes.lock());
        for reply in held {
            reply.ok();
        }
    }

    /// Waits for `count` removals of directories to be held, failing should they not be within
    /// 10 seconds
    pub(crate) fn wait_for_held_rmdirs(&self, count: usize) {
        wait_until("removals of directories held", || {
            self.held_rmdirs.lock().len() >= count
        });
    }

    /// Answers the removals of directories held so far
    pub(crate) fn answer_held_rmdirs(&self) {
        let held = std::mem::take(&mut *self.held_rmdirs.lock());
        for reply in held {
            reply.ok();
        }
    }

    /// Waits for `count` directories made to be held, failing should they not be within 10
    /// seconds
    pub(crate) fn wait_for_held_mkdirs(&self, count: usize) {
        wait_until("directories made held", || {
            self.held_mkdirs.lock().len() >= count
        });
    }

    /// Answers the directories made held so far
    pub(crate) fn answer_held_mkdirs(&self) {
        let held = std::mem::take(&mut *self.held_mkdirs.lock());
        for (reply, attr) in held {
            reply.entry(&TTL, &attr, Generation(0));
        }
    }

    /// Holds nothing more, lets the gated lookup on, and answers what is held: as a test that
    /// holds requests ends, however it does, so that the threads that wait for them end too.
    /// What is to be held is cleared before what is held is answered, and the filesystem reads
    /// the one and holds a request in the other under a lock that this takes too, so none is
    /// held once this is done
    pub(crate) fn let_held_go(&self) {
        *self.held_name.lock() = None;
        *self.held_getattr_node.lock() = None;
        self.gate_open.store(true, Ordering::SeqCst);
        self.hold_reads.store(false, Ordering::SeqCst);
        self.hold_flushes.store(false, Ordering::SeqCst);
        self.hold_writes.store(false, Ordering::SeqCst);
        self.hold_fsyncs.store(false, Ordering::SeqCst);
        self.hold_setattrs.store(false, Ordering::SeqCst);
        self.hold_readdirs.store(false, Ordering::SeqCst);
        self.hold_rmdirs.store(false, Ordering::SeqCst);
        self.hold_mkdirs.store(false, Ordering::SeqCst);
        self.hold_opendirs.store(false, Ordering::SeqCst);
        let lookup = self.held_lookup.lock().take();
        if let Some((reply, found)) = lookup {
            answer_lookup(reply, found);
        }
        let getattr = self.held_getattr.lock().take();
        if let Some((reply, attr)) = getattr {
            reply.attr(&TTL, &attr);
        }
        self.answer_held_reads();
        self.answer_held_flushes();
        self.answer_held_writes();
        self.answer_held_fsyncs();
        self.answer_held_setattrs();
        self.answer_held_readdirs();
        self.answer_held_rmdirs();
        self.answer_held_mkdirs();
        self.answer_held_opendirs();
    }

    /// Waits for `count` writes to be held, failing should they not be within 10 seconds
    pub(crate) fn wait_for_held_writes(&self, count: usize) {
        wait_until("writes held", || self.held_writes.lock().len() >= count);
    }

    /// Answers the writes held so far
    pub(crate) fn answer_held_writes(&self) {
        let held = std::mem::take(&mut *self.held_writes.lock());
        for (reply, size) in held {
            reply.written(size);
        }
    }

    /// Waits for `count` syncs to be held, failing should they not be within 10 seconds
    pub(crate) fn wait_for_held_fsyncs(&self, count: usize) {
        wait_until("syncs held", || self.held_fsyncs.lock().len() >= count);
    }

    /// Answers the syncs held so far
    pub(crate) fn answer_held_fsyncs(&self) {
        let held = std::mem::take(&mut *self.held_fsyncs.lock());
        for reply in held {
            reply.ok();
        }
    }

    /// Waits for `count` syncs to have reached the filesystem, whether or not they were answered
    /// since, failing should they not have within 10 seconds
    pub(crate) fn wait_for_fsyncs(&self, count: u64) {
        wait_until("syncs reached", || {
            self.fsyncs.load(Ordering::SeqCst) >= count
        });
    }

    /// Waits for `count` attribute changes to be held, failing should they not be within 10
    /// seconds
    pub(crate) fn wait_for_held_setattrs(&self, count: usize) {
        wait_until("attribute changes held", || {
            self.held_setattrs.lock().len() >= count
        });
    }

    /// Answers the attribute changes held so far
    pub(crate) fn answer_held_setattrs(&self) {
        let held = std::mem::take(&mut *self.held_setattrs.lock());
        for (reply, attr) in held {
            reply.attr(&TTL, &attr);
        }
    }

    /// Waits for `count` directory listings to be held, failing should they not be within 10
    /// seconds
    pub(crate) fn wait_for_held_readdirs(&self, count: usize) {
        wait_until("directory listings held", || {
            self.held_readdirs.lock().len() >= count
        });
    }

    /// Answers the directory listings held so far
    pub(crate) fn answer_held_readdirs(&self) {
        let held = std::mem::take(&mut *self.held_readdirs.lock());
        for reply in held {
            reply.ok();
        }
    }

    /// Waits for `count` opens of directories to be held, failing should they not be within 10
    /// seconds
    pub(crate) fn wait_for_held_opendirs(&self, count: usize) {
        wait_until("opens of directories held", || {
            self.held_opendirs.lock().len() >= count
        });
    }

    /// Answers the opens of directories held so far
    pub(crate) fn answer_held_opendirs(&self) {
        let held = std::mem::take(&mut *self.held_opendirs.lock());
        for (reply, fh) in held {
            reply.opened(FileHandle(fh), FopenFlags::empty());
        }
    }
}

/// Answers a lookup with the attributes found, or with why none were
fn answer_lookup(reply: ReplyEntry, found: Result<FileAttr, Errno>) {
    match found {
        Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
        Err(errno) => reply.error(errno),
    }
}

/// Just enough of a filesystem to answer what the NFS procedures send
#[derive(Debug)]
pub(crate) struct MemFs {
    nodes: Mutex<HashMap<u64, Node>>,
    next_ino: AtomicU64,
    counters: Arc<Counters>,
    /// What it asks of INIT
    capabilities: InitFlags,
    /// The first of a pair of opens, yet to be answered
    first_open: Mutex<Option<ReplyOpen>>,
    /// The last directory handle opened
    last_dir_handle: AtomicU64,
    /// What each directory open now held when it was opened, by its handle: see
    /// `Counters::snapshot_listings`
    snapshots: Mutex<HashMap<u64, Vec<Entry>>>,
    /// The ids of the nodes removed while `Counters::reuse_ids` is set, which the next nodes
    /// made are given
    free_ids: Mutex<Vec<u64>>,
}

/// A directory's entry, as listed: its node, type and name
type Entry = (u64, FileType, OsString);

impl MemFs {
    /// Waits, for the lookup of `Counters::gated_name`, until `Counters::gate_open`
    fn wait_at_gate(&self, name: &OsStr) {
        let mut gated_name = self.counters.gated_name.lock();
        if gated_name.as_deref() != Some(name) {
            return;
        }
        *gated_name = None;
        drop(gated_name);
        self.counters.gated.store(true, Ordering::SeqCst);
        while !self.counters.gate_open.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub(crate) fn new(counters: Arc<Counters>) -> Self {
        let fs = MemFs {
            nodes: Mutex::default(),
            next_ino: AtomicU64::new(2),
            counters,
            capabilities: InitFlags::empty(),
            first_open: Mutex::default(),
            last_dir_handle: AtomicU64::new(0),
            snapshots: Mutex::default(),
            free_ids: Mutex::default(),
        };
        let root = fs.node(1, 1, FileType::Directory, 0o755);
        fs.nodes.lock().insert(1, root);
        fs
    }

    /// Takes a file's privileges away, if `requested` or if it took that on for every change
    /// with `FUSE_HANDLE_KILLPRIV`
    fn kill_priv(&self, node: &mut Node, requested: bool) {
        if requested {
            self.counters.kill_requests.fetch_add(1, Ordering::SeqCst);
        }
        #[cfg(not(target_os = "macos"))]
        let requested = requested || self.capabilities.contains(InitFlags::FUSE_HANDLE_KILLPRIV);
        if requested {
            // The set-user-ID bit, and set-group-ID where the group may execute the file
            node.attr.perm &= !0o4000;
            if node.attr.perm & 0o010 != 0 {
                node.attr.perm &= !0o2000;
            }
        }
    }

    /// The attributes an entry is answered with: its own, unless the test has the node id be
    /// another
    fn entry_attr(&self, mut attr: FileAttr) -> FileAttr {
        if let Some(node) = *self.counters.entry_node.lock() {
            attr.ino = INodeNo(node);
        }
        self.checked_size(attr)
    }

    /// The attributes as they are, unless the test has every file be larger than a file can be
    fn checked_size(&self, mut attr: FileAttr) -> FileAttr {
        if self.counters.oversized.load(Ordering::SeqCst) {
            attr.size = u64::MAX;
        }
        attr
    }

    fn node(&self, ino: u64, parent: u64, kind: FileType, perm: u16) -> Node {
        Node {
            attr: FileAttr {
                ino: INodeNo(ino),
                size: 0,
                blocks: 0,
                atime: UNIX_EPOCH,
                mtime: UNIX_EPOCH,
                ctime: UNIX_EPOCH,
                crtime: UNIX_EPOCH,
                kind,
                perm,
                nlink: 1,
                uid: nix::unistd::geteuid().as_raw(),
                gid: nix::unistd::getegid().as_raw(),
                rdev: 0,
                flags: 0,
                blksize: 4096,
            },
            parent,
            data: Vec::new(),
            children: BTreeMap::new(),
            target: OsString::new(),
            direct: false,
            keep_cache: false,
        }
    }

    fn add(&self, parent: u64, name: &OsStr, kind: FileType, perm: u16) -> Result<FileAttr, Errno> {
        let mut nodes = self.nodes.lock();
        let dir = nodes.get(&parent).ok_or(Errno::ENOENT)?;
        if dir.children.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        let reused = self.free_ids.lock().pop();
        let ino = reused.unwrap_or_else(|| self.next_ino.fetch_add(1, Ordering::SeqCst));
        let kind = self.counters.created_kind.lock().unwrap_or(kind);
        let mut node = self.node(ino, parent, kind, perm);
        node.direct = name.as_bytes().starts_with(b"direct");
        node.keep_cache = name.as_bytes().starts_with(b"cached");
        let attr = node.attr;
        nodes.insert(ino, node);
        nodes
            .get_mut(&parent)
            .unwrap()
            .children
            .insert(name.to_owned(), ino);
        Ok(attr)
    }

    fn remove(&self, parent: u64, name: &OsStr, dir: bool) -> Result<(), Errno> {
        let mut nodes = self.nodes.lock();
        let ino = *nodes
            .get(&parent)
            .and_then(|dir| dir.children.get(name))
            .ok_or(Errno::ENOENT)?;
        let node = &nodes[&ino];
        match (dir, node.attr.kind == FileType::Directory) {
            (true, false) => return Err(Errno::ENOTDIR),
            (false, true) => return Err(Errno::EISDIR),
            (true, true) if !node.children.is_empty() => return Err(Errno::ENOTEMPTY),
            _ => {}
        }
        nodes.get_mut(&parent).unwrap().children.remove(name);
        self.drop_link(&mut nodes, ino);
        Ok(())
    }

    /// Takes one of a node's names away. One that no name leads to any more has no links: it is
    /// freed while `Counters::reuse_ids` is set, and else kept, as until a FORGET
    fn drop_link(&self, nodes: &mut HashMap<u64, Node>, ino: u64) {
        let node = nodes.get_mut(&ino).unwrap();
        node.attr.nlink = node.attr.nlink.saturating_sub(1);
        if node.attr.nlink == 0 && self.counters.reuse_ids.load(Ordering::SeqCst) {
            nodes.remove(&ino);
            self.free_ids.lock().push(ino);
        }
    }

    /// Gives a node the type that the test has it take: see `Counters::retyped`
    fn retype(&self, node: &mut Node) {
        let retyped = self
            .counters
            .retyped
            .lock()
            .take_if(|(ino, _)| *ino == node.attr.ino.0);
        if let Some((_, kind)) = retyped {
            node.attr.kind = kind;
        }
    }

    /// What a directory holds, "." and ".." first, in the order it is listed
    fn entries(&self, ino: u64) -> Vec<Entry> {
        let nodes = self.nodes.lock();
        let node = &nodes[&ino];
        let mut entries = vec![
            (ino, FileType::Directory, OsString::from(".")),
            (node.parent, FileType::Directory, OsString::from("..")),
        ];
        for (name, child) in &node.children {
            entries.push((*child, nodes[child].attr.kind, name.clone()));
        }
        entries
    }
}

impl Filesystem for MemFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Small, so that a large NFS write must be split
        config.set_max_write(4096).unwrap();
        config.add_capabilities(self.capabilities).unwrap();
        Ok(())
    }

    fn destroy(&self) {
        let open = self.counters.open.load(Ordering::SeqCst);
        self.counters
            .open_when_destroyed
            .store(open, Ordering::SeqCst);
        let open_dirs = self.counters.open_dirs.load(Ordering::SeqCst);
        self.counters
            .open_dirs_when_destroyed
            .store(open_dirs, Ordering::SeqCst);
        self.counters.destroyed.store(true, Ordering::SeqCst);
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        self.wait_at_gate(name);
        let nodes = self.nodes.lock();
        let Some(dir) = nodes.get(&parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        // Permissions are not checked, but for this: a directory that no one may search
        if dir.attr.perm & 0o111 == 0 {
            reply.error(Errno::EACCES);
            return;
        }
        let missing = &self.counters.missing_lookups;
        let missed = missing
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        // One that asked to be case-insensitive finds a name in any case, as on APFS
        let ignore_case = self.capabilities.contains(CASE_INSENSITIVE);
        let in_any_case = |(child, _): &(&OsString, &u64)| {
            ignore_case && child.as_bytes().eq_ignore_ascii_case(name.as_bytes())
        };
        let child = dir.children.get(name).or_else(|| {
            let mut children = dir.children.iter();
            children.find(in_any_case).map(|(_, child)| child)
        });
        let found = match child.map(|ino| nodes[ino].attr) {
            Some(attr) if !missed => Ok(self.entry_attr(attr)),
            _ => Err(Errno::ENOENT),
        };
        let mut held_name = self.counters.held_name.lock();
        if held_name.as_deref() == Some(name) {
            *held_name = None;
            *self.counters.held_lookup.lock() = Some((reply, found));
        } else {
            answer_lookup(reply, found);
        }
    }

    fn getattr(&self, req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        self.counters.getattr_uids.lock().push(req.uid());
        let error = self.counters.getattr_error.load(Ordering::SeqCst);
        if error != 0 {
            return reply.error(Errno::from_i32(error));
        }
        match self.nodes.lock().get_mut(&ino.0) {
            Some(node) => {
                self.retype(node);
                let attr = self.checked_size(node.attr);
                let mut held_node = self.counters.held_getattr_node.lock();
                if *held_node == Some(ino.0) {
                    *held_node = None;
                    *self.counters.held_getattr.lock() = Some((reply, attr));
                } else {
                    reply.attr(&TTL, &attr);
                }
            }
            None => reply.error(Errno::ENOENT),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<crate::BsdFileFlags>,
        kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        self.counters.setattrs.fetch_add(1, Ordering::SeqCst);
        let fail = |left: u64| left.checked_sub(1);
        let failing = &self.counters.failing_setattrs;
        if failing
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, fail)
            .is_ok()
        {
            return reply.error(Errno::EPERM);
        }
        if size.is_some() && fh.is_some() {
            self.counters
                .truncates_with_handle
                .fetch_add(1, Ordering::SeqCst);
        }
        let changes_file = uid.is_some() || gid.is_some() || size.is_some();
        if mode.is_some() && !changes_file {
            self.counters.chmods.fetch_add(1, Ordering::SeqCst);
        }
        let mut nodes = self.nodes.lock();
        let Some(node) = nodes.get_mut(&ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        self.retype(node);
        let time = |given: TimeOrNow| match given {
            TimeOrNow::SpecificTime(at) => at,
            TimeOrNow::Now => SystemTime::now(),
        };
        if changes_file {
            self.kill_priv(node, kill_suid_gid);
        }
        if let Some(mode) = mode {
            node.attr.perm = (mode & 0o7777) as u16;
        }
        if let Some(uid) = uid {
            node.attr.uid = uid;
        }
        if let Some(gid) = gid {
            node.attr.gid = gid;
        }
        if let Some(size) = size {
            node.data.resize(size as usize, 0);
            node.attr.size = size;
        }
        if let Some(atime) = atime {
            node.attr.atime = time(atime);
        }
        if let Some(mtime) = mtime {
            node.attr.mtime = time(mtime);
        }
        // Read with those held locked, for `Counters::let_held_go`
        let mut held = self.counters.held_setattrs.lock();
        if self.counters.hold_setattrs.load(Ordering::SeqCst) {
            return held.push((reply, node.attr));
        }
        drop(held);
        reply.attr(&TTL, &node.attr);
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        match self.nodes.lock().get(&ino.0) {
            Some(node) => reply.data(node.target.as_bytes()),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        match self.add(parent.0, name, FileType::Directory, (mode & 0o7777) as u16) {
            Ok(attr) => {
                let attr = self.entry_attr(attr);
                // Read with those held locked, for `Counters::let_held_go`
                let mut held = self.counters.held_mkdirs.lock();
                if self.counters.hold_mkdirs.load(Ordering::SeqCst) {
                    return held.push((reply, attr));
                }
                drop(held);
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(errno) => reply.error(errno),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        self.counters.name_changes.fetch_add(1, Ordering::SeqCst);
        match self.remove(parent.0, name, false) {
            Ok(()) => reply.ok(),
            Err(errno) => reply.error(errno),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        self.counters.name_changes.fetch_add(1, Ordering::SeqCst);
        match self.remove(parent.0, name, true) {
            Ok(()) => {
                // Read with those held locked, for `Counters::let_held_go`
                let mut held = self.counters.held_rmdirs.lock();
                if self.counters.hold_rmdirs.load(Ordering::SeqCst) {
                    return held.push(reply);
                }
                drop(held);
                reply.ok();
            }
            Err(errno) => reply.error(errno),
        }
    }

    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        match self.add(parent.0, link_name, FileType::Symlink, 0o777) {
            Ok(attr) => {
                self.nodes.lock().get_mut(&attr.ino.0).unwrap().target =
                    target.as_os_str().to_owned();
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(errno) => reply.error(errno),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        self.counters.name_changes.fetch_add(1, Ordering::SeqCst);
        let mut nodes = self.nodes.lock();
        let Some(ino) = nodes
            .get_mut(&parent.0)
            .and_then(|dir| dir.children.remove(name))
        else {
            reply.error(Errno::ENOENT);
            return;
        };
        let replaced = nodes
            .get_mut(&newparent.0)
            .unwrap()
            .children
            .insert(newname.to_owned(), ino);
        nodes.get_mut(&ino).unwrap().parent = newparent.0;
        if let Some(replaced) = replaced {
            self.drop_link(&mut nodes, replaced);
        }
        reply.ok();
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let nodes = self.nodes.lock();
        let Some(node) = nodes.get(&ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        // Owner permissions only, which is all the tests need
        let access = flags.0 & libc::O_ACCMODE;
        let needed_bits = match access {
            libc::O_RDONLY => 0o400,
            libc::O_WRONLY => 0o200,
            _ => 0o600,
        };
        let refused =
            access == libc::O_RDWR && self.counters.refuse_read_write.load(Ordering::SeqCst);
        if node.attr.perm & needed_bits != needed_bits || refused {
            reply.error(Errno::EACCES);
            return;
        }
        self.counters.open.fetch_add(1, Ordering::SeqCst);
        if access != libc::O_RDONLY {
            self.counters.write_opens.fetch_add(1, Ordering::SeqCst);
        }
        let flags = open_flags(node.direct, node.keep_cache);
        if self.counters.handles_by_access.load(Ordering::SeqCst) {
            reply.opened(FileHandle(handle_by_access(ino.0, access)), flags);
        } else if !self.counters.paired_opens.load(Ordering::SeqCst) {
            reply.opened(FileHandle(ino.0), flags);
        } else if let Some(first) = self.first_open.lock().take() {
            first.opened(FileHandle(1), flags);
            reply.opened(FileHandle(2), flags);
        } else {
            *self.first_open.lock() = Some(reply);
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        self.counters.reads.fetch_add(1, Ordering::SeqCst);
        self.counters.io_handles.lock().push(fh.0);
        let nodes = self.nodes.lock();
        let node = &nodes[&ino.0];
        let data = &node.data;
        let size = if node.direct {
            (size as usize).min(DIRECT_READ)
        } else {
            size as usize
        };
        let start = (offset as usize).min(data.len());
        let end = (start + size).min(data.len());
        // Read with those held locked, for `Counters::let_held_go`
        let mut held = self.counters.held_reads.lock();
        if self.counters.hold_reads.load(Ordering::SeqCst) {
            return held.push((reply, data[start..end].to_vec()));
        }
        drop(held);
        reply.data(&data[start..end]);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        self.counters.writes.fetch_add(1, Ordering::SeqCst);
        self.counters.io_handles.lock().push(fh.0);
        self.counters
            .largest_write
            .fetch_max(data.len() as u64, Ordering::SeqCst);
        let mut nodes = self.nodes.lock();
        let node = nodes.get_mut(&ino.0).unwrap();
        let requested = write_flags.contains(WriteFlags::FUSE_WRITE_KILL_SUIDGID);
        self.kill_priv(node, requested);
        let end = offset as usize + data.len();
        if node.data.len() < end {
            node.data.resize(end, 0);
        }
        node.data[offset as usize..end].copy_from_slice(data);
        node.attr.size = node.data.len() as u64;
        let written = data.len() as u32;
        // Read with those held locked, for `Counters::let_held_go`
        let mut held = self.counters.held_writes.lock();
        if self.counters.hold_writes.load(Ordering::SeqCst) {
            return held.push((reply, written));
        }
        drop(held);
        reply.written(written);
    }

    fn fsync(
        &self,
        req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        self.counters.fsyncs.fetch_add(1, Ordering::SeqCst);
        self.counters.synced.lock().push(fh.0);
        let failing = &self.counters.failing_fsyncs;
        let fail = |left: u64| left.checked_sub(1);
        if failing
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, fail)
            .is_ok()
        {
            reply.error(Errno::EIO);
        } else if self.counters.interruptible_fsyncs.load(Ordering::SeqCst) {
            let held = (req.unique(), reply);
            self.counters.fsyncs_until_interrupted.lock().push(held);
        } else {
            // Read with those held locked, for `Counters::let_held_go`
            let mut held = self.counters.held_fsyncs.lock();
            if self.counters.hold_fsyncs.load(Ordering::SeqCst) {
                return held.push(reply);
            }
            drop(held);
            reply.ok();
        }
    }

    fn setlk(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        lock_owner_id: LockOwner,
        _start: u64,
        _end: u64,
        typ: i32,
        _pid: u32,
        _sleep: bool,
        reply: ReplyEmpty,
    ) {
        if !self.counters.setlk.load(Ordering::SeqCst) {
            reply.error(Errno::ENOSYS);
            return;
        }
        self.counters.setlks.lock().push((fh.0, typ));
        let error = self.counters.setlk_error.load(Ordering::SeqCst);
        if error != 0 {
            return reply.error(Errno::from_i32(error));
        }
        if typ == F_UNLCK {
            self.counters.unlocked.lock().push(lock_owner_id.0);
        }
        reply.ok();
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        self.counters.flushes.fetch_add(1, Ordering::SeqCst);
        if self.counters.no_flush.load(Ordering::SeqCst) {
            return reply.error(Errno::ENOSYS);
        }
        // Read with those held locked, for `Counters::let_held_go`
        let mut held = self.counters.held_flushes.lock();
        if self.counters.hold_flushes.load(Ordering::SeqCst) {
            return held.push(reply);
        }
        drop(held);
        if self.counters.slow_flushes.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2));
        }
        self.counters.closes.lock().push((fh.0, false));
        let failing = &self.counters.failing_flushes;
        let fail = |left: u64| left.checked_sub(1);
        match failing.fetch_update(Ordering::SeqCst, Ordering::SeqCst, fail) {
            Ok(_) => reply.error(Errno::EIO),
            Err(_) => reply.ok(),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.counters.closes.lock().push((fh.0, true));
        self.counters.open.fetch_sub(1, Ordering::SeqCst);
        reply.ok();
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        self.counters.dirs_opened.fetch_add(1, Ordering::SeqCst);
        self.counters.open_dirs.fetch_add(1, Ordering::SeqCst);
        let fh = self.last_dir_handle.fetch_add(1, Ordering::SeqCst) + 1;
        if self.counters.snapshot_listings.load(Ordering::SeqCst) {
            self.snapshots.lock().insert(fh, self.entries(ino.0));
        }
        // Read with those held locked, for `Counters::let_held_go`
        let mut held = self.counters.held_opendirs.lock();
        if self.counters.hold_opendirs.load(Ordering::SeqCst) {
            return held.push((reply, fh));
        }
        drop(held);
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.snapshots.lock().remove(&fh.0);
        self.counters.open_dirs.fetch_sub(1, Ordering::SeqCst);
        reply.ok();
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        self.counters.readdirs.fetch_add(1, Ordering::SeqCst);
        if self.counters.endless_listing.load(Ordering::SeqCst) {
            let _ = reply.add(ino, offset + 1, FileType::Directory, ".");
            return reply.ok();
        }
        let snapshot = self.snapshots.lock().get(&fh.0).cloned();
        let entries = snapshot.unwrap_or_else(|| self.entries(ino.0));
        for (index, (ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(ino), index as u64 + 1, kind, &name) {
                break;
            }
        }
        // Read with those held locked, for `Counters::let_held_go`
        let mut held = self.counters.held_readdirs.lock();
        if self.counters.hold_readdirs.load(Ordering::SeqCst) {
            return held.push(reply);
        }
        drop(held);
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        self.counters.creates.fetch_add(1, Ordering::SeqCst);
        if self.counters.no_create.load(Ordering::SeqCst) {
            return reply.error(Errno::ENOSYS);
        }
        let perm = (mode & 0o7777) as u16;
        match self.add(parent.0, name, FileType::RegularFile, perm) {
            Ok(attr) => {
                self.counters.open.fetch_add(1, Ordering::SeqCst);
                reply.created(
                    &TTL,
                    &self.entry_attr(attr),
                    Generation(0),
                    FileHandle(attr.ino.0),
                    open_flags(
                        name.as_bytes().starts_with(b"direct"),
                        name.as_bytes().starts_with(b"cached"),
                    ),
                );
            }
            Err(errno) => reply.error(errno),
        }
    }

    fn link(
        &self,
        _req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        self.counters.name_changes.fetch_add(1, Ordering::SeqCst);
        let mut nodes = self.nodes.lock();
        if nodes[&newparent.0].children.contains_key(newname) {
            return reply.error(Errno::EEXIST);
        }
        let node = nodes.get_mut(&ino.0).unwrap();
        if node.attr.kind == FileType::Directory {
            self.counters.dir_links.fetch_add(1, Ordering::SeqCst);
        }
        node.attr.nlink += 1;
        let mut attr = node.attr;
        attr.kind = self.counters.created_kind.lock().unwrap_or(attr.kind);
        nodes
            .get_mut(&newparent.0)
            .unwrap()
            .children
            .insert(newname.to_owned(), ino.0);
        reply.entry(&TTL, &attr, Generation(0));
    }

    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        rdev: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        // S_IFMT, S_IFIFO, S_IFCHR and S_IFREG, whose type differs between platforms
        let kind = match mode & 0o170000 {
            0o010000 => FileType::NamedPipe,
            0o020000 => FileType::CharDevice,
            0o100000 => FileType::RegularFile,
            _ => return reply.error(Errno::EINVAL),
        };
        match self.add(parent.0, name, kind, (mode & 0o7777) as u16) {
            Ok(mut attr) => {
                attr.rdev = rdev;
                self.nodes.lock().get_mut(&attr.ino.0).unwrap().attr.rdev = rdev;
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(errno) => reply.error(errno),
        }
    }

    /// Writing needs a write bit; nothing else is refused
    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        if self.counters.no_access.load(Ordering::SeqCst) {
            return reply.error(Errno::ENOSYS);
        }
        let perm = self.nodes.lock()[&ino.0].attr.perm;
        if mask.contains(AccessFlags::W_OK) && perm & 0o222 == 0 {
            reply.error(Errno::EACCES);
        } else {
            reply.ok();
        }
    }

    fn interrupt(&self, _req: &Request, unique: RequestId) -> Result<(), Errno> {
        let mut held = self.counters.fsyncs_until_interrupted.lock();
        if let Some(at) = held.iter().position(|(held, _)| *held == unique) {
            held.remove(at).1.error(Errno::EINTR);
        }
        if self.counters.takes_interrupts.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(Errno::ENOSYS)
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        assert!(!self.counters.panicking_statfs.load(Ordering::SeqCst));
        reply.statfs(100, 50, 40, 10, 5, 512, NAME_MAX, 4096);
    }
}

/// What an open is answered with
fn open_flags(direct: bool, keep_cache: bool) -> FopenFlags {
    let mut flags = FopenFlags::empty();
    if direct {
        flags |= FopenFlags::FOPEN_DIRECT_IO;
    }
    if keep_cache {
        flags |= FopenFlags::FOPEN_KEEP_CACHE;
    }
    flags
}

/// The file handle that an open of `node` for `access`, O_RDONLY, O_WRONLY or O_RDWR, is
/// answered with, with `Counters::handles_by_access`
pub(crate) fn handle_by_access(node: u64, access: i32) -> u64 {
    (node << 2) | access as u64
}

/// Not the usual 255, to tell it from a default
pub(crate) const NAME_MAX: u32 = 1000;

/// A session on a `MemFs` over the in-process transport, with INIT answered
pub(crate) struct TestMount {
    pub(crate) fuse: Fuse,
    pub(crate) counters: Arc<Counters>,
    pub(crate) background: BackgroundSession,
    transport: Arc<Transport>,
}

/// The user running the tests, whom requests carry unless a test says otherwise
pub(crate) fn test_user() -> Caller {
    Caller {
        uid: nix::unistd::geteuid().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
    }
}

pub(crate) fn mount() -> TestMount {
    // Owner: the requests carry the mounting user's ids, which this checks
    mount_with(InitFlags::empty(), SessionACL::Owner)
}

/// A mount whose filesystem asks INIT for `capabilities`, and answers the users `acl` admits
pub(crate) fn mount_with(capabilities: InitFlags, acl: SessionACL) -> TestMount {
    mount_session(capabilities, acl, Config::default())
}

fn mount_session(capabilities: InitFlags, acl: SessionACL, config: Config) -> TestMount {
    let transport = Arc::new(Transport::default());
    let fuse = Fuse::new(transport.clone(), test_user(), acl);
    let init = fuse.start_init().unwrap();
    let counters = Arc::new(Counters::default());
    let device = Arc::new(DevFuse::from_transport(transport.clone()).unwrap());
    let mut fs = MemFs::new(counters.clone());
    fs.capabilities = capabilities;
    let session = Session::from_channel(fs, Channel::new(device), acl, config).unwrap();
    let background = session.spawn().unwrap();
    fuse.finish_init(&init).unwrap();
    TestMount {
        fuse,
        counters,
        background,
        transport,
    }
}

impl TestMount {
    pub(crate) fn transport(&self) -> &Transport {
        &self.transport
    }

    /// Has the filesystem make `name` in `dir`, a directory or a special file of the type in
    /// `mode`, through a request that `fuse` never sees, as when the filesystem makes a node
    /// itself: the node's id
    pub(crate) fn make_unseen(&self, dir: u64, name: &[u8], mode: u32) -> u64 {
        let mkdir = fuse_mkdir_in { mode, umask: 0 };
        let mknod = fuse_mknod_in {
            mode,
            rdev: 0,
            umask: 0,
            padding: 0,
        };
        let (opcode, arg) = match mode & S_IFMT {
            S_IFDIR => (fuse_opcode::FUSE_MKDIR, mkdir.as_bytes()),
            _ => (fuse_opcode::FUSE_MKNOD, mknod.as_bytes()),
        };
        let args = [arg, name, b"\0"];
        let (_, reply) = self
            .transport
            .submit(opcode, dir, test_user(), &args)
            .unwrap();
        let reply = reply.recv().unwrap();
        let (header, entry) = fuse_out_header::read_from_prefix(&reply).unwrap();
        assert_eq!(header.error, 0);
        fuse_entry_out::read_from_prefix(entry).unwrap().0.nodeid
    }

    /// Has the filesystem move `name` from `dir` to `newdir`, through a request that `fuse`
    /// never sees, as when another program moves it in a passthrough's backing filesystem
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn rename_unseen(&self, dir: u64, name: &[u8], newdir: u64) {
        let arg = fuse_rename_in { newdir };
        let args = [arg.as_bytes(), name, b"\0", name, b"\0"];
        let (_, reply) = self
            .transport
            .submit(fuse_opcode::FUSE_RENAME, dir, test_user(), &args)
            .unwrap();
        let reply = reply.recv().unwrap();
        let (header, _) = fuse_out_header::read_from_prefix(&reply).unwrap();
        assert_eq!(header.error, 0);
    }

    fn open_handles(&self) -> u64 {
        self.counters.open.load(Ordering::SeqCst)
    }

    /// Ends the session, checking that every file and directory handle was released before the
    /// filesystem was destroyed
    pub(crate) fn finish(self) {
        self.fuse.shutdown();
        self.background.join().unwrap();
        assert!(self.counters.destroyed.load(Ordering::SeqCst));
        assert_eq!(self.counters.open_when_destroyed.load(Ordering::SeqCst), 0);
        assert_eq!(self.counters.open.load(Ordering::SeqCst), 0);
        let open_dirs = &self.counters.open_dirs_when_destroyed;
        assert_eq!(open_dirs.load(Ordering::SeqCst), 0);
    }
}

/// Waits for the filesystem to have seen the files closed so far released, where one thread
/// answers its requests. A flush that was not waited for is read ahead of the first of these
/// requests, and the release that its answer queued ahead of the second
pub(crate) fn await_releases(fuse: &Fuse) {
    for _ in 0..2 {
        fuse.getattr(ROOT).unwrap();
    }
}

/// Waits until `done`, failing with `what` should that take more than 10 seconds
pub(crate) fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(10), "never: {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Runs its closure once dropped, as when a test fails: so that requests the test holds are
/// answered, and the threads that wait for them end, before the scope it spawned them in joins
/// them, which would otherwise wait for good
struct OnDrop<F: FnMut()>(F);

impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

#[test]
fn requests_fail_once_the_session_has_gone() {
    let transport = Arc::new(Transport::default());
    let fuse = Fuse::new(transport.clone(), test_user(), SessionACL::Owner);
    let init = fuse.start_init().unwrap();
    let device = Arc::new(DevFuse::from_transport(transport).unwrap());
    let session = Session::from_channel(
        MemFs::new(Arc::new(Counters::default())),
        Channel::new(device),
        SessionACL::Owner,
        Config::default(),
    )
    .unwrap();
    fuse.finish_init(&init).unwrap();
    // Without the connection closed first, as when the session fails
    drop(session);
    assert_eq!(fuse.getattr(ROOT).unwrap_err(), libc::ENOTCONN);
}

/// As by a panic in the filesystem, which leaves the `BackgroundSession` holding the device
#[test]
fn requests_fail_once_the_session_thread_has_gone() {
    let mounted = mount();
    mounted
        .counters
        .panicking_statfs
        .store(true, Ordering::SeqCst);
    // Answered by the reply that the unwinding drops
    assert_eq!(mounted.fuse.statfs(ROOT).unwrap_err(), libc::EIO);
    // No one is left to read this one: it must fail rather than wait
    let fuse = mounted.fuse.clone();
    let (answer, answered) = std::sync::mpsc::channel();
    std::thread::spawn(move || answer.send(fuse.getattr(ROOT)));
    let answered = answered.recv_timeout(Duration::from_secs(30));
    // What ends a request that waits after all, so that the test ends
    mounted.fuse.shutdown();
    // Failed as it waited, or refused once the connection had closed
    let error = answered.expect("a request waits for a session that has gone");
    assert!(
        matches!(error, Err(libc::EIO | libc::ENOTCONN)),
        "{error:?}"
    );
    assert!(mounted.background.join().is_err());
}

#[test]
fn a_call_given_up_on_still_sends_what_it_has_to() {
    let mounted = mount();
    let call = Arc::new(PendingCall::default());
    mounted.fuse.give_up(&call);
    // Such as the undoing of a lock it took: the COMPOUND begins nothing more instead
    within_call(call, || {
        assert_eq!(mounted.fuse.getattr(ROOT).unwrap().ino, ROOT);
    });
    mounted.finish();
}

/// What `InterruptibleFs` was asked, in order: "getattr" or "interrupt", and the `unique`
type Events = Arc<Mutex<Vec<(&'static str, u64)>>>;

/// Longer than any request here should wait
const INTERRUPT_PATIENCE: Duration = Duration::from_secs(10);

/// Getattr of node 2 holds the session thread it is called on until let go. Getattr of node
/// 3 is answered from a thread of its own once interrupted, as by a filesystem waiting for a
/// server: no session thread is held, and the interrupt can reach it. Its `interrupt` is
/// written to `Filesystem::interrupt`'s docs: EAGAIN for a request it has not recorded
struct InterruptibleFs {
    events: Events,
    /// How many more getattrs of node 2 may return
    let_go: Arc<(Mutex<usize>, Condvar)>,
    /// The requests waiting to be interrupted, and whether they are
    waiting: Arc<(Mutex<HashMap<u64, bool>>, Condvar)>,
}

impl Filesystem for InterruptibleFs {
    fn getattr(&self, req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let unique = req.unique().0;
        self.events.lock().push(("getattr", unique));
        if ino.0 == 3 {
            self.waiting.0.lock().insert(unique, false);
            let waiting = self.waiting.clone();
            std::thread::spawn(move || {
                let (waiting, interrupted) = &*waiting;
                let mut waiting = waiting.lock();
                let timed_out = interrupted
                    .wait_while_for(&mut waiting, |w| !w[&unique], INTERRUPT_PATIENCE)
                    .timed_out();
                waiting.remove(&unique);
                reply.error(if timed_out {
                    Errno::ETIMEDOUT
                } else {
                    Errno::EINTR
                });
            });
            return;
        }
        if ino.0 == 2 {
            let (let_go, freed) = &*self.let_go;
            let mut let_go = let_go.lock();
            freed.wait_while(&mut let_go, |let_go| *let_go == 0);
            *let_go -= 1;
        }
        reply.error(Errno::ENOENT);
    }

    fn interrupt(&self, _req: &Request, unique: RequestId) -> Result<(), Errno> {
        self.events.lock().push(("interrupt", unique.0));
        let (waiting, interrupted) = &*self.waiting;
        match waiting.lock().get_mut(&unique.0) {
            Some(flag) => {
                *flag = true;
                interrupted.notify_all();
                Ok(())
            }
            None => Err(Errno::EAGAIN),
        }
    }
}

/// Several event loops only where a session may have them
fn thread_counts() -> &'static [usize] {
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        &[1, 2, 4]
    } else {
        &[1]
    }
}

/// A session of `n_threads` threads on an `InterruptibleFs`, with INIT answered
struct InterruptibleMount {
    fuse: Fuse,
    transport: Arc<Transport>,
    events: Events,
    /// How many more getattrs of node 2 may return
    let_go: Arc<(Mutex<usize>, Condvar)>,
    background: BackgroundSession,
    n_threads: usize,
}

impl InterruptibleMount {
    fn new(n_threads: usize) -> Self {
        let events = Events::default();
        let let_go = Arc::new((Mutex::new(0), Condvar::new()));
        let transport = Arc::new(Transport::default());
        let fuse = Fuse::new(transport.clone(), test_user(), SessionACL::Owner);
        let init = fuse.start_init().unwrap();
        let device = Arc::new(DevFuse::from_transport(transport.clone()).unwrap());
        let fs = InterruptibleFs {
            events: events.clone(),
            let_go: let_go.clone(),
            waiting: Arc::default(),
        };
        let config = Config {
            n_threads: Some(n_threads),
            ..Config::default()
        };
        let session =
            Session::from_channel(fs, Channel::new(device), SessionACL::Owner, config).unwrap();
        let background = session.spawn().unwrap();
        fuse.finish_init(&init).unwrap();
        Self {
            fuse,
            transport,
            events,
            let_go,
            background,
            n_threads,
        }
    }

    /// Has getattrs of node 2 hold every session thread up
    fn hold_threads(&self) -> Vec<std::thread::JoinHandle<Result<(), i32>>> {
        let holders = (0..self.n_threads)
            .map(|_| {
                let fuse = self.fuse.clone();
                std::thread::spawn(move || fuse.getattr(2).map(drop))
            })
            .collect();
        wait_until("every session thread held", || {
            self.events.lock().len() >= self.n_threads
        });
        holders
    }

    /// Lets `threads` more of those return
    fn let_go(&self, threads: usize) {
        *self.let_go.0.lock() += threads;
        self.let_go.1.notify_all();
    }

    /// Sends a getattr of node 3 within `call`, from a thread of its own: once it is queued,
    /// returns that thread, and the request's `unique`
    fn getattr_within(
        &self,
        call: &Arc<PendingCall>,
    ) -> (std::thread::JoinHandle<Result<(), i32>>, u64) {
        self.send_getattr(3, Some(call))
    }

    /// Sends a getattr of `ino`, within `call` if any, from a thread of its own: once it is
    /// queued, returns that thread, and the request's `unique`
    fn send_getattr(
        &self,
        ino: u64,
        call: Option<&Arc<PendingCall>>,
    ) -> (std::thread::JoinHandle<Result<(), i32>>, u64) {
        let submitted = self.transport.submitted();
        let (fuse, call) = (self.fuse.clone(), call.cloned());
        let sent = std::thread::spawn(move || {
            let getattr = || fuse.getattr(ino).map(drop);
            match call {
                Some(call) => within_call(call, getattr),
                None => getattr(),
            }
        });
        wait_until("the getattr queued", || {
            self.transport.submitted() != submitted
        });
        (sent, self.transport.last_unique())
    }
}

/// The client gives up on a call whose request waits to be read, every session thread being
/// held up. The session is sent the interrupt only once it has read the request, as the
/// kernel sends it: so the filesystem has been passed the request by then, where one thread
/// reads both, and the interrupt reaches it
#[test]
fn a_queued_request_given_up_on_is_interrupted_once_read() {
    for &n_threads in thread_counts() {
        let mount = InterruptibleMount::new(n_threads);
        let holders = mount.hold_threads();
        let call = Arc::new(PendingCall::default());
        let (given_up, unique) = mount.getattr_within(&call);
        // As a request that takes the call's slot has `sequence` do
        mount.fuse.give_up(&call);
        // The one thread let go of reads the request, passes it on, and then the interrupt
        mount.let_go(1);
        assert_eq!(
            given_up.join().unwrap(),
            Err(libc::EINTR),
            "with {n_threads} threads: {:?}",
            mount.events.lock()
        );
        mount.let_go(n_threads - 1);
        for holder in holders {
            assert_eq!(holder.join().unwrap(), Err(libc::ENOENT));
        }
        assert_eq!(
            mount.events.lock()[n_threads..],
            [("getattr", unique), ("interrupt", unique)],
            "with {n_threads} threads"
        );
        assert_eq!(mount.transport.interrupts_sent(), 1);
        mount.fuse.shutdown();
        mount.background.join().unwrap();
    }
}

/// The same where the connection closes before any thread is let go of, as when the session is
/// unmounted meanwhile: the request is still read, and then its interrupt, as its handler may
/// wait for nothing else, and the session's end for that handler
#[test]
fn a_queued_request_given_up_on_is_interrupted_once_read_after_the_connection_closes() {
    for &n_threads in thread_counts() {
        let mount = InterruptibleMount::new(n_threads);
        let holders = mount.hold_threads();
        let call = Arc::new(PendingCall::default());
        let (given_up, unique) = mount.getattr_within(&call);
        mount.fuse.give_up(&call);
        mount.fuse.shutdown();
        // Its caller sees it fail, as do theirs
        assert_eq!(given_up.join().unwrap(), Err(libc::EIO));
        for holder in holders {
            assert_eq!(holder.join().unwrap(), Err(libc::EIO));
        }
        mount.let_go(1);
        let interrupted = ("interrupt", unique);
        let patience = Instant::now() + INTERRUPT_PATIENCE;
        while !mount.events.lock().contains(&interrupted) && Instant::now() < patience {
            std::thread::sleep(Duration::from_millis(1));
        }
        mount.let_go(n_threads - 1);
        mount.background.join().unwrap();
        assert_eq!(
            mount.events.lock()[n_threads..],
            [("getattr", unique), interrupted],
            "with {n_threads} threads"
        );
        assert_eq!(mount.transport.interrupts_sent(), 1);
    }
}

/// One session thread, held up by another request for longer than the session keeps an
/// interrupt read before its request (`PARKED_FOR`), then reading yet another: the interrupt,
/// sent only once the request given up on is read, still reaches it. Read first, it would have
/// been let go of by then, and the request run in full for a caller that has gone
#[test]
fn a_request_given_up_on_long_before_it_is_read_is_interrupted() {
    let mount = InterruptibleMount::new(1);
    let holders = mount.hold_threads();
    // Queued ahead of it: one that holds the thread up in turn, and one answered at once
    let (slow, _) = mount.send_getattr(2, None);
    let (quick, _) = mount.send_getattr(4, None);
    let call = Arc::new(PendingCall::default());
    let (given_up, unique) = mount.getattr_within(&call);
    mount.fuse.give_up(&call);
    mount.let_go(1);
    wait_until("the thread held up in turn", || {
        mount.events.lock().len() >= 2
    });
    std::thread::sleep(PARKED_FOR + Duration::from_millis(100));
    mount.let_go(1);
    assert_eq!(
        given_up.join().unwrap(),
        Err(libc::EINTR),
        "{:?}",
        mount.events.lock()
    );
    for other in holders.into_iter().chain([slow, quick]) {
        assert_eq!(other.join().unwrap(), Err(libc::ENOENT));
    }
    assert_eq!(
        mount.events.lock()[3..],
        [("getattr", unique), ("interrupt", unique)]
    );
    assert_eq!(mount.transport.interrupts_sent(), 1);
    mount.fuse.shutdown();
    mount.background.join().unwrap();
}

/// A request that a call given up on sends from then on, as an operation begun finishes, is
/// interrupted once the session has read it, as the kernel interrupts one made while a signal
/// is pending
#[test]
fn a_request_sent_once_its_call_was_given_up_on_is_interrupted_once_read() {
    // One thread, which reads the request before the interrupt that follows it
    let mount = InterruptibleMount::new(1);
    let call = Arc::new(PendingCall::default());
    mount.fuse.give_up(&call);
    let (given_up, unique) = mount.getattr_within(&call);
    assert_eq!(given_up.join().unwrap(), Err(libc::EINTR));
    assert_eq!(
        *mount.events.lock(),
        [("getattr", unique), ("interrupt", unique)]
    );
    assert_eq!(mount.transport.interrupts_sent(), 1);
    mount.fuse.shutdown();
    mount.background.join().unwrap();
}

/// Not so one that drops a lock or flushes a file, as an operation sends to undo or end what
/// it did: the filesystem gets it whole, so that one that acts on interrupts leaves no lock
/// behind
#[test]
fn a_call_given_up_on_drops_a_lock_and_flushes_a_file_uninterrupted() {
    let mounted = mount();
    mounted
        .counters
        .takes_interrupts
        .store(true, Ordering::SeqCst);
    mounted.counters.setlk.store(true, Ordering::SeqCst);
    let (entry, opened) = mounted
        .fuse
        .create_open(ROOT, b"file", 0o644, true)
        .unwrap();
    let (node, file) = (entry.nodeid, opened.unwrap());
    let call = Arc::new(PendingCall::default());
    mounted.fuse.give_up(&call);
    within_call(call.clone(), || {
        mounted
            .fuse
            .setlk(node, file.fh, 1, 0, 10, F_UNLCK)
            .unwrap();
        mounted.fuse.flush_file(node, file).unwrap();
    });
    assert_eq!(*mounted.counters.setlks.lock(), [(file.fh, F_UNLCK)]);
    assert_eq!(mounted.counters.flushes.load(Ordering::SeqCst), 1);
    assert_eq!(mounted.transport().interrupts_sent(), 0);
    // While what else it sends is interrupted
    within_call(call, || mounted.fuse.getattr(node)).unwrap();
    assert_eq!(mounted.transport().interrupts_sent(), 1);
    mounted.fuse.release_file(node, file);
    mounted.finish();
}

#[test]
fn names_and_attributes() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    assert_eq!(fuse.getattr(ROOT).unwrap().ino, ROOT);
    let dir = fuse.mkdir(ROOT, b"dir", 0o750).unwrap();
    assert_eq!(dir.attr.mode & 0o7777, 0o750);
    assert_eq!(fuse.lookup(ROOT, b"dir").unwrap().nodeid, dir.nodeid);
    assert_eq!(fuse.lookup(ROOT, b"missing").unwrap_err(), libc::ENOENT);
    // ".." is answered from the parents looked up, as FUSE filesystems need not
    assert_eq!(fuse.parent(dir.nodeid).unwrap(), ROOT);
    assert_eq!(fuse.parent(ROOT).unwrap(), ROOT);
    // A directory moved has its new parent recorded
    let other = fuse.mkdir(ROOT, b"other", 0o750).unwrap();
    let subdir = fuse.mkdir(dir.nodeid, b"sub", 0o750).unwrap();
    assert_eq!(fuse.parent(subdir.nodeid).unwrap(), dir.nodeid);
    fuse.rename(dir.nodeid, b"sub", other.nodeid, b"sub")
        .unwrap();
    assert_eq!(fuse.parent(subdir.nodeid).unwrap(), other.nodeid);
    let fifo = fuse.mknod(dir.nodeid, b"fifo", 0o010644, 0).unwrap();
    // Only a directory has one: the filesystem is not asked for a file's ".."
    assert_eq!(fuse.parent(fifo.nodeid).unwrap_err(), libc::ENOTDIR);
    let mut arg = fuse_setattr_in::new_zeroed();
    arg.valid = FattrFlags::FATTR_MODE.bits();
    arg.mode = 0o444;
    assert_eq!(fuse.setattr(fifo.nodeid, arg).unwrap().mode & 0o7777, 0o444);
    // As the filesystem answers FUSE_ACCESS
    assert_eq!(fuse.access(fifo.nodeid, libc::R_OK), Ok(true));
    assert_eq!(fuse.access(fifo.nodeid, libc::W_OK), Ok(false));
    assert_eq!(fuse.statfs(ROOT).unwrap().namelen, NAME_MAX);
    mounted.finish();
}

/// One whose names match whatever their case, as on a default APFS volume, says so at INIT. A
/// rename between two names of one node, as one that changes only the case of a name, then
/// reaches it, as from macOS's kernel, and replaces nothing. One to the very same name does not
#[test]
fn a_case_insensitive_filesystem_is_asked_to_change_the_case_of_a_name() {
    let mounted = mount_with(CASE_INSENSITIVE, SessionACL::Owner);
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    assert_eq!(fuse.is_case_insensitive(), Ok(true));
    let file = fuse.mknod(ROOT, b"readme", S_IFREG | 0o644, 0).unwrap();
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    assert_eq!(fuse.lookup(ROOT, b"README").unwrap().nodeid, file.nodeid);
    fuse.rename(ROOT, b"readme", ROOT, b"README").unwrap();
    fuse.rename(ROOT, b"dir", ROOT, b"DIR").unwrap();
    // The directory is not taken for one that a rename over it removed: its handle, which a
    // client keeps, still has entries made in it
    fuse.mkdir(dir, b"made", 0o755).unwrap();
    fuse.rename(ROOT, b"DIR", ROOT, b"DIR").unwrap();
    assert_eq!(counters.name_changes.load(Ordering::SeqCst), 2);
    let (entries, _) = fuse.read_dir(ROOT, 0, |_| true).unwrap();
    let names: Vec<String> = entries
        .into_iter()
        .map(|entry| String::from_utf8(entry.name).unwrap())
        .collect();
    assert_eq!(names, [".", "..", "DIR", "README"]);
    mounted.finish();
}

/// A filesystem may give a removed node's id to a new node of another type, as one that frees
/// ids as it removes nodes does: the id is then taken for the new node, of the type its entry
/// gave, as the kernel takes it
#[test]
fn a_reused_node_id_is_of_the_type_last_answered() {
    let mounted = mount();
    mounted.counters.reuse_ids.store(true, Ordering::SeqCst);
    let fuse = &mounted.fuse;
    // A directory's, given to a regular file that CREATE makes: one that has no entries and
    // no "..", and may have another name
    let id = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    fuse.remove(ROOT, b"dir").unwrap();
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    assert_eq!(entry.nodeid, id);
    assert_eq!(fuse.file_type(id), S_IFREG);
    assert_eq!(fuse.lookup(id, b"x").unwrap_err(), libc::ENOTDIR);
    assert_eq!(fuse.parent(id).unwrap_err(), libc::ENOTDIR);
    fuse.link(id, ROOT, b"other").unwrap();
    // Then to a symlink, and to a directory in another one
    for name in [&b"file"[..], b"other"] {
        fuse.remove(ROOT, name).unwrap();
    }
    assert_eq!(fuse.symlink(ROOT, b"link", b"target").unwrap().nodeid, id);
    assert_eq!(fuse.file_type(id), S_IFLNK);
    let parent = fuse.mkdir(ROOT, b"parent", 0o755).unwrap().nodeid;
    fuse.remove(ROOT, b"link").unwrap();
    assert_eq!(fuse.mkdir(parent, b"dir", 0o755).unwrap().nodeid, id);
    assert_eq!(fuse.parent(id), Ok(parent));
    // A FIFO's, given to a regular file that MKNOD makes
    let fifo = fuse.mknod(ROOT, b"fifo", S_IFIFO | 0o644, 0).unwrap();
    fuse.remove(ROOT, b"fifo").unwrap();
    let made = fuse.mknod(ROOT, b"made", S_IFREG | 0o644, 0).unwrap();
    assert_eq!(made.nodeid, fifo.nodeid);
    assert_eq!(fuse.file_type(made.nodeid), S_IFREG);
    mounted.finish();
}

/// A node is of the type its attributes last said, as when another program replaces a
/// passthrough's file with one of another type that has the same inode number
#[test]
fn a_node_is_of_the_type_its_attributes_last_said() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let id = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    *mounted.counters.retyped.lock() = Some((id, FileType::RegularFile));
    assert_eq!(fuse.getattr(id).unwrap().mode & S_IFMT, S_IFREG);
    assert_eq!(fuse.file_type(id), S_IFREG);
    assert_eq!(fuse.lookup(id, b"x").unwrap_err(), libc::ENOTDIR);
    // And a directory again, once its attributes are changed: one whose ".." is not known, as
    // its handle was a file's
    *mounted.counters.retyped.lock() = Some((id, FileType::Directory));
    let mut arg = fuse_setattr_in::new_zeroed();
    arg.valid = FattrFlags::FATTR_MODE.bits();
    arg.mode = 0o750;
    assert_eq!(fuse.setattr(id, arg).unwrap().mode & S_IFMT, S_IFDIR);
    assert!(fuse.is_dir(id));
    assert_eq!(fuse.parent(id).unwrap_err(), libc::ENOENT);
    mounted.finish();
}

/// A request for what a node is: a LOOKUP of its name, or a GETATTR
#[derive(Debug, Clone, Copy)]
enum Asked {
    Lookup,
    Getattr,
}

/// Asks what `name` in `dir` is, as `asked`, and has the filesystem answer once `meanwhile` is
/// done, with what it had when asked, as one that answers on several threads may. Returns what
/// `meanwhile` did
fn answered_late<T: Send>(
    mounted: &TestMount,
    asked: Asked,
    dir: u64,
    name: &str,
    meanwhile: impl FnOnce() -> Result<T, i32> + Send,
) -> T {
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let node = fuse.lookup(dir, name.as_bytes()).unwrap().nodeid;
    match asked {
        Asked::Lookup => *counters.held_name.lock() = Some(name.into()),
        Asked::Getattr => *counters.held_getattr_node.lock() = Some(node),
    }
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| match asked {
            Asked::Lookup => fuse.lookup(dir, name.as_bytes()).map(|entry| entry.attr),
            Asked::Getattr => fuse.getattr(node),
        });
        match asked {
            Asked::Lookup => counters.wait_for_held_lookup(),
            Asked::Getattr => counters.wait_for_held_getattr(),
        }
        let done = meanwhile();
        match asked {
            Asked::Lookup => counters.answer_held_lookup(),
            Asked::Getattr => counters.answer_held_getattr(),
        }
        assert_eq!(asking.join().unwrap().unwrap().ino, node);
        done.unwrap()
    })
}

/// What the filesystem answered of a node before the node was removed, noted only once its id
/// was given to a directory, is not taken over what made the directory: the request was sent
/// before. The directory stays one, in the directory it was made in
#[test]
fn a_late_answer_does_not_undo_a_directory_given_the_id() {
    for asked in [Asked::Lookup, Asked::Getattr] {
        let mounted = mount();
        mounted.counters.reuse_ids.store(true, Ordering::SeqCst);
        let fuse = &mounted.fuse;
        let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
        let file = fuse.mknod(a, b"file", S_IFREG | 0o644, 0).unwrap().nodeid;
        let dir = answered_late(&mounted, asked, a, "file", || {
            fuse.remove(a, b"file")?;
            fuse.mkdir(a, b"dir", 0o755)
        });
        let dir = dir.nodeid;
        assert_eq!(dir, file, "{asked:?}");
        assert!(fuse.is_dir(dir), "{asked:?}");
        assert_eq!(fuse.parent(dir), Ok(a), "{asked:?}");
        // So "a" is not moved below itself
        let below = fuse.mkdir(dir, b"below", 0o755).unwrap().nodeid;
        let moved = fuse.rename(ROOT, b"a", below, b"a");
        assert_eq!(moved.unwrap_err(), libc::EINVAL, "{asked:?}");
        mounted.finish();
    }
}

/// Nor is what it answered of a directory before the directory was removed taken over the
/// regular file given its id
#[test]
fn a_late_answer_does_not_undo_a_file_given_the_id() {
    for asked in [Asked::Lookup, Asked::Getattr] {
        let mounted = mount();
        mounted.counters.reuse_ids.store(true, Ordering::SeqCst);
        let fuse = &mounted.fuse;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        let (entry, opened) = answered_late(&mounted, asked, ROOT, "dir", || {
            fuse.remove(ROOT, b"dir")?;
            fuse.create_open(ROOT, b"file", 0o644, true)
        });
        fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
        assert_eq!(entry.nodeid, dir, "{asked:?}");
        assert_eq!(fuse.file_type(dir), S_IFREG, "{asked:?}");
        let made = fuse.mkdir(dir, b"x", 0o755);
        assert_eq!(made.unwrap_err(), libc::ENOTDIR, "{asked:?}");
        mounted.finish();
    }
}

/// Nor is what it answered of a directory before the directory was moved taken over the move
#[test]
fn a_late_answer_does_not_undo_a_move() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let from = fuse.mkdir(ROOT, b"from", 0o755).unwrap().nodeid;
    let to = fuse.mkdir(ROOT, b"to", 0o755).unwrap().nodeid;
    let dir = fuse.mkdir(from, b"dir", 0o755).unwrap().nodeid;
    answered_late(&mounted, Asked::Lookup, from, "dir", || {
        fuse.rename(from, b"dir", to, b"dir")
    });
    assert_eq!(fuse.parent(dir), Ok(to));
    // So "to" is not moved below itself
    let moved = fuse.rename(ROOT, b"to", dir, b"to");
    assert_eq!(moved.unwrap_err(), libc::EINVAL);
    mounted.finish();
}

/// Nor is the type that a file had before a LINK of it waited for its locks taken: should the
/// file be removed meanwhile, and its id given to a directory, the filesystem is not asked to
/// link the directory, as the kernel never asks. A node of another type given the id is linked,
/// as the file's handle reaches it
#[test]
fn a_link_that_waits_does_not_link_a_directory_given_the_id() {
    for file_type in [S_IFDIR, S_IFIFO] {
        let mounted = mount();
        mounted.counters.reuse_ids.store(true, Ordering::SeqCst);
        let fuse = &mounted.fuse;
        let [a, b] = ["a", "b"].map(|name| {
            let made = fuse.mkdir(ROOT, name.as_bytes(), 0o755);
            made.unwrap().nodeid
        });
        let file = fuse.mknod(ROOT, b"file", S_IFREG | 0o644, 0).unwrap();
        fuse.mknod(a, b"held", S_IFREG | 0o644, 0).unwrap();
        // A removal in "a", whose lookup the filesystem takes its time over: the LINK into "a"
        // waits for it
        let counters = &mounted.counters;
        *counters.held_name.lock() = Some("held".into());
        let (made, linked) = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let removing = scope.spawn(|| fuse.remove(a, b"held"));
            counters.wait_for_held_lookup();
            let linking = scope.spawn(|| fuse.link(file.nodeid, a, b"link"));
            wait_until("the LINK waiting for the lock of its directory", || {
                fuse.lock_waiters() == 1
            });
            let made = fuse.remove(ROOT, b"file").and_then(|()| match file_type {
                S_IFDIR => fuse.mkdir(b, b"made", 0o755),
                _ => fuse.mknod(b, b"made", file_type | 0o644, 0),
            });
            counters.answer_held_lookup();
            removing.join().unwrap().unwrap();
            (made, linking.join().unwrap())
        });
        assert_eq!(made.unwrap().nodeid, file.nodeid, "{file_type:o}");
        let linked = linked.map(|entry| entry.attr.mode & S_IFMT);
        let expected = if file_type == S_IFDIR {
            Err(libc::EPERM)
        } else {
            Ok(file_type)
        };
        assert_eq!(linked, expected, "{file_type:o}");
        let dir_links = mounted.counters.dir_links.load(Ordering::SeqCst);
        assert_eq!(dir_links, 0, "{file_type:o}");
        mounted.finish();
    }
}

/// The same without any answer held: what the filesystem answers to GETATTRs of a file, sent
/// all the while on other threads as the file is removed and a directory given its id, is not
/// taken over the directory
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn answers_racing_a_directory_given_the_id_are_not_taken_over_it() {
    // Answered on several threads, which answer in any order
    let config = Config {
        n_threads: Some(4),
        ..Config::default()
    };
    let mounted = mount_session(InitFlags::empty(), SessionACL::Owner, config);
    mounted.counters.reuse_ids.store(true, Ordering::SeqCst);
    let fuse = &mounted.fuse;
    let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
    for _ in 0..200 {
        let file = fuse.mknod(a, b"file", S_IFREG | 0o644, 0).unwrap().nodeid;
        let made = AtomicBool::new(false);
        let dir = std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    while !made.load(Ordering::SeqCst) {
                        let _ = fuse.getattr(file);
                    }
                });
            }
            let removed = fuse.remove(a, b"file");
            let dir = removed.and_then(|()| fuse.mkdir(a, b"dir", 0o755));
            made.store(true, Ordering::SeqCst);
            dir
        });
        assert_eq!(dir.unwrap().nodeid, file);
        assert_eq!(fuse.parent(file), Ok(a));
        fuse.remove(a, b"dir").unwrap();
    }
    mounted.finish();
}

/// A directory whose parent is not known may be below any other: none is moved into it
#[test]
fn a_directory_is_not_moved_where_it_may_be_below_itself() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
    // A FIFO in "a" that becomes a directory, known by its attributes alone
    let node = fuse.mknod(a, b"node", S_IFIFO | 0o644, 0).unwrap().nodeid;
    *mounted.counters.retyped.lock() = Some((node, FileType::Directory));
    assert_eq!(fuse.getattr(node).unwrap().mode & S_IFMT, S_IFDIR);
    assert_eq!(fuse.parent(node).unwrap_err(), libc::ENOENT);
    let below = fuse.mkdir(node, b"below", 0o755).unwrap().nodeid;
    let moved = fuse.rename(ROOT, b"a", below, b"a");
    assert_eq!(moved.unwrap_err(), libc::EINVAL);
    // Into one whose parents are known up to the root, it is moved
    let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
    fuse.rename(ROOT, b"a", other, b"a").unwrap();
    mounted.finish();
}

/// How long a request is given to be done in, where it should wait for another
pub(crate) const OVERLAP: Duration = Duration::from_millis(100);

/// Runs `first` until the filesystem holds its lookup of `held_name`, which is answered once
/// `second`, begun meanwhile, has had time to be done. Returns what each answered
fn overlap<First: Send, Second: Send>(
    mounted: &TestMount,
    held_name: &str,
    first: impl FnOnce() -> First + Send,
    second: impl FnOnce() -> Second + Send,
) -> (First, Second) {
    let counters = &mounted.counters;
    *counters.held_name.lock() = Some(held_name.into());
    std::thread::scope(|scope| {
        let first = scope.spawn(first);
        counters.wait_for_held_lookup();
        let second = scope.spawn(second);
        let started = Instant::now();
        while !second.is_finished() && started.elapsed() < OVERLAP {
            std::thread::yield_now();
        }
        counters.answer_held_lookup();
        (first.join().unwrap(), second.join().unwrap())
    })
}

#[test]
fn a_directory_is_locked_while_a_request_changes_its_entries() {
    // A session that answers every user, with a filesystem that checks nothing itself
    let mounted = mount_with(InitFlags::empty(), SessionACL::All);
    let fuse = &mounted.fuse;
    let user = |uid: u32| Caller {
        uid,
        gid: test_user().gid,
    };
    let (dir_owner, entry_owner, stranger) = (user(1001), user(1002), user(1003));
    let chown = |node: u64, owner: Caller| {
        let mut arg = fuse_setattr_in::new_zeroed();
        arg.valid = FattrFlags::FATTR_UID.bits();
        arg.uid = owner.uid;
        fuse.setattr(node, arg).unwrap();
    };
    let make_file = |dir: u64, name: &[u8], owner: Caller| {
        let node = fuse.mknod(dir, name, S_IFREG | 0o644, 0).unwrap().nodeid;
        chown(node, owner);
        node
    };
    // A directory with the sticky bit, as /tmp has
    let sticky = fuse.mkdir(ROOT, b"sticky", 0o1777).unwrap().nodeid;
    chown(sticky, dir_owner);
    make_file(sticky, b"entry", entry_owner);
    let strangers_file = make_file(ROOT, b"file", stranger);

    // An entry's owner removes it, as the lookup of whose it is shows that it may. Before
    // the filesystem is asked to, the directory's owner replaces the entry with a stranger's
    // file: which waits, or the stranger's file would be removed by one who may not
    let (removed, replaced) = overlap(
        &mounted,
        "entry",
        || as_caller(entry_owner, || fuse.remove(sticky, b"entry")),
        || as_caller(dir_owner, || fuse.rename(ROOT, b"file", sticky, b"entry")),
    );
    assert_eq!((removed, replaced), (Ok(()), Ok(())));
    let entry = fuse.lookup(sticky, b"entry").unwrap();
    assert_eq!(entry.nodeid, strangers_file);

    // A rename replaces nothing, as the lookup of its target shows. Before the filesystem is
    // asked to rename, a stranger makes a file of that name: which waits too, or the rename
    // would replace the stranger's file unchecked
    make_file(sticky, b"source", entry_owner);
    let (renamed, made) = overlap(
        &mounted,
        "target",
        || {
            as_caller(entry_owner, || {
                fuse.rename(sticky, b"source", sticky, b"target")
            })
        },
        || {
            as_caller(stranger, || {
                fuse.mknod(sticky, b"target", S_IFREG | 0o644, 0)
            })
        },
    );
    assert_eq!(renamed, Ok(()));
    assert_eq!(made.unwrap_err(), libc::EEXIST);
    mounted.finish();
}

#[test]
fn a_directory_is_listed_once_the_request_changing_its_entries_is_done() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    fuse.mknod(ROOT, b"entry", S_IFREG | 0o644, 0).unwrap();
    // A listing that comes while an entry is being removed waits, as for the kernel, rather
    // than reach the filesystem meanwhile
    let (removed, listed) = overlap(
        &mounted,
        "entry",
        || fuse.remove(ROOT, b"entry"),
        || fuse.read_dir(ROOT, 0, |_| true),
    );
    assert_eq!(removed, Ok(()));
    let (entries, _) = listed.unwrap();
    assert!(entries.iter().all(|entry| entry.name != b"entry"));
    mounted.finish();
}

#[test]
fn a_directory_is_removed_once_the_request_changing_its_entries_is_done() {
    // By RMDIR, and by a RENAME over it
    for rename in [false, true] {
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        fuse.mknod(dir, b"entry", S_IFREG | 0o644, 0).unwrap();
        fuse.mkdir(ROOT, b"empty", 0o755).unwrap();
        // The directory's last entry is being removed, its lookup held, when a request comes to
        // remove the directory: which waits for it, as for the kernel's lock of the directory's
        // inode, or the filesystem would be asked to remove a directory that is not empty yet
        *counters.held_name.lock() = Some("entry".into());
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let emptied = scope.spawn(|| fuse.remove(dir, b"entry"));
            counters.wait_for_held_lookup();
            let removed = scope.spawn(move || {
                if rename {
                    fuse.rename(ROOT, b"empty", ROOT, b"dir")
                } else {
                    fuse.remove(ROOT, b"dir")
                }
            });
            wait_until("the removal waiting for the directory", || {
                fuse.lock_waiters() == 1
            });
            // It waits with nothing locked, as what it waits for may wait for what it would
            // hold: the root's entries change meanwhile
            let made = scope.spawn(|| fuse.mkdir(ROOT, b"made", 0o755));
            let started = Instant::now();
            while !made.is_finished() && started.elapsed() < Duration::from_secs(10) {
                std::thread::yield_now();
            }
            let waited = (made.is_finished(), removed.is_finished());
            counters.answer_held_lookup();
            assert_eq!(waited, (true, false));
            assert_eq!(emptied.join().unwrap(), Ok(()));
            assert_eq!(removed.join().unwrap(), Ok(()));
            made.join().unwrap().unwrap();
        });
        assert_eq!(fuse.mkdir(dir, b"lost", 0o755).unwrap_err(), libc::ESTALE);
        mounted.finish();
    }
}

/// A directory removed is asked nothing more of its entries, as the kernel marks it dead. A
/// request that comes as it is being removed waits for that, as for the kernel's lock of its
/// inode, rather than make an entry that no name leads to
#[test]
fn a_removed_directory_is_asked_nothing_more_of_its_entries() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    // And a listing begun before, as by a READDIR that opened the directory just then
    let listing = fuse.listing(dir, 0).unwrap();
    counters.hold_rmdirs.store(true, Ordering::SeqCst);
    let (made, listed) = std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let removed = scope.spawn(|| fuse.remove(ROOT, b"dir"));
        counters.wait_for_held_rmdirs(1);
        let made = scope.spawn(|| fuse.mkdir(dir, b"lost", 0o755));
        let listed = scope.spawn(move || listing.read(0, |_| true).map(drop));
        wait_until("the MKDIR and the listing waiting for its lock", || {
            fuse.lock_waiters() == 2
        });
        counters.hold_rmdirs.store(false, Ordering::SeqCst);
        counters.answer_held_rmdirs();
        assert_eq!(removed.join().unwrap(), Ok(()));
        (made.join().unwrap(), listed.join().unwrap())
    });
    assert_eq!(made.unwrap_err(), libc::ESTALE);
    assert_eq!(listed.unwrap_err(), libc::ESTALE);
    // Nor are those that come once it is removed
    assert_eq!(fuse.lookup(dir, b"x").unwrap_err(), libc::ESTALE);
    let created = fuse.create_open(dir, b"x", 0o644, true);
    assert_eq!(created.unwrap_err(), libc::ESTALE);
    assert_eq!(fuse.read_dir(dir, 0, |_| true).unwrap_err(), libc::ESTALE);
    // Its attributes are still asked for, and its parent known, as through the kernel
    assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFDIR);
    assert_eq!(fuse.parent(dir), Ok(ROOT));
    mounted.finish();
}

/// A filesystem may give a removed directory's id to a new directory: its entries are asked for
/// again once an entry of it is answered, by the request that made it or by a lookup. Not by a
/// lookup in the directory that the removed one was in, sent before the removal was noted, which
/// may have been answered before the directory was removed, though the answer comes after
#[test]
fn a_removed_directorys_id_is_a_new_directorys_once_an_entry_of_it_is_answered() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    fuse.mkdir(ROOT, b"other", 0o755).unwrap();
    *counters.held_name.lock() = Some("dir".into());
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let found = scope.spawn(|| fuse.lookup(ROOT, b"dir"));
        counters.wait_for_held_lookup();
        counters.hold_rmdirs.store(true, Ordering::SeqCst);
        let removed = scope.spawn(|| fuse.remove(ROOT, b"dir"));
        counters.wait_for_held_rmdirs(1);
        counters.answer_held_lookup();
        assert_eq!(found.join().unwrap().unwrap().nodeid, dir);
        // Another, sent as the removal is answered, answers with the id: as of a directory that
        // another program made, which a passthrough's backing filesystem gave the removed one's
        // inode number
        *counters.held_name.lock() = Some("other".into());
        *counters.entry_node.lock() = Some(dir);
        let other = scope.spawn(|| fuse.lookup(ROOT, b"other"));
        counters.wait_for_held_lookup();
        *counters.entry_node.lock() = None;
        counters.hold_rmdirs.store(false, Ordering::SeqCst);
        counters.answer_held_rmdirs();
        assert_eq!(removed.join().unwrap(), Ok(()));
        counters.answer_held_lookup();
        assert_eq!(other.join().unwrap().unwrap().nodeid, dir);
    });
    assert_eq!(fuse.mkdir(dir, b"lost", 0o755).unwrap_err(), libc::ESTALE);
    // A lookup sent once it was removed
    *counters.entry_node.lock() = Some(dir);
    assert_eq!(fuse.lookup(ROOT, b"other").unwrap().nodeid, dir);
    *counters.entry_node.lock() = None;
    fuse.mkdir(dir, b"made", 0o755).unwrap();
    // The request that made it, of a filesystem that frees ids as it removes nodes
    counters.reuse_ids.store(true, Ordering::SeqCst);
    let freed = fuse.mkdir(ROOT, b"freed", 0o755).unwrap().nodeid;
    fuse.remove(ROOT, b"freed").unwrap();
    assert_eq!(fuse.lookup(freed, b"x").unwrap_err(), libc::ESTALE);
    assert_eq!(fuse.mkdir(ROOT, b"new", 0o755).unwrap().nodeid, freed);
    fuse.mkdir(freed, b"made", 0o755).unwrap();
    assert_eq!(fuse.parent(freed), Ok(ROOT));
    // And listed as any, though a directory with its id was removed: its listing is kept
    let mut listing = fuse.listing(freed, 0).unwrap();
    let (entries, _) = listing.read(0, |_| true).unwrap();
    assert!(entries.iter().any(|entry| entry.name == b"made"));
    listing.keep();
    let id = listing.id;
    drop(listing);
    assert_eq!(fuse.listing(freed, id).unwrap().id, id);
    mounted.finish();
}

/// A directory moved, then removed, is noted removed though a lookup that found it where it
/// was before the move is answered as it is removed: that answer, to a request sent before the
/// move, does not take it back to the directory it was in then
#[test]
fn a_moved_directory_removed_is_noted_removed_despite_a_late_lookup() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
    let b = fuse.mkdir(ROOT, b"b", 0o755).unwrap().nodeid;
    let x = fuse.mkdir(a, b"x", 0o755).unwrap().nodeid;
    *counters.held_name.lock() = Some("x".into());
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let found = scope.spawn(|| fuse.lookup(a, b"x"));
        counters.wait_for_held_lookup();
        fuse.rename(a, b"x", b, b"x").unwrap();
        counters.hold_rmdirs.store(true, Ordering::SeqCst);
        let removed = scope.spawn(|| fuse.remove(b, b"x"));
        counters.wait_for_held_rmdirs(1);
        counters.answer_held_lookup();
        assert_eq!(found.join().unwrap().unwrap().nodeid, x);
        counters.hold_rmdirs.store(false, Ordering::SeqCst);
        counters.answer_held_rmdirs();
        assert_eq!(removed.join().unwrap(), Ok(()));
    });
    assert_eq!(fuse.parent(x), Ok(b));
    assert_eq!(fuse.mkdir(x, b"lost", 0o755).unwrap_err(), libc::ESTALE);
    mounted.finish();
}

#[test]
fn a_call_given_up_on_stops_waiting_to_lock_a_node() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let (node, file) = (entry.nodeid, opened.unwrap());
    // A write that the filesystem takes its time over, and another of the file's, which
    // waits for it as for the kernel's lock of the file's inode
    counters.hold_writes.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let first = scope.spawn(|| fuse.write_with(node, file, 0, b"first"));
        counters.wait_for_held_writes(1);
        let call = Arc::new(PendingCall::default());
        let (answer, answered) = std::sync::mpsc::channel();
        let waiting = call.clone();
        scope.spawn(move || {
            let written = within_call(waiting, || fuse.write_with(node, file, 5, b"second"));
            answer.send(written).unwrap();
        });
        wait_until("the second write waiting for the file's lock", || {
            fuse.lock_waiters() == 1
        });
        // Its client gives up on it meanwhile: it waits no longer, which would keep a thread
        // that answers the client from others
        fuse.give_up(&call);
        let second = answered.recv_timeout(Duration::from_secs(10));
        let writes = counters.writes.load(Ordering::SeqCst);
        counters.hold_writes.store(false, Ordering::SeqCst);
        counters.answer_held_writes();
        assert_eq!((second, writes), (Ok(Err(libc::EINTR)), 1));
        assert_eq!(first.join().unwrap(), Ok(()));
    });
    fuse.close_file(node, file).unwrap();
    mounted.finish();
}

#[test]
fn a_call_given_up_on_as_the_node_it_waits_for_is_unlocked_stops_waiting() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let (node, file) = (entry.nodeid, opened.unwrap());
    // A write that the filesystem takes its time over, and another of the file's, which waits
    // for it
    counters.hold_writes.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let first = scope.spawn(|| fuse.write_with(node, file, 0, b"first"));
        counters.wait_for_held_writes(1);
        let call = Arc::new(PendingCall::default());
        let waiting = call.clone();
        let second =
            scope.spawn(move || within_call(waiting, || fuse.write_with(node, file, 5, b"second")));
        wait_until("the second write waiting for the file's lock", || {
            fuse.lock_waiters() == 1
        });
        // Its client gives up on it just as the first is done, whose unlocking of the file
        // wakes it before it is told: it does not go on to lock the file
        call.note_given_up();
        counters.hold_writes.store(false, Ordering::SeqCst);
        counters.answer_held_writes();
        assert_eq!(first.join().unwrap(), Ok(()));
        assert_eq!(second.join().unwrap(), Err(libc::EINTR));
    });
    assert_eq!(counters.writes.load(Ordering::SeqCst), 1);
    fuse.close_file(node, file).unwrap();
    mounted.finish();
}

#[test]
fn a_call_given_up_on_stops_waiting_for_its_turn_to_move_an_entry() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|name| {
        let made = fuse.mkdir(ROOT, name.as_bytes(), 0o755);
        made.unwrap().nodeid
    });
    fuse.mknod(a, b"first", S_IFREG | 0o644, 0).unwrap();
    fuse.mknod(c, b"second", S_IFREG | 0o644, 0).unwrap();
    // A rename from one directory to another, whose lookup the filesystem takes its time over,
    // and one between two others, which waits for it: such renames are made one at a time
    *counters.held_name.lock() = Some("first".into());
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let first = scope.spawn(|| fuse.rename(a, b"first", b, b"first"));
        counters.wait_for_held_lookup();
        let call = Arc::new(PendingCall::default());
        let (answer, answered) = std::sync::mpsc::channel();
        let waiting = call.clone();
        scope.spawn(move || {
            let renamed = within_call(waiting, || fuse.rename(c, b"second", d, b"second"));
            answer.send(renamed).unwrap();
        });
        wait_until("the second rename waiting for its turn", || {
            fuse.lock_waiters() == 1
        });
        // Its client gives up on it meanwhile: it waits no longer, as for a node
        fuse.give_up(&call);
        let second = answered.recv_timeout(Duration::from_secs(10));
        let renames = counters.name_changes.load(Ordering::SeqCst);
        counters.answer_held_lookup();
        assert_eq!((second, renames), (Ok(Err(libc::EINTR)), 0));
        assert_eq!(first.join().unwrap(), Ok(()));
    });
    assert!(fuse.lookup(c, b"second").is_ok());
    assert_eq!(fuse.lookup(d, b"second").unwrap_err(), libc::ENOENT);
    mounted.finish();
}

/// One that says at INIT that it orders the requests on a node itself
#[cfg(target_os = "macos")]
#[test]
fn a_filesystem_that_orders_a_nodes_requests_has_them_as_they_come() {
    let mounted = mount_with(InitFlags::FUSE_NODE_RWLOCK, SessionACL::Owner);
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let (node, file) = (entry.nodeid, opened.unwrap());
    // Two writes of the file, the first of which the filesystem takes its time over: the
    // second does not wait for it
    counters.hold_writes.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        for offset in [0, 1] {
            scope.spawn(move || fuse.write_with(node, file, offset, b"x").unwrap());
        }
        let held = || counters.held_writes.lock().len();
        let started = Instant::now();
        while held() < 2 && started.elapsed() < Duration::from_secs(10) {
            std::thread::yield_now();
        }
        let both_held = held() == 2;
        counters.hold_writes.store(false, Ordering::SeqCst);
        counters.answer_held_writes();
        assert!(both_held);
    });
    fuse.close_file(node, file).unwrap();
    mounted.finish();
}

/// A file made with set-user-ID and set-group-ID bits, and what the privilege tests do to it
struct SetidFile {
    mounted: TestMount,
    node: u64,
    file: OpenFile,
}

/// Someone who is not root, in the group the tests' files have
fn non_root_user() -> Caller {
    Caller {
        uid: 1234,
        gid: test_user().gid,
    }
}

fn root() -> Caller {
    Caller {
        uid: 0,
        gid: test_user().gid,
    }
}

impl SetidFile {
    /// On a filesystem that asks INIT for `capabilities`
    fn new(capabilities: InitFlags) -> Self {
        let mounted = mount_with(capabilities, SessionACL::All);
        let (entry, opened) = mounted
            .fuse
            .create_open(ROOT, b"tool", 0o6755, true)
            .unwrap();
        SetidFile {
            mounted,
            node: entry.nodeid,
            file: opened.unwrap(),
        }
    }

    fn mode(&self) -> u32 {
        self.mounted.fuse.getattr(self.node).unwrap().mode & 0o7777
    }

    fn setattr_as(&self, caller: Caller, valid: FattrFlags, mode: u32) {
        let mut arg = fuse_setattr_in::new_zeroed();
        arg.valid = valid.bits();
        arg.mode = mode;
        arg.uid = test_user().uid;
        as_caller(caller, || self.mounted.fuse.setattr(self.node, arg)).unwrap();
    }

    fn chmod(&self, mode: u32) {
        self.setattr_as(root(), FattrFlags::FATTR_MODE, mode);
    }

    fn write(&self, caller: Caller) {
        let fuse = &self.mounted.fuse;
        as_caller(caller, || fuse.write_with(self.node, self.file, 0, b"data")).unwrap();
    }

    /// Requests that told the filesystem to take privileges away, and chmods, so far
    fn kill_and_chmod_counts(&self) -> (u64, u64) {
        let counters = &self.mounted.counters;
        (
            counters.kill_requests.load(Ordering::SeqCst),
            counters.chmods.load(Ordering::SeqCst),
        )
    }

    /// What every filesystem must see happen, whoever it is that takes the privileges away
    fn check_common(self) {
        // A write, or a new size, takes the set-user-ID and set-group-ID bits from the file
        self.chmod(0o6755);
        self.write(non_root_user());
        assert_eq!(self.mode(), 0o755);
        self.chmod(0o6755);
        self.setattr_as(non_root_user(), FattrFlags::FATTR_SIZE, 0);
        assert_eq!(self.mode(), 0o755);
        // A new owner does, whoever asks
        self.chmod(0o6755);
        self.setattr_as(root(), FattrFlags::FATTR_UID, 0);
        assert_eq!(self.mode(), 0o755);
        // Set-group-ID on a file that its group cannot execute is not a privilege, and stays
        self.chmod(0o2644);
        self.setattr_as(root(), FattrFlags::FATTR_UID, 0);
        assert_eq!(self.mode(), 0o2644);
        // A mode set along with the owner is the one the file gets
        self.setattr_as(
            root(),
            FattrFlags::FATTR_UID | FattrFlags::FATTR_MODE,
            0o4755,
        );
        assert_eq!(self.mode(), 0o4755);
        self.mounted.fuse.close_file(self.node, self.file).unwrap();
        self.mounted.finish();
    }
}

#[test]
fn changes_take_a_files_privileges_away() {
    // Asked for nothing, the filesystem has them taken away as the kernel does it: by a
    // change of mode, here one for the write and one for each chmod below
    let setid_file = SetidFile::new(InitFlags::empty());
    setid_file.write(non_root_user());
    assert_eq!(
        (setid_file.mode(), setid_file.kill_and_chmod_counts()),
        (0o755, (0, 1))
    );
    // Root may keep them through a write or a new size
    setid_file.chmod(0o6755);
    setid_file.write(root());
    setid_file.setattr_as(root(), FattrFlags::FATTR_SIZE, 0);
    assert_eq!(
        (setid_file.mode(), setid_file.kill_and_chmod_counts()),
        (0o6755, (0, 2))
    );
    setid_file.check_common();
}

/// Not on macOS, whose FUSE has neither capability
#[test]
#[cfg(not(target_os = "macos"))]
fn a_filesystem_may_take_privileges_away_itself() {
    // With FUSE_HANDLE_KILLPRIV_V2 it is told when to, and no mode is changed for it: a
    // change the writer might not be allowed to make
    let setid_file = SetidFile::new(InitFlags::FUSE_HANDLE_KILLPRIV_V2);
    setid_file.write(non_root_user());
    assert_eq!(
        (setid_file.mode(), setid_file.kill_and_chmod_counts()),
        (0o755, (1, 0))
    );
    setid_file.chmod(0o6755);
    setid_file.write(root());
    setid_file.setattr_as(root(), FattrFlags::FATTR_SIZE, 0);
    assert_eq!(
        (setid_file.mode(), setid_file.kill_and_chmod_counts()),
        (0o6755, (1, 1))
    );
    // A directory's set-group-ID bit is not one to take away
    let dir = setid_file
        .mounted
        .fuse
        .mkdir(ROOT, b"dir", 0o2755)
        .unwrap()
        .nodeid;
    let mut arg = fuse_setattr_in::new_zeroed();
    arg.valid = FattrFlags::FATTR_UID.bits();
    setid_file.mounted.fuse.setattr(dir, arg).unwrap();
    assert_eq!(
        setid_file.mounted.fuse.getattr(dir).unwrap().mode & 0o7777,
        0o2755
    );
    assert_eq!(setid_file.kill_and_chmod_counts(), (1, 1));
    setid_file.check_common();

    // With FUSE_HANDLE_KILLPRIV it is not even told
    let setid_file = SetidFile::new(InitFlags::FUSE_HANDLE_KILLPRIV);
    setid_file.write(non_root_user());
    assert_eq!(
        (setid_file.mode(), setid_file.kill_and_chmod_counts()),
        (0o755, (0, 0))
    );
    setid_file.check_common();
}

#[test]
fn reads_and_writes_are_split_to_fuse_sizes() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    // The handle FUSE_CREATE opens, which writes past the file's mode
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o444, true).unwrap();
    let file = opened.unwrap();
    let data: Vec<u8> = (0..10_000u32).map(|index| index as u8).collect();
    fuse.write_with(entry.nodeid, file, 0, &data).unwrap();
    assert_eq!(mounted.counters.largest_write.load(Ordering::SeqCst), 4096);
    let (read, eof) = fuse.read_with(entry.nodeid, file, 9000, 5000).unwrap();
    assert_eq!((&read[..], eof), (&data[9000..], true));
    fuse.fsync_with(entry.nodeid, file).unwrap();
    assert_eq!(mounted.counters.fsyncs.load(Ordering::SeqCst), 1);
    fuse.close_file(entry.nodeid, file).unwrap();
    // Without write permission, a new handle cannot write
    assert_eq!(fuse.write(entry.nodeid, 0, b"x").unwrap_err(), libc::EACCES);
    let file = fuse.open_file(entry.nodeid, libc::O_RDONLY).unwrap();
    fuse.close_file(entry.nodeid, file).unwrap();
    mounted.finish();
}

#[test]
fn short_reads_of_direct_io_handles_are_not_the_end() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"direct", 0o644, true).unwrap();
    let file = opened.unwrap();
    let data: Vec<u8> = (0..3000u32).map(|index| index as u8).collect();
    fuse.write_with(entry.nodeid, file, 0, &data).unwrap();
    // Read 1000 bytes at a time, and to the end: an empty read
    assert_eq!(
        fuse.read_with(entry.nodeid, file, 0, 5000).unwrap(),
        (data.clone(), true)
    );
    assert_eq!(
        fuse.read_with(entry.nodeid, file, 500, 2000).unwrap(),
        (data[500..2500].to_vec(), false)
    );
    // Another open, which this filesystem gives the same fh: each knows for itself that it is
    // direct, so closing the first leaves the other so
    let again = fuse.open_file(entry.nodeid, libc::O_RDONLY).unwrap();
    assert_eq!(again.fh, file.fh);
    fuse.close_file(entry.nodeid, file).unwrap();
    assert_eq!(
        fuse.read_with(entry.nodeid, again, 0, 5000).unwrap(),
        (data.clone(), true)
    );
    fuse.close_file(entry.nodeid, again).unwrap();
    // The same through a handle opened for reading
    assert_eq!(fuse.read(entry.nodeid, 0, 5000).unwrap(), (data, true));
    mounted.finish();
}

#[test]
fn handles_for_io_without_an_open_are_kept_while_used() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let file = opened.unwrap();
    fuse.close_file(entry.nodeid, file).unwrap();
    // One to write and one to read, opened as needed and then kept
    fuse.write(entry.nodeid, 0, b"hello").unwrap();
    assert_eq!(
        fuse.read(entry.nodeid, 0, 100).unwrap(),
        (b"hello".to_vec(), true)
    );
    fuse.fsync(entry.nodeid).unwrap();
    fuse.release_idle(Duration::from_secs(60));
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 2);
    fuse.release_idle(Duration::ZERO);
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 0);
    // Shutting down releases those still kept
    fuse.read(entry.nodeid, 0, 1).unwrap();
    mounted.finish();
}

/// A filesystem may answer a flush from a thread of its own, and the session reads on
/// meanwhile: the kernel sends the release once the flush is answered
#[test]
fn a_file_closed_without_waiting_is_released_once_its_flush_is_answered() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let hold_flushes = &mounted.counters.hold_flushes;
    hold_flushes.store(true, Ordering::SeqCst);
    fuse.close_file_no_wait(entry.nodeid, opened.unwrap());
    mounted.counters.wait_for_held_flushes(1);
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 1);
    hold_flushes.store(false, Ordering::SeqCst);
    mounted.counters.answer_held_flushes();
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 0);
    mounted.finish();
}

/// As after an unmount by force, with such a filesystem
#[test]
fn a_session_ends_once_the_files_left_open_are_flushed_and_released() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    // Through a handle that is kept, to be closed as the connection is
    fuse.write(entry.nodeid, 0, b"hello").unwrap();
    mounted.counters.hold_flushes.store(true, Ordering::SeqCst);
    fuse.shutdown();
    mounted.counters.wait_for_held_flushes(1);
    assert_eq!(mounted.open_handles(), 1);
    assert!(!mounted.counters.destroyed.load(Ordering::SeqCst));
    mounted.counters.answer_held_flushes();
    mounted.finish();
}

/// Each event loop reads the connection from a thread of its own, where a session may have
/// more than one
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn several_event_loops_see_a_file_flushed_before_it_is_released() {
    const FILES: usize = 16;
    let config = Config {
        n_threads: Some(4),
        ..Config::default()
    };
    let mounted = mount_session(InitFlags::empty(), SessionACL::Owner, config);
    let fuse = &mounted.fuse;
    let counters = mounted.counters.clone();
    counters.slow_flushes.store(true, Ordering::SeqCst);
    let mut nodes = Vec::new();
    for file in 0..FILES {
        let name = format!("file{file}");
        let (entry, opened) = fuse
            .create_open(ROOT, name.as_bytes(), 0o644, true)
            .unwrap();
        fuse.close_file_no_wait(entry.nodeid, opened.unwrap());
        nodes.push(entry.nodeid);
    }
    // No one request tells when the others are done, with several threads to read them
    while mounted.open_handles() != 0 {
        std::thread::yield_now();
    }
    // And as the connection closes: through handles that are kept until then
    for node in &nodes {
        fuse.write(*node, 0, b"hello").unwrap();
    }
    // Which checks that the filesystem was destroyed with every one of them released
    mounted.finish();
    let closes = counters.closes.lock();
    for node in nodes {
        // The filesystem's file handles are its node ids
        let of_file: Vec<bool> = closes
            .iter()
            .filter(|(handle, _)| *handle == node)
            .map(|(_, released)| *released)
            .collect();
        assert_eq!(of_file, [false, true, false, true], "node {node}");
    }
}

#[test]
fn a_handle_written_through_is_synced_before_it_is_released() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    // How often the file was synced, and the handles open once those kept are released
    let released = || {
        fuse.release_idle(Duration::ZERO);
        await_releases(fuse);
        (
            mounted.counters.fsyncs.load(Ordering::SeqCst),
            mounted.open_handles(),
        )
    };
    // Written without an open, and not committed before the handle kept for it goes idle:
    // the filesystem may hold the data with that handle, which a later sync could not reach
    fuse.write(entry.nodeid, 0, b"hello").unwrap();
    assert_eq!(released(), (1, 0));
    // One that was synced since it was written through is only released
    fuse.write(entry.nodeid, 0, b"hello").unwrap();
    assert!(fuse.fsync_cached(entry.nodeid).unwrap());
    assert_eq!(released(), (2, 0));
    // As is one only read through
    fuse.read(entry.nodeid, 0, 1).unwrap();
    assert_eq!(released(), (2, 0));
    mounted.finish();
}

#[test]
fn a_handle_being_synced_before_its_release_is_still_found() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    let counters = &mounted.counters;
    let fsyncs = || counters.fsyncs.load(Ordering::SeqCst);
    // The handle kept for a write goes idle, and is synced before it is released, which the
    // filesystem takes its time over
    fuse.write(entry.nodeid, 0, b"hello").unwrap();
    counters.hold_fsyncs.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let sweep = scope.spawn(|| fuse.release_idle(Duration::ZERO));
        counters.wait_for_held_fsyncs(1);
        // A COMMIT that comes meanwhile finds the handle, which is where the filesystem may
        // hold what was written: it is answered only once the filesystem has synced through
        // it, after the first sync, as the file is locked meanwhile
        let commit = scope.spawn(|| fuse.fsync_cached(entry.nodeid));
        wait_until("the COMMIT using the handle", || {
            fuse.handle_users(entry.nodeid) >= 2 || commit.is_finished()
        });
        counters.hold_fsyncs.store(false, Ordering::SeqCst);
        counters.answer_held_fsyncs();
        assert_eq!(commit.join().unwrap(), Ok(true));
        assert_eq!(fsyncs(), 2);
        sweep.join().unwrap();
    });
    // Released then, or in a later round if the COMMIT was still using it
    fuse.release_idle(Duration::ZERO);
    await_releases(fuse);
    assert_eq!((fsyncs(), mounted.open_handles()), (2, 0));
    mounted.finish();
}

#[test]
fn a_handle_whose_file_is_locked_is_released_in_a_later_round() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let (node, file) = (entry.nodeid, opened.unwrap());
    let (other, opened) = fuse.create_open(ROOT, b"other", 0o644, true).unwrap();
    fuse.close_file(other.nodeid, opened.unwrap()).unwrap();
    let fsyncs = || counters.fsyncs.load(Ordering::SeqCst);
    // A handle kept for a write of the file, which is to be synced before it is released, and
    // one kept for a read of the other, besides the file's own open
    fuse.write(node, 0, b"hello").unwrap();
    fuse.read(other.nodeid, 0, 1).unwrap();
    assert_eq!(mounted.open_handles(), 3);
    // A write through the open that the filesystem takes its time over, with the file locked
    counters.hold_writes.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let writing = scope.spawn(|| fuse.write_with(node, file, 5, b"world"));
        counters.wait_for_held_writes(1);
        // The handles going idle meanwhile are let go without waiting for it: but for the
        // file's, which is left to be synced
        let sweep = scope.spawn(|| fuse.release_idle(Duration::ZERO));
        let started = Instant::now();
        while !sweep.is_finished() && started.elapsed() < Duration::from_secs(10) {
            std::thread::yield_now();
        }
        let swept = (sweep.is_finished(), fsyncs());
        counters.hold_writes.store(false, Ordering::SeqCst);
        counters.answer_held_writes();
        assert_eq!(swept, (true, 0));
        assert_eq!(writing.join().unwrap(), Ok(()));
    });
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 2);
    // Which a later round syncs, and lets go
    fuse.release_idle(Duration::ZERO);
    await_releases(fuse);
    assert_eq!((fsyncs(), mounted.open_handles()), (1, 1));
    fuse.close_file(node, file).unwrap();
    mounted.finish();
}

#[test]
fn a_synced_write_is_synced_through_the_handle_it_was_written_through() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    // Two writes at once, without an open and as the same user. Neither finds a handle kept,
    // so each opens its own, which is where the filesystem may hold what it wrote
    mounted.counters.paired_opens.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        for offset in [0, 1] {
            scope.spawn(move || fuse.write_synced(entry.nodeid, offset, b"x").unwrap());
        }
    });
    let mut synced = mounted.counters.synced.lock().clone();
    synced.sort_unstable();
    assert_eq!(synced, [1, 2]);
    mounted.finish();
}

#[test]
fn directories_are_listed_a_page_at_a_time() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    for number in 0..30 {
        fuse.mknod(ROOT, format!("f{number:02}").as_bytes(), 0o010644, 0)
            .unwrap();
    }
    let mut names = Vec::new();
    let mut cookie = 0;
    loop {
        let mut room = 7;
        let (entries, eof) = fuse
            .read_dir(ROOT, cookie, |_| {
                room -= 1;
                room >= 0
            })
            .unwrap();
        for entry in &entries {
            names.push(String::from_utf8(entry.name.clone()).unwrap());
        }
        cookie = entries.last().map_or(cookie, |last| last.cookie);
        if eof {
            break;
        }
    }
    let mut expected = vec![".".to_string(), "..".to_string()];
    expected.extend((0..30).map(|number| format!("f{number:02}")));
    assert_eq!(names, expected);
    mounted.finish();
}

#[test]
fn a_listings_handle_is_read_through_by_one_readdir_at_a_time() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let mut listing = fuse.listing(ROOT, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    listing.keep();
    let id = listing.id;
    drop(listing);
    // Taken while a READDIR reads through it, as no two reads of a directory stream run at
    // once: another meanwhile reads through an open of its own
    let reading = fuse.listing(ROOT, id).unwrap();
    let other = fuse.listing(ROOT, id).unwrap();
    assert_eq!(reading.id, id);
    assert_ne!(other.id, id);
    assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 2);
    // Neither kept: each released once done with
    drop(reading);
    drop(other);
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// No client reads a removed directory on: its listing's handle is released as it is removed,
/// by RMDIR or by a rename over it, or once the READDIR reading through it meanwhile is done
#[test]
fn a_removed_directorys_listing_is_released() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let open = || {
        await_releases(fuse);
        counters.open_dirs.load(Ordering::SeqCst)
    };
    let mkdir = |name: &[u8]| fuse.mkdir(ROOT, name, 0o755).unwrap().nodeid;
    let listed = |dir| {
        let mut listing = fuse.listing(dir, 0).unwrap();
        listing.read(0, |_| true).unwrap();
        listing.keep();
        listing
    };
    for name in ["kept", "removed", "replaced"] {
        drop(listed(mkdir(name.as_bytes())));
    }
    mkdir(b"other");
    assert_eq!(open(), 3);
    fuse.remove(ROOT, b"removed").unwrap();
    fuse.rename(ROOT, b"other", ROOT, b"replaced").unwrap();
    assert_eq!(open(), 1);
    // Emptied and removed while a READDIR looks its entries up
    let dir = mkdir(b"dir");
    fuse.mknod(dir, b"entry", S_IFREG | 0o644, 0).unwrap();
    let reading = listed(dir);
    fuse.remove(dir, b"entry").unwrap();
    fuse.remove(ROOT, b"dir").unwrap();
    assert_eq!(open(), 2);
    drop(reading);
    assert_eq!(open(), 1);
    mounted.finish();
}

/// A READDIR that opens a directory as it is removed reads nothing through the open once it is,
/// as the kernel reads nothing of a dead directory, and so keeps no handle of it: the removal
/// released those it found, before this one was opened. So too should the filesystem give the
/// directory's id to a new directory meanwhile, whether that is noted after the removal is or
/// before: the READDIR, begun before the removal, reads neither. One begun since reads the new
/// directory
#[test]
fn a_listing_opened_as_its_directory_is_removed_is_not_kept() {
    // Whether the filesystem gives ids again, the directory had an entry when it was opened,
    // and the new directory given its id is noted before the removal is
    for (reuse, emptied, made_first) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let case = format!("reuse {reuse}, emptied {emptied}, made first {made_first}");
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(reuse, Ordering::SeqCst);
        counters.snapshot_listings.store(true, Ordering::SeqCst);
        let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        if emptied {
            fuse.mknod(dir, b"entry", S_IFREG | 0o644, 0).unwrap();
        }
        counters.hold_opendirs.store(true, Ordering::SeqCst);
        let made = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let listed = scope.spawn(|| {
                let mut listing = fuse.listing(dir, 0)?;
                listing.read(0, |_| true)?;
                // As a READDIR keeps it once it has read through it
                listing.keep();
                Ok(())
            });
            counters.wait_for_held_opendirs(1);
            counters.hold_opendirs.store(false, Ordering::SeqCst);
            if emptied {
                fuse.remove(dir, b"entry").unwrap();
            }
            // Answered once the new directory is made, where that is noted first
            counters.hold_rmdirs.store(made_first, Ordering::SeqCst);
            let removed = scope.spawn(|| fuse.remove(ROOT, b"dir"));
            if made_first {
                counters.wait_for_held_rmdirs(1);
                counters.hold_rmdirs.store(false, Ordering::SeqCst);
            } else {
                wait_until("the removal answered", || removed.is_finished());
            }
            let made = fuse.mkdir(other, b"made", 0o755).unwrap().nodeid;
            counters.answer_held_rmdirs();
            assert_eq!(removed.join().unwrap(), Ok(()), "{case}");
            counters.answer_held_opendirs();
            assert_eq!(listed.join().unwrap(), Err(libc::ESTALE), "{case}");
            made
        });
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0, "{case}");
        assert_eq!(made == dir, reuse, "{case}");
        if reuse {
            fuse.mknod(dir, b"in-new", S_IFREG | 0o644, 0).unwrap();
            let (entries, _) = fuse.read_dir(dir, 0, |_| true).unwrap();
            let names = entries
                .iter()
                .map(|entry| String::from_utf8_lossy(&entry.name));
            assert_eq!(names.collect::<Vec<_>>(), [".", "..", "in-new"], "{case}");
        }
        mounted.finish();
    }
}

/// Nor does a READDIR that took a listing's kept handle read through it once the directory is
/// removed, though the filesystem gave its id to a new directory since: the handle is the
/// removed one's, and is not kept
#[test]
fn a_listing_taken_as_its_directory_is_removed_reads_nothing_more() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    counters.reuse_ids.store(true, Ordering::SeqCst);
    let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    let mut listing = fuse.listing(dir, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    listing.keep();
    let id = listing.id;
    drop(listing);
    let mut taken = fuse.listing(dir, id).unwrap();
    assert_eq!(taken.id, id);
    fuse.remove(ROOT, b"dir").unwrap();
    assert_eq!(fuse.mkdir(other, b"made", 0o755).unwrap().nodeid, dir);
    assert_eq!(taken.read(0, |_| true).map(drop), Err(libc::ESTALE));
    // As a READDIR given up on keeps the listing it named, whatever came of it
    taken.keep();
    drop(taken);
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// A filesystem that frees ids as it removes nodes may give a removed directory's id to a new
/// directory before the request that removed the other has noted the removal. A READDIR of the
/// new directory, begun once that was made, reads it, whether the removal is noted before it
/// reads or as it waits for the removal's lock of the id, and its handle is kept: only listings
/// begun on the removed directory read nothing more (see
/// `a_listing_opened_as_its_directory_is_removed_is_not_kept`)
#[test]
fn a_new_directory_given_a_removed_ones_id_is_listed_though_the_removal_is_noted_after() {
    for read_waits in [false, true] {
        let case = format!("the read waits for the removal: {read_waits}");
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        counters.hold_rmdirs.store(true, Ordering::SeqCst);
        let (id, read) = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let removed = scope.spawn(|| fuse.remove(ROOT, b"dir"));
            counters.wait_for_held_rmdirs(1);
            counters.hold_rmdirs.store(false, Ordering::SeqCst);
            // The filesystem removed it, and gives its id to the next directory made
            let made = fuse.mkdir(other, b"made", 0o755).unwrap().nodeid;
            assert_eq!(made, dir, "{case}");
            let mut listing = fuse.listing(made, 0).unwrap();
            let id = listing.id;
            let mut read = move || {
                let read = listing.read(0, |_| true);
                // As a READDIR keeps it once it has read through it
                listing.keep();
                read.map(|(entries, _)| entries.len())
            };
            let read = if read_waits {
                let reading = scope.spawn(read);
                wait_until("the READDIR waits for the removal", || {
                    fuse.lock_waiters() == 1
                });
                counters.answer_held_rmdirs();
                assert_eq!(removed.join().unwrap(), Ok(()), "{case}");
                reading.join().unwrap()
            } else {
                counters.answer_held_rmdirs();
                assert_eq!(removed.join().unwrap(), Ok(()), "{case}");
                read()
            };
            (id, read)
        });
        // "." and ".."
        assert_eq!(read, Ok(2), "{case}");
        // Kept, for the listing's next READDIR
        assert_eq!(fuse.listing(dir, id).unwrap().id, id, "{case}");
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0, "{case}");
        mounted.finish();
    }
}

/// Nor does a directory that is not being removed go for its listings as it is found before
/// its MKDIR is noted, by a LOOKUP or by its attributes, though the MKDIR's answer counts as one
/// to a request sent since: a READDIR of it reads it
#[test]
fn a_directory_found_as_its_mkdir_is_answered_is_listed() {
    for by_lookup in [true, false] {
        let case = format!("found by a lookup: {by_lookup}");
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
        // The id that the next node made is given
        let next = other + 1;
        counters.hold_mkdirs.store(true, Ordering::SeqCst);
        let read = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let making = scope.spawn(|| fuse.mkdir(other, b"made", 0o755));
            counters.wait_for_held_mkdirs(1);
            counters.hold_mkdirs.store(false, Ordering::SeqCst);
            // Another process finds the new directory, which the filesystem has made, and lists it
            if by_lookup {
                assert_eq!(fuse.lookup(other, b"made").unwrap().nodeid, next, "{case}");
            } else {
                assert_eq!(fuse.getattr(next).unwrap().mode & S_IFMT, S_IFDIR, "{case}");
            }
            let listing = fuse.listing(next, 0).unwrap();
            counters.answer_held_mkdirs();
            let made = making.join().unwrap().map(|made| made.nodeid);
            assert_eq!(made, Ok(next), "{case}");
            listing.read(0, |_| true).map(|(entries, _)| entries.len())
        });
        // "." and ".."
        assert_eq!(read, Ok(2), "{case}");
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0, "{case}");
        mounted.finish();
    }
}

/// A listing begun on a directory that is then removed reads nothing more, though a LOOKUP
/// finds the directory's id given to a new directory elsewhere, and is noted before the removal
/// and the new directory's MKDIR are
#[test]
fn a_removed_directorys_listing_reads_nothing_though_its_id_is_found_elsewhere_first() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    counters.reuse_ids.store(true, Ordering::SeqCst);
    let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    let listing = fuse.listing(dir, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    counters.hold_rmdirs.store(true, Ordering::SeqCst);
    let (removed, made) = std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let removing = scope.spawn(|| fuse.remove(ROOT, b"dir"));
        counters.wait_for_held_rmdirs(1);
        counters.hold_rmdirs.store(false, Ordering::SeqCst);
        counters.hold_mkdirs.store(true, Ordering::SeqCst);
        let making = scope.spawn(|| fuse.mkdir(other, b"made", 0o755));
        counters.wait_for_held_mkdirs(1);
        counters.hold_mkdirs.store(false, Ordering::SeqCst);
        let found = fuse.lookup(other, b"made").map(|found| found.nodeid);
        assert_eq!(found, Ok(dir));
        counters.answer_held_rmdirs();
        let removed = removing.join().unwrap();
        assert_eq!(listing.read(0, |_| true).map(drop), Err(libc::ESTALE));
        counters.answer_held_mkdirs();
        (removed, making.join().unwrap().map(|made| made.nodeid))
    });
    assert_eq!((removed, made), (Ok(()), Ok(dir)));
    assert_eq!(listing.read(0, |_| true).map(drop), Err(libc::ESTALE));
    drop(listing);
    // A listing begun since reads the new directory
    let (entries, _) = fuse.read_dir(dir, 0, |_| true).unwrap();
    assert_eq!(entries.len(), 2);
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// A LOOKUP sent as a directory is removed, that finds its id given to a new node in another
/// directory, made by a MKDIR not noted yet or by the filesystem itself, finds that node,
/// whether its answer is noted before the removal is or after: the new directory is listed, and
/// entries are looked up and made in it, and a file is taken for a file
#[test]
fn a_node_found_elsewhere_as_a_directory_with_its_id_is_removed_is_the_new_one() {
    let cases = [
        (true, S_IFDIR, false),
        (false, S_IFDIR, false),
        (true, S_IFDIR, true),
        (false, S_IFDIR, true),
        (true, S_IFREG, true),
        (false, S_IFREG, true),
    ];
    for (noted_first, file_type, unseen) in cases {
        let case = format!("noted first: {noted_first}, {file_type:o}, made unseen: {unseen}");
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        counters.hold_rmdirs.store(true, Ordering::SeqCst);
        let (listed, looked, made_in) = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let removing = scope.spawn(|| fuse.remove(ROOT, b"dir"));
            counters.wait_for_held_rmdirs(1);
            counters.hold_rmdirs.store(false, Ordering::SeqCst);
            // The filesystem removed the directory, and gives its id to the next node made
            let making = if unseen {
                let made = mounted.make_unseen(other, b"made", file_type | 0o755);
                assert_eq!(made, dir, "{case}");
                None
            } else {
                counters.hold_mkdirs.store(true, Ordering::SeqCst);
                let making = scope.spawn(|| fuse.mkdir(other, b"made", 0o755));
                counters.wait_for_held_mkdirs(1);
                counters.hold_mkdirs.store(false, Ordering::SeqCst);
                Some(making)
            };
            *counters.held_name.lock() = Some("made".into());
            let finding = scope.spawn(|| fuse.lookup(other, b"made"));
            counters.wait_for_held_lookup();
            if noted_first {
                counters.answer_held_lookup();
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.answer_held_rmdirs();
                assert_eq!(removing.join().unwrap(), Ok(()), "{case}");
            } else {
                counters.answer_held_rmdirs();
                assert_eq!(removing.join().unwrap(), Ok(()), "{case}");
                counters.answer_held_lookup();
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir, "{case}");
            }
            assert_eq!(fuse.file_type(dir), file_type, "{case}");
            // As a client does with the node it found, before the MKDIR is noted
            let listed = fuse
                .read_dir(dir, 0, |_| true)
                .map(|(entries, _)| entries.len());
            let looked = fuse.lookup(dir, b"nothing").map(drop);
            let made_in = fuse.mkdir(dir, b"x", 0o755).map(drop);
            if let Some(making) = making {
                counters.answer_held_mkdirs();
                assert_eq!(making.join().unwrap().unwrap().nodeid, dir, "{case}");
            }
            (listed, looked, made_in)
        });
        if file_type == S_IFDIR {
            // "." and ".."
            assert_eq!(listed, Ok(2), "{case}");
            assert_eq!(looked, Err(libc::ENOENT), "{case}");
            assert_eq!(made_in, Ok(()), "{case}");
            let (entries, _) = fuse.read_dir(dir, 0, |_| true).unwrap();
            assert_eq!(entries.len(), 3, "{case}");
        } else {
            assert_eq!(listed, Err(libc::ENOTDIR), "{case}");
            assert_eq!(looked, Err(libc::ENOTDIR), "{case}");
            assert_eq!(made_in, Err(libc::ENOTDIR), "{case}");
        }
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0, "{case}");
        mounted.finish();
    }
}

/// So does a LOOKUP sent before the RMDIR, once the directory's parent was locked for it, that
/// the filesystem answers after it, as one that answers requests in any order may, whatever was
/// answered of the directory meanwhile, as its attributes to a client: here the LOOKUP waits in
/// the filesystem, on one of its threads, until the new node has the id
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_node_found_elsewhere_by_a_lookup_sent_before_a_removal_with_its_id_is_the_new_one() {
    let cases = [
        (true, S_IFDIR),
        (false, S_IFDIR),
        (true, S_IFREG),
        (false, S_IFREG),
    ];
    for (noted_first, file_type) in cases {
        let case = format!("noted first: {noted_first}, {file_type:o}");
        // One thread waits with the LOOKUP while the other answers the rest
        let config = Config {
            n_threads: Some(2),
            ..Config::default()
        };
        let mounted = mount_session(InitFlags::empty(), SessionACL::Owner, config);
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            // The removal's own lookup is held, so that the LOOKUP is sent after it
            *counters.held_name.lock() = Some("dir".into());
            let removing = scope.spawn(|| fuse.remove(ROOT, b"dir"));
            counters.wait_for_held_lookup();
            *counters.gated_name.lock() = Some("made".into());
            let finding = scope.spawn(|| fuse.lookup(other, b"made"));
            wait_until("the lookup waiting", || {
                counters.gated.load(Ordering::SeqCst)
            });
            // Noted before the removal's own lookup, which is then not taken
            assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFDIR, "{case}");
            counters.hold_rmdirs.store(true, Ordering::SeqCst);
            counters.answer_held_lookup();
            counters.wait_for_held_rmdirs(1);
            counters.hold_rmdirs.store(false, Ordering::SeqCst);
            // The filesystem removed the directory, and gives its id to the next node made
            let made = mounted.make_unseen(other, b"made", file_type | 0o755);
            assert_eq!(made, dir, "{case}");
            if noted_first {
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.answer_held_rmdirs();
                assert_eq!(removing.join().unwrap(), Ok(()), "{case}");
            } else {
                counters.answer_held_rmdirs();
                assert_eq!(removing.join().unwrap(), Ok(()), "{case}");
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir, "{case}");
            }
        });
        assert_eq!(fuse.file_type(dir), file_type, "{case}");
        let listed = fuse
            .read_dir(dir, 0, |_| true)
            .map(|(entries, _)| entries.len());
        let looked = fuse.lookup(dir, b"nothing").map(drop);
        if file_type == S_IFDIR {
            // "." and ".."
            assert_eq!(listed, Ok(2), "{case}");
            assert_eq!(looked, Err(libc::ENOENT), "{case}");
            assert_eq!(fuse.parent(dir), Ok(other), "{case}");
        } else {
            assert_eq!(listed, Err(libc::ENOTDIR), "{case}");
            assert_eq!(looked, Err(libc::ENOTDIR), "{case}");
        }
        // Its RELEASEDIR may be read by the other thread, which await_releases does not wait for
        wait_until(&format!("the listing released ({case})"), || {
            counters.open_dirs.load(Ordering::SeqCst) == 0
        });
        mounted.finish();
    }
}

/// A LOOKUP that finds a directory in the one it is being removed from, sent once that was
/// locked for the removal and answered before the RMDIR, finds the directory itself, whatever was
/// known of where it was, so it stays removed, whether that answer is noted before the removal
/// is or after, and keeps that directory for its parent: here it was known by its attributes
/// alone, as a FIFO that became a directory, or moved by the filesystem itself, and the removal's
/// own LOOKUP is answered after a client's GETATTR, so that its answer is not taken
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_directory_found_where_it_is_being_removed_from_stays_removed() {
    for (moved, noted_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("moved: {moved}, noted first: {noted_first}");
        // One thread waits with the removal's LOOKUP while the other answers the rest
        let config = Config {
            n_threads: Some(2),
            ..Config::default()
        };
        let mounted = mount_session(InitFlags::empty(), SessionACL::Owner, config);
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
        let (parent, dir) = if moved {
            let b = fuse.mkdir(ROOT, b"b", 0o755).unwrap().nodeid;
            let dir = fuse.mkdir(a, b"dir", 0o755).unwrap().nodeid;
            mounted.rename_unseen(a, b"dir", b);
            (b, dir)
        } else {
            let dir = fuse.mknod(a, b"dir", S_IFIFO | 0o755, 0).unwrap().nodeid;
            *counters.retyped.lock() = Some((dir, FileType::Directory));
            assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFDIR, "{case}");
            (a, dir)
        };
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            *counters.gated_name.lock() = Some("dir".into());
            let removing = scope.spawn(|| fuse.remove(parent, b"dir"));
            wait_until("the removal's lookup waiting", || {
                counters.gated.load(Ordering::SeqCst)
            });
            assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFDIR, "{case}");
            *counters.held_name.lock() = Some("dir".into());
            let finding = scope.spawn(|| fuse.lookup(parent, b"dir"));
            counters.wait_for_held_lookup();
            counters.hold_rmdirs.store(true, Ordering::SeqCst);
            counters.gate_open.store(true, Ordering::SeqCst);
            counters.wait_for_held_rmdirs(1);
            counters.hold_rmdirs.store(false, Ordering::SeqCst);
            if noted_first {
                counters.answer_held_lookup();
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.answer_held_rmdirs();
                assert_eq!(removing.join().unwrap(), Ok(()), "{case}");
            } else {
                counters.answer_held_rmdirs();
                assert_eq!(removing.join().unwrap(), Ok(()), "{case}");
                counters.answer_held_lookup();
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir, "{case}");
            }
        });
        let made_in = fuse.mkdir(dir, b"x", 0o755).map(drop);
        let looked = fuse.lookup(dir, b"x").map(drop);
        assert_eq!(
            (made_in, looked),
            (Err(libc::ESTALE), Err(libc::ESTALE)),
            "{case}"
        );
        assert_eq!(fuse.parent(dir), Ok(parent), "{case}");
        mounted.finish();
    }
}

/// A LOOKUP sent once a directory was removed that finds a directory with its id where it was,
/// as one that another program made in a passthrough's backing filesystem, finds a new one, whose
/// entries are asked for, though attributes answered to a request sent after it, as to a shell
/// left in the removed directory, are noted first: they may be of the removed one
#[test]
fn a_directory_found_where_one_was_removed_with_its_id_is_new_whatever_is_noted_first() {
    for attributes_first in [false, true] {
        let case = format!("attributes noted first: {attributes_first}");
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        fuse.remove(ROOT, b"dir").unwrap();
        let made = mounted.make_unseen(ROOT, b"dir", S_IFDIR | 0o755);
        assert_eq!(made, dir, "{case}");
        let getattr = || fuse.getattr(dir).unwrap().mode & S_IFMT;
        *counters.held_name.lock() = Some("dir".into());
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let found = scope.spawn(|| fuse.lookup(ROOT, b"dir"));
            counters.wait_for_held_lookup();
            if attributes_first {
                assert_eq!(getattr(), S_IFDIR, "{case}");
            }
            counters.answer_held_lookup();
            assert_eq!(found.join().unwrap().unwrap().nodeid, dir, "{case}");
        });
        assert_eq!(getattr(), S_IFDIR, "{case}");
        let made_in = fuse.mkdir(dir, b"x", 0o755).map(drop);
        let listed = fuse
            .read_dir(dir, 0, |_| true)
            .map(|(entries, _)| entries.len());
        // ".", ".." and "x"
        assert_eq!((made_in, listed), (Ok(()), Ok(3)), "{case}");
        assert_eq!(fuse.parent(dir), Ok(ROOT), "{case}");
        await_releases(fuse);
        mounted.finish();
    }
}

/// Once a directory's removal is noted, the type answered to the request sent last holds, whatever
/// is noted first, though the id went to nodes of other types meanwhile: here to a FIFO, whose
/// attributes a client's GETATTR answers, then to a directory again, found by a LOOKUP sent after,
/// as another program may make them in a passthrough's backing filesystem
#[test]
fn a_removed_directorys_id_is_of_the_type_answered_last_whatever_is_noted_first() {
    for fifo_first in [false, true] {
        let case = format!("FIFO noted first: {fifo_first}");
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        fuse.remove(ROOT, b"dir").unwrap();
        let made = mounted.make_unseen(ROOT, b"dir", S_IFDIR | 0o755);
        assert_eq!(made, dir, "{case}");
        let getattr = || fuse.getattr(dir).map(|attr| attr.mode & S_IFMT);
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            *counters.retyped.lock() = Some((dir, FileType::NamedPipe));
            *counters.held_getattr_node.lock() = Some(dir);
            let fifo = scope.spawn(getattr);
            wait_until("the getattr held", || {
                counters.held_getattr.lock().is_some()
            });
            *counters.retyped.lock() = Some((dir, FileType::Directory));
            assert_eq!(getattr(), Ok(S_IFDIR), "{case}");
            *counters.held_name.lock() = Some("dir".into());
            let found = scope.spawn(|| fuse.lookup(ROOT, b"dir"));
            counters.wait_for_held_lookup();
            if fifo_first {
                counters.answer_held_getattr();
                assert_eq!(fifo.join().unwrap(), Ok(S_IFIFO), "{case}");
                counters.answer_held_lookup();
                assert_eq!(found.join().unwrap().unwrap().nodeid, dir, "{case}");
            } else {
                counters.answer_held_lookup();
                assert_eq!(found.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.answer_held_getattr();
                assert_eq!(fifo.join().unwrap(), Ok(S_IFIFO), "{case}");
            }
        });
        assert_eq!(fuse.file_type(dir), S_IFDIR, "{case}");
        let made_in = fuse.mkdir(dir, b"x", 0o755).map(drop);
        assert_eq!((made_in, fuse.parent(dir)), (Ok(()), Ok(ROOT)), "{case}");
        await_releases(fuse);
        mounted.finish();
    }
}

/// So does where a directory given the id is: here one made in another directory, which the
/// filesystem then moves, found where it was by a LOOKUP sent before the move, and where it went
/// by one sent after
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_removed_directorys_id_is_where_it_was_found_last_whatever_is_noted_first() {
    for before_first in [false, true] {
        let case = format!("found before the move noted first: {before_first}");
        // One thread waits with the LOOKUP sent after the move while the other answers the rest
        let config = Config {
            n_threads: Some(2),
            ..Config::default()
        };
        let mounted = mount_session(InitFlags::empty(), SessionACL::Owner, config);
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
        let b = fuse.mkdir(ROOT, b"b", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        fuse.remove(ROOT, b"dir").unwrap();
        let made = mounted.make_unseen(a, b"new", S_IFDIR | 0o755);
        assert_eq!(made, dir, "{case}");
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            *counters.held_name.lock() = Some("new".into());
            let before = scope.spawn(|| fuse.lookup(a, b"new"));
            counters.wait_for_held_lookup();
            mounted.rename_unseen(a, b"new", b);
            *counters.gated_name.lock() = Some("new".into());
            let after = scope.spawn(|| fuse.lookup(b, b"new"));
            wait_until("the lookup waiting", || {
                counters.gated.load(Ordering::SeqCst)
            });
            if before_first {
                counters.answer_held_lookup();
                assert_eq!(before.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(after.join().unwrap().unwrap().nodeid, dir, "{case}");
            } else {
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(after.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.answer_held_lookup();
                assert_eq!(before.join().unwrap().unwrap().nodeid, dir, "{case}");
            }
        });
        assert_eq!(fuse.parent(dir), Ok(b), "{case}");
        mounted.finish();
    }
}

/// A directory whose id the filesystem gives to a node of another type, as when another
/// program replaces a passthrough's directory with a file, has gone, its removal noted or not:
/// the handles kept for its listings are released, that of one being read once it is done, and
/// a listing begun on it reads nothing more, though a directory has the id again by then
#[test]
fn a_directorys_listings_go_once_its_id_is_given_to_a_node_of_another_type() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    let mut kept = fuse.listing(dir, 0).unwrap();
    kept.read(0, |_| true).unwrap();
    kept.keep();
    let id = kept.id;
    drop(kept);
    let mut begun = fuse.listing(dir, 0).unwrap();
    *counters.retyped.lock() = Some((dir, FileType::RegularFile));
    assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFREG);
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 1);
    *counters.retyped.lock() = Some((dir, FileType::Directory));
    assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFDIR);
    assert_eq!(begun.read(0, |_| true).map(drop), Err(libc::ESTALE));
    begun.keep();
    drop(begun);
    assert_ne!(fuse.listing(dir, id).unwrap().id, id);
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// A directory that a RENAME moves is the same directory: its listings read on, through the
/// handles kept for them
#[test]
fn a_moved_directorys_listings_read_on() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    fuse.mknod(dir, b"entry", S_IFREG | 0o644, 0).unwrap();
    let mut listing = fuse.listing(dir, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    listing.keep();
    let id = listing.id;
    drop(listing);
    // One taken by a READDIR as the directory is moved, and one kept meanwhile
    let mut taken = fuse.listing(dir, id).unwrap();
    assert_eq!(taken.id, id);
    fuse.rename(ROOT, b"dir", other, b"dir").unwrap();
    let (entries, _) = taken.read(0, |_| true).unwrap();
    let names = entries
        .iter()
        .map(|entry| String::from_utf8_lossy(&entry.name));
    assert_eq!(names.collect::<Vec<_>>(), [".", "..", "entry"]);
    taken.keep();
    drop(taken);
    fuse.rename(other, b"dir", ROOT, b"dir").unwrap();
    // Released as it is dropped without being kept
    assert_eq!(fuse.listing(dir, id).unwrap().id, id);
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// The handle of a listing that a READDIR holds as the session is shut down, as while it looks
/// entries up, is released before the filesystem is destroyed. The READDIR reads nothing more
/// through it, and does not release it again
#[test]
fn a_listing_held_at_shutdown_is_released() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    fuse.mknod(ROOT, b"entry", S_IFREG | 0o644, 0).unwrap();
    let mut listing = fuse.listing(ROOT, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    fuse.shutdown();
    assert_eq!(listing.read(0, |_| true).map(drop), Err(libc::ENOTCONN));
    listing.keep();
    drop(listing);
    // Which checks that no directory was open when the filesystem was destroyed
    mounted.finish();
}

/// The handle of a listing that the filesystem is reading through as the session is shut down
/// is left to the READDIR, which the filesystem may yet answer, rather than released under it.
/// Released once the READDIR is done, that comes too late to reach the filesystem
#[test]
fn a_listing_read_through_at_shutdown_is_not_released_under_its_reads() {
    let TestMount {
        fuse,
        counters,
        background,
        ..
    } = mount();
    counters.hold_readdirs.store(true, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let reading = scope.spawn(|| fuse.listing(ROOT, 0)?.read(0, |_| true).map(drop));
        counters.wait_for_held_readdirs(1);
        fuse.shutdown();
        background.join().unwrap();
        assert_eq!(counters.open_dirs_when_destroyed.load(Ordering::SeqCst), 1);
        counters.answer_held_readdirs();
        assert_eq!(reading.join().unwrap(), Err(libc::EIO));
    });
}

/// Shutting down releases the listings' handles before it closes the connection, as
/// `close_listings` does, through which a READDIR that holds one meanwhile could still reach the
/// filesystem. It reads nothing more through it, though, nor releases it again
#[test]
fn a_listing_released_at_shutdown_is_read_through_no_more() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    fuse.mknod(ROOT, b"entry", S_IFREG | 0o644, 0).unwrap();
    let mut listing = fuse.listing(ROOT, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    let readdirs = counters.readdirs.load(Ordering::SeqCst);
    fuse.close_listings();
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    assert_eq!(listing.read(0, |_| true).map(drop), Err(libc::ENOTCONN));
    listing.keep();
    drop(listing);
    await_releases(fuse);
    // Released once: a second release would wrap the count
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    assert_eq!(counters.readdirs.load(Ordering::SeqCst), readdirs);
    mounted.finish();
}

/// Handles of listings, which the idle sweep lets go just as the session is shut down, as on an
/// unmount by force, are released before the connection closes, or else found by the shutdown:
/// none is left open when the filesystem is destroyed
#[test]
fn listings_let_go_by_the_idle_sweep_at_shutdown_are_released() {
    for _ in 0..20 {
        let TestMount {
            fuse,
            counters,
            background,
            ..
        } = mount();
        for index in 0..64 {
            let name = format!("d{index}");
            let dir = fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap().nodeid;
            let mut listing = fuse.listing(dir, 0).unwrap();
            listing.read(0, |_| true).unwrap();
            listing.keep();
        }
        let started = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                started.wait();
                // As `run_idle_sweep` does once they have gone unused for a while
                fuse.release_idle_listings(Duration::ZERO);
            });
            started.wait();
            fuse.shutdown();
        });
        background.join().unwrap();
        assert_eq!(counters.open_dirs_when_destroyed.load(Ordering::SeqCst), 0);
    }
}

/// The same of handles that READDIRs let go as they end, not to be kept, and of those that
/// removals of their directories let go
#[test]
fn listings_let_go_by_readdirs_and_removals_at_shutdown_are_released() {
    const DIRS: usize = 16;
    for round in 0..100 {
        let TestMount {
            fuse,
            counters,
            background,
            ..
        } = mount();
        // Each in a parent of its own, so that the removals run at once
        let parents: Vec<u64> = (0..DIRS)
            .map(|index| {
                let name = format!("p{index}");
                fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap().nodeid
            })
            .collect();
        let dirs = parents.iter().map(|&parent| {
            let dir = fuse.mkdir(parent, b"d", 0o755).unwrap().nodeid;
            let listing = fuse.listing(dir, 0).unwrap();
            listing.read(0, |_| true).unwrap();
            (parent, listing)
        });
        let dirs: Vec<_> = dirs.collect();
        let started = Barrier::new(DIRS + 1);
        std::thread::scope(|scope| {
            for (index, (parent, mut listing)) in dirs.into_iter().enumerate() {
                let (fuse, started) = (&fuse, &started);
                scope.spawn(move || {
                    if index % 2 == 0 {
                        listing.keep();
                    }
                    started.wait();
                    // Let go unless kept, as when its READDIR fails
                    drop(listing);
                    if index % 2 == 0 {
                        let _ = fuse.remove(parent, b"d");
                    }
                });
            }
            started.wait();
            // At a different time each round, from among the first to among the last
            std::thread::sleep(Duration::from_micros(round * 20));
            fuse.shutdown();
        });
        background.join().unwrap();
        assert_eq!(counters.open_dirs_when_destroyed.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn answers_the_kernel_would_not_take_are_errors() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    fuse.mkdir(ROOT, b"dir", 0o755).unwrap();
    let fifo = fuse.mknod(ROOT, b"fifo", S_IFIFO | 0o644, 0).unwrap();
    // An entry is not the root, which has no name. Only a lookup's may be of no node, which
    // says that the name is not there
    for (node, looked_up) in [(0, libc::ENOENT), (ROOT, libc::EIO)] {
        *mounted.counters.entry_node.lock() = Some(node);
        assert_eq!(fuse.lookup(ROOT, b"dir").unwrap_err(), looked_up);
        let name = format!("made{node}");
        assert_eq!(
            fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap_err(),
            libc::EIO
        );
        // Nor CREATE's: the handle it opened is released, though the kernel leaves it open
        let name = format!("created{node}");
        let created = fuse.create_open(ROOT, name.as_bytes(), 0o644, true);
        assert_eq!(created.unwrap_err(), libc::EIO);
    }
    *mounted.counters.entry_node.lock() = None;
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 0);
    assert!(fuse.lookup(ROOT, b"dir").is_ok());
    // An error is an errno: no other number is passed on as one
    for (error, expected) in [
        (libc::ENOENT, libc::ENOENT),
        (511, 511),
        (512, libc::EIO),
        (i32::MAX, libc::EIO),
    ] {
        mounted
            .counters
            .getattr_error
            .store(error, Ordering::SeqCst);
        assert_eq!(fuse.getattr(ROOT).unwrap_err(), expected);
    }
    mounted.counters.getattr_error.store(0, Ordering::SeqCst);
    // Nor are the attributes of a file larger than FUSE's offsets reach
    mounted.counters.oversized.store(true, Ordering::SeqCst);
    assert_eq!(fuse.getattr(ROOT).unwrap_err(), libc::EIO);
    assert_eq!(fuse.lookup(ROOT, b"dir").unwrap_err(), libc::EIO);
    mounted.counters.oversized.store(false, Ordering::SeqCst);
    // A listing with a name that no entry could have is none
    assert!(fuse.read_dir(ROOT, 0, |_| true).is_ok());
    fuse.mkdir(ROOT, b"a/b", 0o755).unwrap();
    assert_eq!(fuse.read_dir(ROOT, 0, |_| true).unwrap_err(), libc::EIO);
    // What CREATE makes is a regular file. The handle it opened with anything else is
    // released, though the kernel leaves it open
    *mounted.counters.created_kind.lock() = Some(FileType::Directory);
    let created = fuse.create_open(ROOT, b"made", 0o644, true);
    assert_eq!(created.unwrap_err(), libc::EIO);
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 0);
    // Nor is the node that MKNOD, SYMLINK, LINK or MKDIR answered with of another type than
    // they make, which the kernel fails likewise: so is OPEN's create, where the filesystem has
    // no CREATE
    mounted.counters.no_create.store(true, Ordering::SeqCst);
    let made = [
        fuse.mknod(ROOT, b"made-fifo", S_IFIFO | 0o644, 0),
        fuse.symlink(ROOT, b"made-symlink", b"target"),
        fuse.link(fifo.nodeid, ROOT, b"made-link"),
        fuse.create_open(ROOT, b"made-file", 0o644, true)
            .map(|(entry, _)| entry),
    ];
    for (index, made) in made.into_iter().enumerate() {
        assert_eq!(made.unwrap_err(), libc::EIO, "{index}");
    }
    *mounted.counters.created_kind.lock() = Some(FileType::RegularFile);
    let made = fuse.mkdir(ROOT, b"made-dir", 0o755);
    assert_eq!(made.unwrap_err(), libc::EIO);
    mounted.finish();
}

/// As it must of the kernel, to be asked for locks: here it is asked for them either way
#[test]
fn a_filesystem_may_ask_for_posix_locks() {
    mount_with(InitFlags::FUSE_POSIX_LOCKS, SessionACL::Owner).finish();
}

#[test]
fn a_filesystem_is_asked_once_for_what_it_does_not_have() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let counters = &mounted.counters;
    // Without FUSE_CREATE a file is made with MKNOD, and not opened. Without FUSE_FLUSH,
    // closing one only releases it. As by the kernel, each is found out once
    counters.no_create.store(true, Ordering::SeqCst);
    counters.no_flush.store(true, Ordering::SeqCst);
    for name in [&b"one"[..], b"two"] {
        let (entry, opened) = fuse.create_open(ROOT, name, 0o644, true).unwrap();
        assert_eq!((entry.attr.mode, opened), (S_IFREG | 0o644, None));
        let file = fuse.open_file(entry.nodeid, libc::O_WRONLY).unwrap();
        fuse.close_file(entry.nodeid, file).unwrap();
    }
    assert_eq!(counters.creates.load(Ordering::SeqCst), 1);
    assert_eq!(counters.flushes.load(Ordering::SeqCst), 1);
    mounted.finish();
}

#[test]
fn a_filesystem_without_access_grants_what_its_session_answers() {
    let owner = test_user();
    let other = Caller {
        uid: owner.uid.wrapping_add(4242),
        gid: owner.gid,
    };
    // Whether the session answers another user, and root, with each of its settings
    for (acl, answers_other, answers_root) in [
        (SessionACL::Owner, false, owner.uid == 0),
        (SessionACL::RootAndOwner, false, true),
        (SessionACL::All, true, true),
    ] {
        let mounted = mount_with(InitFlags::empty(), acl);
        mounted.counters.no_access.store(true, Ordering::SeqCst);
        let granted = |caller: Caller| as_caller(caller, || mounted.fuse.access(ROOT, libc::R_OK));
        // One whom the session does not answer is refused by it, before the filesystem is
        // asked
        assert_eq!(granted(other), Ok(answers_other), "{acl:?}");
        // The filesystem has no FUSE_ACCESS, which grants everything, and it is not asked
        // again: but only to those whose requests would reach it
        assert_eq!(granted(owner), Ok(true), "{acl:?}");
        assert_eq!(granted(other), Ok(answers_other), "{acl:?}");
        assert_eq!(granted(root()), Ok(answers_root), "{acl:?}");
        mounted.finish();
    }
}

// fcntl lock types, as FUSE carries them: c_short on macOS
#[allow(clippy::unnecessary_cast)]
const F_WRLCK: i32 = libc::F_WRLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_UNLCK: i32 = libc::F_UNLCK as i32;

#[test]
fn requests_carry_the_caller() {
    let mounted = mount();
    // The session admits only the mounting user, so the caller's uid reached it
    let other = Caller {
        uid: test_user().uid.wrapping_add(4242),
        gid: test_user().gid,
    };
    assert_eq!(
        as_caller(other, || mounted.fuse.getattr(ROOT)).unwrap_err(),
        libc::EACCES
    );
    assert!(as_caller(test_user(), || mounted.fuse.getattr(ROOT)).is_ok());
    // A filesystem without locks: ENOSYS, which the server then keeps locks for
    assert_eq!(
        mounted
            .fuse
            .getlk(ROOT, None, 1, 0, 10, F_WRLCK)
            .unwrap_err(),
        libc::ENOSYS
    );
    assert_eq!(
        mounted.fuse.setlk(ROOT, 0, 1, 0, 10, F_UNLCK).unwrap_err(),
        libc::ENOSYS
    );
    // Asked through a handle that can write, where the caller may not read: testing a lock
    // takes neither permission
    let (entry, opened) = mounted
        .fuse
        .create_open(ROOT, b"write-only", 0o200, true)
        .unwrap();
    mounted
        .fuse
        .close_file(entry.nodeid, opened.unwrap())
        .unwrap();
    let asked = mounted.fuse.getlk(entry.nodeid, None, 1, 0, 10, F_WRLCK);
    assert_eq!(asked.unwrap_err(), libc::ENOSYS);
    mounted.finish();
}
