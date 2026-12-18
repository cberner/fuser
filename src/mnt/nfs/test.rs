//! A session over the in-process transport, with an in-memory filesystem behind it, for the
//! tests here of what the FUSE side sends it, and those of the NFS server.

use std::any::Any;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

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
use crate::SecurityContext;
use crate::Session;
use crate::SessionACL;
use crate::TimeOrNow;
use crate::WriteFlags;
use crate::channel::Channel;
use crate::dev_fuse::DevFuse;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::fuse_abi::fuse_entry_out;
use crate::ll::fuse_abi::fuse_mkdir_in;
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
    /// What requests are left unanswered, and those so left: see `hold`
    holds: Mutex<Holds>,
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
    /// Changes of nothing but the mode, as chmod's are
    pub(crate) chmods: AtomicU64,
    /// The node id that entries are answered with in place of their own, as a filesystem gone
    /// wrong might
    pub(crate) entry_node: Mutex<Option<u64>>,
    /// What getattr fails with, if not zero: any number, as such a filesystem might
    pub(crate) getattr_error: AtomicI32,
    /// The name whose next lookup waits in the filesystem, on the thread that took it, until
    /// `gate_open`, and is answered from what the filesystem holds then: as by a filesystem that
    /// answers requests in any order, so that one sent before another is answered after it.
    /// One held, see `hold_lookup`, is answered with what the filesystem held when it came
    pub(crate) gated_name: Mutex<Option<OsString>>,
    /// Whether the lookup of `gated_name` waits
    pub(crate) gated: AtomicBool,
    pub(crate) gate_open: AtomicBool,
    /// Has the next setattr wait likewise, and change nothing until `gate_open`
    pub(crate) gate_setattr: AtomicBool,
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
    /// Whether a removed file is freed as a handle of it is released, as by a filesystem that
    /// keeps a file it removes for the handles open on it alone
    pub(crate) free_at_release: AtomicBool,
    /// A node, and the type it has once its attributes are next asked for or changed, as when
    /// another program replaces a passthrough's file with one of another type, which the
    /// backing filesystem gives the same inode number
    pub(crate) retyped: Mutex<Option<(u64, FileType)>>,
    /// The type of the nodes made, and that links are answered with, in place of the one
    /// asked for, as a filesystem gone wrong might have
    pub(crate) created_kind: Mutex<Option<FileType>>,
}

impl Counters {
    /// Has the filesystem leave the requests of `kind` unanswered once done, as one that takes
    /// its time does, until `answer_held` or `let_held_go`
    pub(crate) fn hold(&self, kind: Held) {
        self.holds.lock().kinds.push(kind);
    }

    /// Has the filesystem leave the next lookup of `name` unanswered likewise
    pub(crate) fn hold_lookup(&self, name: &str) {
        self.holds.lock().name = Some(name.into());
    }

    /// Has the filesystem leave the next getattr of `node` unanswered likewise
    pub(crate) fn hold_getattr(&self, node: u64) {
        self.holds.lock().node = Some(node);
    }

    /// Has the filesystem answer the requests of `kind` that come from now on
    pub(crate) fn hold_no_more(&self, kind: Held) {
        self.holds.lock().kinds.retain(|held| *held != kind);
    }

    /// How many requests of `kind` are held
    pub(crate) fn held(&self, kind: Held) -> usize {
        let holds = self.holds.lock();
        holds.held.iter().filter(|held| held.kind == kind).count()
    }

    /// Waits for `count` requests of `kind` to be held, failing should they not be within 10
    /// seconds
    pub(crate) fn wait_for_held(&self, kind: Held, count: usize) {
        wait_until(&format!("{count} of {kind:?} held"), || {
            self.held(kind) >= count
        });
    }

    /// Answers the requests of `kind` held so far, in the order they came
    pub(crate) fn answer_held(&self, kind: Held) {
        let held = self.holds.lock().take(kind);
        for held in held {
            (held.answer)(held.reply);
        }
    }

    /// Takes the replies, of the type `R`, to the requests of `kind` held so far, for the test to
    /// answer them itself
    pub(crate) fn take_held<R: 'static>(&self, kind: Held) -> Vec<R> {
        let held = self.holds.lock().take(kind);
        let reply = |held: HeldRequest| *held.reply.downcast().expect("a reply of its kind");
        held.into_iter().map(reply).collect()
    }

    /// Holds nothing more, lets the gated lookup on, and answers what is held: as a test that
    /// holds requests ends, however it does, so that the threads that wait for them end too.
    /// What is to be held is cleared, and what is held taken, under the lock that the filesystem
    /// reads the one and keeps a request in the other under, so none is held once this is done
    pub(crate) fn let_held_go(&self) {
        self.gate_open.store(true, Ordering::SeqCst);
        let held = std::mem::take(&mut *self.holds.lock()).held;
        for held in held {
            (held.answer)(held.reply);
        }
    }

    /// Keeps `reply`, for the test to have answered by `answer`, if `held` says that its
    /// request, of `kind`, is to be held: else hands both back
    fn keep<R: Send + 'static, A: FnOnce(R) + Send + 'static>(
        &self,
        kind: Held,
        held: impl FnOnce(&mut Holds) -> bool,
        reply: R,
        answer: A,
    ) -> Option<(R, A)> {
        let mut holds = self.holds.lock();
        if !held(&mut holds) {
            return Some((reply, answer));
        }
        let answer = |reply: Box<dyn Any + Send>| answer(*reply.downcast().expect("its reply"));
        holds.held.push(HeldRequest {
            kind,
            reply: Box::new(reply),
            answer: Box::new(answer),
        });
        None
    }

    /// Answers a request of `kind` by `answer`: at once, unless `held` says that it is to be
    /// held, and then once the test has it answered
    fn answer_unless<R: Send + 'static>(
        &self,
        kind: Held,
        held: impl FnOnce(&mut Holds) -> bool,
        reply: R,
        answer: impl FnOnce(R) + Send + 'static,
    ) {
        if let Some((reply, answer)) = self.keep(kind, held, reply, answer) {
            answer(reply);
        }
    }

    /// Answers a request of `kind` by `answer`: at once, unless those of its kind are held
    fn answer<R: Send + 'static>(
        &self,
        kind: Held,
        reply: R,
        answer: impl FnOnce(R) + Send + 'static,
    ) {
        self.answer_unless(kind, |holds| holds.holds(kind), reply, answer);
    }

    /// Waits for `count` syncs to have reached the filesystem, whether or not they were answered
    /// since, failing should they not have within 10 seconds
    pub(crate) fn wait_for_fsyncs(&self, count: u64) {
        wait_until("syncs reached", || {
            self.fsyncs.load(Ordering::SeqCst) >= count
        });
    }
}

/// A kind of request that a test has the filesystem leave unanswered: see `Counters::hold`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    Reads,
    Writes,
    Fsyncs,
    /// Answered as done, and not counted among the `closes`
    Flushes,
    Readdirs,
    /// Of files, each by a handle that is its node's id
    Opens,
    Opendirs,
    Rmdirs,
    Mkdirs,
    Renames,
    /// The lookup of the name given to `Counters::hold_lookup`
    Lookup,
    /// The getattr of the node given to `Counters::hold_getattr`
    Getattr,
}

/// What the filesystem leaves unanswered, and the requests it has left so
#[derive(Default)]
struct Holds {
    /// The kinds of request held as they come
    kinds: Vec<Held>,
    /// The name whose next lookup is held
    name: Option<OsString>,
    /// The node whose next getattr is held
    node: Option<u64>,
    /// The requests held, in the order they came
    held: Vec<HeldRequest>,
}

/// A request left unanswered
struct HeldRequest {
    kind: Held,
    /// Its reply, of the type that requests of its kind have
    reply: Box<dyn Any + Send>,
    /// Answers it by its reply, as the filesystem would have
    answer: Box<dyn FnOnce(Box<dyn Any + Send>) + Send>,
}

impl Holds {
    fn holds(&self, kind: Held) -> bool {
        self.kinds.contains(&kind)
    }

    /// Takes out the requests of `kind` held so far
    fn take(&mut self, kind: Held) -> Vec<HeldRequest> {
        let held = std::mem::take(&mut self.held);
        let (taken, left) = held.into_iter().partition(|held| held.kind == kind);
        self.held = left;
        taken
    }
}

impl std::fmt::Debug for Holds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = Vec::from_iter(self.held.iter().map(|held| held.kind));
        let Self {
            kinds, name, node, ..
        } = self;
        write!(f, "Holds({kinds:?}, {name:?}, {node:?}, {held:?})")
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
        self.wait_for_gate();
    }

    /// Waits until `Counters::gate_open`
    fn wait_for_gate(&self) {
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
        let held = |holds: &mut Holds| holds.name.take_if(|held| *held == name).is_some();
        let answer = |(reply, found)| answer_lookup(reply, found);
        let counters = &self.counters;
        counters.answer_unless(Held::Lookup, held, (reply, found), answer);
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
                let held = |holds: &mut Holds| holds.node.take_if(|held| *held == ino.0).is_some();
                let answer = move |reply: ReplyAttr| reply.attr(&TTL, &attr);
                let counters = &self.counters;
                counters.answer_unless(Held::Getattr, held, reply, answer);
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
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        self.counters.setattrs.fetch_add(1, Ordering::SeqCst);
        if self.counters.gate_setattr.swap(false, Ordering::SeqCst) {
            self.wait_for_gate();
        }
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
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        match self.add(parent.0, name, FileType::Directory, (mode & 0o7777) as u16) {
            Ok(attr) => {
                let attr = self.entry_attr(attr);
                let answer = move |reply: ReplyEntry| reply.entry(&TTL, &attr, Generation(0));
                self.counters.answer(Held::Mkdirs, reply, answer);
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
                self.counters.answer(Held::Rmdirs, reply, ReplyEmpty::ok);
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
        _security_contexts: &[SecurityContext<'_>],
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
        self.counters.answer(Held::Renames, reply, ReplyEmpty::ok);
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
            let answer = move |reply: ReplyOpen| reply.opened(FileHandle(ino.0), flags);
            self.counters.answer(Held::Opens, reply, answer);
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
        let data = data[start..end].to_vec();
        let answer = move |reply: ReplyData| reply.data(&data);
        self.counters.answer(Held::Reads, reply, answer);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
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
        let end = offset as usize + data.len();
        if node.data.len() < end {
            node.data.resize(end, 0);
        }
        node.data[offset as usize..end].copy_from_slice(data);
        node.attr.size = node.data.len() as u64;
        let written = data.len() as u32;
        let answer = move |reply: ReplyWrite| reply.written(written);
        self.counters.answer(Held::Writes, reply, answer);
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
            let held = (req.request_id(), reply);
            self.counters.fsyncs_until_interrupted.lock().push(held);
        } else {
            self.counters.answer(Held::Fsyncs, reply, ReplyEmpty::ok);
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
        let held = |holds: &mut Holds| holds.holds(Held::Flushes);
        let kept = self
            .counters
            .keep(Held::Flushes, held, reply, ReplyEmpty::ok);
        let Some((reply, _)) = kept else {
            return;
        };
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
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.counters.closes.lock().push((fh.0, true));
        self.counters.open.fetch_sub(1, Ordering::SeqCst);
        let mut nodes = self.nodes.lock();
        let removed = nodes.get(&ino.0).is_some_and(|node| node.attr.nlink == 0);
        if removed && self.counters.free_at_release.load(Ordering::SeqCst) {
            nodes.remove(&ino.0);
        }
        drop(nodes);
        reply.ok();
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        self.counters.dirs_opened.fetch_add(1, Ordering::SeqCst);
        self.counters.open_dirs.fetch_add(1, Ordering::SeqCst);
        let fh = self.last_dir_handle.fetch_add(1, Ordering::SeqCst) + 1;
        if self.counters.snapshot_listings.load(Ordering::SeqCst) {
            self.snapshots.lock().insert(fh, self.entries(ino.0));
        }
        let answer = move |reply: ReplyOpen| reply.opened(FileHandle(fh), FopenFlags::empty());
        self.counters.answer(Held::Opendirs, reply, answer);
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
        self.counters
            .answer(Held::Readdirs, reply, ReplyDirectory::ok);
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
        _security_contexts: &[SecurityContext<'_>],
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
        _security_contexts: &[SecurityContext<'_>],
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

    /// Has the filesystem make the directory `name` in `dir`, through a request that `fuse` never
    /// sees, as when the filesystem makes a node itself: the node's id
    pub(crate) fn make_unseen(&self, dir: u64, name: &[u8]) -> u64 {
        let arg = fuse_mkdir_in {
            mode: S_IFDIR | 0o755,
            umask: 0,
        };
        let args = [arg.as_bytes(), name, b"\0"];
        let (_, reply) = self
            .transport
            .submit(fuse_opcode::FUSE_MKDIR, dir, test_user(), &args)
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

/// A request that a call sends once given up on is interrupted from the start, but not one that
/// drops a lock or flushes a file, as an operation sends to undo or end what it did: the
/// filesystem gets it whole, so that one that acts on interrupts leaves no lock behind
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

/// A rename between two names of one node, as one that changes only the case of a name, reaches
/// a filesystem that asked to be case-insensitive, and replaces nothing. One to the very same
/// name does not
#[test]
fn a_case_insensitive_filesystem_is_asked_to_change_the_case_of_a_name() {
    let mounted = mount_with(CASE_INSENSITIVE, SessionACL::Owner);
    let fuse = &mounted.fuse;
    fuse.mknod(ROOT, b"readme", S_IFREG | 0o644, 0).unwrap();
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    fuse.rename(ROOT, b"readme", ROOT, b"README").unwrap();
    fuse.rename(ROOT, b"dir", ROOT, b"DIR").unwrap();
    // The directory is not taken for one that a rename over it removed
    fuse.mkdir(dir, b"made", 0o755).unwrap();
    fuse.rename(ROOT, b"DIR", ROOT, b"DIR").unwrap();
    assert_eq!(mounted.counters.name_changes.load(Ordering::SeqCst), 2);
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
    // A directory's, given to a regular file that CREATE makes
    let id = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    fuse.remove(ROOT, b"dir").unwrap();
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    assert_eq!(entry.nodeid, id);
    assert_eq!(fuse.file_type(id), S_IFREG);
    assert_eq!(fuse.lookup(id, b"x").unwrap_err(), libc::ENOTDIR);
    // Then to a symlink, and to a directory in another one
    fuse.remove(ROOT, b"file").unwrap();
    assert_eq!(fuse.symlink(ROOT, b"link", b"target").unwrap().nodeid, id);
    assert_eq!(fuse.file_type(id), S_IFLNK);
    let parent = fuse.mkdir(ROOT, b"parent", 0o755).unwrap().nodeid;
    fuse.remove(ROOT, b"link").unwrap();
    assert_eq!(fuse.mkdir(parent, b"dir", 0o755).unwrap().nodeid, id);
    assert_eq!(fuse.parent(id), Ok(parent));
    mounted.finish();
}

/// A node is of the type its attributes last said, as when another program replaces a
/// passthrough's file with one of another type that has the same inode number. A directory
/// known so has no known parent, and may be below any other: none is moved into it
#[test]
fn a_node_is_of_the_type_its_attributes_last_said() {
    let mounted = mount();
    let fuse = &mounted.fuse;
    let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
    let id = fuse.mkdir(a, b"dir", 0o755).unwrap().nodeid;
    *mounted.counters.retyped.lock() = Some((id, FileType::RegularFile));
    assert_eq!(fuse.getattr(id).unwrap().mode & S_IFMT, S_IFREG);
    assert_eq!(fuse.lookup(id, b"x").unwrap_err(), libc::ENOTDIR);
    *mounted.counters.retyped.lock() = Some((id, FileType::Directory));
    let mut arg = fuse_setattr_in::new_zeroed();
    arg.valid = FattrFlags::FATTR_MODE.bits();
    arg.mode = 0o750;
    assert_eq!(fuse.setattr(id, arg).unwrap().mode & S_IFMT, S_IFDIR);
    assert_eq!(fuse.parent(id).unwrap_err(), libc::ENOENT);
    let below = fuse.mkdir(id, b"below", 0o755).unwrap().nodeid;
    let moved = fuse.rename(ROOT, b"a", below, b"a");
    assert_eq!(moved.unwrap_err(), libc::EINVAL);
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
        Asked::Lookup => counters.hold_lookup(name),
        Asked::Getattr => counters.hold_getattr(node),
    }
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| match asked {
            Asked::Lookup => fuse.lookup(dir, name.as_bytes()).map(|entry| entry.attr),
            Asked::Getattr => fuse.getattr(node),
        });
        match asked {
            Asked::Lookup => counters.wait_for_held(Held::Lookup, 1),
            Asked::Getattr => counters.wait_for_held(Held::Getattr, 1),
        }
        let done = meanwhile();
        // Sent last, as one is on a busy mount: an answer is not taken for being noted later
        fuse.getattr(ROOT).unwrap();
        match asked {
            Asked::Lookup => counters.answer_held(Held::Lookup),
            Asked::Getattr => counters.answer_held(Held::Getattr),
        }
        assert_eq!(asking.join().unwrap().unwrap().ino, node);
        done.unwrap()
    })
}

/// A directory with an entry, each of its own user, in a session that answers every user: a
/// third user may remove the entry unless the directory has the sticky bit
fn dir_with_entry(mounted: &TestMount) -> u64 {
    let fuse = &mounted.fuse;
    let dir = fuse.mkdir(ROOT, b"dir", 0o777).unwrap().nodeid;
    let entry = fuse
        .mknod(dir, b"entry", S_IFREG | 0o644, 0)
        .unwrap()
        .nodeid;
    for (node, uid) in [(dir, 1001), (entry, 1002)] {
        let mut arg = fuse_setattr_in::new_zeroed();
        arg.valid = FattrFlags::FATTR_UID.bits();
        arg.uid = uid;
        fuse.setattr(node, arg).unwrap();
    }
    dir
}

fn chmod(fuse: &Fuse, node: u64, mode: u32) -> Result<(), i32> {
    let mut arg = fuse_setattr_in::new_zeroed();
    arg.valid = FattrFlags::FATTR_MODE.bits();
    arg.mode = mode;
    fuse.setattr(node, arg).map(drop)
}

/// What the filesystem answered of a node before its mode was changed, noted only after the
/// change, does not hide a bit that the change set: neither a directory's sticky bit, by which
/// its entries are kept from other users, nor a file's set-user-ID bit, which a write by
/// another user takes away
#[test]
fn an_older_answer_does_not_hide_a_mode_bit_set_since() {
    for asked in [Asked::Lookup, Asked::Getattr] {
        let mounted = mount_with(InitFlags::empty(), SessionACL::All);
        let fuse = &mounted.fuse;
        let dir = dir_with_entry(&mounted);
        answered_late(&mounted, asked, ROOT, "dir", || chmod(fuse, dir, 0o1777));
        let removed = as_caller(non_root_user(), || fuse.remove(dir, b"entry"));
        assert_eq!(removed, Err(libc::EPERM), "{asked:?}");

        let file = fuse
            .mknod(ROOT, b"file", S_IFREG | 0o777, 0)
            .unwrap()
            .nodeid;
        answered_late(&mounted, asked, ROOT, "file", || chmod(fuse, file, 0o4777));
        as_caller(non_root_user(), || fuse.write(file, 0, b"data")).unwrap();
        assert_eq!(
            fuse.getattr(file).unwrap().mode & 0o7777,
            0o777,
            "{asked:?}"
        );
        mounted.finish();
    }
}

/// A filesystem that answers on several threads may get to a GETATTR before a SETATTR that was
/// sent first. Its answer is without the bit that the SETATTR sets, and is not taken over the
/// SETATTR's though noted after it, and its request sent later: the bit is noted as of the
/// request sent last
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn an_answer_given_before_a_mode_bit_was_set_does_not_hide_it() {
    // One thread waits with the SETATTR while the other answers the GETATTR
    let config = Config {
        n_threads: Some(2),
        ..Config::default()
    };
    let mounted = mount_session(InitFlags::empty(), SessionACL::All, config);
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let dir = dir_with_entry(&mounted);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        counters.gate_setattr.store(true, Ordering::SeqCst);
        let setting = scope.spawn(|| chmod(fuse, dir, 0o1777));
        wait_until("the setattr waiting", || {
            counters.gated.load(Ordering::SeqCst)
        });
        counters.hold_getattr(dir);
        let asking = scope.spawn(|| fuse.getattr(dir));
        counters.wait_for_held(Held::Getattr, 1);
        counters.gate_open.store(true, Ordering::SeqCst);
        assert_eq!(setting.join().unwrap(), Ok(()));
        counters.answer_held(Held::Getattr);
        assert_eq!(asking.join().unwrap().unwrap().mode & 0o7777, 0o777);
    });
    let removed = as_caller(non_root_user(), || fuse.remove(dir, b"entry"));
    assert_eq!(removed, Err(libc::EPERM));
    mounted.finish();
}

/// A directory that a LOOKUP finds before the request that made it is answered may have its
/// mode changed by then. What that request answers, noted after the change, is the mode it
/// was made with, and does not hide the bit set since
#[test]
fn what_made_a_node_does_not_hide_a_mode_bit_set_since() {
    let mounted = mount_with(InitFlags::empty(), SessionACL::All);
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    counters.hold(Held::Mkdirs);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let making = scope.spawn(|| fuse.mkdir(ROOT, b"dir", 0o777));
        counters.wait_for_held(Held::Mkdirs, 1);
        counters.hold_no_more(Held::Mkdirs);
        let dir = fuse.lookup(ROOT, b"dir").unwrap().nodeid;
        chmod(fuse, dir, 0o1777).unwrap();
        counters.answer_held(Held::Mkdirs);
        assert_eq!(making.join().unwrap().unwrap().nodeid, dir);
        let entry = fuse.mknod(dir, b"entry", S_IFREG | 0o644, 0).unwrap();
        assert_ne!(entry.attr.uid, non_root_user().uid);
        let removed = as_caller(non_root_user(), || fuse.remove(dir, b"entry"));
        assert_eq!(removed, Err(libc::EPERM));
    });
    mounted.finish();
}

/// What the filesystem answered of a node before the node was removed, noted only once its id
/// was given to a directory, is not taken over what made the directory: the request was sent
/// before
#[test]
fn a_late_answer_does_not_undo_a_directory_given_the_id() {
    let mounted = mount();
    mounted.counters.reuse_ids.store(true, Ordering::SeqCst);
    let fuse = &mounted.fuse;
    let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
    let file = fuse.mknod(a, b"file", S_IFREG | 0o644, 0).unwrap().nodeid;
    let dir = answered_late(&mounted, Asked::Lookup, a, "file", || {
        fuse.remove(a, b"file")?;
        fuse.mkdir(a, b"dir", 0o755)
    });
    assert_eq!(dir.nodeid, file);
    assert_eq!(fuse.parent(file), Ok(a));
    mounted.finish();
}

/// Nor is what it answered of a directory before the directory was removed taken over the
/// regular file given its id
#[test]
fn a_late_answer_does_not_undo_a_file_given_the_id() {
    let mounted = mount();
    mounted.counters.reuse_ids.store(true, Ordering::SeqCst);
    let fuse = &mounted.fuse;
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    let (entry, opened) = answered_late(&mounted, Asked::Getattr, ROOT, "dir", || {
        fuse.remove(ROOT, b"dir")?;
        fuse.create_open(ROOT, b"file", 0o644, true)
    });
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    assert_eq!(entry.nodeid, dir);
    assert_eq!(fuse.file_type(dir), S_IFREG);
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
        counters.hold_lookup("held");
        let (made, linked) = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let removing = scope.spawn(|| fuse.remove(a, b"held"));
            counters.wait_for_held(Held::Lookup, 1);
            let linking = scope.spawn(|| fuse.link(file.nodeid, a, b"link"));
            wait_until("the LINK waiting for the lock of its directory", || {
                fuse.lock_waiters() == 1
            });
            let made = fuse.remove(ROOT, b"file").and_then(|()| match file_type {
                S_IFDIR => fuse.mkdir(b, b"made", 0o755),
                _ => fuse.mknod(b, b"made", file_type | 0o644, 0),
            });
            counters.answer_held(Held::Lookup);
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
    counters.hold_lookup(held_name);
    std::thread::scope(|scope| {
        let first = scope.spawn(first);
        counters.wait_for_held(Held::Lookup, 1);
        let second = scope.spawn(second);
        let started = Instant::now();
        while !second.is_finished() && started.elapsed() < OVERLAP {
            std::thread::yield_now();
        }
        counters.answer_held(Held::Lookup);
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

/// A directory's removal, by RMDIR or by a RENAME over it, waits for a request emptying it, as
/// for the kernel's lock of its inode, and waits with nothing locked, as what it waits for may
/// wait for what it would hold
#[test]
fn a_directory_is_removed_once_the_request_changing_its_entries_is_done() {
    for rename in [false, true] {
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        fuse.mknod(dir, b"entry", S_IFREG | 0o644, 0).unwrap();
        fuse.mkdir(ROOT, b"empty", 0o755).unwrap();
        counters.hold_lookup("entry");
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let emptied = scope.spawn(|| fuse.remove(dir, b"entry"));
            counters.wait_for_held(Held::Lookup, 1);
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
            let made = scope.spawn(|| fuse.mkdir(ROOT, b"made", 0o755));
            wait_until("the root's entries changed meanwhile", || {
                made.is_finished()
            });
            assert!(!removed.is_finished(), "{rename}");
            counters.answer_held(Held::Lookup);
            assert_eq!(emptied.join().unwrap(), Ok(()));
            assert_eq!(removed.join().unwrap(), Ok(()));
            made.join().unwrap().unwrap();
        });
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
    counters.hold(Held::Rmdirs);
    let (made, listed) = std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let removed = scope.spawn(|| fuse.remove(ROOT, b"dir"));
        counters.wait_for_held(Held::Rmdirs, 1);
        let made = scope.spawn(|| fuse.mkdir(dir, b"lost", 0o755));
        let listed = scope.spawn(move || listing.read(0, |_| true).map(drop));
        wait_until("the MKDIR and the listing waiting for its lock", || {
            fuse.lock_waiters() == 2
        });
        counters.hold_no_more(Held::Rmdirs);
        counters.answer_held(Held::Rmdirs);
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
    counters.hold_lookup("x");
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let found = scope.spawn(|| fuse.lookup(a, b"x"));
        counters.wait_for_held(Held::Lookup, 1);
        fuse.rename(a, b"x", b, b"x").unwrap();
        counters.hold(Held::Rmdirs);
        let removed = scope.spawn(|| fuse.remove(b, b"x"));
        counters.wait_for_held(Held::Rmdirs, 1);
        counters.answer_held(Held::Lookup);
        assert_eq!(found.join().unwrap().unwrap().nodeid, x);
        counters.hold_no_more(Held::Rmdirs);
        counters.answer_held(Held::Rmdirs);
        assert_eq!(removed.join().unwrap(), Ok(()));
    });
    assert_eq!(fuse.parent(x), Ok(b));
    assert_eq!(fuse.mkdir(x, b"lost", 0o755).unwrap_err(), libc::ESTALE);
    mounted.finish();
}

#[test]
fn a_files_writes_size_changes_and_syncs_reach_the_filesystem_one_at_a_time() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let (node, file) = (entry.nodeid, opened.unwrap());
    let done = || {
        let done = [&counters.writes, &counters.setattrs, &counters.fsyncs];
        done.map(|count| count.load(Ordering::SeqCst))
    };
    let mut size = fuse_setattr_in::new_zeroed();
    size.valid = FattrFlags::FATTR_SIZE.bits();
    size.size = 50;
    // A write that the filesystem takes its time over: another, a change of size and a sync,
    // which the macOS client sends without waiting for it, wait for it, as for the kernel's lock
    // of the file's inode
    counters.hold(Held::Writes);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let first = scope.spawn(|| fuse.write_with(node, file, 0, b"first"));
        counters.wait_for_held(Held::Writes, 1);
        let later = [
            scope.spawn(|| fuse.write_with(node, file, 100, b"second")),
            scope.spawn(move || fuse.setattr(node, size).map(drop)),
            scope.spawn(|| fuse.fsync_with(node, file)),
        ];
        wait_until("the others waiting for the file's lock", || {
            fuse.lock_waiters() == later.len()
        });
        let meanwhile = done();
        counters.let_held_go();
        assert_eq!(meanwhile, [1, 0, 0]);
        assert_eq!(first.join().unwrap(), Ok(()));
        for later in later {
            assert_eq!(later.join().unwrap(), Ok(()));
        }
    });
    assert_eq!(done(), [2, 1, 1]);
    fuse.close_file(node, file).unwrap();
    mounted.finish();
}

#[test]
fn a_file_is_renamed_linked_or_removed_once_its_write_is_done() {
    for change in ["rename of it", "rename over it", "link", "removal"] {
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
        let (node, file) = (entry.nodeid, opened.unwrap());
        fuse.mknod(ROOT, b"other", S_IFREG | 0o644, 0).unwrap();
        // A write that the filesystem takes its time over: a rename, link or removal of the
        // file, which the macOS client may send meanwhile, waits for it, as for the kernel's
        // lock of the file's inode
        counters.hold(Held::Writes);
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let writing = scope.spawn(|| fuse.write_with(node, file, 0, b"x"));
            counters.wait_for_held(Held::Writes, 1);
            let changing = scope.spawn(|| match change {
                "rename of it" => fuse.rename(ROOT, b"file", ROOT, b"moved"),
                "rename over it" => fuse.rename(ROOT, b"other", ROOT, b"file"),
                "link" => fuse.link(node, ROOT, b"link").map(drop),
                _ => fuse.remove(ROOT, b"file"),
            });
            wait_until(&format!("the {change} waiting for the file's lock"), || {
                fuse.lock_waiters() == 1
            });
            let meanwhile = counters.name_changes.load(Ordering::SeqCst);
            counters.let_held_go();
            assert_eq!(meanwhile, 0, "{change}");
            assert_eq!(writing.join().unwrap(), Ok(()));
            assert_eq!(changing.join().unwrap(), Ok(()), "{change}");
        });
        fuse.close_file(node, file).unwrap();
        mounted.finish();
    }
}

#[test]
fn a_call_given_up_on_as_the_node_it_waits_for_is_unlocked_stops_waiting() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let (node, file) = (entry.nodeid, opened.unwrap());
    // A write that the filesystem takes its time over, and another of the file's, which waits
    // for it
    counters.hold(Held::Writes);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let first = scope.spawn(|| fuse.write_with(node, file, 0, b"first"));
        counters.wait_for_held(Held::Writes, 1);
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
        counters.hold_no_more(Held::Writes);
        counters.answer_held(Held::Writes);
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
    counters.hold_lookup("first");
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let first = scope.spawn(|| fuse.rename(a, b"first", b, b"first"));
        counters.wait_for_held(Held::Lookup, 1);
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
        counters.answer_held(Held::Lookup);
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
    counters.hold(Held::Writes);
    std::thread::scope(|scope| {
        for offset in [0, 1] {
            scope.spawn(move || fuse.write_with(node, file, offset, b"x").unwrap());
        }
        let held = || counters.held(Held::Writes);
        let started = Instant::now();
        while held() < 2 && started.elapsed() < Duration::from_secs(10) {
            std::thread::yield_now();
        }
        let both_held = held() == 2;
        counters.hold_no_more(Held::Writes);
        counters.answer_held(Held::Writes);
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
    fn new() -> Self {
        let mounted = mount_with(InitFlags::empty(), SessionACL::All);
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

    /// Changes of nothing but the mode so far
    fn chmods(&self) -> u64 {
        self.mounted.counters.chmods.load(Ordering::SeqCst)
    }
}

#[test]
fn changes_take_a_files_privileges_away() {
    // The filesystem has them taken away as the kernel does it: by a change of mode, here one
    // for the write and one for each chmod below
    let setid_file = SetidFile::new();
    setid_file.write(non_root_user());
    assert_eq!((setid_file.mode(), setid_file.chmods()), (0o755, 1));
    // Root may keep them through a write or a new size
    setid_file.chmod(0o6755);
    setid_file.write(root());
    setid_file.setattr_as(root(), FattrFlags::FATTR_SIZE, 0);
    assert_eq!((setid_file.mode(), setid_file.chmods()), (0o6755, 2));
    // A write, or a new size, takes the set-user-ID and set-group-ID bits from the file
    setid_file.chmod(0o6755);
    setid_file.write(non_root_user());
    assert_eq!(setid_file.mode(), 0o755);
    setid_file.chmod(0o6755);
    setid_file.setattr_as(non_root_user(), FattrFlags::FATTR_SIZE, 0);
    assert_eq!(setid_file.mode(), 0o755);
    // A new owner does, whoever asks
    setid_file.chmod(0o6755);
    setid_file.setattr_as(root(), FattrFlags::FATTR_UID, 0);
    assert_eq!(setid_file.mode(), 0o755);
    // Set-group-ID on a file that its group cannot execute is not a privilege, and stays
    setid_file.chmod(0o2644);
    setid_file.setattr_as(root(), FattrFlags::FATTR_UID, 0);
    assert_eq!(setid_file.mode(), 0o2644);
    // A mode set along with the owner is the one the file gets
    let owner_and_mode = FattrFlags::FATTR_UID | FattrFlags::FATTR_MODE;
    setid_file.setattr_as(root(), owner_and_mode, 0o4755);
    assert_eq!(setid_file.mode(), 0o4755);
    let SetidFile {
        mounted,
        node,
        file,
    } = setid_file;
    mounted.fuse.close_file(node, file).unwrap();
    mounted.finish();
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
    mounted.counters.hold(Held::Flushes);
    fuse.close_file_no_wait(entry.nodeid, opened.unwrap());
    mounted.counters.wait_for_held(Held::Flushes, 1);
    await_releases(fuse);
    assert_eq!(mounted.open_handles(), 1);
    mounted.counters.hold_no_more(Held::Flushes);
    mounted.counters.answer_held(Held::Flushes);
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
    mounted.counters.hold(Held::Flushes);
    fuse.shutdown();
    mounted.counters.wait_for_held(Held::Flushes, 1);
    assert_eq!(mounted.open_handles(), 1);
    assert!(!mounted.counters.destroyed.load(Ordering::SeqCst));
    mounted.counters.answer_held(Held::Flushes);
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
    counters.hold(Held::Fsyncs);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let sweep = scope.spawn(|| fuse.release_idle(Duration::ZERO));
        counters.wait_for_held(Held::Fsyncs, 1);
        // A COMMIT that comes meanwhile finds the handle, which is where the filesystem may
        // hold what was written: it is answered only once the filesystem has synced through
        // it, after the first sync, as the file is locked meanwhile
        let commit = scope.spawn(|| fuse.fsync_cached(entry.nodeid));
        wait_until("the COMMIT waiting for the file's lock", || {
            fuse.lock_waiters() == 1 || commit.is_finished()
        });
        counters.hold_no_more(Held::Fsyncs);
        counters.answer_held(Held::Fsyncs);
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
    counters.hold(Held::Writes);
    std::thread::scope(|scope| {
        let writing = scope.spawn(|| fuse.write_with(node, file, 5, b"world"));
        counters.wait_for_held(Held::Writes, 1);
        // The handles going idle meanwhile are let go without waiting for it: but for the
        // file's, which is left to be synced
        let sweep = scope.spawn(|| fuse.release_idle(Duration::ZERO));
        let started = Instant::now();
        while !sweep.is_finished() && started.elapsed() < Duration::from_secs(10) {
            std::thread::yield_now();
        }
        let swept = (sweep.is_finished(), fsyncs());
        counters.hold_no_more(Held::Writes);
        counters.answer_held(Held::Writes);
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

/// A READDIR that opens a directory as it is removed reads nothing once it is, and keeps no
/// handle of it, though the filesystem gives the id to a new directory, noted before the removal
/// is or after. One begun on the new directory reads it, and is kept, though begun before the
/// removal is noted: the removal counts once
#[test]
fn a_listing_opened_as_its_directory_is_removed_is_not_kept() {
    for made_first in [false, true] {
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        counters.hold(Held::Opendirs);
        let id = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            let listed = scope.spawn(|| {
                let mut listing = fuse.listing(dir, 0)?;
                listing.read(0, |_| true)?;
                listing.keep();
                Ok(())
            });
            counters.wait_for_held(Held::Opendirs, 1);
            counters.hold_no_more(Held::Opendirs);
            if made_first {
                counters.hold(Held::Rmdirs);
            }
            let removed = scope.spawn(|| fuse.remove(ROOT, b"dir"));
            if made_first {
                counters.wait_for_held(Held::Rmdirs, 1);
                counters.hold_no_more(Held::Rmdirs);
            } else {
                wait_until("the removal answered", || removed.is_finished());
            }
            assert_eq!(fuse.mkdir(other, b"made", 0o755).unwrap().nodeid, dir);
            let mut new = fuse.listing(dir, 0).unwrap();
            counters.answer_held(Held::Rmdirs);
            assert_eq!(removed.join().unwrap(), Ok(()));
            counters.answer_held(Held::Opendirs);
            assert_eq!(listed.join().unwrap(), Err(libc::ESTALE), "{made_first}");
            let read = new.read(0, |_| true).map(|(entries, _)| entries.len());
            assert_eq!(read, Ok(2), "{made_first}");
            new.keep();
            new.id
        });
        assert_eq!(fuse.listing(dir, id).unwrap().id, id, "{made_first}");
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0, "{made_first}");
        mounted.finish();
    }
}

/// A directory that a LOOKUP finds before the MKDIR that made it is answered is the one made: a
/// listing of it opened meanwhile reads on once the MKDIR is answered, and is kept
#[test]
fn a_directory_found_before_its_making_is_answered_is_the_one_made() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    counters.hold(Held::Mkdirs);
    let (dir, id) = std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let making = scope.spawn(|| fuse.mkdir(ROOT, b"dir", 0o755));
        counters.wait_for_held(Held::Mkdirs, 1);
        counters.hold_no_more(Held::Mkdirs);
        let dir = fuse.lookup(ROOT, b"dir").unwrap().nodeid;
        let mut listing = fuse.listing(dir, 0).unwrap();
        counters.answer_held(Held::Mkdirs);
        assert_eq!(making.join().unwrap().unwrap().nodeid, dir);
        let read = listing.read(0, |_| true).map(|(entries, _)| entries.len());
        assert_eq!(read, Ok(2));
        listing.keep();
        (dir, listing.id)
    });
    assert_eq!(fuse.listing(dir, id).unwrap().id, id);
    assert_eq!(fuse.parent(dir), Ok(ROOT));
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// A directory made with the id of one being removed, and found by a LOOKUP before either
/// request is answered, is not the one removed, whichever is answered first: a listing of it
/// opened meanwhile reads on, and is kept
#[test]
fn a_directory_found_as_it_is_made_with_the_id_of_one_being_removed_is_not_removed() {
    for made_first in [true, false] {
        let mounted = mount();
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
        let id = std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            counters.hold(Held::Rmdirs);
            let removing = scope.spawn(|| fuse.remove(ROOT, b"dir"));
            counters.wait_for_held(Held::Rmdirs, 1);
            counters.hold_no_more(Held::Rmdirs);
            counters.hold(Held::Mkdirs);
            let making = scope.spawn(|| fuse.mkdir(other, b"made", 0o755));
            counters.wait_for_held(Held::Mkdirs, 1);
            counters.hold_no_more(Held::Mkdirs);
            assert_eq!(fuse.lookup(other, b"made").unwrap().nodeid, dir);
            let mut listing = fuse.listing(dir, 0).unwrap();
            if made_first {
                counters.answer_held(Held::Mkdirs);
                wait_until("the making answered", || making.is_finished());
            }
            counters.answer_held(Held::Rmdirs);
            assert_eq!(removing.join().unwrap(), Ok(()));
            counters.answer_held(Held::Mkdirs);
            assert_eq!(making.join().unwrap().unwrap().nodeid, dir);
            let read = listing.read(0, |_| true).map(|(entries, _)| entries.len());
            assert_eq!(read, Ok(2), "{made_first}");
            listing.keep();
            listing.id
        });
        assert_eq!(fuse.listing(dir, id).unwrap().id, id, "{made_first}");
        assert_eq!(fuse.parent(dir), Ok(other), "{made_first}");
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0, "{made_first}");
        mounted.finish();
    }
}

/// A directory found elsewhere than one with its id is being removed from is another, made with
/// the id, as the one being removed does not leave its directory meanwhile. So a listing kept of
/// that one is not kept on for it: its handle is released before either request is answered, and
/// its verifier then begins a listing of the new directory
#[test]
fn a_listing_is_not_kept_on_for_a_directory_given_the_id_of_one_being_removed() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    counters.reuse_ids.store(true, Ordering::SeqCst);
    let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    let kept = keep_listing(fuse, dir);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        counters.hold(Held::Rmdirs);
        let removing = scope.spawn(|| fuse.remove(ROOT, b"dir"));
        counters.wait_for_held(Held::Rmdirs, 1);
        counters.hold_no_more(Held::Rmdirs);
        counters.hold(Held::Mkdirs);
        let making = scope.spawn(|| fuse.mkdir(other, b"made", 0o755));
        counters.wait_for_held(Held::Mkdirs, 1);
        counters.hold_no_more(Held::Mkdirs);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 1);
        assert_eq!(fuse.lookup(other, b"made").unwrap().nodeid, dir);
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
        counters.answer_held(Held::Rmdirs);
        assert_eq!(removing.join().unwrap(), Ok(()));
        counters.answer_held(Held::Mkdirs);
        assert_eq!(making.join().unwrap().unwrap().nodeid, dir);
    });
    assert_ne!(fuse.listing(dir, kept).unwrap().id, kept);
    assert_eq!(fuse.parent(dir), Ok(other));
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// A directory whose removal failed is no longer being removed. Found elsewhere before the
/// RENAME that moves it there is answered, it is the one moved, and its listing is kept on
#[test]
fn a_directory_moved_once_its_removal_failed_keeps_its_listing() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let other = fuse.mkdir(ROOT, b"other", 0o755).unwrap().nodeid;
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    fuse.mknod(dir, b"entry", S_IFREG | 0o644, 0).unwrap();
    assert_eq!(fuse.remove(ROOT, b"dir"), Err(libc::ENOTEMPTY));
    let kept = keep_listing(fuse, dir);
    counters.hold(Held::Renames);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let moving = scope.spawn(|| fuse.rename(ROOT, b"dir", other, b"moved"));
        counters.wait_for_held(Held::Renames, 1);
        counters.hold_no_more(Held::Renames);
        assert_eq!(fuse.lookup(other, b"moved").unwrap().nodeid, dir);
        counters.answer_held(Held::Renames);
        assert_eq!(moving.join().unwrap(), Ok(()));
    });
    assert_eq!(fuse.listing(dir, kept).unwrap().id, kept);
    assert_eq!(fuse.parent(dir), Ok(other));
    await_releases(fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// Reads a listing of `dir` and keeps it, as a READDIR does. Returns its verifier
fn keep_listing(fuse: &Fuse, dir: u64) -> u64 {
    let mut listing = fuse.listing(dir, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    listing.keep();
    listing.id
}

/// A directory that the filesystem makes itself, with the id of one being removed, and that only a
/// LOOKUP sent before the removal was answered finds, is taken for the removed one, whether that
/// answer is noted before the removal is or after: until a LOOKUP sent since finds it. One that a
/// request makes is new whatever the order: see
/// `a_listing_opened_as_its_directory_is_removed_is_not_kept`
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_directory_made_unseen_with_the_id_of_one_being_removed_is_found_by_the_next_lookup() {
    for noted_first in [true, false] {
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
            *counters.gated_name.lock() = Some("made".into());
            let finding = scope.spawn(|| fuse.lookup(other, b"made"));
            wait_until("the lookup waiting", || {
                counters.gated.load(Ordering::SeqCst)
            });
            counters.hold(Held::Rmdirs);
            let removing = scope.spawn(|| fuse.remove(ROOT, b"dir"));
            counters.wait_for_held(Held::Rmdirs, 1);
            counters.hold_no_more(Held::Rmdirs);
            assert_eq!(mounted.make_unseen(other, b"made"), dir);
            if noted_first {
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir);
                counters.answer_held(Held::Rmdirs);
                assert_eq!(removing.join().unwrap(), Ok(()));
            } else {
                counters.answer_held(Held::Rmdirs);
                assert_eq!(removing.join().unwrap(), Ok(()));
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir);
            }
        });
        let listed = || {
            let listed = fuse.read_dir(dir, 0, |_| true);
            listed.map(|(entries, _)| entries.len())
        };
        assert_eq!(listed(), Err(libc::ESTALE), "{noted_first}");
        assert_eq!(fuse.parent(dir), Ok(ROOT), "{noted_first}");
        assert_eq!(fuse.lookup(other, b"made").unwrap().nodeid, dir);
        assert_eq!(listed(), Ok(2), "{noted_first}");
        let looked = fuse.lookup(dir, b"nothing").map(drop);
        assert_eq!(looked, Err(libc::ENOENT), "{noted_first}");
        assert_eq!(fuse.parent(dir), Ok(other), "{noted_first}");
        // Its RELEASEDIR may be read by the other thread, which await_releases does not wait for
        wait_until("the listing released", || {
            counters.open_dirs.load(Ordering::SeqCst) == 0
        });
        mounted.finish();
    }
}

/// A LOOKUP that finds a directory in the one it is being removed from, sent once that was
/// locked for the removal and answered before the RMDIR, finds the removed directory, though it was
/// known to be elsewhere, as the filesystem moved it itself: it stays removed, whether that answer
/// is noted before the removal is or after, and keeps that directory for its parent. The removal's
/// own LOOKUP is answered after a client's GETATTR, so that its answer is not taken
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_directory_found_where_it_is_being_removed_from_stays_removed() {
    for noted_first in [true, false] {
        // One thread waits with the removal's LOOKUP while the other answers the rest
        let config = Config {
            n_threads: Some(2),
            ..Config::default()
        };
        let mounted = mount_session(InitFlags::empty(), SessionACL::Owner, config);
        let (fuse, counters) = (&mounted.fuse, &mounted.counters);
        let a = fuse.mkdir(ROOT, b"a", 0o755).unwrap().nodeid;
        let b = fuse.mkdir(ROOT, b"b", 0o755).unwrap().nodeid;
        let dir = fuse.mkdir(a, b"dir", 0o755).unwrap().nodeid;
        mounted.rename_unseen(a, b"dir", b);
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            *counters.gated_name.lock() = Some("dir".into());
            let removing = scope.spawn(|| fuse.remove(b, b"dir"));
            wait_until("the removal's lookup waiting", || {
                counters.gated.load(Ordering::SeqCst)
            });
            assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFDIR);
            counters.hold_lookup("dir");
            let finding = scope.spawn(|| fuse.lookup(b, b"dir"));
            counters.wait_for_held(Held::Lookup, 1);
            counters.hold(Held::Rmdirs);
            counters.gate_open.store(true, Ordering::SeqCst);
            counters.wait_for_held(Held::Rmdirs, 1);
            counters.hold_no_more(Held::Rmdirs);
            if noted_first {
                counters.answer_held(Held::Lookup);
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir);
                counters.answer_held(Held::Rmdirs);
                assert_eq!(removing.join().unwrap(), Ok(()));
            } else {
                counters.answer_held(Held::Rmdirs);
                assert_eq!(removing.join().unwrap(), Ok(()));
                counters.answer_held(Held::Lookup);
                assert_eq!(finding.join().unwrap().unwrap().nodeid, dir);
            }
        });
        let made_in = fuse.mkdir(dir, b"x", 0o755).map(drop);
        assert_eq!(made_in, Err(libc::ESTALE), "{noted_first}");
        assert_eq!(fuse.parent(dir), Ok(b), "{noted_first}");
        mounted.finish();
    }
}

/// A LOOKUP sent once a directory was removed, that finds a new directory given its id where it
/// was, finds the new one, though attributes answered to a request sent after it, which may be of
/// the removed one, are noted first
#[test]
fn a_directory_found_where_one_was_removed_with_its_id_is_new_whatever_is_noted_first() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    counters.reuse_ids.store(true, Ordering::SeqCst);
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    fuse.remove(ROOT, b"dir").unwrap();
    assert_eq!(mounted.make_unseen(ROOT, b"dir"), dir);
    counters.hold_lookup("dir");
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let found = scope.spawn(|| fuse.lookup(ROOT, b"dir"));
        counters.wait_for_held(Held::Lookup, 1);
        assert_eq!(fuse.getattr(dir).unwrap().mode & S_IFMT, S_IFDIR);
        counters.answer_held(Held::Lookup);
        assert_eq!(found.join().unwrap().unwrap().nodeid, dir);
    });
    fuse.mkdir(dir, b"x", 0o755).unwrap();
    assert_eq!(fuse.parent(dir), Ok(ROOT));
    mounted.finish();
}

/// Where a directory given a removed one's id is goes by the LOOKUP sent last, whatever is noted
/// first: here one made in another directory, which the filesystem then moves, found where it was
/// by a LOOKUP sent before the move, and where it went by one sent after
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
        assert_eq!(mounted.make_unseen(a, b"new"), dir, "{case}");
        std::thread::scope(|scope| {
            let _answer = OnDrop(|| counters.let_held_go());
            counters.hold_lookup("new");
            let before = scope.spawn(|| fuse.lookup(a, b"new"));
            counters.wait_for_held(Held::Lookup, 1);
            mounted.rename_unseen(a, b"new", b);
            *counters.gated_name.lock() = Some("new".into());
            let after = scope.spawn(|| fuse.lookup(b, b"new"));
            wait_until("the lookup waiting", || {
                counters.gated.load(Ordering::SeqCst)
            });
            if before_first {
                counters.answer_held(Held::Lookup);
                assert_eq!(before.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(after.join().unwrap().unwrap().nodeid, dir, "{case}");
            } else {
                counters.gate_open.store(true, Ordering::SeqCst);
                assert_eq!(after.join().unwrap().unwrap().nodeid, dir, "{case}");
                counters.answer_held(Held::Lookup);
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

/// Shutting down releases the listings' handles before it closes the connection, as
/// `close_listings` does: one that a READDIR holds between its reads is read through no more,
/// nor released again, but one that the filesystem is reading through is left to its READDIR
#[test]
fn listings_are_released_at_shutdown_but_not_under_their_reads() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let dir = fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    let mut listing = fuse.listing(dir, 0).unwrap();
    listing.read(0, |_| true).unwrap();
    counters.hold(Held::Readdirs);
    std::thread::scope(|scope| {
        let _let_go = OnDrop(|| counters.let_held_go());
        let reading = scope.spawn(|| fuse.listing(ROOT, 0)?.read(0, |_| true).map(drop));
        counters.wait_for_held(Held::Readdirs, 1);
        fuse.close_listings();
        await_releases(fuse);
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 1);
        counters.let_held_go();
        assert_eq!(reading.join().unwrap(), Ok(()));
    });
    let readdirs = counters.readdirs.load(Ordering::SeqCst);
    assert_eq!(listing.read(0, |_| true).map(drop), Err(libc::ENOTCONN));
    assert_eq!(counters.readdirs.load(Ordering::SeqCst), readdirs);
    listing.keep();
    drop(listing);
    await_releases(fuse);
    // Each released once: a second release would wrap the count
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    mounted.finish();
}

/// What the filesystem is asked through a handle as the session shuts down is still answered,
/// and the handle is flushed and released only then, by the call that asked: a cached handle,
/// and a listing's
#[test]
fn a_handle_in_use_as_the_session_shuts_down_is_released_once_answered() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
    counters.hold(Held::Writes);
    counters.hold(Held::Readdirs);
    std::thread::scope(|scope| {
        let _let_go = OnDrop(|| counters.let_held_go());
        // Through a handle that is cached
        let writing = scope.spawn(|| fuse.write(entry.nodeid, 0, b"hello"));
        // Of its first entry alone: once shut down, another READDIR would be refused
        let reading = scope.spawn(|| fuse.listing(ROOT, 0)?.read(0, |_| false).map(drop));
        counters.wait_for_held(Held::Writes, 1);
        counters.wait_for_held(Held::Readdirs, 1);
        let submitted = mounted.transport().submitted();
        fuse.shutdown();
        // Neither a flush nor a release is sent under the requests
        assert_eq!(mounted.transport().submitted(), submitted);
        counters.let_held_go();
        assert_eq!(writing.join().unwrap(), Ok(()));
        assert_eq!(reading.join().unwrap(), Ok(()));
    });
    mounted.finish();
}

/// A directory whose open the filesystem answers only once the session shuts down is released
/// all the same, before the filesystem is destroyed: the session waits for its release
#[test]
fn a_directory_opened_as_the_session_shuts_down_is_released() {
    let mounted = mount();
    let (fuse, counters) = (&mounted.fuse, &mounted.counters);
    counters.hold(Held::Opendirs);
    std::thread::scope(|scope| {
        let _answer = OnDrop(|| counters.let_held_go());
        let listing = scope.spawn(|| fuse.listing(ROOT, 0).map(drop));
        counters.wait_for_held(Held::Opendirs, 1);
        fuse.shutdown();
        counters.answer_held(Held::Opendirs);
        // Its READDIR was told of the handle, to release it: no listing is kept any more
        assert_eq!(listing.join().unwrap(), Err(libc::ENOTCONN));
    });
    mounted.finish();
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
    // Nor is the node that LINK, or MKNOD for OPEN's create without CREATE, answered with of
    // another type than they make, which the kernel fails likewise
    assert_eq!(
        fuse.link(fifo.nodeid, ROOT, b"link").unwrap_err(),
        libc::EIO
    );
    mounted.counters.no_create.store(true, Ordering::SeqCst);
    let created = fuse.create_open(ROOT, b"made-file", 0o644, true);
    assert_eq!(created.unwrap_err(), libc::EIO);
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
