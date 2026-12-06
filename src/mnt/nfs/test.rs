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
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use parking_lot::Mutex;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

use super::fuse::Fuse;
use super::fuse::ROOT;
use super::fuse::as_caller;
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
use crate::KernelConfig;
use crate::LockOwner;
use crate::MountOption;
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
use crate::Session;
use crate::SessionACL;
use crate::TimeOrNow;
use crate::WriteFlags;
use crate::channel::Channel;
use crate::dev_fuse::DevFuse;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::fuse_abi::fuse_mkdir_in;
use crate::ll::fuse_abi::fuse_opcode;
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
    pub(crate) fsyncs: AtomicU64,
    /// Size changes that came with a file handle, as ftruncate's do
    pub(crate) truncates_with_handle: AtomicU64,
    pub(crate) destroyed: AtomicBool,
}

/// Just enough of a filesystem to answer what the NFS procedures send
#[derive(Debug)]
pub(crate) struct MemFs {
    nodes: Mutex<HashMap<u64, Node>>,
    next_ino: AtomicU64,
    counters: Arc<Counters>,
}

impl MemFs {
    pub(crate) fn new(counters: Arc<Counters>) -> Self {
        let fs = MemFs {
            nodes: Mutex::default(),
            next_ino: AtomicU64::new(2),
            counters,
        };
        let root = fs.node(1, 1, FileType::Directory, 0o755);
        fs.nodes.lock().insert(1, root);
        fs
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
        }
    }

    fn add(&self, parent: u64, name: &OsStr, kind: FileType, perm: u16) -> Result<FileAttr, Errno> {
        let mut nodes = self.nodes.lock();
        let dir = nodes.get(&parent).ok_or(Errno::ENOENT)?;
        if dir.children.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        let ino = self.next_ino.fetch_add(1, Ordering::SeqCst);
        let mut node = self.node(ino, parent, kind, perm);
        node.direct = name.as_bytes().starts_with(b"direct");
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
            .and_then(|p| p.children.get(name))
            .ok_or(Errno::ENOENT)?;
        let node = &nodes[&ino];
        match (dir, node.attr.kind == FileType::Directory) {
            (true, false) => return Err(Errno::ENOTDIR),
            (false, true) => return Err(Errno::EISDIR),
            (true, true) if !node.children.is_empty() => return Err(Errno::ENOTEMPTY),
            _ => {}
        }
        nodes.get_mut(&parent).unwrap().children.remove(name);
        Ok(())
    }
}

impl Filesystem for MemFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        // Small, so that a large NFS write must be split
        config.set_max_write(4096).unwrap();
        Ok(())
    }

    fn destroy(&self) {
        self.counters.destroyed.store(true, Ordering::SeqCst);
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let nodes = self.nodes.lock();
        match nodes
            .get(&parent.0)
            .and_then(|p| p.children.get(name))
            .map(|ino| nodes[ino].attr)
        {
            Some(attr) => reply.entry(&TTL, &attr, Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.nodes.lock().get(&ino.0) {
            Some(node) => reply.attr(&TTL, &node.attr),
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
        if size.is_some() && fh.is_some() {
            self.counters
                .truncates_with_handle
                .fetch_add(1, Ordering::SeqCst);
        }
        let mut nodes = self.nodes.lock();
        let Some(node) = nodes.get_mut(&ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let time = |t: TimeOrNow| match t {
            TimeOrNow::SpecificTime(t) => t,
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
        reply: ReplyEntry,
    ) {
        match self.add(parent.0, name, FileType::Directory, (mode & 0o7777) as u16) {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        match self.remove(parent.0, name, false) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        match self.remove(parent.0, name, true) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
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
            Err(e) => reply.error(e),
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
        let mut nodes = self.nodes.lock();
        let Some(ino) = nodes
            .get_mut(&parent.0)
            .and_then(|p| p.children.remove(name))
        else {
            reply.error(Errno::ENOENT);
            return;
        };
        nodes
            .get_mut(&newparent.0)
            .unwrap()
            .children
            .insert(newname.to_owned(), ino);
        nodes.get_mut(&ino).unwrap().parent = newparent.0;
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
        let needs = match access {
            libc::O_RDONLY => 0o400,
            libc::O_WRONLY => 0o200,
            _ => 0o600,
        };
        if node.attr.perm & needs != needs {
            reply.error(Errno::EACCES);
            return;
        }
        self.counters.open.fetch_add(1, Ordering::SeqCst);
        reply.opened(FileHandle(ino.0), direct_io(node.direct));
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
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
        reply.data(&data[start..end]);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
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
        reply.written(data.len() as u32);
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        self.counters.fsyncs.fetch_add(1, Ordering::SeqCst);
        reply.ok();
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.counters.open.fetch_sub(1, Ordering::SeqCst);
        reply.ok();
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let nodes = self.nodes.lock();
        let node = &nodes[&ino.0];
        let mut entries = vec![
            (ino.0, FileType::Directory, OsString::from(".")),
            (node.parent, FileType::Directory, OsString::from("..")),
        ];
        for (name, child) in &node.children {
            entries.push((*child, nodes[child].attr.kind, name.clone()));
        }
        for (i, (ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(ino), i as u64 + 1, kind, &name) {
                break;
            }
        }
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
        match self.add(
            parent.0,
            name,
            FileType::RegularFile,
            (mode & 0o7777) as u16,
        ) {
            Ok(attr) => {
                self.counters.open.fetch_add(1, Ordering::SeqCst);
                reply.created(
                    &TTL,
                    &attr,
                    Generation(0),
                    FileHandle(attr.ino.0),
                    direct_io(name.as_bytes().starts_with(b"direct")),
                );
            }
            Err(e) => reply.error(e),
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
        let mut nodes = self.nodes.lock();
        if nodes[&newparent.0].children.contains_key(newname) {
            return reply.error(Errno::EEXIST);
        }
        let node = nodes.get_mut(&ino.0).unwrap();
        node.attr.nlink += 1;
        let attr = node.attr;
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
        // S_IFMT, S_IFIFO and S_IFCHR, whose type differs between platforms
        let kind = match mode & 0o170000 {
            0o010000 => FileType::NamedPipe,
            0o020000 => FileType::CharDevice,
            _ => return reply.error(Errno::EINVAL),
        };
        match self.add(parent.0, name, kind, (mode & 0o7777) as u16) {
            Ok(mut attr) => {
                attr.rdev = rdev;
                self.nodes.lock().get_mut(&attr.ino.0).unwrap().attr.rdev = rdev;
                reply.entry(&TTL, &attr, Generation(0));
            }
            Err(e) => reply.error(e),
        }
    }

    /// Writing needs a write bit; nothing else is refused
    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        let perm = self.nodes.lock()[&ino.0].attr.perm;
        if mask.contains(AccessFlags::W_OK) && perm & 0o222 == 0 {
            reply.error(Errno::EACCES);
        } else {
            reply.ok();
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        reply.statfs(100, 50, 40, 10, 5, 512, NAME_MAX, 4096);
    }
}

fn direct_io(direct: bool) -> FopenFlags {
    if direct {
        FopenFlags::FOPEN_DIRECT_IO
    } else {
        FopenFlags::empty()
    }
}

/// Not the usual 255, to tell it from a default
pub(crate) const NAME_MAX: u32 = 1000;

/// A session on a `MemFs` over the in-process transport, with INIT answered
pub(crate) struct Mounted {
    pub(crate) fuse: Fuse,
    pub(crate) counters: Arc<Counters>,
    background: BackgroundSession,
}

/// The user running the tests, whom requests carry unless a test says otherwise
pub(crate) fn me() -> Caller {
    Caller {
        uid: nix::unistd::geteuid().as_raw(),
        gid: nix::unistd::getegid().as_raw(),
    }
}

pub(crate) fn mount() -> Mounted {
    let transport = Arc::new(Transport::default());
    let fuse = Fuse::new(transport.clone(), me());
    let init = fuse.start_init().unwrap();
    let counters = Arc::new(Counters::default());
    let device = Arc::new(DevFuse::from_transport(transport).unwrap());
    // Owner: the requests carry the mounting user's ids, which this checks
    let session = Session::from_channel(
        MemFs::new(counters.clone()),
        Channel::new(device),
        SessionACL::Owner,
        Config::default(),
    )
    .unwrap();
    let background = session.spawn().unwrap();
    fuse.finish_init(&init).unwrap();
    Mounted {
        fuse,
        counters,
        background,
    }
}

impl Mounted {
    fn open(&self) -> u64 {
        self.counters.open.load(Ordering::SeqCst)
    }

    /// Ends the session, checking that every file handle was released
    pub(crate) fn finish(self) {
        self.fuse.shutdown();
        self.background.join().unwrap();
        assert!(self.counters.destroyed.load(Ordering::SeqCst));
        assert_eq!(self.counters.open.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn names_and_attributes() {
    let m = mount();
    let fuse = &m.fuse;
    assert_eq!(fuse.getattr(ROOT).unwrap().ino, ROOT);
    let arg = fuse_mkdir_in {
        mode: 0o750,
        umask: 0,
    };
    let dir = fuse
        .make(
            fuse_opcode::FUSE_MKDIR,
            ROOT,
            &[arg.as_bytes(), b"dir", b"\0"],
        )
        .unwrap();
    assert_eq!(dir.attr.mode & 0o7777, 0o750);
    assert_eq!(fuse.lookup(ROOT, b"dir").unwrap().nodeid, dir.nodeid);
    assert_eq!(fuse.lookup(ROOT, b"missing").unwrap_err(), libc::ENOENT);
    // ".." is answered from the parents looked up, as FUSE filesystems need not
    assert_eq!(fuse.resolve(dir.nodeid, b"..").unwrap(), ROOT);
    assert_eq!(fuse.resolve(dir.nodeid, b".").unwrap(), dir.nodeid);
    // A directory moved has its new parent recorded
    let other = fuse
        .make(
            fuse_opcode::FUSE_MKDIR,
            ROOT,
            &[arg.as_bytes(), b"other", b"\0"],
        )
        .unwrap();
    let sub = fuse
        .make(
            fuse_opcode::FUSE_MKDIR,
            dir.nodeid,
            &[arg.as_bytes(), b"sub", b"\0"],
        )
        .unwrap();
    assert_eq!(fuse.resolve(sub.nodeid, b"..").unwrap(), dir.nodeid);
    fuse.rename(dir.nodeid, b"sub", other.nodeid, b"sub")
        .unwrap();
    assert_eq!(fuse.resolve(sub.nodeid, b"..").unwrap(), other.nodeid);
    let fifo = fuse.mknod(dir.nodeid, b"fifo", 0o010644, 0).unwrap();
    let mut arg = fuse_setattr_in::new_zeroed();
    arg.valid = FattrFlags::FATTR_MODE.bits();
    arg.mode = 0o444;
    assert_eq!(
        fuse.setattr(fifo.nodeid, &arg).unwrap().mode & 0o7777,
        0o444
    );
    // ACCESS bits, as the filesystem answers FUSE_ACCESS: no MODIFY or EXTEND without a write
    // bit, and DELETE always, as that is the directory's to decide
    assert_eq!(fuse.granted_access(fifo.nodeid, 0x3f).unwrap(), 0x33);
    assert_eq!(fuse.statfs(ROOT).unwrap().namelen, NAME_MAX);
    m.finish();
}

#[test]
fn reads_and_writes_are_split_to_fuse_sizes() {
    let m = mount();
    let fuse = &m.fuse;
    // The handle FUSE_CREATE opens, which writes past the file's mode
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o444, true).unwrap();
    let (fh, flags) = opened.unwrap();
    let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
    fuse.write_with(entry.nodeid, fh, flags, 0, &data).unwrap();
    assert_eq!(m.counters.largest_write.load(Ordering::SeqCst), 4096);
    let (read, eof) = fuse.read_with(entry.nodeid, fh, flags, 9000, 5000).unwrap();
    assert_eq!((&read[..], eof), (&data[9000..], true));
    fuse.fsync_with(entry.nodeid, fh).unwrap();
    assert_eq!(m.counters.fsyncs.load(Ordering::SeqCst), 1);
    fuse.close_file_checked(entry.nodeid, fh, flags).unwrap();
    // Without write permission, a new handle cannot write
    assert_eq!(fuse.write(entry.nodeid, 0, b"x").unwrap_err(), libc::EACCES);
    let fh = fuse.open_file(entry.nodeid, libc::O_RDONLY).unwrap();
    fuse.close_file(entry.nodeid, fh, libc::O_RDONLY);
    m.finish();
}

#[test]
fn short_reads_of_direct_io_handles_are_not_the_end() {
    let m = mount();
    let fuse = &m.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"direct", 0o644, true).unwrap();
    let (fh, flags) = opened.unwrap();
    let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    fuse.write_with(entry.nodeid, fh, flags, 0, &data).unwrap();
    // Read 1000 bytes at a time, and to the end: an empty read
    assert_eq!(
        fuse.read_with(entry.nodeid, fh, flags, 0, 5000).unwrap(),
        (data.clone(), true)
    );
    assert_eq!(
        fuse.read_with(entry.nodeid, fh, flags, 500, 2000).unwrap(),
        (data[500..2500].to_vec(), false)
    );
    // Another open, which this filesystem gives the same fh: the first one's release leaves
    // it direct
    let again = fuse.open_file(entry.nodeid, libc::O_RDONLY).unwrap();
    assert_eq!(again, fh);
    fuse.close_file(entry.nodeid, fh, flags);
    assert_eq!(
        fuse.read_with(entry.nodeid, again, libc::O_RDONLY, 0, 5000)
            .unwrap(),
        (data.clone(), true)
    );
    fuse.close_file(entry.nodeid, again, libc::O_RDONLY);
    // The same through a handle opened for reading
    assert_eq!(fuse.read(entry.nodeid, 0, 5000).unwrap(), (data, true));
    m.finish();
}

#[test]
fn handles_for_io_without_an_open_are_kept_while_used() {
    let m = mount();
    let fuse = &m.fuse;
    let (entry, opened) = fuse.create_open(ROOT, b"file", 0o644, true).unwrap();
    let (fh, flags) = opened.unwrap();
    fuse.close_file(entry.nodeid, fh, flags);
    // One to write and one to read, opened as needed and then kept
    fuse.write(entry.nodeid, 0, b"hello").unwrap();
    assert_eq!(
        fuse.read(entry.nodeid, 0, 100).unwrap(),
        (b"hello".to_vec(), true)
    );
    fuse.fsync(entry.nodeid).unwrap();
    fuse.release_idle(Duration::from_secs(60));
    // Each release is answered before a later request is
    fuse.getattr(ROOT).unwrap();
    assert_eq!(m.open(), 2);
    fuse.release_idle(Duration::ZERO);
    fuse.getattr(ROOT).unwrap();
    assert_eq!(m.open(), 0);
    // Shutting down releases those still kept
    fuse.read(entry.nodeid, 0, 1).unwrap();
    m.finish();
}

#[test]
fn directories_are_listed_a_page_at_a_time() {
    let m = mount();
    let fuse = &m.fuse;
    for i in 0..30 {
        fuse.mknod(ROOT, format!("f{i:02}").as_bytes(), 0o010644, 0)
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
        cookie = entries.last().map_or(cookie, |e| e.cookie);
        if eof {
            break;
        }
    }
    let mut expected = vec![".".to_string(), "..".to_string()];
    expected.extend((0..30).map(|i| format!("f{i:02}")));
    assert_eq!(names, expected);
    m.finish();
}

// fcntl lock types, as FUSE carries them: c_short on macOS
#[allow(clippy::unnecessary_cast)]
const F_WRLCK: i32 = libc::F_WRLCK as i32;
#[allow(clippy::unnecessary_cast)]
const F_UNLCK: i32 = libc::F_UNLCK as i32;

#[test]
fn requests_carry_the_caller() {
    let m = mount();
    // The session admits only the mounting user, so the caller's uid reached it
    let other = Caller {
        uid: me().uid.wrapping_add(4242),
        gid: me().gid,
    };
    assert_eq!(
        as_caller(Some(other), || m.fuse.getattr(ROOT)).unwrap_err(),
        libc::EACCES
    );
    assert!(as_caller(Some(me()), || m.fuse.getattr(ROOT)).is_ok());
    // A filesystem without locks: ENOSYS, which the server then keeps locks for
    assert_eq!(
        m.fuse.getlk(ROOT, None, 1, 0, 10, F_WRLCK).unwrap_err(),
        libc::ENOSYS
    );
    assert_eq!(
        m.fuse.setlk(ROOT, 0, 1, 0, 10, F_UNLCK).unwrap_err(),
        libc::ENOSYS
    );
    m.finish();
}

#[test]
fn mount_options_map_to_mount_nfs() {
    let opts = super::mount_nfs_options(
        &[
            MountOption::RO,
            MountOption::NoSuid,
            MountOption::FSName("hello".to_string()),
            MountOption::CUSTOM("rsize=4096".to_string()),
            MountOption::CUSTOM("vers=3".to_string()),
            MountOption::DefaultPermissions,
        ],
        1234,
    );
    assert_eq!(&opts[..3], ["vers=4.1", "tcp", "port=1234"]);
    for expected in [
        "rdonly",
        // Soft read-only mounts would get locallocks, which NFSv4 refuses
        "nolocallocks",
        "nosuid",
        "rsize=1048576",
        "wsize=1048576",
        "rsize=4096",
    ] {
        assert!(opts.iter().any(|o| o == expected), "{expected} in {opts:?}");
    }
    // The server answers NFSv4.1 only: other versions are dropped
    assert_eq!(opts.iter().filter(|o| o.starts_with("vers=")).count(), 1);
    let plain = super::mount_nfs_options(&[], 1);
    assert!(!plain.iter().any(|o| o == "rdonly" || o == "nolocallocks"));
    // Attributes are cached for a second, unless the options say otherwise: mount_nfs takes
    // the last of each
    let opts = super::mount_nfs_options(&[MountOption::CUSTOM("actimeo=0".to_string())], 1);
    let actimeo: Vec<_> = opts.iter().filter(|o| o.starts_with("actimeo=")).collect();
    assert_eq!(actimeo, ["actimeo=1", "actimeo=0"]);

    assert_eq!(
        super::export_name(&[MountOption::FSName("hello".to_string())]),
        "hello"
    );
    // Names the mount table would need quoted for are left out
    assert_eq!(
        super::export_name(&[MountOption::FSName("a b".to_string())]),
        ""
    );
    assert_eq!(super::export_name(&[]), "");
    // Nothing checks modes for other users
    let options = [MountOption::DefaultPermissions];
    assert!(super::check_options(&options, crate::SessionACL::All).is_err());
    assert!(super::check_options(&options, crate::SessionACL::Owner).is_ok());
}
