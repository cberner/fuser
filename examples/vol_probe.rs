//! Throwaway probe for #694: open /.vol/<dev>/<ino> from within a request handler.
//!
//! Usage: vol_probe <self|other> <getattr|lookup|opendir|statfs> <n_threads>
//! "self" is the directory that becomes the mount point, "other" an unrelated directory.
#![allow(clippy::all, clippy::pedantic)]

use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use std::time::Instant;
use std::time::UNIX_EPOCH;

use fuser::Config;
use fuser::Errno;
use fuser::FileAttr;
use fuser::FileHandle;
use fuser::FileType;
use fuser::Filesystem;
use fuser::FopenFlags;
use fuser::Generation;
use fuser::INodeNo;
use fuser::OpenFlags;
use fuser::ReplyAttr;
use fuser::ReplyDirectory;
use fuser::ReplyEntry;
use fuser::ReplyOpen;
use fuser::ReplyStatfs;
use fuser::Request;

const TTL: Duration = Duration::from_secs(0);

fn attr(ino: u64) -> FileAttr {
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    FileAttr {
        ino: INodeNo(ino),
        size: 0,
        blocks: 0,
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: FileType::Directory,
        perm: 0o755,
        nlink: 2,
        uid,
        gid,
        rdev: 0,
        flags: 0,
        blksize: 512,
    }
}

struct Probe {
    vol_path: PathBuf,
    op: String,
    tried: AtomicBool,
    log: Arc<Mutex<Vec<String>>>,
}

impl Probe {
    fn maybe_open(&self, op: &str) {
        if op != self.op || self.tried.swap(true, Ordering::SeqCst) {
            return;
        }
        self.log
            .lock()
            .unwrap()
            .push(format!("{op}: opening {}", self.vol_path.display()));
        let start = Instant::now();
        let result = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags_nonblock()
            .open(&self.vol_path);
        self.log.lock().unwrap().push(format!(
            "{op}: open -> {:?} after {:?}",
            result.map(|_| ()),
            start.elapsed()
        ));
    }
}

trait NonBlock {
    fn custom_flags_nonblock(&mut self) -> &mut Self;
}

impl NonBlock for std::fs::OpenOptions {
    fn custom_flags_nonblock(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.custom_flags(libc::O_NONBLOCK)
    }
}

impl Filesystem for Probe {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        self.maybe_open("lookup");
        if parent == INodeNo::ROOT && name == "d" {
            reply.entry(&TTL, &attr(2), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        self.maybe_open("getattr");
        match ino.0 {
            1 | 2 => reply.attr(&TTL, &attr(ino.0)),
            _ => reply.error(Errno::ENOENT),
        }
    }

    fn opendir(&self, _req: &Request, _ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        self.maybe_open("opendir");
        reply.opened(FileHandle(0), FopenFlags::empty());
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let mut entries = vec![(ino.0, ".".to_owned()), (1, "..".to_owned())];
        if ino == INodeNo::ROOT {
            entries.push((2, "d".to_owned()));
        }
        for (i, (ino, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(ino), (i + 1) as u64, FileType::Directory, name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        self.maybe_open("statfs");
        reply.statfs(0, 0, 0, 0, 0, 512, 255, 0);
    }
}

fn main() {
    env_logger::init();
    let args: Vec<String> = std::env::args().collect();
    let (target, op, n_threads) = (&args[1], args[2].clone(), args[3].parse().unwrap());
    let base = std::env::temp_dir().join(format!("vol-probe-{}", std::process::id()));
    let mnt = base.join("mnt");
    let other = base.join("other");
    std::fs::create_dir_all(&mnt).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let target_dir = if target == "self" { &mnt } else { &other };
    let meta = std::fs::metadata(target_dir).unwrap();
    let vol_path = PathBuf::from(format!("/.vol/{}/{}", meta.dev(), meta.ino()));
    let label = format!("target={target} op={op} n_threads={n_threads}");

    let log = Arc::new(Mutex::new(Vec::new()));
    let fs = Probe {
        vol_path,
        op,
        tried: AtomicBool::new(false),
        log: log.clone(),
    };

    let (tx, rx) = mpsc::channel();
    let mnt2 = mnt.clone();
    let worker_log = log.clone();
    std::thread::spawn(move || {
        let note = |s: String| worker_log.lock().unwrap().push(s);
        let mut cfg = Config::default();
        cfg.n_threads = Some(n_threads);
        let start = Instant::now();
        let session = fuser::spawn_mount(fs, &mnt2, &cfg);
        note(format!(
            "spawn_mount -> {:?} after {:?}",
            session.as_ref().map(|_| ()),
            start.elapsed()
        ));
        let Ok(session) = session else {
            let _ = tx.send(());
            return;
        };
        let start = Instant::now();
        let r = std::fs::metadata(&mnt2);
        note(format!(
            "stat(mnt) -> {:?} after {:?}",
            r.map(|_| ()),
            start.elapsed()
        ));
        let start = Instant::now();
        let r = std::fs::metadata(mnt2.join("d"));
        note(format!(
            "stat(mnt/d) -> {:?} after {:?}",
            r.map(|_| ()),
            start.elapsed()
        ));
        let start = Instant::now();
        let r = std::fs::read_dir(&mnt2).map(|d| d.count());
        note(format!("readdir(mnt) -> {r:?} after {:?}", start.elapsed()));
        let start = Instant::now();
        let r = session.umount_and_join();
        note(format!(
            "umount_and_join -> {r:?} after {:?}",
            start.elapsed()
        ));
        let _ = tx.send(());
    });

    let outcome = match rx.recv_timeout(Duration::from_secs(90)) {
        Ok(()) => "finished",
        Err(_) => "HUNG (90s)",
    };
    println!("=== {label}: {outcome}");
    for line in log.lock().unwrap().iter() {
        println!("    {line}");
    }
    if outcome != "finished" {
        let _ = std::process::Command::new("umount")
            .arg("-f")
            .arg(&mnt)
            .status();
    }
    std::process::exit(0);
}
