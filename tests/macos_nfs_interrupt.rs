//! A read that the filesystem takes its time over, through the experimental NFS backend, and a
//! signal to the thread waiting for it: the read fails with EINTR at once, as on an
//! interruptible mount it should, and the mount goes on answering others while the filesystem
//! still holds the read. Its own file, as it handles a signal for the test process.
#![cfg(all(target_os = "macos", feature = "experimental-macos-nfs"))]

use std::ffi::OsStr;
use std::fs::File;
use std::io::ErrorKind;
use std::io::Read;
use std::os::unix::thread::JoinHandleExt;
use std::sync::Mutex;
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
use fuser::Generation;
use fuser::INodeNo;
use fuser::LockOwner;
use fuser::OpenFlags;
use fuser::ReplyAttr;
use fuser::ReplyData;
use fuser::ReplyEntry;
use fuser::Request;

const TTL: Duration = Duration::from_secs(1);
/// Longer than anything here should take, and shorter than the client takes to give up on its
/// own
const PATIENCE: Duration = Duration::from_secs(10);
/// How soon an interrupted read fails: at once, rather than once the filesystem answers
const INTERRUPTED_WITHIN: Duration = Duration::from_secs(2);

fn attr(ino: u64, kind: FileType, size: u64) -> FileAttr {
    FileAttr {
        ino: INodeNo(ino),
        size,
        blocks: size.div_ceil(512),
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind,
        perm: 0o755,
        nlink: 1,
        uid: user_ids().0,
        gid: user_ids().1,
        rdev: 0,
        flags: 0,
        blksize: 512,
    }
}

fn user_ids() -> (u32, u32) {
    // SAFETY: neither can fail
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// A root holding one file, "slow", whose reads are held until the test answers them
struct SlowFs {
    held: Mutex<mpsc::Sender<ReplyData>>,
}

impl Filesystem for SlowFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent == INodeNo::ROOT && name == "slow" {
            reply.entry(&TTL, &attr(2, FileType::RegularFile, 4096), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match ino.0 {
            1 => reply.attr(&TTL, &attr(1, FileType::Directory, 0)),
            2 => reply.attr(&TTL, &attr(2, FileType::RegularFile, 4096)),
            _ => reply.error(Errno::ENOENT),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _offset: u64,
        _size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let _ = self.held.lock().unwrap().send(reply);
    }
}

extern "C" fn ignore(_signal: libc::c_int) {}

/// Has SIGHUP, one of the signals that interrupt a call on an interruptible NFS mount, call a
/// handler rather than end the process, without restarting what it interrupts
fn handle_sighup() {
    // SAFETY: a handler that does nothing
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = ignore as usize;
        assert_eq!(
            libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut()),
            0
        );
    }
}

#[test]
fn an_interrupted_read_fails_at_once_and_the_mount_goes_on() {
    handle_sighup();
    let (held_sender, held_reads) = mpsc::channel();
    let mountpoint = tempfile::tempdir().unwrap();
    let session = fuser::spawn_mount(
        SlowFs {
            held: Mutex::new(held_sender),
        },
        mountpoint.path(),
        &Config::default(),
    )
    .unwrap();
    let file = mountpoint.path().join("slow");

    let (result_sender, results) = mpsc::channel();
    let reader = {
        let file = file.clone();
        std::thread::spawn(move || {
            let mut opened = File::open(&file).unwrap();
            let started = Instant::now();
            // One read, as `read_to_end` would retry an interrupted one
            let result = opened.read(&mut [0; 4096]).map_err(|err| err.kind());
            result_sender.send((result, started.elapsed())).unwrap();
            // The client finishes the read itself, and closing waits for it
            drop(opened);
        })
    };
    let first_read = held_reads.recv_timeout(PATIENCE).expect("the read held");
    // To the reader alone. SAFETY: the thread is running, and the signal handled
    assert_eq!(
        unsafe { libc::pthread_kill(reader.as_pthread_t(), libc::SIGHUP) },
        0
    );
    let (result, took) = results.recv_timeout(PATIENCE).expect("the read returned");
    assert_eq!(result, Err(ErrorKind::Interrupted), "after {took:?}");
    assert!(took < INTERRUPTED_WITHIN, "after {took:?}");

    // The mount answers others while the filesystem holds the read
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 4096);
    first_read.data(&[1; 4096]);
    reader.join().unwrap();

    // And reads again
    let answering = std::thread::spawn(move || {
        while let Ok(read) = held_reads.recv_timeout(PATIENCE) {
            read.data(&[2; 4096]);
        }
    });
    let data = std::fs::read(&file).unwrap();
    assert_eq!(data.len(), 4096);
    drop(session);
    answering.join().unwrap();
}
