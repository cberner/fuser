//! `spawn_mount` returns once the filesystem is reachable at the mount point, though the
//! filesystem takes its time answering the requests that the mount waits on: macFUSE's FSKit
//! backend (the default build, with `backend=fskit`) and the experimental NFS backend both
//! complete their mounts in the background.
#![cfg(target_os = "macos")]

use std::ffi::OsStr;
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
use fuser::ReplyAttr;
use fuser::ReplyEntry;
use fuser::ReplyStatfs;
use fuser::Request;

const TTL: Duration = Duration::from_secs(1);
/// How long the filesystem holds its first answers
const SLOW_START: Duration = Duration::from_secs(1);
/// Far longer than mounting or unmounting takes, slow start included
const FINISHED_WITHIN: Duration = Duration::from_secs(30);

fn attr(ino: u64, kind: FileType) -> FileAttr {
    // SAFETY: neither can fail
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    FileAttr {
        ino: INodeNo(ino),
        size: 0,
        blocks: 0,
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind,
        perm: 0o755,
        nlink: 1,
        uid,
        gid,
        rdev: 0,
        flags: 0,
        blksize: 512,
    }
}

/// A root holding one empty file, "file", which answers nothing until `ready_at`
struct SlowStartFs {
    ready_at: Instant,
}

impl SlowStartFs {
    fn wait_until_ready(&self) {
        std::thread::sleep(self.ready_at.saturating_duration_since(Instant::now()));
    }
}

impl Filesystem for SlowStartFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        self.wait_until_ready();
        if parent == INodeNo::ROOT && name == "file" {
            reply.entry(&TTL, &attr(2, FileType::RegularFile), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        self.wait_until_ready();
        match ino.0 {
            1 => reply.attr(&TTL, &attr(1, FileType::Directory)),
            2 => reply.attr(&TTL, &attr(2, FileType::RegularFile)),
            _ => reply.error(Errno::ENOENT),
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        self.wait_until_ready();
        reply.statfs(0, 0, 0, 0, 0, 512, 255, 0);
    }
}

#[test]
fn spawn_mount_returns_once_mounted() {
    // On a thread of its own, so that a hang fails the test instead of stalling it
    let (looked_sender, looked) = mpsc::channel();
    let (unmounted_sender, unmounted) = mpsc::channel();
    std::thread::spawn(move || {
        let mountpoint = tempfile::tempdir().unwrap();
        #[cfg_attr(feature = "experimental-macos-nfs", expect(unused_mut))]
        let mut config = Config::default();
        #[cfg(not(feature = "experimental-macos-nfs"))]
        config
            .mount_options
            .push(fuser::MountOption::CUSTOM("backend=fskit".to_string()));
        let session = fuser::spawn_mount(
            SlowStartFs {
                ready_at: Instant::now() + SLOW_START,
            },
            mountpoint.path(),
            &config,
        )
        .unwrap();
        // At once: not the empty directory mounted over
        looked_sender
            .send(mountpoint.path().join("file").exists())
            .unwrap();
        drop(session);
        unmounted_sender.send(()).unwrap();
    });
    let found = looked
        .recv_timeout(FINISHED_WITHIN)
        .expect("spawn_mount() or the lookup after it hung, or panicked");
    assert!(found, "spawn_mount() returned before the mount completed");
    unmounted
        .recv_timeout(FINISHED_WITHIN)
        .expect("unmounting hung, or panicked");
}
