//! How a mount begins and ends on macOS, with macFUSE's FSKit backend (the default build) and
//! with the experimental NFS backend: both complete their mounts in the background, and
//! unmount by the mount point's path.
#![cfg(target_os = "macos")]

use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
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
use fuser::INodeNo;
use fuser::ReplyAttr;
use fuser::ReplyEntry;
use fuser::ReplyStatfs;
use fuser::Request;

const TTL: Duration = Duration::from_secs(1);
/// Far longer than mounting or unmounting takes
const FINISHED_WITHIN: Duration = Duration::from_secs(60);
/// For what follows a mount's appearance in the mount table, such as the return of the call
/// that made it
const SETTLE: Duration = Duration::from_secs(1);

/// An empty root directory
struct EmptyFs;

impl Filesystem for EmptyFs {
    fn lookup(&self, _req: &Request, _parent: INodeNo, _name: &OsStr, reply: ReplyEntry) {
        reply.error(Errno::ENOENT);
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        if ino != INodeNo::ROOT {
            return reply.error(Errno::ENOENT);
        }
        // SAFETY: neither can fail
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        reply.attr(
            &TTL,
            &FileAttr {
                ino,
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
            },
        );
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        reply.statfs(0, 0, 0, 0, 0, 512, 255, 0);
    }
}

/// A directory to mount on, by the path the mount table lists a mount on it by
fn mountpoint() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap();
    (dir, path)
}

/// Whether the mount table lists a mount on `mountpoint`
fn is_mounted(mountpoint: &Path) -> bool {
    let listed = Command::new("/sbin/mount").output().unwrap();
    assert!(listed.status.success());
    let on = format!(" on {} (", mountpoint.display());
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .any(|line| line.contains(&on))
}

/// Runs `work` on a thread of its own, so that a hang fails the test instead of stalling it
fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, result) = mpsc::channel();
    std::thread::spawn(move || sender.send(work()));
    result
        .recv_timeout(FINISHED_WITHIN)
        .expect("hung, or panicked")
}

/// Whichever of its steps a mount fails in, before the session runs or once it does, both
/// ways of mounting say so
#[test]
fn a_mount_that_fails_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    // Not a directory, so nothing mounts on it
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();

    let path = file.clone();
    let blocking = within(move || {
        fuser::mount(EmptyFs, &path, &Config::default()).map_err(|err| err.to_string())
    });
    assert!(blocking.is_err(), "mount() on a file: {blocking:?}");

    let spawned = within(move || {
        fuser::spawn_mount(EmptyFs, &file, &Config::default())
            .map(drop)
            .map_err(|err| err.to_string())
    });
    assert!(spawned.is_err(), "spawn_mount() on a file: {spawned:?}");
}

#[test]
fn dropping_the_session_unmounts() {
    within(|| {
        let (_dir, mountpoint) = mountpoint();
        let session = fuser::spawn_mount(EmptyFs, &mountpoint, &Config::default()).unwrap();
        assert!(is_mounted(&mountpoint));
        drop(session);
        assert!(!is_mounted(&mountpoint));
    });
}

/// `mount()` returns, without an error, once someone else has unmounted the filesystem
#[test]
fn mount_returns_once_unmounted() {
    let (_dir, mountpoint) = mountpoint();
    let (sender, returned) = mpsc::channel();
    let path = mountpoint.clone();
    std::thread::spawn(move || {
        sender.send(fuser::mount(EmptyFs, &path, &Config::default()).map_err(|err| err.to_string()))
    });
    let deadline = Instant::now() + FINISHED_WITHIN;
    while !is_mounted(&mountpoint) {
        assert!(Instant::now() < deadline, "not mounted");
        assert!(
            returned.try_recv().is_err(),
            "mount() returned before anything was unmounted"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(SETTLE);

    let unmounted = Command::new("/sbin/umount")
        .arg(&mountpoint)
        .status()
        .unwrap();
    assert!(unmounted.success());
    let returned = returned
        .recv_timeout(FINISHED_WITHIN)
        .expect("mount() did not return once unmounted");
    assert_eq!(returned, Ok(()));
    assert!(!is_mounted(&mountpoint));
}
