//! How a mount begins and ends on macOS, with macFUSE's FSKit backend (the default build) and
//! with the experimental NFS backend: both complete their mounts in the background, and
//! unmount by the mount point's path.
#![cfg(target_os = "macos")]

use std::ffi::OsStr;
use std::fs::File;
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
use fuser::Generation;
use fuser::INodeNo;
use fuser::ReplyAttr;
use fuser::ReplyEntry;
use fuser::ReplyStatfs;
use fuser::Request;
use fuser::Session;

const TTL: Duration = Duration::from_secs(1);
/// Far longer than mounting or unmounting takes
const FINISHED_WITHIN: Duration = Duration::from_secs(60);
/// For what follows a mount's appearance in the mount table, such as the return of the call
/// that made it
const SETTLE: Duration = Duration::from_secs(1);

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

/// A root holding one empty file, "file", which opens as files do by default
struct OneFileFs;

impl Filesystem for OneFileFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if parent == INodeNo::ROOT && name == "file" {
            reply.entry(&TTL, &attr(2, FileType::RegularFile), Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match ino.0 {
            1 => reply.attr(&TTL, &attr(1, FileType::Directory)),
            2 => reply.attr(&TTL, &attr(2, FileType::RegularFile)),
            _ => reply.error(Errno::ENOENT),
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        reply.statfs(0, 0, 0, 0, 0, 512, 255, 0);
    }
}

/// As `OneFileFs`, until "panic" is looked up: its session ends with that
struct PanickingFs;

impl Filesystem for PanickingFs {
    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        assert!(name != "panic", "asked to panic");
        OneFileFs.lookup(req, parent, name, reply);
    }

    fn getattr(&self, req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        OneFileFs.getattr(req, ino, fh, reply);
    }

    fn statfs(&self, req: &Request, ino: INodeNo, reply: ReplyStatfs) {
        OneFileFs.statfs(req, ino, reply);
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
        fuser::mount(OneFileFs, &path, &Config::default()).map_err(|err| err.to_string())
    });
    assert!(blocking.is_err(), "mount() on a file: {blocking:?}");

    let spawned = within(move || {
        fuser::spawn_mount(OneFileFs, &file, &Config::default())
            .map(drop)
            .map_err(|err| err.to_string())
    });
    assert!(spawned.is_err(), "spawn_mount() on a file: {spawned:?}");
}

#[test]
fn dropping_the_session_unmounts() {
    within(|| {
        let (_dir, mountpoint) = mountpoint();
        let session = fuser::spawn_mount(OneFileFs, &mountpoint, &Config::default()).unwrap();
        assert!(is_mounted(&mountpoint));
        drop(session);
        assert!(!is_mounted(&mountpoint));
    });
}

/// A mount point named relative to the current directory is that directory's, and still is
/// once the process has gone elsewhere
#[test]
fn a_relative_mount_point_is_resolved_when_mounting() {
    let dir = tempfile::tempdir().unwrap();
    let mountpoint = dir.path().canonicalize().unwrap().join("mnt");
    std::fs::create_dir(&mountpoint).unwrap();
    // No other test here depends on the current directory: each names its paths in full
    std::env::set_current_dir(mountpoint.parent().unwrap()).unwrap();
    let session = within(|| fuser::spawn_mount(OneFileFs, "mnt", &Config::default()).unwrap());
    assert!(is_mounted(&mountpoint));
    std::env::set_current_dir("/").unwrap();
    within(move || drop(session));
    assert!(!is_mounted(&mountpoint));
}

/// Waits for a mount made by a session that runs on another thread, which `returned` hears
/// from when it ends
fn wait_until_mounted(mountpoint: &Path, returned: &mpsc::Receiver<Result<(), String>>) {
    let deadline = Instant::now() + FINISHED_WITHIN;
    while !is_mounted(mountpoint) {
        assert!(Instant::now() < deadline, "not mounted");
        assert!(
            returned.try_recv().is_err(),
            "the session ended before anything was unmounted"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(SETTLE);
}

/// `mount()` returns, without an error, once someone else has unmounted the filesystem
#[test]
fn mount_returns_once_unmounted() {
    let (_dir, mountpoint) = mountpoint();
    let (sender, returned) = mpsc::channel();
    let path = mountpoint.clone();
    std::thread::spawn(move || {
        sender
            .send(fuser::mount(OneFileFs, &path, &Config::default()).map_err(|err| err.to_string()))
    });
    wait_until_mounted(&mountpoint, &returned);

    unmount_as_someone_else(&mountpoint);
    let returned = returned
        .recv_timeout(FINISHED_WITHIN)
        .expect("mount() did not return once unmounted");
    assert_eq!(returned, Ok(()));
    assert!(!is_mounted(&mountpoint));
}

/// Unmounts with umount(8), as the user may at any time
fn unmount_as_someone_else(mountpoint: &Path) {
    // Others may look at a new volume for a moment, and have it in use meanwhile
    let deadline = Instant::now() + FINISHED_WITHIN / 2;
    loop {
        let unmounted = Command::new("/sbin/umount")
            .arg(mountpoint)
            .status()
            .unwrap();
        if unmounted.success() {
            break;
        }
        assert!(Instant::now() < deadline, "umount failed: {unmounted}");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!is_mounted(mountpoint));
}

/// A session whose filesystem someone else unmounted has nothing left to unmount: least of
/// all what was mounted on the same path since, which is what the path names by the time its
/// handle is dropped
#[test]
fn a_session_that_has_ended_leaves_what_was_mounted_since() {
    let (_dir, mountpoint) = mountpoint();
    let spawn = |mountpoint: &Path| {
        let mountpoint = mountpoint.to_owned();
        within(move || fuser::spawn_mount(OneFileFs, &mountpoint, &Config::default()).unwrap())
    };
    let first = spawn(&mountpoint);
    unmount_as_someone_else(&mountpoint);
    let second = spawn(&mountpoint);
    within(move || drop(first));
    assert!(is_mounted(&mountpoint));
    // And is still served
    let file = mountpoint.join("file");
    assert!(within(move || file.exists()));
    within(move || drop(second));
    assert!(!is_mounted(&mountpoint));
}

/// Unmounting is eager here: a filesystem in use is not unmounted. It still can be once it
/// no longer is, by the same `SessionUnmounter`, which ends the session
#[test]
fn a_filesystem_in_use_can_be_unmounted_later() {
    let (_dir, mountpoint) = mountpoint();
    let path = mountpoint.clone();
    let mut session = within(move || Session::new(OneFileFs, &path, &Config::default()).unwrap());
    let mut unmounter = session.unmount_callable();
    let (sender, returned) = mpsc::channel();
    std::thread::spawn(move || sender.send(session.run().map_err(|err| err.to_string())));
    wait_until_mounted(&mountpoint, &returned);

    let in_use = File::open(mountpoint.join("file")).unwrap();
    let (refused, mut unmounter) = within(move || (unmounter.unmount(), unmounter));
    assert!(refused.is_err(), "unmounted a filesystem in use");
    assert!(is_mounted(&mountpoint));
    assert!(returned.try_recv().is_err(), "the session ended");

    drop(in_use);
    within(move || {
        // Others may look at a new volume for a moment, which also has it in use
        let deadline = Instant::now() + FINISHED_WITHIN / 2;
        while let Err(err) = unmounter.unmount() {
            assert!(Instant::now() < deadline, "not unmounted: {err}");
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let returned = returned
        .recv_timeout(FINISHED_WITHIN)
        .expect("the session did not end once unmounted");
    assert_eq!(returned, Ok(()));
    assert!(!is_mounted(&mountpoint));
}

/// A session that is dropped has no later unmount to leave a filesystem in use to: it is
/// unmounted all the same, which fails whatever its users do next
#[test]
fn dropping_the_session_unmounts_a_filesystem_in_use() {
    let (_dir, mountpoint) = mountpoint();
    let path = mountpoint.clone();
    let session = within(move || fuser::spawn_mount(OneFileFs, &path, &Config::default()).unwrap());
    let in_use = File::open(mountpoint.join("file")).unwrap();
    within(move || drop(session));
    assert!(!is_mounted(&mountpoint));
    drop(in_use);
}

/// A session that ends with its filesystem still mounted, as when the filesystem panics,
/// serves it no longer: what is asked of it fails, and it does not stay mounted, in use or not
#[test]
fn a_filesystem_whose_session_has_ended_does_not_stay_mounted() {
    let (_dir, mountpoint) = mountpoint();
    let (sender, returned) = mpsc::channel();
    let path = mountpoint.clone();
    std::thread::spawn(move || {
        let mounted = fuser::mount(PanickingFs, &path, &Config::default());
        sender.send(mounted.map_err(|err| err.to_string()))
    });
    wait_until_mounted(&mountpoint, &returned);

    let in_use = File::open(mountpoint.join("file")).unwrap();
    let asked = mountpoint.join("panic");
    let answer = within(move || {
        std::fs::metadata(asked)
            .map(drop)
            .map_err(|err| err.to_string())
    });
    assert!(answer.is_err(), "answered by a session that panicked");
    let returned = returned
        .recv_timeout(FINISHED_WITHIN)
        .expect("mount() did not return once its session had ended");
    assert!(returned.is_err(), "the session ended without an error");
    assert!(!is_mounted(&mountpoint));
    drop(in_use);
}
