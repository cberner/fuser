//! How a mount begins and ends on macOS, with macFUSE's FSKit backend (the default build) and
//! with the experimental NFS backend: both complete their mounts in the background, and
//! unmount by the mount point's path.
#![cfg(target_os = "macos")]

use std::ffi::OsStr;
use std::fs::File;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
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
/// that made it, which takes a fraction of a second
const SETTLE: Duration = Duration::from_secs(3);

/// One test mounts at a time: what the system makes of a new volume, and how long it takes
/// to, is not to depend on what the other tests have mounted
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    // Poisoned by a test that failed, which is no reason for the others to fail
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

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

/// A directory to mount on. What a test that failed left mounted on it is unmounted before
/// it goes, by force
struct MountDir {
    path: PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for MountDir {
    fn drop(&mut self) {
        // Fails where nothing is mounted, as after a test that passed
        let _ = Command::new("/sbin/umount")
            .arg("-f")
            .arg(&self.path)
            .output();
    }
}

/// A directory to mount on, and the path the mount table lists a mount on it by
fn mountpoint() -> (MountDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap();
    let dir = MountDir {
        path: path.clone(),
        _dir: dir,
    };
    (dir, path)
}

/// How many mounts the mount table lists on `mountpoint`
fn mounts_on(mountpoint: &Path) -> usize {
    let listed = Command::new("/sbin/mount").output().unwrap();
    assert!(listed.status.success());
    let on = format!(" on {} (", mountpoint.display());
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .filter(|line| line.contains(&on))
        .count()
}

/// Whether the mount table lists a mount on `mountpoint`
fn is_mounted(mountpoint: &Path) -> bool {
    mounts_on(mountpoint) > 0
}

/// Runs `work` on a thread of its own, so that a hang fails the test instead of stalling it
fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, result) = mpsc::channel();
    std::thread::spawn(move || sender.send(work()));
    // PROBE: what this process and the others involved wait on, should it stall
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watching = done.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(15));
        if !watching.load(std::sync::atomic::Ordering::SeqCst) {
            probe_dump(std::process::id(), 15);
        }
    });
    let out = result.recv_timeout(FINISHED_WITHIN);
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    out.expect("hung, or panicked")
}

fn probe_stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap();
    format!("{}.{:03}", now.as_secs() % 86400, now.subsec_millis())
}

/// PROBE: what the processes involved wait on, and their stacks
fn probe_dump(pid: u32, at: u64) {
    eprintln!("PROBE {} dump of {pid} at {at}s", probe_stamp());
    let ps = Command::new("/bin/ps")
        .args(["-axo", "pid,ppid,pgid,stat,wchan,etime,command"])
        .output()
        .unwrap();
    for line in String::from_utf8_lossy(&ps.stdout).lines() {
        if line.contains("macos_mount")
            || line.contains("sh -c")
            || line.contains("mount")
            || line.contains("sleep")
            || line.contains("WCHAN")
        {
            eprintln!("PROBE ps {line}");
        }
    }
    let file = format!("/tmp/probe-spindump-{pid}-{at}.txt");
    let spun = Command::new("sudo")
        .args(["-n", "/usr/sbin/spindump", &pid.to_string(), "1", "10", "-file", &file])
        .output();
    eprintln!("PROBE spindump {pid} -> {file}: {:?}", spun.map(|out| out.status));
    let all = format!("/tmp/probe-spindump-all-{pid}-{at}.txt");
    let spun = Command::new("sudo")
        .args(["-n", "/usr/sbin/spindump", "-notarget", "1", "10", "-file", &all])
        .output();
    eprintln!("PROBE spindump all -> {all}: {:?}", spun.map(|out| out.status));
}

/// Both ways of mounting return the error of a mount that fails: here for want of a
/// directory to mount on
#[test]
fn a_mount_that_fails_is_an_error() {
    let _alone = one_at_a_time();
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
    let _alone = one_at_a_time();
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
    let _alone = one_at_a_time();
    let (_dir, mountpoint) = mountpoint();
    // No other test here depends on the current directory: each names its paths in full
    std::env::set_current_dir(mountpoint.parent().unwrap()).unwrap();
    let name = PathBuf::from(mountpoint.file_name().unwrap());
    let session = within(move || fuser::spawn_mount(OneFileFs, &name, &Config::default()).unwrap());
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
        if let Ok(ended) = returned.try_recv() {
            panic!("the session ended before it was mounted: {ended:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(SETTLE);
}

/// Opens the file that every filesystem here has, which has the filesystem in use
fn open_file(mountpoint: &Path) -> File {
    let file = mountpoint.join("file");
    within(move || File::open(file).unwrap())
}

/// `mount()` returns, without an error, once someone else has unmounted the filesystem
#[test]
fn mount_returns_once_unmounted() {
    let _alone = one_at_a_time();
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
    let _alone = one_at_a_time();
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
    let _alone = one_at_a_time();
    let (_dir, mountpoint) = mountpoint();
    let path = mountpoint.clone();
    let mut session = within(move || Session::new(OneFileFs, &path, &Config::default()).unwrap());
    let mut unmounter = session.unmount_callable();
    let (sender, returned) = mpsc::channel();
    std::thread::spawn(move || sender.send(session.run().map_err(|err| err.to_string())));
    wait_until_mounted(&mountpoint, &returned);

    let in_use = open_file(&mountpoint);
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
    let _alone = one_at_a_time();
    let (_dir, mountpoint) = mountpoint();
    let path = mountpoint.clone();
    let session = within(move || fuser::spawn_mount(OneFileFs, &path, &Config::default()).unwrap());
    let in_use = open_file(&mountpoint);
    within(move || drop(session));
    assert!(!is_mounted(&mountpoint));
    drop(in_use);
}

/// A session that ends with its filesystem still mounted, as when the filesystem panics,
/// serves it no longer: what is asked of it fails, and it does not stay mounted, in use or not
#[test]
fn a_filesystem_whose_session_has_ended_does_not_stay_mounted() {
    let _alone = one_at_a_time();
    let (_dir, mountpoint) = mountpoint();
    let (sender, returned) = mpsc::channel();
    let path = mountpoint.clone();
    std::thread::spawn(move || {
        let mounted = fuser::mount(PanickingFs, &path, &Config::default());
        sender.send(mounted.map_err(|err| err.to_string()))
    });
    wait_until_mounted(&mountpoint, &returned);

    let in_use = open_file(&mountpoint);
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

/// With `MountOption::AutoUnmount`, the NFS backend's mount goes once its process has gone,
/// killed: each test runs `a_process_that_mounts_and_kills_itself` again, in a child process
#[cfg(feature = "experimental-macos-nfs")]
mod auto_unmount {
    use std::io::BufRead;
    use std::io::BufReader;
    use std::io::Write;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Child;
    use std::process::Stdio;

    use fuser::MountOption;

    use super::*;

    /// Where the child process mounts, which has it run as one
    const MOUNTPOINT: &str = "FUSER_TEST_AUTO_UNMOUNT_ON";
    /// Set for a child process that holds a file open on its mount as it is killed
    const HOLDING: &str = "FUSER_TEST_AUTO_UNMOUNT_HOLDING";
    /// What the child process writes once it is ready to be killed
    const READY: &str = "fuser-test-auto-unmount-ready";
    /// Far longer than unmounting takes once the process has gone, a few seconds
    const UNMOUNTED_WITHIN: Duration = Duration::from_secs(30);

    /// Run by the tests below in a child process of their own, which mounts with
    /// `MountOption::AutoUnmount`, then kills itself once its input ends. Does nothing elsewhere
    #[test]
    fn a_process_that_mounts_and_kills_itself() {
        let Some(mountpoint) = std::env::var_os(MOUNTPOINT).map(PathBuf::from) else {
            return;
        };
        let mut config = Config::default();
        config.mount_options.push(MountOption::AutoUnmount);
        let _session = fuser::spawn_mount(OneFileFs, &mountpoint, &config).unwrap();
        let _held = std::env::var_os(HOLDING).map(|_| File::open(mountpoint.join("file")).unwrap());
        // Written past libtest's capture of what a test prints
        let mut out = std::io::stdout();
        writeln!(out, "\n{READY}").unwrap();
        out.flush().unwrap();
        let _ = std::io::stdin().read_line(&mut String::new());
        // SAFETY: no more than a signal sent
        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
        unreachable!("killed");
    }

    /// A child process that has mounted on `mountpoint`, holding a file open there if
    /// `holding`, and is ready to be killed
    fn child(mountpoint: &Path, holding: bool) -> Child {
        // The test's path, but for the crate's name
        let module = module_path!().split_once("::").unwrap().1;
        let test = format!("{module}::a_process_that_mounts_and_kills_itself");
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", &test, "--test-threads=1"])
            .env(MOUNTPOINT, mountpoint)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if holding {
            command.env(HOLDING, "1");
        }
        let mut child = command.spawn().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        within(move || {
            let mut lines = out.lines();
            while lines.next().expect("ended before it was ready").unwrap() != READY {}
        });
        assert!(is_mounted(mountpoint));
        child
    }

    /// Has `child` kill itself, and waits for it to be reaped, which it should be by
    /// `deadline`
    fn kill(mut child: Child, deadline: Instant) {
        drop(child.stdin.take());
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the child process has not ended");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status}");
    }

    /// Waits for `mountpoint` to have nothing mounted on it, which it should by `deadline`
    fn wait_until_unmounted(mountpoint: &Path, deadline: Instant) {
        while is_mounted(mountpoint) {
            assert!(Instant::now() < deadline, "still mounted");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn the_mount_of_a_process_killed_goes() {
        let _alone = one_at_a_time();
        let (_dir, mountpoint) = mountpoint();
        let child = child(&mountpoint, false);
        let deadline = Instant::now() + UNMOUNTED_WITHIN;
        kill(child, deadline);
        wait_until_unmounted(&mountpoint, deadline);
    }

    /// Whose exit closes that file, which waits on the mount, after the pipe that the shell
    /// waits on
    #[test]
    fn the_mount_of_a_process_killed_with_a_file_open_there_goes() {
        let _alone = one_at_a_time();
        let (_dir, mountpoint) = mountpoint();
        let child = child(&mountpoint, true);
        let deadline = Instant::now() + UNMOUNTED_WITHIN;
        kill(child, deadline);
        wait_until_unmounted(&mountpoint, deadline);
    }

    /// Which unmounting the mount by its path would unmount in its place: it stays, as does
    /// the mount, until it has gone
    #[test]
    fn a_filesystem_mounted_over_the_mount_of_a_process_killed_is_left_alone() {
        let _alone = one_at_a_time();
        let (_dir, mountpoint) = mountpoint();
        let child = child(&mountpoint, false);
        // The root of the mount that the other covers
        let covered = File::open(&mountpoint).unwrap();
        let path = mountpoint.clone();
        eprintln!("PROBE {} cover: child up", probe_stamp());
        let cover =
            within(move || fuser::spawn_mount(OneFileFs, &path, &Config::default()).unwrap());
        eprintln!("PROBE {} cover: cover mounted", probe_stamp());
        assert_eq!(mounts_on(&mountpoint), 2);
        kill(child, Instant::now() + UNMOUNTED_WITHIN);
        eprintln!("PROBE {} cover: child reaped", probe_stamp());
        // As the shell looks at the mount table every few seconds
        std::thread::sleep(UNMOUNTED_WITHIN / 3);
        assert_eq!(mounts_on(&mountpoint), 2);
        eprintln!("PROBE {} cover: stat", probe_stamp());
        let file = mountpoint.join("file");
        assert!(within(move || file.exists()));
        eprintln!("PROBE {} cover: first", probe_stamp());
        let first = covered.try_clone().unwrap();
        std::thread::spawn(move || {
            let got = first.metadata().map(|m| m.len());
            eprintln!("PROBE {} cover: first returned {got:?}", probe_stamp());
        });
        within(move || {
            let got = covered.metadata().map(|m| m.len());
            eprintln!("PROBE {} cover: second returned {got:?}", probe_stamp());
        });
        eprintln!("PROBE {} cover: drop", probe_stamp());
        within(move || drop(cover));
        eprintln!("PROBE {} cover: dropped", probe_stamp());
        wait_until_unmounted(&mountpoint, Instant::now() + UNMOUNTED_WITHIN);
        eprintln!("PROBE {} cover: done", probe_stamp());
    }
}
