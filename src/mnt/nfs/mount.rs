//! Mounting and unmounting through `mount_nfs`.

use std::ffi::CString;
use std::io;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;

use log::debug;
use log::error;
use log::info;
use parking_lot::Condvar;
use parking_lot::Mutex;

use super::exit_watcher::ExitWatcher;
use super::options;
use super::service::Service;
use crate::MountOption;
use crate::SessionACL;
use crate::dev_fuse::DevFuse;
use crate::mnt::Unmount;
use crate::mnt::mount_table;
use crate::mnt::mount_table::Mounted;
use crate::mnt::mount_table::Presence;

const MOUNT: &str = "/sbin/mount";
const MOUNT_NFS: &str = "/sbin/mount_nfs";
const UMOUNT: &str = "/sbin/umount";
/// How often the mount table is checked for an unmount by someone else
const WATCH_INTERVAL: Duration = Duration::from_millis(100);
/// How long `Mount::new` waits to see whether `mount_nfs` fails before the session could
/// answer it
const EARLY_FAILURE_WAIT: Duration = Duration::from_secs(10);
/// How long `wait_mounted` waits for `mount_nfs` once the session runs
const MOUNT_WAIT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// `mount_nfs` is running
    Mounting,
    Mounted,
    /// Being unmounted by `umount_impl`
    Unmounting,
    /// `mount_nfs` failed
    Failed,
    Unmounted,
}

#[derive(Debug)]
struct State {
    phase: Phase,
    error: Option<String>,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    service: Service,
    /// Set by `umount_impl` while mounting, so that a mount which completes anyway is undone
    cancelled: AtomicBool,
    mountpoint: CString,
    /// What is mounted, as the mount table names it: the server and its export
    source: String,
    /// Unmounts the filesystem once this process has gone, with `MountOption::AutoUnmount`.
    /// Dismissed with the last reference to this, which the thread watching the mount keeps
    /// while it is mounted
    _exit_watcher: Option<ExitWatcher>,
}

impl Shared {
    fn set_phase(&self, phase: Phase) {
        self.state.lock().phase = phase;
        self.changed.notify_all();
    }

    fn phase(&self) -> Phase {
        self.state.lock().phase
    }

    /// Whether `mounted` is this mount, which its server and export tell from every other
    fn is_mounted_as(&self, mounted: &Mounted) -> bool {
        mounted.fstype.as_c_str() == c"nfs"
            && mounted.on == self.mountpoint
            && mounted.from.to_bytes() == self.source.as_bytes()
    }

    /// What the mount table says of this mount, where it can be read. Asks nothing of the
    /// mount itself, which could block on the server
    fn presence(&self) -> Option<Presence> {
        let mounts = mount_table::mounts()?;
        let ours = |mounted: &Mounted| self.is_mounted_as(mounted);
        Some(mount_table::presence(&mounts, &self.mountpoint, ours))
    }

    /// Taken to be mounted where the mount table does not tell: a session that outlives its
    /// mount is harmless, ending a live one not
    fn is_mounted(&self) -> bool {
        self.presence() != Some(Presence::Gone)
    }
}

#[derive(Debug)]
pub(crate) struct MountImpl {
    shared: Arc<Shared>,
    /// The thread that runs `mount_nfs`, then watches the mount
    watcher: Option<JoinHandle<()>>,
}

impl MountImpl {
    pub(crate) fn new(
        mountpoint: &Path,
        options: &[MountOption],
        acl: SessionACL,
    ) -> io::Result<(Arc<DevFuse>, MountImpl)> {
        // As the mount table names it, so that the watcher can find it there
        let canonical = std::fs::canonicalize(mountpoint).map_err(|err| {
            super::super::context(format_args!("mountpoint {}", mountpoint.display()), err)
        })?;
        let mountpoint = CString::new(canonical.as_os_str().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;

        let (device, service) = Service::start(options, acl)?;
        // The server, which mount_nfs takes a socket's path in angle brackets for, and its
        // export, by its path under the pseudo-root. The mount table names both so
        let source = format!("<{}>:{}", service.socket().display(), service.export_path());
        // Before the mount is made, so that it never outlives this process unwatched. Named to
        // umount by its source, which no other mount has: umount looks the name up among mounts'
        // sources, but then unmounts the path that the mount is on, and so whatever is mounted
        // there last. So it is unmounted only while the mount table lists it last there
        let exit_watcher = options
            .contains(&MountOption::AutoUnmount)
            .then(|| {
                let (list, unmount) = (Path::new(MOUNT), Path::new(UMOUNT));
                ExitWatcher::spawn(list, unmount, &source, &canonical)
            })
            .transpose()
            .inspect_err(|_| {
                service.stop();
                service.join();
            })?;
        let mut command = Command::new(MOUNT_NFS);
        command
            .arg("-o")
            .arg(options::mount_nfs(options).join(","))
            .arg(&source)
            .arg(&canonical);

        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                phase: Phase::Mounting,
                error: None,
            }),
            changed: Condvar::new(),
            service,
            cancelled: AtomicBool::new(false),
            mountpoint,
            source,
            _exit_watcher: exit_watcher,
        });
        let watcher = {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("fuser-nfs-mount".to_string())
                .spawn(move || mount_and_watch(&shared, command))
        };
        let watcher = watcher.inspect_err(|_| {
            shared.service.stop();
            shared.service.join();
        })?;
        let mut mount = MountImpl {
            shared,
            watcher: Some(watcher),
        };
        if let Some(err) = mount.early_failure() {
            let _ = mount.umount_impl(Unmount::Final);
            return Err(err);
        }
        Ok((device, mount))
    }

    /// Waits a while for `mount_nfs` to fail, if it will, so that `new` can say so.
    ///
    /// `mount_nfs` cannot finish before the session runs, as the kernel's first calls need the
    /// filesystem to answer. But most failures, such as a refused mount(2), come before those
    /// calls: so this waits until they are made, which the FUSE requests after FUSE_INIT show
    fn early_failure(&self) -> Option<io::Error> {
        let shared = &self.shared;
        let deadline = Instant::now() + EARLY_FAILURE_WAIT;
        while shared.phase() == Phase::Mounting
            && shared.service.submitted() < 2
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        (shared.phase() == Phase::Failed).then(|| self.error())
    }

    fn error(&self) -> io::Error {
        io::Error::other(
            self.shared
                .state
                .lock()
                .error
                .clone()
                .unwrap_or_else(|| "mount_nfs failed".to_string()),
        )
    }

    /// Waits for `mount_nfs` to finish, which needs the session to run
    pub(crate) fn wait_mounted(&self) -> io::Result<()> {
        let deadline = Instant::now() + MOUNT_WAIT;
        let mut state = self.shared.state.lock();
        while state.phase == Phase::Mounting {
            if self
                .shared
                .changed
                .wait_until(&mut state, deadline)
                .timed_out()
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mount_nfs did not finish",
                ));
            }
        }
        if state.phase == Phase::Failed {
            drop(state);
            return Err(self.error());
        }
        Ok(())
    }

    /// Why `mount_nfs` failed, if it has: the session is ended with an error when it does
    pub(crate) fn outcome(&self) -> io::Result<()> {
        if self.shared.phase() == Phase::Failed {
            return Err(self.error());
        }
        Ok(())
    }

    pub(crate) fn umount_impl(&mut self, how: Unmount) -> io::Result<()> {
        let mut state = self.shared.state.lock();
        match state.phase {
            Phase::Mounting => {
                // The kernel's calls fail once the session has gone, which fails mount_nfs
                self.shared.cancelled.store(true, Ordering::SeqCst);
                drop(state);
                self.shared.service.stop();
            }
            Phase::Mounted => {
                state.phase = Phase::Unmounting;
                drop(state);
                let shared = &self.shared;
                // One that someone else unmounted since the watcher last looked is left
                // alone, with whatever is mounted there by now
                let ours = |mounted: &Mounted| shared.is_mounted_as(mounted);
                let unmounted =
                    mount_table::unmount_filesystem(&shared.mountpoint, Some(ours), how);
                if let Err(err) = unmounted {
                    // Still mounted, and still served: the watcher ends the session once
                    // whoever holds it busy lets go and it is unmounted
                    shared.set_phase(Phase::Mounted);
                    return Err(io::Error::from(err));
                }
                shared.set_phase(Phase::Unmounted);
                shared.service.stop();
            }
            Phase::Unmounting | Phase::Failed | Phase::Unmounted => {
                drop(state);
                self.shared.service.stop();
            }
        }
        if let Some(watcher) = self.watcher.take() {
            let _ = watcher.join();
        }
        self.shared.service.join();
        Ok(())
    }
}

/// Runs `mount_nfs`, then watches for the filesystem to be unmounted by someone else
fn mount_and_watch(shared: &Shared, mut command: Command) {
    debug!("Running {command:?}");
    if let Err(failure) = run_mount_nfs(shared, &mut command) {
        // It may have mounted all the same, as when it is killed once it has: undo it
        unmount_unserved(shared);
        error!("{failure}");
        {
            let mut state = shared.state.lock();
            state.error = Some(failure);
            state.phase = Phase::Failed;
        }
        shared.changed.notify_all();
        // So that the session ends, with an error
        shared.service.fail();
        return;
    }
    let mut state = shared.state.lock();
    // Decided under the lock that umount_impl sets `cancelled` under, so that it either sees
    // the mount, or has it undone here
    if shared.cancelled.load(Ordering::SeqCst) {
        drop(state);
        unmount_unserved(shared);
        shared.set_phase(Phase::Unmounted);
        return;
    }
    info!("Mounted {:?}", shared.mountpoint);
    state.phase = Phase::Mounted;
    shared.changed.notify_all();

    loop {
        match state.phase {
            Phase::Mounted => {
                if !shared.is_mounted() {
                    state.phase = Phase::Unmounted;
                    drop(state);
                    shared.changed.notify_all();
                    info!("{:?} was unmounted", shared.mountpoint);
                    shared.service.stop();
                    return;
                }
            }
            Phase::Unmounting => {}
            Phase::Mounting | Phase::Failed | Phase::Unmounted => return,
        }
        shared.changed.wait_for(&mut state, WATCH_INTERVAL);
    }
}

/// Undoes the mount, if it was made, where nothing is going to serve it: it was cancelled, or
/// `mount_nfs` failed
fn unmount_unserved(shared: &Shared) {
    // By force, as an orderly unmount would wait for a server that has stopped: so only
    // where the mount table tells that the path names this mount
    if shared.presence() == Some(Presence::Mounted) {
        let _ = nix::mount::unmount(
            shared.mountpoint.as_c_str(),
            nix::mount::MntFlags::MNT_FORCE,
        );
    }
}

/// Runs `mount_nfs`, killing it if the mount is cancelled meanwhile: its calls may otherwise
/// wait long for a server that has stopped
fn run_mount_nfs(shared: &Shared, command: &mut Command) -> Result<(), String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("running {MOUNT_NFS}: {err}"))?;
    let mut killed = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            // Gone, but someone else was told how it ended, as when the process ignores
            // SIGCHLD: whether the filesystem is mounted is what there is to go by
            Err(_) if shared.is_mounted() => return Ok(()),
            Err(err) => return Err(format!("waiting for {MOUNT_NFS}: {err}")),
        }
        if !killed && shared.cancelled.load(Ordering::SeqCst) {
            let _ = child.kill();
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if status.success() {
        return Ok(());
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    Err(format!("mount_nfs failed ({status}): {}", stderr.trim()))
}
