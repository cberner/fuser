//! FUSE kernel driver communication
//!
//! Raw communication channel to the FUSE kernel driver.

#[cfg(fuser_mount_impl = "fskit")]
mod fskit;
#[cfg(fuser_mount_impl = "pure-rust")]
mod fuse_pure;
#[cfg(fuser_mount_impl = "fskit")]
pub(crate) mod mfmount;
pub(crate) mod mount_options;
#[cfg(any(fuser_mount_impl = "fskit", fuser_mount_impl = "nfs"))]
pub(crate) mod mount_table;
#[cfg(any(fuser_mount_impl = "nfs", test))]
pub(crate) mod nfs;

use std::io;

use log::error;
use log::info;
use log::warn;
use mount_options::MountOption;
use mount_options::check_option_values;

use crate::dev_fuse::DevFuse;

/// Name what could not be reached, so that a bare "No such file or directory" does not
/// leave the caller guessing between the mountpoint, the FUSE device and the mount
/// helper (issue #250).
#[allow(dead_code)] // Not used with every feature.
pub(crate) fn context(what: impl std::fmt::Display, err: io::Error) -> io::Error {
    let message = format!("{what}: {err}");
    with_message(err, message)
}

/// Attach `message` to `err`. An `io::Error` cannot carry both an OS error number and a
/// message of its own, and callers match on the number, so an OS error is returned as it
/// came and the message goes to the log instead.
#[allow(dead_code)] // Not used with every feature.
pub(crate) fn with_message(err: io::Error, message: String) -> io::Error {
    if err.raw_os_error().is_some() {
        error!("{message}");
        err
    } else {
        io::Error::new(err.kind(), message)
    }
}

#[cfg(not(target_os = "macos"))]
use std::ffi::CStr;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use crate::SessionACL;

/// Refuses `MountOption::AutoUnmount` where the mount helper would silently leave the mount
/// behind.
///
/// The helper's auto_unmount watcher runs as root and first checks that the connection is
/// gone. Without `allow_other` the kernel refuses that check unless root owns the mount, so
/// before fusermount3 3.15, which makes it as the mount's owner, the watcher leaves the mount
/// in place. libfuse 2's fusermount never got that change.
#[cfg(not(any(fuser_mount_impl = "nfs", fuser_mount_impl = "fskit")))]
pub(crate) fn check_auto_unmount(options: &[MountOption], acl: SessionACL) -> io::Result<()> {
    if !options.contains(&MountOption::AutoUnmount)
        || acl != SessionACL::Owner
        || nix::unistd::getuid().is_root()
    {
        return Ok(());
    }
    let helper = match fuse_pure::detect_fusermount_bin() {
        Ok(helper) => helper,
        // Mounting reports the missing helper
        Err(_) => return Ok(()),
    };

    let version = std::process::Command::new(&helper)
        .arg("-V")
        .output()
        .ok()
        .and_then(|out| fusermount_version(&String::from_utf8_lossy(&out.stdout)));
    match version {
        Some(version) if version >= (3, 15) => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "MountOption::AutoUnmount with SessionACL::Owner needs fusermount3 3.15 or later \
                 when not running as root, and {helper} is {}. Older helpers leave the mount in \
                 place. Use another SessionACL, which mounts with allow_other",
                match version {
                    Some((major, minor)) => format!("version {major}.{minor}"),
                    None => "of an unknown version".to_string(),
                }
            ),
        )),
    }
}

/// The NFS backend has no helper: for `MountOption::AutoUnmount`, it forks a process of its own
/// that unmounts the filesystem once the process has gone (see `nfs::exit_watcher`)
#[cfg(fuser_mount_impl = "nfs")]
pub(crate) fn check_auto_unmount(_options: &[MountOption], _acl: SessionACL) -> io::Result<()> {
    Ok(())
}

/// macFUSE's FSKit backend has no helper either, and nothing that unmounts once the process
/// has gone: its mount stays, answering "Device not configured", whatever the mount options
#[cfg(fuser_mount_impl = "fskit")]
pub(crate) fn check_auto_unmount(options: &[MountOption], _acl: SessionACL) -> io::Result<()> {
    if options.contains(&MountOption::AutoUnmount) {
        warn!(
            "MountOption::AutoUnmount has no effect with macFUSE's FSKit backend: the mount stays \
             if the process exits without unmounting"
        );
    }
    Ok(())
}

/// Parses the major and minor version from `fusermount -V` output, such as
/// "fusermount3 version: 3.14.0"
#[cfg_attr(
    all(any(fuser_mount_impl = "nfs", fuser_mount_impl = "fskit"), not(test)),
    expect(dead_code)
)]
fn fusermount_version(output: &str) -> Option<(u32, u32)> {
    let version = output.split("version:").nth(1)?.trim();
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.trim_end().parse().ok()?;
    Some((major, minor))
}

/// How a filesystem is unmounted where unmounting is eager, as on macOS, and so fails for
/// one in use
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unmount {
    /// A filesystem in use stays mounted, and served: the unmount fails, and can be tried
    /// again
    Orderly,
    /// The mount is given up with this unmount, and nothing is left to try another with: a
    /// filesystem that it fails for, as one in use, is unmounted by force, which fails what
    /// its users are doing
    Final,
}

#[derive(Debug)]
enum MountImpl {
    #[cfg(fuser_mount_impl = "pure-rust")]
    Pure(fuse_pure::MountImpl),
    #[cfg(fuser_mount_impl = "fskit")]
    Fskit(fskit::MountImpl),
    #[cfg(fuser_mount_impl = "nfs")]
    Nfs(nfs::MountImpl),
}

impl MountImpl {
    /// `how` only makes a difference on macOS: unmounting is lazy on Linux, and never forced
    /// on the BSDs
    #[cfg_attr(
        not(any(fuser_mount_impl = "fskit", fuser_mount_impl = "nfs")),
        expect(unused_variables)
    )]
    fn umount_impl(&mut self, how: Unmount) -> io::Result<()> {
        match self {
            #[cfg(fuser_mount_impl = "pure-rust")]
            MountImpl::Pure(mount) => mount.umount_impl(),
            #[cfg(fuser_mount_impl = "fskit")]
            MountImpl::Fskit(mount) => mount.umount_impl(how),
            #[cfg(fuser_mount_impl = "nfs")]
            MountImpl::Nfs(mount) => mount.umount_impl(how),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Mount {
    mount_impl: Option<MountImpl>,
    mount_point: PathBuf,
    /// The FUSE device fd of this mount's kernel connection.
    #[cfg_attr(
        any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd"
        ),
        allow(dead_code)
    )]
    fuse_device: Arc<DevFuse>,
}

impl Mount {
    pub(crate) fn new(
        mountpoint: &Path,
        options: &[MountOption],
        acl: SessionACL,
    ) -> io::Result<(Arc<DevFuse>, Mount)> {
        // Checked here, rather than in Session, so that every formatting of an option
        // value below can rely on it
        check_option_values(options)?;
        #[cfg(fuser_mount_impl = "fskit")]
        mfmount::check_caller_ids(acl)?;

        #[cfg(fuser_mount_impl = "pure-rust")]
        let (dev_fuse, mount_impl) = {
            let (dev_fuse, mount) = fuse_pure::MountImpl::new(mountpoint, options, acl)?;
            (dev_fuse, MountImpl::Pure(mount))
        };
        #[cfg(fuser_mount_impl = "fskit")]
        let (dev_fuse, mount_impl) = {
            let (dev_fuse, mount) = fskit::MountImpl::new(mountpoint, options, acl)?;
            (dev_fuse, MountImpl::Fskit(mount))
        };
        #[cfg(fuser_mount_impl = "nfs")]
        let (dev_fuse, mount_impl) = {
            let (dev_fuse, mount) = nfs::MountImpl::new(mountpoint, options, acl)?;
            (dev_fuse, MountImpl::Nfs(mount))
        };
        Ok((
            dev_fuse.clone(),
            Mount {
                mount_impl: Some(mount_impl),
                mount_point: mountpoint.to_path_buf(),
                fuse_device: dev_fuse,
            },
        ))
    }

    /// Waits until the filesystem is reachable at the mount point. The NFS backend and
    /// macFUSE's FSKit backend mount in the background, as their mounts complete only once
    /// the session runs
    pub(crate) fn wait_mounted(&self) -> io::Result<()> {
        match &self.mount_impl {
            #[cfg(fuser_mount_impl = "nfs")]
            Some(MountImpl::Nfs(mount)) => mount.wait_mounted(),
            #[cfg(fuser_mount_impl = "fskit")]
            Some(MountImpl::Fskit(mount)) => mount.wait_mounted(),
            _ => Ok(()),
        }
    }

    /// Asked once the session has ended: the error of a mount that failed in the
    /// background, which is then what ended the session
    pub(crate) fn outcome(&self) -> io::Result<()> {
        match &self.mount_impl {
            #[cfg(fuser_mount_impl = "nfs")]
            Some(MountImpl::Nfs(mount)) => mount.outcome(),
            #[cfg(fuser_mount_impl = "fskit")]
            Some(MountImpl::Fskit(mount)) => mount.wait_mounted(),
            _ => Ok(()),
        }
    }

    /// Whether teardown should unmount the mountpoint: only if our kernel connection
    /// is still alive. If it is dead (POLLERR on the FUSE device fd), the filesystem
    /// was either unmounted externally (issue #658) or the connection was aborted,
    /// and unmounting by path could hit an unrelated filesystem mounted there in the
    /// meantime. This is the same check libfuse's fuse_kern_unmount() performs on
    /// Linux, with the same limits: an aborted connection whose dead mount is still in
    /// the mount table is left behind (auto_unmount or "fusermount -u -z" cleans it
    /// up), and a lazily detached mount keeps the connection alive, so it is still
    /// unmounted by path. The decision never accesses the mountpoint through the
    /// filesystem, which could block on an unresponsive or unserved mount.
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    fn should_unmount(&self) -> bool {
        is_mounted(&self.fuse_device)
    }

    /// The FUSE device does not report a dead connection on these platforms (see
    /// `is_mounted`), so always unmount.
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    fn should_unmount(&self) -> bool {
        true
    }

    #[cfg(all(test, target_os = "linux"))]
    fn auto_unmount_pid(&self) -> Option<u32> {
        match self.mount_impl.as_ref()? {
            MountImpl::Pure(mount) => mount.auto_unmount_pid(),
        }
    }

    /// Unmounts, and gives up the mount whether or not that unmounted it
    pub(crate) fn umount(mut self, how: Unmount) -> io::Result<()> {
        match self.mount_impl.take() {
            Some(mut mount) => {
                if !self.should_unmount() {
                    return Ok(());
                }
                info!("Unmounting {}", self.mount_point.display());
                mount.umount_impl(how)
            }
            None => Ok(()),
        }
    }

    /// Unmounts as `umount` does, but keeps a mount that could not be unmounted, such as
    /// one in use where unmounting is eager: it can then be tried again, and is when the
    /// mount is dropped
    pub(crate) fn try_umount(&mut self) -> io::Result<()> {
        if self.mount_impl.is_some() && self.should_unmount() {
            info!("Unmounting {}", self.mount_point.display());
            if let Some(mount) = &mut self.mount_impl {
                mount.umount_impl(Unmount::Orderly)?;
            }
        }
        self.mount_impl = None;
        Ok(())
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        if let Some(mut mount) = self.mount_impl.take() {
            if !self.should_unmount() {
                return;
            }
            if let Err(err) = mount.umount_impl(Unmount::Final) {
                // This is not necessarily an error: may happen if a user called 'umount'.
                warn!("Unmount failed: {}", err);
            }
        }
    }
}

// On macOS a filesystem is unmounted by `mount_table::unmount_filesystem`, once it is known
// to be the one that was mounted
#[cfg(not(target_os = "macos"))]
fn libc_umount(mnt: &CStr) -> nix::Result<()> {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        nix::mount::unmount(mnt, nix::mount::MntFlags::empty())
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        // Detach lazily, as libfuse's fuse_kern_unmount() does. An eager unmount fails
        // with EBUSY while the filesystem is still in use, and by then the Mount has
        // been consumed, so the caller has nothing left to retry with and the mount is
        // left behind. The unprivileged path has always been lazy, going through
        // "fusermount -u -z", so this also makes privileged teardown agree with it
        nix::mount::umount2(mnt, nix::mount::MntFlags::MNT_DETACH)
    }
}

/// Waits (bounded) for the FUSE kernel connection to end after an unmount was
/// requested. Returns false if the connection is still alive when the timeout
/// expires, e.g. because a lazily unmounted filesystem is still in use, or an
/// unmount helper failed in a way that cannot be observed directly.
#[cfg(not(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
pub(crate) fn connection_ended(fuse_device: &DevFuse, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while is_mounted(fuse_device) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    true
}

/// The end of the connection cannot be observed on these platforms (see `is_mounted`),
/// but it need not be: their unmount is eager, failing with EBUSY while the filesystem
/// is in use, and a successful one has torn the connection down. FreeBSD's sends
/// FUSE_DESTROY and marks the connection dead before returning, which ends the session
/// loop (single-threaded on the BSDs). The NFS backend ends its session itself once it
/// has unmounted, with however many event loops it runs.
#[cfg(all(
    any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ),
    not(fuser_mount_impl = "fskit")
))]
pub(crate) fn connection_ended(_fuse_device: &DevFuse, _timeout: std::time::Duration) -> bool {
    true
}

/// macFUSE ends the session of a volume that was unmounted, by closing its end of the
/// connection. A session that still runs after `timeout` is ended from here: its volume is
/// gone, so it has nothing left to serve
#[cfg(fuser_mount_impl = "fskit")]
pub(crate) fn connection_ended(fuse_device: &DevFuse, timeout: std::time::Duration) -> bool {
    if let Some(channel) = &fuse_device.mf_channel {
        channel.end_within(timeout);
    }
    true
}

/// Lazily unmount via the given fusermount binary. Helper failures are reported,
/// so that callers do not mistake a still-mounted filesystem for an unmounted
/// one - BackgroundSession would otherwise wait forever for the session to end.
#[cfg(any(all(test, target_os = "linux"), fuser_mount_impl = "pure-rust"))]
pub(crate) fn fusermount_unmount(fusermount_bin: &str, mountpoint: &CStr) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    use log::debug;

    let mut builder = std::process::Command::new(fusermount_bin);
    builder
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    builder
        .arg("-u")
        .arg("-q")
        .arg("-z")
        .arg("--")
        .arg(std::ffi::OsStr::from_bytes(mountpoint.to_bytes()));

    let output = builder
        .output()
        .map_err(|err| context(format_args!("running {fusermount_bin}"), err))?;
    debug!("fusermount: {}", String::from_utf8_lossy(&output.stdout));
    debug!("fusermount: {}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "fusermount failed to unmount ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Warning: This will return true if the filesystem has been detached (lazy unmounted), but not
/// yet destroyed by the kernel.
///
/// Linux only: its FUSE device reports POLLERR once the connection is dead. FreeBSD's
/// reports nothing but the readiness asked for, so there this would always say mounted.
#[cfg(not(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
fn is_mounted(fuse_device: &DevFuse) -> bool {
    use std::os::unix::io::AsFd;
    use std::slice;

    use nix::poll::PollFd;
    use nix::poll::PollFlags;
    use nix::poll::PollTimeout;
    use nix::poll::poll;

    loop {
        let mut poll_fd = PollFd::new(fuse_device.as_fd(), PollFlags::empty());
        let res = poll(slice::from_mut(&mut poll_fd), PollTimeout::ZERO);
        break match res {
            Ok(0) => true,
            // The kernel reports POLLERR on /dev/fuse if and only if the connection
            // is no longer alive, i.e. the filesystem has been unmounted or aborted
            Ok(1) => !poll_fd
                .revents()
                .is_some_and(|r| r.contains(PollFlags::POLLERR)),
            Ok(_) => unreachable!(),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => {
                // This should never happen. The fd is guaranteed good as `File` owns it.
                // According to man poll ENOMEM is the only error code unhandled, so we panic
                // consistent with rust's usual ENOMEM behaviour.
                panic!("Poll failed with error {err}")
            }
        };
    }
}

#[cfg(test)]
mod test {

    use crate::mnt::*;

    #[test]
    fn fusermount_version_is_parsed() {
        assert_eq!(
            fusermount_version("fusermount3 version: 3.14.0\n"),
            Some((3, 14))
        );
        assert_eq!(
            fusermount_version("fusermount3 version: 3.17.4\n"),
            Some((3, 17))
        );
        assert_eq!(
            fusermount_version("fusermount version: 2.9.9\n"),
            Some((2, 9))
        );
        assert_eq!(fusermount_version("usage: mount_fusefs ..."), None);
        assert_eq!(fusermount_version(""), None);
    }

    #[test]
    fn auto_unmount_is_only_checked_without_allow_other() {
        let options = [MountOption::AutoUnmount];
        assert!(check_auto_unmount(&options, SessionACL::All).is_ok());
        assert!(check_auto_unmount(&options, SessionACL::RootAndOwner).is_ok());
        assert!(check_auto_unmount(&[], SessionACL::Owner).is_ok());
    }

    /// No fusermount is involved on macOS, so its version must not decide anything
    #[cfg(target_os = "macos")]
    #[test]
    fn auto_unmount_needs_no_fusermount_on_macos() {
        let options = [MountOption::AutoUnmount];
        assert!(check_auto_unmount(&options, SessionACL::Owner).is_ok());
    }

    /// A fusermount helper that cannot run or exits nonzero must report an error:
    /// the filesystem is then still mounted, and treating that as success would
    /// make teardown wait forever for a session that never ends.
    #[test]
    #[cfg(target_os = "linux")]
    fn fusermount_unmount_reports_failure() {
        use std::ffi::CString;

        let mountpoint = CString::new("/nonexistent").unwrap();
        // Helper exits nonzero (/bin/false ignores its arguments)
        assert!(fusermount_unmount("/bin/false", &mountpoint).is_err());
        // Helper cannot be executed at all, which is reported with its OS error intact
        let err = fusermount_unmount("/nonexistent/fusermount", &mountpoint).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        // Helper reports success
        assert!(fusermount_unmount("/bin/true", &mountpoint).is_ok());
    }

    /// A mount touches the mountpoint, the FUSE device and the mount helper, so "No such
    /// file or directory" on its own does not say which one is missing (issue #250)
    #[test]
    fn context_names_what_failed() {
        let err = context("/dev/fuse", io::ErrorKind::PermissionDenied.into());
        // Preserved, so that callers matching on the kind keep working
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("/dev/fuse"), "{err}");
        assert!(err.to_string().contains("permission denied"), "{err}");
    }

    /// Callers tell apart errors sharing a kind, such as EPERM and EACCES, by their OS
    /// error number, so naming what failed must not cost them that
    #[test]
    fn context_keeps_the_os_error() {
        for errno in [libc::EPERM, libc::EACCES, libc::ENOENT, libc::ENOTCONN] {
            let err = context("/mnt", io::Error::from_raw_os_error(errno));
            assert_eq!(err.raw_os_error(), Some(errno));
        }
    }

    /// The mountpoint is the first thing a mount resolves, and a missing one is what the
    /// reporter of issue #250 mistook a missing /dev/fuse for
    #[test]
    #[cfg(fuser_mount_impl = "pure-rust")]
    fn missing_mountpoint_is_named() {
        let err =
            Mount::new(Path::new("/nonexistent/mountpoint"), &[], SessionACL::Owner).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    }

    /// A comma in `FSName` must end up in the source name of the mount, rather than
    /// being interpreted as a separate mount option
    #[test]
    #[cfg(target_os = "linux")]
    fn mount_unmount_fsname_with_comma() {
        use std::mem::ManuallyDrop;

        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let options = [MountOption::FSName("fuser,ro".to_owned())];
        let (_file, mount) = Mount::new(tmp.path(), &options, SessionACL::default()).unwrap();

        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
        let fields: Vec<&str> = mounts
            .lines()
            .map(|line| line.split(' ').collect::<Vec<_>>())
            .find(|fields| fields[1] == tmp.path().to_str().unwrap())
            .unwrap_or_else(|| panic!("{:?} not found in:\n{}", tmp.path(), mounts));
        assert_eq!(fields[0], "fuser,ro");
        assert!(
            !fields[3].split(',').any(|option| option == "ro"),
            "the comma in the source name leaked into the mount options: {}",
            fields[3]
        );

        mount.umount(Unmount::Final).unwrap();
        ManuallyDrop::into_inner(tmp);
    }

    /// The subtype is part of the filesystem type, as `fuse.<subtype>`, whether the mount is
    /// made with mount(2), as here when run by root, or through fusermount. The first left it
    /// out
    #[test]
    #[cfg(target_os = "linux")]
    fn mount_unmount_subtype() {
        use std::mem::ManuallyDrop;

        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let options = [MountOption::Subtype("fusertest".to_owned())];
        let (_file, mount) = Mount::new(tmp.path(), &options, SessionACL::default()).unwrap();

        let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap();
        let fields: Vec<&str> = mounts
            .lines()
            .map(|line| line.split(' ').collect::<Vec<_>>())
            .find(|fields| fields[1] == tmp.path().to_str().unwrap())
            .unwrap_or_else(|| panic!("{:?} not found in:\n{}", tmp.path(), mounts));
        assert_eq!(fields[2], "fuse.fusertest");

        mount.umount(Unmount::Final).unwrap();
        ManuallyDrop::into_inner(tmp);
    }

    /// A NUL in an option value must be reported as an error, rather than panicking
    #[test]
    fn mount_option_with_nul() {
        let tmp = tempfile::tempdir().unwrap();
        let options = [MountOption::FSName("no\0name".to_owned())];
        let err = Mount::new(tmp.path(), &options, SessionACL::default()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(not(target_os = "macos"))]
    fn cmd_mount() -> String {
        std::str::from_utf8(
            std::process::Command::new("sh")
                .arg("-c")
                .arg("mount | grep fuse")
                .output()
                .unwrap()
                .stdout
                .as_ref(),
        )
        .unwrap()
        .to_owned()
    }

    /// After the filesystem is unmounted by an external process (e.g. a user
    /// running 'umount'), `is_mounted()` must report false so that session
    /// teardown does not attempt a second unmount of the mountpoint.
    ///
    /// The `mount_unmount` name prefix keeps this test covered by the
    /// `--skip=mnt::test::mount_unmount` filter used on platforms where
    /// unprivileged mounting is unavailable.
    #[test]
    #[cfg(target_os = "linux")]
    fn mount_unmount_external() {
        use std::mem::ManuallyDrop;

        // We use ManuallyDrop here to leak the directory on test failure.  We don't
        // want to try and clean up the directory if it's a mountpoint otherwise we'll
        // deadlock.
        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let (file, mount) = Mount::new(tmp.path(), &[], SessionACL::default()).unwrap();
        assert!(is_mounted(&file));

        external_unmount(tmp.path());
        wait_until_not_mounted(&file);

        // Unmounting again must succeed as a no-op now that the filesystem is
        // already gone (issue #658)
        mount
            .umount(Unmount::Final)
            .expect("unmount after external unmount must succeed");
        ManuallyDrop::into_inner(tmp);
    }

    /// With `auto_unmount` the unmount used to be left to the fusermount helper, which
    /// only acts once the mounting process exits. Until then the mountpoint was left
    /// behind as a dangling "transport endpoint is not connected" (issue #407), so
    /// teardown must unmount right away, like every other mount backend does.
    #[test]
    #[cfg(target_os = "linux")]
    fn mount_unmount_auto_unmount() {
        use std::mem::ManuallyDrop;

        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        // The mount table lists the canonical path
        let mountpoint = tmp.path().canonicalize().unwrap();
        let options = [MountOption::AutoUnmount];
        let (file, mount) = Mount::new(&mountpoint, &options, SessionACL::default()).unwrap();
        assert!(is_mounted(&file));

        mount.umount(Unmount::Final).expect("unmount must succeed");
        let mnt = cmd_mount();
        assert!(
            !mnt.contains(&*mountpoint.to_string_lossy()),
            "auto_unmount must not defer the unmount to process exit. Our mountpoint: \
             {mountpoint:?}\nfuse mounts:\n{mnt}"
        );
        ManuallyDrop::into_inner(tmp);
    }

    /// The auto_unmount helper exits once the mount is given up, and must then be waited for,
    /// or it stays a zombie for the rest of the process's life
    #[test]
    #[cfg(target_os = "linux")]
    fn mount_unmount_auto_unmount_reaps_helper() {
        use std::mem::ManuallyDrop;
        use std::time::Duration;
        use std::time::Instant;

        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let options = [MountOption::AutoUnmount];
        let (file, mount) = Mount::new(tmp.path(), &options, SessionACL::default()).unwrap();
        assert!(is_mounted(&file));
        let pid = mount
            .auto_unmount_pid()
            .expect("auto_unmount runs fusermount");

        mount.umount(Unmount::Final).expect("unmount must succeed");
        let stat = format!("/proc/{pid}/stat");
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Ok(state) = std::fs::read_to_string(&stat) {
            assert!(
                Instant::now() < deadline,
                "fusermount was left unreaped: {state}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        ManuallyDrop::into_inner(tmp);
    }

    /// After an external unmount, an unrelated replacement filesystem mounted at the
    /// same path must not be unmounted by the old session's teardown, nor may teardown
    /// probe the mountpoint through the (unserved) replacement filesystem, which would
    /// block indefinitely.
    #[test]
    #[cfg(target_os = "linux")]
    fn mount_unmount_replacement() {
        use std::mem::ManuallyDrop;

        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let (file_a, mount_a) = Mount::new(tmp.path(), &[], SessionACL::default()).unwrap();
        assert!(is_mounted(&file_a));

        external_unmount(tmp.path());
        wait_until_not_mounted(&file_a);

        // Mount an unrelated replacement filesystem at the same path. Nothing serves
        // it, so any teardown path that touches the mountpoint via the filesystem
        // would block
        let (file_b, mount_b) = Mount::new(tmp.path(), &[], SessionACL::default()).unwrap();
        assert!(is_mounted(&file_b));

        mount_a
            .umount(Unmount::Final)
            .expect("unmount after external unmount must succeed");
        assert!(
            is_mounted(&file_b),
            "teardown of the old session must not unmount the replacement filesystem"
        );

        mount_b
            .umount(Unmount::Final)
            .expect("replacement unmount must succeed");
        ManuallyDrop::into_inner(tmp);
    }

    /// Unmount externally, without going through `Mount`
    #[cfg(target_os = "linux")]
    fn external_unmount(mountpoint: &std::path::Path) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let unmounted = ["fusermount3", "fusermount"].iter().any(|bin| {
            std::process::Command::new(bin)
                .arg("-u")
                .arg(mountpoint)
                .status()
                .is_ok_and(|status| status.success())
        });
        if !unmounted {
            // No fusermount binary available; fall back to umount(2), which
            // requires root
            let mountpoint = CString::new(mountpoint.as_os_str().as_bytes()).unwrap();
            libc_umount(&mountpoint).unwrap();
        }
    }

    /// The kernel may tear the connection down asynchronously, so allow some time
    #[cfg(target_os = "linux")]
    fn wait_until_not_mounted(file: &Arc<DevFuse>) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while is_mounted(file) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            !is_mounted(file),
            "connection must be dead after the filesystem was unmounted"
        );
    }

    /// Each mount hands its own socket to the helper it starts. Threads that mount at the
    /// same time must not get in each other's way, as they do where the socket is named in
    /// an environment variable of this process
    #[test]
    #[cfg(target_os = "linux")]
    fn concurrent_mounts() {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..8 {
                        let tmp = tempfile::tempdir().unwrap();
                        let (file, mount) =
                            Mount::new(tmp.path(), &[], SessionACL::default()).unwrap();
                        assert!(is_mounted(&file));
                        mount.umount(Unmount::Final).unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn mount_unmount() {
        use std::mem::ManuallyDrop;

        // We use ManuallyDrop here to leak the directory on test failure.  We don't
        // want to try and clean up the directory if it's a mountpoint otherwise we'll
        // deadlock.
        let tmp = ManuallyDrop::new(tempfile::tempdir().unwrap());
        let (file, mount) = Mount::new(tmp.path(), &[], SessionACL::default()).unwrap();
        let mnt = cmd_mount();
        eprintln!("Our mountpoint: {:?}\nfuse mounts:\n{}", tmp.path(), mnt,);
        assert!(mnt.contains(&*tmp.path().to_string_lossy()));
        // Only Linux can tell from the device whether the connection is alive
        #[cfg(target_os = "linux")]
        assert!(is_mounted(&file));
        #[cfg(not(target_os = "linux"))]
        let _ = file;
        drop(mount);
        let mnt = cmd_mount();
        eprintln!("Our mountpoint: {:?}\nfuse mounts:\n{}", tmp.path(), mnt,);

        let detached = !mnt.contains(&*tmp.path().to_string_lossy());
        // Linux supports MNT_DETACH, so we expect unmount to succeed even if the FS
        // is busy.  Other systems don't so the unmount may fail and we will still
        // have the mount listed.  The mount will get cleaned up later.
        #[cfg(target_os = "linux")]
        assert!(detached);

        if detached {
            // We've detached successfully, it's safe to clean up:
            std::mem::ManuallyDrop::<_>::into_inner(tmp);
        }

        // Filesystem may have been lazy unmounted, so we can't assert this:
        // assert!(!is_mounted(&file));
    }
}
