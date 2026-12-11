//! FUSE kernel driver communication
//!
//! Raw communication channel to the FUSE kernel driver.

#[cfg(fuser_mount_impl = "libfuse2")]
mod fuse2;
// libfuse is not called on macOS, where only macFUSE's FSKit backend is supported
#[cfg(any(
    test,
    all(fuser_mount_impl = "libfuse2", not(fuser_macfuse_fskit)),
    fuser_mount_impl = "libfuse3"
))]
mod fuse2_sys;
#[cfg(fuser_mount_impl = "libfuse3")]
mod fuse3;
#[cfg(fuser_mount_impl = "libfuse3")]
mod fuse3_sys;

#[cfg(fuser_mount_impl = "pure-rust")]
mod fuse_pure;
#[cfg(fuser_macfuse_fskit)]
pub(crate) mod mfmount;
pub(crate) mod mount_options;
#[cfg(any(fuser_macfuse_fskit, fuser_mount_impl = "nfs"))]
pub(crate) mod mount_table;
#[cfg(any(fuser_mount_impl = "nfs", test))]
pub(crate) mod nfs;

use std::io;

#[cfg(any(
    test,
    all(fuser_mount_impl = "libfuse2", not(fuser_macfuse_fskit)),
    fuser_mount_impl = "libfuse3"
))]
use fuse2_sys::fuse_args;
use log::error;
use log::info;
use log::warn;
use mount_options::MountOption;
use mount_options::check_option_values;

use crate::dev_fuse::DevFuse;

/// Helper function to provide options as a `fuse_args` struct
/// (which contains an argc count and an argv pointer)
#[cfg(any(
    test,
    all(fuser_mount_impl = "libfuse2", not(fuser_macfuse_fskit)),
    fuser_mount_impl = "libfuse3"
))]
fn with_fuse_args<T, F: FnOnce(&fuse_args) -> T>(
    options: &[MountOption],
    acl: SessionACL,
    f: F,
) -> T {
    use std::ffi::CString;

    let mut args = vec![CString::new("rust-fuse").unwrap()];
    for option in fuse_args_options(options, acl) {
        args.extend_from_slice(&[
            CString::new("-o").unwrap(),
            CString::new(option)
                .expect("option values are checked for NUL by check_option_values()"),
        ]);
    }
    let argptrs: Vec<_> = args.iter().map(|s| s.as_ptr()).collect();
    f(&fuse_args {
        argc: argptrs.len() as i32,
        argv: argptrs.as_ptr(),
        allocated: 0,
    })
}

/// The `-o` values libfuse is given for `options`, as is MFMount()
#[cfg(any(test, fuser_mount_impl = "libfuse2", fuser_mount_impl = "libfuse3"))]
fn fuse_args_options(options: &[MountOption], acl: SessionACL) -> Vec<String> {
    let mut args: Vec<String> = options
        .iter()
        .map(mount_options::option_to_escaped_string)
        .collect();
    if let Some(acl) = acl.to_mount_option() {
        args.push(acl.to_owned());
    }
    args
}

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

/// Make a libfuse call that signals failure through its return value, and turn a failure
/// into an error worth reporting.
///
/// libfuse does not set errno to report these failures, and does not clear it beforehand,
/// so reading `io::Error::last_os_error()` afterwards picks up whatever an unrelated call
/// left behind: an unrelated error, or errno 0, which renders as the nonsensical
/// "Success (os error 0)". Clearing errno first makes what remains attributable - anything
/// non-zero was set during the call, and is worth passing on. When nothing was set, the
/// only thing to report is which call failed; libfuse writes its own diagnostic to stderr.
#[cfg(any(
    test,
    all(fuser_mount_impl = "libfuse2", not(fuser_macfuse_fskit)),
    fuser_mount_impl = "libfuse3"
))]
fn libfuse_call<T>(
    function: &str,
    call: impl FnOnce() -> T,
    succeeded: impl FnOnce(&T) -> bool,
) -> io::Result<T> {
    nix::errno::Errno::clear();
    let result = call();
    if succeeded(&result) {
        return Ok(result);
    }
    Err(match io::Error::last_os_error() {
        err if err.raw_os_error() == Some(0) => {
            io::Error::other(format!("libfuse's {function}() failed"))
        }
        err => err,
    })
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
#[cfg(not(any(fuser_mount_impl = "nfs", fuser_macfuse_fskit)))]
pub(crate) fn check_auto_unmount(options: &[MountOption], acl: SessionACL) -> io::Result<()> {
    if !options.contains(&MountOption::AutoUnmount)
        || acl != SessionACL::Owner
        || nix::unistd::getuid().is_root()
    {
        return Ok(());
    }
    #[cfg(fuser_mount_impl = "pure-rust")]
    let helper = match fuse_pure::detect_fusermount_bin() {
        Ok(helper) => helper,
        // Mounting reports the missing helper
        Err(_) => return Ok(()),
    };
    // libfuse runs the helper in the directory it was built with (FUSERMOUNT_DIR, the distro's
    // bindir) before searching PATH
    #[cfg(fuser_mount_impl = "libfuse3")]
    let helper = ["/usr/bin/fusermount3", "/bin/fusermount3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .unwrap_or("fusermount3")
        .to_string();
    #[cfg(fuser_mount_impl = "libfuse2")]
    let helper = "fusermount".to_string();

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
#[cfg(fuser_macfuse_fskit)]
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
    all(any(fuser_mount_impl = "nfs", fuser_macfuse_fskit), not(test)),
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
    #[cfg(fuser_mount_impl = "libfuse2")]
    Fuse2(fuse2::MountImpl),
    #[cfg(fuser_mount_impl = "libfuse3")]
    Fuse3(fuse3::MountImpl),
    #[cfg(fuser_mount_impl = "nfs")]
    Nfs(nfs::MountImpl),
}

impl MountImpl {
    /// `how` only makes a difference on macOS: unmounting is lazy on Linux, and never forced
    /// on the BSDs
    #[cfg_attr(
        not(any(fuser_macfuse_fskit, fuser_mount_impl = "nfs")),
        expect(unused_variables)
    )]
    fn umount_impl(&mut self, how: Unmount) -> io::Result<()> {
        match self {
            #[cfg(fuser_mount_impl = "pure-rust")]
            MountImpl::Pure(mount) => mount.umount_impl(),
            #[cfg(all(fuser_mount_impl = "libfuse2", not(fuser_macfuse_fskit)))]
            MountImpl::Fuse2(mount) => mount.umount_impl(),
            #[cfg(fuser_macfuse_fskit)]
            MountImpl::Fuse2(mount) => mount.umount_impl(how),
            #[cfg(fuser_mount_impl = "libfuse3")]
            MountImpl::Fuse3(mount) => mount.umount_impl(),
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
        #[cfg(fuser_macfuse_fskit)]
        mfmount::check_caller_ids(acl)?;

        #[cfg(fuser_mount_impl = "pure-rust")]
        let (dev_fuse, mount_impl) = {
            let (dev_fuse, mount) = fuse_pure::MountImpl::new(mountpoint, options, acl)?;
            (dev_fuse, MountImpl::Pure(mount))
        };
        #[cfg(fuser_mount_impl = "libfuse2")]
        let (dev_fuse, mount_impl) = {
            let (dev_fuse, mount) = fuse2::MountImpl::new(mountpoint, options, acl)?;
            (dev_fuse, MountImpl::Fuse2(mount))
        };
        #[cfg(fuser_mount_impl = "libfuse3")]
        let (dev_fuse, mount_impl) = {
            let (dev_fuse, mount) = fuse3::MountImpl::new(mountpoint, options, acl)?;
            (dev_fuse, MountImpl::Fuse3(mount))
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
            #[cfg(fuser_macfuse_fskit)]
            Some(MountImpl::Fuse2(mount)) => mount.wait_mounted(),
            _ => Ok(()),
        }
    }

    /// Asked once the session has ended: the error of a mount that failed in the
    /// background, which is then what ended the session
    pub(crate) fn outcome(&self) -> io::Result<()> {
        match &self.mount_impl {
            #[cfg(fuser_mount_impl = "nfs")]
            Some(MountImpl::Nfs(mount)) => mount.outcome(),
            #[cfg(fuser_macfuse_fskit)]
            Some(MountImpl::Fuse2(mount)) => mount.wait_mounted(),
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
    not(fuser_macfuse_fskit)
))]
pub(crate) fn connection_ended(_fuse_device: &DevFuse, _timeout: std::time::Duration) -> bool {
    true
}

/// macFUSE ends the session of a volume that was unmounted, by closing its end of the
/// connection. A session that still runs after `timeout` is ended from here: its volume is
/// gone, so it has nothing left to serve
#[cfg(fuser_macfuse_fskit)]
pub(crate) fn connection_ended(fuse_device: &DevFuse, timeout: std::time::Duration) -> bool {
    if let Some(channel) = &fuse_device.mf_channel {
        channel.end_within(timeout);
    }
    true
}

/// Lazily unmount via the given fusermount binary. Helper failures are reported,
/// so that callers do not mistake a still-mounted filesystem for an unmounted
/// one - BackgroundSession would otherwise wait forever for the session to end.
#[cfg(any(
    all(test, target_os = "linux"),
    fuser_mount_impl = "pure-rust",
    all(
        fuser_mount_impl = "libfuse2",
        not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd"
        ))
    )
))]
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
    // The NFS backend's connection is within the process: its placeholder fd says nothing
    #[cfg(any(fuser_mount_impl = "nfs", test))]
    if let Some(transport) = &fuse_device.transport {
        return !transport.is_closed();
    }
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
    use std::ffi::CStr;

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

    #[test]
    fn fuse_args() {
        with_fuse_args(
            &[
                MountOption::CUSTOM("foo".into()),
                MountOption::CUSTOM("bar".into()),
            ],
            SessionACL::RootAndOwner,
            |args| {
                let v: Vec<_> = (0..args.argc)
                    .map(|n| unsafe {
                        CStr::from_ptr(*args.argv.offset(n as isize))
                            .to_str()
                            .unwrap()
                    })
                    .collect();
                assert_eq!(
                    *v,
                    ["rust-fuse", "-o", "foo", "-o", "bar", "-o", "allow_other"]
                );
            },
        );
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

    /// A libfuse call that fails without setting errno must not be reported with whatever
    /// errno an unrelated call left behind - least of all errno 0, which renders as the
    /// nonsensical "Success (os error 0)"
    #[test]
    fn libfuse_call_reports_only_its_own_errno() {
        // Stale errno from an unrelated call, which the failing call below does not set
        nix::errno::Errno::ENOTTY.set();
        let err = libfuse_call("fuse_session_new", || (), |_| false).unwrap_err();
        assert_eq!(err.raw_os_error(), None);
        assert!(err.to_string().contains("fuse_session_new"), "{err}");

        // An errno the call itself set is worth passing on
        let err = libfuse_call(
            "fuse_session_mount",
            || nix::errno::Errno::EPERM.set(),
            |_| false,
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // A call that succeeded is passed through untouched
        assert_eq!(
            libfuse_call("fuse_session_fd", || 3, |fd| *fd >= 0).unwrap(),
            3
        );
    }

    /// libfuse rejects this option in fuse_session_new(), which reports the failure without
    /// setting errno. Reporting whatever errno was left over then surfaced as the
    /// nonsensical "Success (os error 0)"
    #[test]
    #[cfg(fuser_mount_impl = "libfuse3")]
    fn mount_option_rejected_by_libfuse() {
        let tmp = tempfile::tempdir().unwrap();
        let options = [MountOption::CUSTOM("max_read=not_a_number".to_owned())];
        let err = Mount::new(tmp.path(), &options, SessionACL::default()).unwrap_err();
        assert_eq!(err.raw_os_error(), None, "{err}");
        assert!(err.to_string().contains("fuse_session_new"), "{err}");
    }

    /// libfuse splits each -o argument on commas, so a comma in a value must reach it
    /// escaped
    #[test]
    fn fuse_args_escaping() {
        with_fuse_args(
            &[MountOption::FSName("foo,ro".into())],
            SessionACL::Owner,
            |args| {
                let v: Vec<_> = (0..args.argc)
                    .map(|n| unsafe {
                        CStr::from_ptr(*args.argv.offset(n as isize))
                            .to_str()
                            .unwrap()
                    })
                    .collect();
                assert_eq!(*v, ["rust-fuse", "-o", "fsname=foo\\,ro"]);
            },
        );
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
        // already gone, on every mount backend (issue #658: the libfuse backends
        // used to fail with EINVAL here and log a spurious warning)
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
