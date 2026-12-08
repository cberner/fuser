use std::ffi::CString;
#[cfg(not(fuser_macfuse_fskit))]
use std::fs::File;
use std::io;
#[cfg(not(fuser_macfuse_fskit))]
use std::os::unix::prelude::FromRawFd;
use std::os::unix::prelude::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use crate::SessionACL;
use crate::dev_fuse::DevFuse;
use crate::mnt::MountOption;
#[cfg(not(fuser_macfuse_fskit))]
use crate::mnt::fuse2_sys::*;
#[cfg(not(fuser_macfuse_fskit))]
use crate::mnt::libfuse_call;
#[cfg(not(fuser_macfuse_fskit))]
use crate::mnt::with_fuse_args;

#[derive(Debug)]
pub(crate) struct MountImpl {
    mountpoint: CString,
    /// macFUSE's FSKit backend, whose mount completes once the session runs
    #[cfg(fuser_macfuse_fskit)]
    fskit: crate::mnt::mfmount::PendingMount,
}
impl MountImpl {
    pub(crate) fn new(
        mountpoint: &Path,
        options: &[MountOption],
        acl: SessionACL,
    ) -> io::Result<(Arc<DevFuse>, MountImpl)> {
        // On macOS, only macFUSE's FSKit backend is supported, not its kernel extension. FSKit
        // volumes have no device fd, which is all libfuse's fuse_mount_compat25() can return
        #[cfg(fuser_macfuse_fskit)]
        {
            let mountpoint = crate::mnt::mfmount::real_mountpoint(mountpoint)?;
            let mountpoint = CString::new(mountpoint.as_os_str().as_bytes())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let options = crate::mnt::mfmount::fskit_options(options, acl)?;
            let (channel, pending) = crate::mnt::mfmount::MfChannel::mount(&mountpoint, &options)?;
            Ok((
                Arc::new(DevFuse::from_mf_channel(channel)?),
                MountImpl {
                    mountpoint,
                    fskit: pending,
                },
            ))
        }
        #[cfg(not(fuser_macfuse_fskit))]
        with_fuse_args(options, acl, |args| {
            let mountpoint = CString::new(mountpoint.as_os_str().as_bytes()).unwrap();
            let fd = libfuse_call(
                "fuse_mount_compat25",
                || unsafe { fuse_mount_compat25(mountpoint.as_ptr(), args) },
                |fd| *fd >= 0,
            )?;
            let file = unsafe { File::from_raw_fd(fd) };
            Ok((Arc::new(DevFuse::new(file)), MountImpl { mountpoint }))
        })
    }

    /// Waits for the FSKit mount to complete, which needs the session to be running. Once
    /// the session has ended, this is what became of the mount: it cannot complete then
    #[cfg(fuser_macfuse_fskit)]
    pub(crate) fn wait_mounted(&self) -> io::Result<()> {
        /// As long as `mount_nfs` is given in the NFS backend: macFUSE may have to start its
        /// file system extension first
        const MOUNT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
        self.fskit.wait(MOUNT_WAIT)
    }

    pub(crate) fn umount_impl(&mut self) -> io::Result<()> {
        // fuse_unmount_compat22 unfortunately doesn't return a status. Additionally,
        // it attempts to call realpath, which in turn calls into the filesystem. So
        // if the filesystem returns an error, the unmount does not take place, with
        // no indication of the error available to the caller. So we call unmount
        // directly, which is what osxfuse does anyway, since we already converted
        // to the real path when we first mounted.
        if let Err(err) = crate::mnt::libc_umount(&self.mountpoint) {
            // The volume is gone already, e.g. unmounted with umount(8), which ends the
            // session that this unmount is tearing down. Or it is not mounted yet, as when
            // wait_mounted() timed out: closing the channel ends the mount and the session
            #[cfg(fuser_macfuse_fskit)]
            if err == nix::errno::Errno::EINVAL {
                self.fskit.cancel();
                return Ok(());
            }
            // Linux always returns EPERM for non-root users.  We have to go
            // through the setuid-root "fusermount -u" to unmount.
            if err == nix::errno::Errno::EPERM {
                #[cfg(not(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "dragonfly",
                    target_os = "openbsd",
                    target_os = "netbsd"
                )))]
                {
                    // Not libfuse's fuse_unmount_compat22: that would swallow
                    // fusermount failures (leaving a still-running session that
                    // callers then believe has been unmounted) and stat the
                    // mountpoint through the filesystem via realpath
                    return crate::mnt::fusermount_unmount("fusermount", &self.mountpoint);
                }
            }
            return Err(err.into());
        }
        Ok(())
    }
}
