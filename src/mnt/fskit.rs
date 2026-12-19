use std::ffi::CString;
use std::io;
use std::os::unix::prelude::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use crate::SessionACL;
use crate::dev_fuse::DevFuse;
use crate::mnt::MountOption;
use crate::mnt::Unmount;
use crate::mnt::mfmount;

/// A mount with macFUSE's FSKit backend, which is the only one of macFUSE's that is supported:
/// its kernel extension is not
#[derive(Debug)]
pub(crate) struct MountImpl {
    mountpoint: CString,
    /// The mount completes once the session runs
    pending: mfmount::PendingMount,
}

impl MountImpl {
    pub(crate) fn new(
        mountpoint: &Path,
        options: &[MountOption],
        acl: SessionACL,
    ) -> io::Result<(Arc<DevFuse>, MountImpl)> {
        let mountpoint = mfmount::real_mountpoint(mountpoint)?;
        let mountpoint = CString::new(mountpoint.as_os_str().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let options = mfmount::fskit_options(options, acl)?;
        let (channel, pending) = mfmount::MfChannel::mount(&mountpoint, &options)?;
        Ok((
            Arc::new(DevFuse::from_mf_channel(channel)?),
            MountImpl {
                mountpoint,
                pending,
            },
        ))
    }

    /// Waits for the mount to complete, which needs the session to be running. Once the
    /// session has ended, this is what became of the mount: it cannot complete then
    pub(crate) fn wait_mounted(&self) -> io::Result<()> {
        /// As long as `mount_nfs` is given in the NFS backend: macFUSE may have to start its
        /// file system extension first
        const MOUNT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
        self.pending.wait(MOUNT_WAIT)
    }

    pub(crate) fn umount_impl(&mut self, how: Unmount) -> io::Result<()> {
        self.pending.unmount(&self.mountpoint, how)
    }
}
