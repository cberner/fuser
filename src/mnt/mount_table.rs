//! The kernel's mount table on macOS.
//!
//! A filesystem is unmounted there by the path it is mounted on, which says nothing of what
//! is mounted on it: by the time a session unmounts, someone else may have unmounted its
//! filesystem and mounted another in its place. The table tells them apart, without asking
//! anything of a mounted filesystem, which could block on one that is not served.

use std::ffi::CStr;
use std::ffi::CString;

/// A mounted filesystem, as the mount table lists it
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mounted {
    /// Differs from that of every other filesystem mounted at the same time
    pub(crate) fsid: [i32; 2],
    pub(crate) fstype: CString,
    /// The path it is mounted on
    pub(crate) on: CString,
    /// What is mounted: a device, or whatever else its kind of filesystem names it by
    pub(crate) from: CString,
}

/// What the mount table says of a filesystem that was mounted
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presence {
    /// It is what its mount point names
    Mounted,
    /// Still mounted, but under another filesystem that was mounted on the same path, which
    /// is what the path names now
    Covered,
    /// No longer mounted
    Gone,
}

impl Mounted {
    /// The filesystem that `mountpoint` names, of `mounts` in the order they were mounted:
    /// the last one mounted on it, which covers those before it
    pub(crate) fn on<'a>(mounts: &'a [Mounted], mountpoint: &CStr) -> Option<&'a Mounted> {
        mounts
            .iter()
            .rev()
            .find(|mounted| mounted.on.as_c_str() == mountpoint)
    }
}

/// What has become of a filesystem that was mounted on `mountpoint`, where `mounts` are
/// mounted now, in the order they were mounted. `is_it` tells it from every other
pub(crate) fn presence(
    mounts: &[Mounted],
    mountpoint: &CStr,
    is_it: impl Fn(&Mounted) -> bool,
) -> Presence {
    if Mounted::on(mounts, mountpoint).is_some_and(&is_it) {
        Presence::Mounted
    } else if mounts.iter().any(is_it) {
        Presence::Covered
    } else {
        Presence::Gone
    }
}

/// Every mount in the order they were made, as the kernel lists them. None if it does not say
#[cfg(any(fuser_macfuse_fskit, fuser_mount_impl = "nfs"))]
pub(crate) fn mount_table() -> Option<Vec<Mounted>> {
    // Room for mounts made between counting them and listing them
    let mut spare = 16;
    loop {
        // SAFETY: with a null buffer getfsstat only counts the mounts
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        let count = usize::try_from(count).ok()?;
        let mut mounts: Vec<libc::statfs> = Vec::with_capacity(count + spare);
        let size = mounts.capacity() * size_of::<libc::statfs>();
        let size = libc::c_int::try_from(size).ok()?;
        // SAFETY: the buffer has room for `size` bytes, and getfsstat writes at most that
        let listed = unsafe { libc::getfsstat(mounts.as_mut_ptr(), size, libc::MNT_NOWAIT) };
        let listed = usize::try_from(listed).ok()?;
        // A listing that fills the buffer may have left mounts out: it is asked for again,
        // with more room
        if listed < mounts.capacity() {
            // SAFETY: getfsstat initialized this many entries
            unsafe { mounts.set_len(listed) };
            return Some(mounts.iter().map(mounted).collect());
        }
        spare *= 2;
    }
}

#[cfg(any(fuser_macfuse_fskit, fuser_mount_impl = "nfs"))]
fn mounted(fs: &libc::statfs) -> Mounted {
    // SAFETY: the kernel NUL-terminates these names
    let name = |field: &[libc::c_char]| unsafe { CStr::from_ptr(field.as_ptr()) }.to_owned();
    Mounted {
        // SAFETY: an fsid_t is two 32-bit integers, and nothing else
        fsid: unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(fs.f_fsid) },
        fstype: name(&fs.f_fstypename[..]),
        on: name(&fs.f_mntonname[..]),
        from: name(&fs.f_mntfromname[..]),
    }
}

/// unmount(2), which is eager here: it fails with `EBUSY` for a filesystem in use. Unless
/// forced, which fails what the users of the filesystem are doing instead
#[cfg(any(fuser_macfuse_fskit, fuser_mount_impl = "nfs"))]
pub(crate) fn unmount(mountpoint: &CStr, force: bool) -> nix::Result<()> {
    let flags = if force {
        nix::mount::MntFlags::MNT_FORCE
    } else {
        nix::mount::MntFlags::empty()
    };
    nix::mount::unmount(mountpoint, flags)
}

#[cfg(test)]
mod test {
    use super::*;

    fn mounted(fsid: i32, on: &CStr) -> Mounted {
        Mounted {
            fsid: [fsid, 0],
            fstype: c"macfuse".to_owned(),
            on: on.to_owned(),
            from: c"macfuse".to_owned(),
        }
    }

    #[test]
    fn a_path_names_the_last_filesystem_mounted_on_it() {
        let mounts = [
            mounted(1, c"/"),
            mounted(2, c"/mnt"),
            mounted(3, c"/mnt/sub"),
            mounted(4, c"/mnt"),
        ];
        assert_eq!(Mounted::on(&mounts, c"/mnt"), Some(&mounts[3]));
        assert_eq!(Mounted::on(&mounts, c"/mnt/sub"), Some(&mounts[2]));
        assert_eq!(Mounted::on(&mounts, c"/mnt/other"), None);
    }

    #[test]
    fn a_filesystem_is_told_from_another_on_its_mount_point() {
        let ours = mounted(2, c"/mnt");
        let root = mounted(1, c"/");
        let beneath = mounted(3, c"/mnt/sub");
        let of = |it: &Mounted, mounts: &[&Mounted]| {
            let mounts: Vec<Mounted> = mounts.iter().map(|&mounted| mounted.clone()).collect();
            presence(&mounts, &it.on, |mounted| mounted == it)
        };
        assert_eq!(of(&ours, &[&root, &ours, &beneath]), Presence::Mounted);
        // Unmounted, and another mounted in its place: of the same kind, on the same path
        let other = mounted(4, c"/mnt");
        assert_eq!(of(&ours, &[&root, &other]), Presence::Gone);
        assert_eq!(of(&ours, &[&root]), Presence::Gone);
        // Another mounted over it
        assert_eq!(of(&ours, &[&root, &ours, &other]), Presence::Covered);
        // It was mounted over another, which shows once it is gone
        assert_eq!(of(&ours, &[&root, &other, &ours]), Presence::Mounted);
        assert_eq!(of(&other, &[&root, &other]), Presence::Mounted);
    }
}
