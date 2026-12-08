//! The kernel's mount table on macOS, and unmounting by it.
//!
//! A filesystem is unmounted there by the path it is mounted on, which says nothing of what
//! is mounted on it: by the time a session unmounts, someone else may have unmounted its
//! filesystem and mounted another in its place. The table tells them apart, without asking
//! anything of a mounted filesystem, which could block on one that is not served.

use std::ffi::CStr;
use std::ffi::CString;
use std::time::Duration;

use nix::errno::Errno;

use crate::mnt::Unmount;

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

/// What unmounting asks of the system, which tests answer in its place
pub(crate) trait System {
    /// Every mount in the order they were made, as the kernel lists them. None if it does
    /// not say
    fn mounts(&self) -> Option<Vec<Mounted>>;

    /// unmount(2), which is eager here: it fails with `EBUSY` for a filesystem in use. Unless
    /// forced, which fails what the users of the filesystem are doing instead
    fn unmount(&self, mountpoint: &CStr, force: bool) -> nix::Result<()>;

    /// Lets a moment pass, for what was found under way to complete
    fn pause(&self) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The system itself
#[cfg(any(fuser_macfuse_fskit, fuser_mount_impl = "nfs"))]
pub(crate) struct MacOs;

#[cfg(any(fuser_macfuse_fskit, fuser_mount_impl = "nfs"))]
impl System for MacOs {
    fn mounts(&self) -> Option<Vec<Mounted>> {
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
            // A listing that fills the buffer may have left mounts out: it is asked for
            // again, with more room
            if listed < mounts.capacity() {
                // SAFETY: getfsstat initialized this many entries
                unsafe { mounts.set_len(listed) };
                return Some(mounts.iter().map(mounted).collect());
            }
            spare *= 2;
        }
    }

    fn unmount(&self, mountpoint: &CStr, force: bool) -> nix::Result<()> {
        let flags = if force {
            nix::mount::MntFlags::MNT_FORCE
        } else {
            nix::mount::MntFlags::empty()
        };
        nix::mount::unmount(mountpoint, flags)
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

/// How many pauses an unmount by someone else is given to complete or fail, once found
/// under way: about five seconds
const UNMOUNTING_PAUSES: u32 = 250;

/// How a filesystem came to be unmounted
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unmounted {
    /// By this unmount
    Now,
    /// By someone else, before this unmount got to it: what its mount point names by now, if
    /// anything, is not the caller's to unmount
    Before,
}

/// Unmounts the filesystem that was mounted on `mountpoint`, which `is_it` tells from every
/// other. One that nothing tells from another is taken to be what the path names.
///
/// unmount(2) takes the path alone, and unmounts whatever that names: so the table is asked
/// first whether it still names the filesystem.
///
/// A filesystem that cannot be unmounted stays mounted, as one in use does, which is `EBUSY`:
/// unless the unmount is final, when it is unmounted by force. Only where the table tells
/// that the path names it, though: force is not for a filesystem that may be someone else's
pub(crate) fn unmount_filesystem(
    system: &impl System,
    mountpoint: &CStr,
    is_it: Option<impl Fn(&Mounted) -> bool>,
    how: Unmount,
) -> nix::Result<Unmounted> {
    let mut pauses = 0;
    loop {
        let presence = is_it
            .as_ref()
            .zip(system.mounts())
            .map(|(is_it, mounts)| presence(&mounts, mountpoint, is_it));
        match presence {
            Some(Presence::Gone) => return Ok(Unmounted::Before),
            Some(Presence::Covered) => {
                log::warn!("Not unmounting {mountpoint:?}: another filesystem is mounted over it");
                return Err(Errno::EBUSY);
            }
            // A filesystem that the table cannot tell of is taken to be there
            Some(Presence::Mounted) | None => {}
        }
        let failed = match system.unmount(mountpoint, false) {
            Ok(()) => return Ok(Unmounted::Now),
            // Nothing is mounted there
            Err(Errno::EINVAL) => return Ok(Unmounted::Before),
            Err(failed) => failed,
        };
        if how == Unmount::Orderly {
            return Err(failed);
        }
        // Whatever it failed with: a filesystem that nothing serves any more fails what an
        // unmount asks of it, which force does not ask
        if presence != Some(Presence::Mounted) {
            log::warn!(
                "Unmounting {mountpoint:?}: {failed}. Not unmounting it by force, as the mount \
                 table does not tell what is mounted on it"
            );
            return Err(failed);
        }
        if pauses == 0 {
            log::warn!("Unmounting {mountpoint:?}: {failed}. Unmounting it by force");
        }
        match system.unmount(mountpoint, true) {
            Ok(()) => return Ok(Unmounted::Now),
            Err(Errno::EINVAL) => return Ok(Unmounted::Before),
            // Not even force unmounts what someone else is unmounting already. Once that
            // has completed the filesystem is gone, and if it fails this can be tried again
            Err(Errno::EBUSY) if pauses < UNMOUNTING_PAUSES => {
                pauses += 1;
                system.pause();
            }
            Err(failed) => return Err(failed),
        }
    }
}

/// A system for tests to unmount from
#[cfg(test)]
pub(crate) mod fake {
    use std::cell::Cell;
    use std::cell::RefCell;
    use std::ffi::CStr;
    use std::ffi::CString;

    use nix::errno::Errno;

    use super::Mounted;
    use super::System;

    /// A system with these filesystems mounted, in this order
    pub(crate) struct Mounts {
        pub(crate) mounted: RefCell<Vec<Mounted>>,
        /// Whether the mount table can be read
        pub(crate) listed: Cell<bool>,
        /// Whether every filesystem is in use
        pub(crate) in_use: Cell<bool>,
        /// Whether nothing serves the filesystems, which fails what an unmount asks of them
        pub(crate) unserved: Cell<bool>,
        /// An unmount by someone else that is under way
        pub(crate) unmounting: RefCell<Option<Unmounting>>,
        /// The unmounts asked for: of which path, and whether by force
        unmounts: RefCell<Vec<(CString, bool)>>,
        pauses: Cell<u32>,
    }

    /// An unmount by someone else: of what `on` names, and under way for this many pauses
    /// yet. Whether it then unmounts the filesystem, or fails
    pub(crate) struct Unmounting {
        pub(crate) on: CString,
        pub(crate) pauses: u32,
        pub(crate) succeeds: bool,
    }

    impl Mounts {
        pub(crate) fn of(mounted: &[&Mounted]) -> Mounts {
            Mounts {
                mounted: RefCell::new(mounted.iter().map(|&mounted| mounted.clone()).collect()),
                listed: Cell::new(true),
                in_use: Cell::new(false),
                unserved: Cell::new(false),
                unmounting: RefCell::new(None),
                unmounts: RefCell::new(Vec::new()),
                pauses: Cell::new(0),
            }
        }

        pub(crate) fn fsids(&self) -> Vec<i32> {
            let mounted = self.mounted.borrow();
            mounted.iter().map(|mounted| mounted.fsid[0]).collect()
        }

        pub(crate) fn unmounts(&self) -> Vec<(CString, bool)> {
            self.unmounts.borrow().clone()
        }

        pub(crate) fn pauses(&self) -> u32 {
            self.pauses.get()
        }

        /// Unmounts the last filesystem mounted on the path, whichever that is
        fn unmount_last(&self, mountpoint: &CStr) -> nix::Result<()> {
            let mut mounted = self.mounted.borrow_mut();
            let last = mounted
                .iter()
                .rposition(|mounted| mounted.on.as_c_str() == mountpoint)
                .ok_or(Errno::EINVAL)?;
            mounted.remove(last);
            Ok(())
        }
    }

    impl System for Mounts {
        fn mounts(&self) -> Option<Vec<Mounted>> {
            self.listed.get().then(|| self.mounted.borrow().clone())
        }

        fn unmount(&self, mountpoint: &CStr, force: bool) -> nix::Result<()> {
            self.unmounts
                .borrow_mut()
                .push((mountpoint.to_owned(), force));
            let unmounting = self.unmounting.borrow();
            let being_unmounted = unmounting
                .as_ref()
                .is_some_and(|unmounting| unmounting.on.as_c_str() == mountpoint);
            let refused = if being_unmounted || (self.in_use.get() && !force) {
                Some(Errno::EBUSY)
            } else if self.unserved.get() && !force {
                Some(Errno::EIO)
            } else {
                None
            };
            if let Some(refused) = refused {
                let mounted = self.mounted.borrow();
                return match mounted.iter().any(|it| it.on.as_c_str() == mountpoint) {
                    true => Err(refused),
                    false => Err(Errno::EINVAL),
                };
            }
            self.unmount_last(mountpoint)
        }

        fn pause(&self) {
            self.pauses.set(self.pauses.get() + 1);
            let mut unmounting = self.unmounting.borrow_mut();
            let Some(under_way) = unmounting.as_mut() else {
                return;
            };
            under_way.pauses = under_way.pauses.saturating_sub(1);
            if under_way.pauses == 0 {
                if under_way.succeeds {
                    self.unmount_last(&under_way.on).unwrap();
                }
                *unmounting = None;
            }
        }
    }

    pub(crate) fn volume(fsid: i32, on: &CStr) -> Mounted {
        Mounted {
            fsid: [fsid, 0],
            fstype: c"macfuse".to_owned(),
            on: on.to_owned(),
            from: c"macfuse".to_owned(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::fake::Mounts;
    use super::fake::Unmounting;
    use super::fake::volume as mounted;
    use super::*;

    const MOUNTPOINT: &CStr = c"/mnt";

    /// Tells `it` from every other filesystem
    fn is(it: &Mounted) -> Option<impl Fn(&Mounted) -> bool> {
        Some(move |mounted: &Mounted| mounted == it)
    }

    fn asked(unmounts: &[bool]) -> Vec<(CString, bool)> {
        let asked = unmounts.iter().map(|&force| (MOUNTPOINT.to_owned(), force));
        asked.collect()
    }

    #[test]
    fn a_filesystem_is_unmounted_from_its_mount_point() {
        let (root, ours) = (mounted(1, c"/"), mounted(2, MOUNTPOINT));
        for how in [Unmount::Orderly, Unmount::Final] {
            let system = Mounts::of(&[&root, &ours]);
            let unmounted = unmount_filesystem(&system, MOUNTPOINT, is(&ours), how);
            assert_eq!(unmounted, Ok(Unmounted::Now));
            assert_eq!(system.unmounts(), asked(&[false]));
            assert_eq!(system.fsids(), [1]);
            // Nothing is left to unmount after that
            let unmounted = unmount_filesystem(&system, MOUNTPOINT, is(&ours), how);
            assert_eq!(unmounted, Ok(Unmounted::Before));
            assert_eq!(system.unmounts().len(), 1);
        }
    }

    /// Unmounted by someone else, as with umount(8), who may have mounted another filesystem
    /// on the same path since: that one is not the caller's to unmount
    #[test]
    fn what_was_mounted_since_is_left_alone() {
        let (root, ours, other) = (
            mounted(1, c"/"),
            mounted(2, MOUNTPOINT),
            mounted(3, MOUNTPOINT),
        );
        for how in [Unmount::Orderly, Unmount::Final] {
            for mounted_now in [&[&root, &other][..], &[&root]] {
                let system = Mounts::of(mounted_now);
                let unmounted = unmount_filesystem(&system, MOUNTPOINT, is(&ours), how);
                assert_eq!(unmounted, Ok(Unmounted::Before));
                assert_eq!(system.unmounts(), []);
            }
            // Mounted over the filesystem, the other is what the path names
            let system = Mounts::of(&[&root, &ours, &other]);
            let unmounted = unmount_filesystem(&system, MOUNTPOINT, is(&ours), how);
            assert_eq!(unmounted, Err(Errno::EBUSY));
            assert_eq!(system.unmounts(), []);
            // Once that one is gone, the filesystem can be unmounted
            system.unmount(MOUNTPOINT, false).unwrap();
            let unmounted = unmount_filesystem(&system, MOUNTPOINT, is(&ours), how);
            assert_eq!(unmounted, Ok(Unmounted::Now));
            assert_eq!(system.fsids(), [1]);
        }
    }

    #[test]
    fn a_filesystem_in_use_is_unmounted_by_force_only_when_its_mount_is_given_up() {
        let ours = mounted(2, MOUNTPOINT);
        let system = Mounts::of(&[&ours]);
        system.in_use.set(true);
        let orderly = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Orderly);
        assert_eq!(orderly, Err(Errno::EBUSY));
        assert_eq!(system.unmounts(), asked(&[false]));
        assert_eq!(system.fsids(), [2]);

        // By force only once it is found to be in use
        let last = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Final);
        assert_eq!(last, Ok(Unmounted::Now));
        assert_eq!(system.unmounts(), asked(&[false, false, true]));
        assert_eq!(system.fsids(), []);
        assert_eq!(system.pauses(), 0);
    }

    /// A filesystem that nothing serves any more cannot write out what it holds, which fails
    /// its unmount with whatever error that is: it is not left mounted for that
    #[test]
    fn a_filesystem_that_fails_its_unmount_is_unmounted_by_force_when_its_mount_is_given_up() {
        let ours = mounted(2, MOUNTPOINT);
        let system = Mounts::of(&[&ours]);
        system.unserved.set(true);
        let orderly = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Orderly);
        assert_eq!(orderly, Err(Errno::EIO));
        assert_eq!(system.fsids(), [2]);

        let last = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Final);
        assert_eq!(last, Ok(Unmounted::Now));
        assert_eq!(system.unmounts(), asked(&[false, false, true]));
        assert_eq!(system.fsids(), []);
    }

    /// Without a mount table to go by, or anything to find the filesystem in it by, the mount
    /// point is unmounted as it was before one was asked
    #[test]
    fn a_filesystem_that_the_mount_table_does_not_tell_of_is_taken_to_be_mounted() {
        let (ours, other) = (mounted(2, MOUNTPOINT), mounted(3, MOUNTPOINT));
        let system = Mounts::of(&[&ours]);
        system.listed.set(false);
        let unmounted = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Orderly);
        assert_eq!(unmounted, Ok(Unmounted::Now));
        assert_eq!(system.fsids(), []);
        // Gone by now, as unmount(2) finds
        let unmounted = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Orderly);
        assert_eq!(unmounted, Ok(Unmounted::Before));
        assert_eq!(system.unmounts(), asked(&[false, false]));

        let system = Mounts::of(&[&other]);
        let unknown = None::<fn(&Mounted) -> bool>;
        let unmounted = unmount_filesystem(&system, MOUNTPOINT, unknown, Unmount::Orderly);
        assert_eq!(unmounted, Ok(Unmounted::Now));
        assert_eq!(system.fsids(), []);
    }

    /// What the path names may be someone else's filesystem, where nothing tells: force is
    /// only for the caller's own
    #[test]
    fn a_filesystem_that_the_mount_table_does_not_tell_of_is_not_unmounted_by_force() {
        let (ours, other) = (mounted(2, MOUNTPOINT), mounted(3, MOUNTPOINT));
        let system = Mounts::of(&[&ours]);
        system.in_use.set(true);
        system.listed.set(false);
        let last = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Final);
        assert_eq!(last, Err(Errno::EBUSY));

        let unknown = None::<fn(&Mounted) -> bool>;
        for (unserved, failure) in [(false, Errno::EBUSY), (true, Errno::EIO)] {
            let system = Mounts::of(&[&other]);
            system.in_use.set(!unserved);
            system.unserved.set(unserved);
            let last = unmount_filesystem(&system, MOUNTPOINT, unknown, Unmount::Final);
            assert_eq!(last, Err(failure));
            assert_eq!(system.unmounts(), asked(&[false]));
            assert_eq!(system.fsids(), [3]);
            assert_eq!(system.pauses(), 0);
        }
    }

    /// While someone else unmounts a filesystem, nobody else can: not even by force
    #[test]
    fn an_unmount_by_someone_else_is_given_time_to_complete() {
        let ours = mounted(2, MOUNTPOINT);
        let under_way = |pauses, succeeds| {
            let system = Mounts::of(&[&ours]);
            system.in_use.set(true);
            *system.unmounting.borrow_mut() = Some(Unmounting {
                on: MOUNTPOINT.to_owned(),
                pauses,
                succeeds,
            });
            system
        };

        // Not waited for by an unmount that can be tried again
        let system = under_way(3, true);
        let orderly = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Orderly);
        assert_eq!(orderly, Err(Errno::EBUSY));
        assert_eq!(system.pauses(), 0);

        // The filesystem is gone once it has completed
        let last = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Final);
        assert_eq!(last, Ok(Unmounted::Before));
        assert_eq!(system.pauses(), 3);
        assert_eq!(system.fsids(), []);

        // And still there if it fails, as it does for a filesystem in use
        let system = under_way(3, false);
        let last = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Final);
        assert_eq!(last, Ok(Unmounted::Now));
        assert_eq!(system.pauses(), 3);
        assert_eq!(
            system.unmounts().last(),
            Some(&(MOUNTPOINT.to_owned(), true))
        );
        assert_eq!(system.fsids(), []);

        // One that does not end is not waited for without end
        let system = under_way(u32::MAX, true);
        let last = unmount_filesystem(&system, MOUNTPOINT, is(&ours), Unmount::Final);
        assert_eq!(last, Err(Errno::EBUSY));
        assert_eq!(system.pauses(), UNMOUNTING_PAUSES);
        assert_eq!(system.fsids(), [2]);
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
