use std::time::SystemTime;

use crate::BsdFileFlags;
use crate::Mode;
use crate::TimeOrNow;

/// What a [`setattr`](crate::Filesystem::setattr) is to change of a file's attributes: each
/// one that is set here, and no other.
///
/// It is `#[non_exhaustive]`, so that the attributes of later kernels can be added: create
/// one with `SetAttr::default()`, as for a test, and set its fields.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct SetAttr {
    /// The permissions, as `chmod(2)` changes them
    pub mode: Option<Mode>,
    /// The owning user, as `chown(2)` changes it
    pub uid: Option<u32>,
    /// The owning group, as `chown(2)` changes it
    pub gid: Option<u32>,
    /// The size, as `truncate(2)` changes it: what the file holds beyond it is cut off, and
    /// what it gains reads as zeros
    pub size: Option<u64>,
    /// The time of the last access, as `utimensat(2)` changes it
    pub atime: Option<TimeOrNow>,
    /// The time of the last modification, as `utimensat(2)` changes it
    pub mtime: Option<TimeOrNow>,
    /// The time of the last change of the inode. The kernel sets it only where it keeps the
    /// times of a file itself, as with the `FUSE_WRITEBACK_CACHE` capability of Linux
    pub ctime: Option<SystemTime>,
    /// The time of creation (macOS only)
    pub crtime: Option<SystemTime>,
    /// The time of the last change of the attributes (macOS only)
    pub chgtime: Option<SystemTime>,
    /// The time of the last backup (macOS only)
    pub bkuptime: Option<SystemTime>,
    /// The flags of `chflags(2)` (macOS only)
    pub flags: Option<BsdFileFlags>,
}
