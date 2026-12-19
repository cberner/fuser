use bitflags::bitflags;

use crate::FileType;
use crate::ll::reply::mode_from_kind_and_perm;

bitflags! {
    /// The permission bits of a file's mode, as `chmod(2)` takes them. The type of the file,
    /// which a mode holds too, is not among them: that is a [`FileType`](crate::FileType).
    ///
    /// The bits are those of [`FileAttr::perm`](crate::FileAttr::perm), so a `Mode` becomes
    /// one with `bits()`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Mode: u16 {
        /// Set-user-ID.
        const S_ISUID = 0o4000;
        /// Set-group-ID.
        const S_ISGID = 0o2000;
        /// Sticky.
        const S_ISVTX = 0o1000;
        /// Read, write and execute by the owner.
        const S_IRWXU = 0o0700;
        /// Read by the owner.
        const S_IRUSR = 0o0400;
        /// Write by the owner.
        const S_IWUSR = 0o0200;
        /// Execute by the owner, or search for a directory.
        const S_IXUSR = 0o0100;
        /// Read, write and execute by the group.
        const S_IRWXG = 0o0070;
        /// Read by the group.
        const S_IRGRP = 0o0040;
        /// Write by the group.
        const S_IWGRP = 0o0020;
        /// Execute by the group, or search for a directory.
        const S_IXGRP = 0o0010;
        /// Read, write and execute by others.
        const S_IRWXO = 0o0007;
        /// Read by others.
        const S_IROTH = 0o0004;
        /// Write by others.
        const S_IWOTH = 0o0002;
        /// Execute by others, or search for a directory.
        const S_IXOTH = 0o0001;
    }
}

impl Mode {
    /// The permission bits of `mode`, without the type of file that a mode holds too
    pub(crate) fn permissions_of(mode: u32) -> Self {
        Mode::from_bits_truncate(mode as u16)
    }
}

/// The type of file that `mode` is of, or `None` if it is of no type there is. A mode of no
/// type at all is a regular file's, as it is for `mknod(2)`
pub(crate) fn file_type_of(mode: u32) -> Option<FileType> {
    // What is left of a mode without its permissions is its type
    let kind = mode & !u32::from(Mode::all().bits());
    if kind == 0 {
        return Some(FileType::RegularFile);
    }
    let kinds = [
        FileType::NamedPipe,
        FileType::CharDevice,
        FileType::BlockDevice,
        FileType::Directory,
        FileType::RegularFile,
        FileType::Symlink,
        FileType::Socket,
    ];
    let is_kind = |of: &FileType| mode_from_kind_and_perm(*of, 0) == kind;
    kinds.into_iter().find(is_kind)
}

#[cfg(test)]
mod tests {
    use super::Mode;

    #[test]
    fn the_bits_are_those_of_the_platform() {
        let bits = [
            (Mode::S_ISUID, u64::from(libc::S_ISUID)),
            (Mode::S_ISGID, u64::from(libc::S_ISGID)),
            (Mode::S_ISVTX, u64::from(libc::S_ISVTX)),
            (Mode::S_IRWXU, u64::from(libc::S_IRWXU)),
            (Mode::S_IRUSR, u64::from(libc::S_IRUSR)),
            (Mode::S_IWUSR, u64::from(libc::S_IWUSR)),
            (Mode::S_IXUSR, u64::from(libc::S_IXUSR)),
            (Mode::S_IRWXG, u64::from(libc::S_IRWXG)),
            (Mode::S_IRGRP, u64::from(libc::S_IRGRP)),
            (Mode::S_IWGRP, u64::from(libc::S_IWGRP)),
            (Mode::S_IXGRP, u64::from(libc::S_IXGRP)),
            (Mode::S_IRWXO, u64::from(libc::S_IRWXO)),
            (Mode::S_IROTH, u64::from(libc::S_IROTH)),
            (Mode::S_IWOTH, u64::from(libc::S_IWOTH)),
            (Mode::S_IXOTH, u64::from(libc::S_IXOTH)),
        ];
        for (mode, of_the_platform) in bits {
            assert_eq!(u64::from(mode.bits()), of_the_platform);
        }
        assert_eq!(Mode::all().bits(), 0o7777);
    }
}
