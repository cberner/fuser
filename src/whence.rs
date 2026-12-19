/// Which kind of offset an `lseek(2)` with `SEEK_DATA` or `SEEK_HOLE` searches for.
///
/// A file can have holes: ranges that were never written, or that were deallocated, which
/// take up no space and read as zeros. The rest of the file is data. These two kinds of
/// `lseek(2)` let a program find where the data and the holes are, for example to copy a
/// sparse file without copying its holes.
///
/// The kernel answers the other kinds of `lseek(2)` (`SEEK_SET`, `SEEK_CUR` and `SEEK_END`)
/// itself. It asks the filesystem only for these two, because only the filesystem knows
/// where a file has holes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Whence {
    /// `SEEK_DATA`: find the first offset that holds data, searching from the given offset
    /// towards the end of the file.
    ///
    /// If the given offset holds data, the answer is that offset. If it is in a hole, the
    /// answer is where the hole ends and the next data begins. If there is no data between
    /// the given offset and the end of the file, the answer is the error `ENXIO`.
    Data,
    /// `SEEK_HOLE`: find the first offset that is in a hole, searching from the given offset
    /// towards the end of the file.
    ///
    /// If the given offset is in a hole, the answer is that offset. If it holds data, the
    /// answer is where that data ends and the next hole begins. The end of the file counts
    /// as a hole, so if no hole follows, the answer is the size of the file. If the given
    /// offset is at or past the end of the file, the answer is the error `ENXIO`.
    Hole,
}

impl Whence {
    /// The `whence` of an lseek request, unless it is of neither kind that a filesystem is
    /// asked about
    #[cfg(not(any(target_os = "netbsd", target_os = "openbsd")))]
    pub(crate) fn from_raw(whence: i32) -> Option<Self> {
        match whence {
            libc::SEEK_DATA => Some(Whence::Data),
            libc::SEEK_HOLE => Some(Whence::Hole),
            _ => None,
        }
    }

    /// NetBSD and OpenBSD have no `SEEK_DATA` and no `SEEK_HOLE`, so there a filesystem is
    /// asked about no lseek
    #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
    pub(crate) fn from_raw(_whence: i32) -> Option<Self> {
        None
    }
}
