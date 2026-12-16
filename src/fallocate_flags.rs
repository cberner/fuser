use bitflags::bitflags;

bitflags! {
    /// The `mode` argument of `fallocate(2)`, which says what to do to a range of a file.
    ///
    /// With no flag set, the range is allocated, and the file grows if the range ends past
    /// its size. Each flag changes that as described below.
    ///
    /// Linux has more modes than these, which collapse, insert or unshare a range. It does
    /// not pass them on to a FUSE filesystem, and fails them with `EOPNOTSUPP` itself.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FallocateFlags: i32 {
        /// Do not change the size of the file, even if the range ends past it.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const FALLOC_FL_KEEP_SIZE = libc::FALLOC_FL_KEEP_SIZE;
        /// Deallocate the range, so that it becomes a hole and reads as zeros. Always sent
        /// together with `FALLOC_FL_KEEP_SIZE`.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const FALLOC_FL_PUNCH_HOLE = libc::FALLOC_FL_PUNCH_HOLE;
        /// Make the range read as zeros. Unlike `FALLOC_FL_PUNCH_HOLE`, the range should stay
        /// allocated if the filesystem can do that.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const FALLOC_FL_ZERO_RANGE = libc::FALLOC_FL_ZERO_RANGE;
    }
}
