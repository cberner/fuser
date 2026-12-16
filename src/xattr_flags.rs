use bitflags::bitflags;

bitflags! {
    /// Flags of `setxattr(2)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct XattrFlags: i32 {
        /// Fail with `EEXIST` if the attribute exists already.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        const XATTR_CREATE = libc::XATTR_CREATE;
        /// Fail with [`Errno::NO_XATTR`](crate::Errno::NO_XATTR) if the attribute does not
        /// exist.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        const XATTR_REPLACE = libc::XATTR_REPLACE;
    }
}
