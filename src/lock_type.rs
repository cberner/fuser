/// The type of a file lock, as `fcntl(2)` and `flock(2)` have them.
///
/// File locks are advisory: a lock does not stop anyone from reading or writing the file. It
/// only conflicts with the locks of other owners, so that programs that all take locks can
/// keep out of each other's way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockType {
    /// A shared lock: `F_RDLCK` of `fcntl(2)`, and `LOCK_SH` of `flock(2)`.
    ///
    /// Any number of owners can hold a shared lock on the same bytes at the same time. It
    /// conflicts only with an exclusive lock of another owner.
    Read,
    /// An exclusive lock: `F_WRLCK` of `fcntl(2)`, and `LOCK_EX` of `flock(2)`.
    ///
    /// Only one owner can hold it. It conflicts with every lock of another owner on the same
    /// bytes, shared or exclusive.
    Write,
    /// No lock: `F_UNLCK` of `fcntl(2)`, and `LOCK_UN` of `flock(2)`.
    ///
    /// In a request to set a lock, this releases what the owner holds.
    Unlock,
}
