use std::mem;

use crate::INodeNo;
use crate::ll::fuse_abi::fuse_forget_one;

/// Lookups of an inode that the kernel gives back.
///
/// See [`Filesystem::forget`](crate::Filesystem::forget) for details.
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct Forget {
    inner: fuse_forget_one,
}

impl Forget {
    #[cfg(feature = "experimental")]
    pub(crate) fn new(ino: INodeNo, nlookup: u64) -> Self {
        Self {
            inner: fuse_forget_one {
                nodeid: ino.0,
                nlookup,
            },
        }
    }

    /// The inode.
    pub fn ino(&self) -> INodeNo {
        INodeNo(self.inner.nodeid)
    }

    /// How many lookups of it are given back.
    pub fn nlookup(&self) -> u64 {
        self.inner.nlookup
    }

    pub(crate) fn slice_from_inner(inner: &[fuse_forget_one]) -> &[Self] {
        // SAFETY: repr(transparent).
        unsafe { mem::transmute(inner) }
    }
}
