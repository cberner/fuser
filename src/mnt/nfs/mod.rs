//! For mounting through an NFS client rather than `/dev/fuse`: the session talks FUSE as it
//! always does, but over an in-process [`transport`]. On the other side of it is [`fuse`],
//! which sends FUSE requests as the kernel module would, for a server in the process to answer
//! the client's calls with. [`rpc`] takes those calls, over ONC RPC on TCP, encoded with
//! [`xdr`], and [`nfs4`] answers them with FUSE requests.

pub(crate) mod fuse;
pub(crate) mod nfs4;
pub(crate) mod rpc;
pub(crate) mod transport;
mod xdr;

/// The largest read or write one NFS call may carry. Larger than one FUSE request may be:
/// calls are split to fit, so that clients are not held to a small FUSE `max_write`
pub(crate) const MAX_IO: u32 = 1024 * 1024;

#[cfg(test)]
mod test;
