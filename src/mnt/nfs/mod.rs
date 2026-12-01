//! For mounting through an NFS client rather than `/dev/fuse`: a server in the process answers
//! the client's calls. [`rpc`] takes them, over ONC RPC on TCP, encoded with [`xdr`].

pub(crate) mod rpc;
mod xdr;
