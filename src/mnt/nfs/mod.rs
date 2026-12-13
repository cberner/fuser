//! Experimental macOS mount backend: mount through macOS's own NFSv4.1 client, without
//! macFUSE. It is for macOS 27 or later.
//!
//! What a filesystem and the users of its mount can count on, and where that differs from a
//! FUSE mount, is in `docs/macos-nfs.md`. This is how the backend is built.
//!
//! The session talks FUSE as it always does, but over an in-process transport rather than
//! `/dev/fuse`. On the other side of it is an NFS server of its own, on a Unix-domain socket,
//! which `mount_nfs` mounts. The kernel thus speaks NFS to this process, which speaks FUSE to
//! the filesystem:
//!
//! ```text
//!   the kernel's NFS client
//!             |  NFSv4.1 over a Unix-domain socket
//!   rpc          connections, records and RPC headers
//!   nfs4         COMPOUND and its operations, each answered with FUSE requests
//!   fuse         the kernel's side of FUSE: a method for each request
//!   transport    what the session reads requests from, in place of /dev/fuse
//!             |  FUSE
//!   Session, and its Filesystem
//! ```
//!
//! [`service`] starts and stops these as one, on a socket that [`socket_dir`] makes a place
//! for, where only the user running the filesystem can reach it. `mount` runs `mount_nfs` on it
//! and watches the mount, with the options that [`options`] makes of the session's. For
//! `MountOption::AutoUnmount`, [`exit_watcher`] forks the process that unmounts the filesystem
//! once this one has gone. [`xdr`] is how `rpc` and `nfs4` read and write what they carry.
//!
//! Besides the session's own, these threads run:
//! - `fuser-nfs-server` takes connections: see `rpc::Server::run`.
//! - `fuser-rpc-conn`, one for each connection, reads its calls. It tells `nfs4` of each as it
//!   is read, which is how a call given up on is found while every thread is taken.
//! - `fuser-rpc`, up to 18 for each connection, answer its calls: 16 those that may wait for
//!   the filesystem, and 2 those that `nfs4` gives priority, as the renewal of a lease, so that
//!   these are not held up behind the others. A call is answered on one thread from its first
//!   operation to its last, which waits there for the session's reply to each FUSE request it
//!   sends, but for the release of a file or directory.
//! - `fuser-nfs-init` waits for the session to answer INIT, and from then on releases the file
//!   and directory handles that `fuse` kept and that went unused: see `Fuse::run_idle_sweep`.
//! - `fuser-nfs-mount` runs `mount_nfs`, and then waits for the filesystem to be unmounted.
//!
//! Where the rest is told:
//! - Clients, sessions and slots, and how a retransmitted request is kept from running twice:
//!   `nfs4`, `nfs4::session` and `nfs4::slots`.
//! - Opens and the file handles of each, and locks: `nfs4::open`, `nfs4::lock` and
//!   `fuse::posix_locks`.
//! - What the kernel would do for a FUSE filesystem, done in its place: `fuse`.
//! - Listings and the directory handles kept for them: `fuse::listings`.
//! - What gives up a request, and `FUSE_INTERRUPT`: `transport` and `fuse::PendingCall`.
//! - The dead timeout: `options`.

mod exit_watcher;
pub(crate) mod fuse;
#[cfg(fuser_mount_impl = "nfs")]
mod mount;
#[cfg(any(fuser_mount_impl = "nfs", test))]
mod mount_helper;
pub(crate) mod nfs4;
mod options;
pub(crate) mod rpc;
mod service;
mod socket_dir;
#[cfg(test)]
mod test;
pub(crate) mod transport;
mod xdr;

#[cfg(fuser_mount_impl = "nfs")]
pub(crate) use mount::MountImpl;

/// The largest read or write one NFS call may carry. Larger than one FUSE request may be:
/// calls are split to fit, so that clients are not held to a small FUSE `max_write`
pub(crate) const MAX_IO: u32 = 1024 * 1024;

/// Bytes from the system's random source, which does not fail for so few
fn random<const N: usize>() -> [u8; N] {
    const { assert!(N <= 256) };
    let mut bytes = [0; N];
    // getentropy, which musl's libc does not declare; getrandom fills up to 256 bytes at once
    // SAFETY: the buffer is N bytes long
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let filled = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), N, 0) } == N as isize;
    // SAFETY: the buffer is N bytes long
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let filled = unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), N) } == 0;
    assert!(filled, "the system's random source failed");
    bytes
}
