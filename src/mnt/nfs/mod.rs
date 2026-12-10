//! Experimental macOS mount backend: mount through macOS's own NFSv4.1 client, without
//! macFUSE. It is for macOS 27 or later.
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
//! for. `mount` runs `mount_nfs` on it and watches the mount, with the options that
//! [`options`] makes of the session's.
//!
//! OPEN and CLOSE reach the filesystem as open and release, byte-range locks as getlk and
//! setlk, and each session's reply cache keeps a retransmitted request from running twice.
//! macOS's client sends the opens of a file by one user's processes as one NFS open, which
//! CLOSE ends once the last of them is closed. The file is opened again only for access that
//! none of the open's handles has, and then for just that access, as open(2) asks; reads and
//! writes go through a handle that can do them, and a lock through one open for reading or
//! writing as it is, or else the last opened, as for flock(LOCK_EX) on a file open only to
//! read, which macOS sends as a write lock. The client asks to read as well when it opens a
//! file to write, and to write alone if that is refused.
//! NFS has no open of a directory, yet a listing reaches the filesystem through one opendir,
//! as through the kernel, however many READDIRs the client reads it with: their cookie
//! verifier names the listing, whose handle is kept from one to the next. It is kept past the
//! listing's end too, as the client reads a listing again from where its application has got
//! to once it drops what it cached of it. It is released once a newer listing of the directory
//! is kept in its place, as the client keeps one verifier for each directory, once the
//! directory is removed, once the client has not read through it for a minute, or once 64
//! others that the client read through more recently are kept.
//!
//! A file removed while open stays open until CLOSE releases its handle, and OPEN tells the
//! client so: removing an open file, or renaming another over it, then reaches the filesystem
//! as unlink or rename, as from the kernel, rather than as a rename to a hidden
//! `.nfs.<number>.<number>` that the client removes once the file is closed. As under FUSE,
//! the filesystem is to keep an unlinked file for the handles that have it open until they
//! are released, and its id with it: the id is freed with the file, as FUSE's lookup counts
//! have it, not at the unlink, and then given to a regular file alone. A file handle is only
//! a node id: macOS's client keeps the removed file's node under it while the file is open,
//! and after its last close until it reclaims the vnode, and the server finds an open by its
//! node and owner. So a regular file given the id while a handle of the removed file is open is
//! taken for that file: opened by the same user, it joins its open, and is written and read
//! through that handle, so that what is written to it is lost at CLOSE. A directory, symlink or
//! special file given the id, even after the last close, is made, but fails with ESTALE, as does
//! every lookup of it, until the vnode is reclaimed. Reads and writes through an open fail, as
//! without one, once the filesystem answers that its node is not a regular file.
//!
//! The socket is in a directory made for it, which only the user running the filesystem can
//! enter. So only that user's processes, root's and the kernel, whose NFS client the server
//! is for, can connect: no other user can reach the server, or take its place. Whoever does
//! connect is served as a client, and believed about whom it acts for, as the kernel is. That
//! gives a process nothing that its user, who runs the filesystem, lacks.
//!
//! Should the process die without unmounting, the mount stays, with nothing to answer it,
//! and so does the directory. Once the mount is next used, macOS reports the server as not
//! responding, and drops the mount about five minutes later. Calls to it wait until then, or
//! until `umount -f` unmounts it: a termination signal interrupts most of them, but not those
//! that open, close or lock a file, which the client sends uninterruptibly. A process killed
//! while it has a file open there thus cannot finish exiting until then. So may unmounting a
//! filesystem mounted over it, as macOS first asks the mount about the directory that one covers.
//! `MountOption::CUSTOM("deadtimeout=<seconds>")` changes how long macOS waits, and
//! `deadtimeout=0` has it keep the mount until `umount -f`. `MountOption::AutoUnmount` does
//! better: a shell that the process starts for that, in a process group of its own, which
//! ignores the signals that end a job, waits for a pipe that only the process holds to close,
//! as the kernel closes it when the process exits, and then unmounts the mount by force within
//! seconds: `umount` gives the mount up to ten to sync. Not while the mount table
//! shows another filesystem mounted over it, which is left alone: the mount is unmounted once that
//! has gone. One mounted over it after the shell has read the table, such as while `umount` waits
//! for the sync, is unmounted in its place, as `umount` unmounts the mount point's path, whatever
//! is mounted there then. To list the table, `mount` looks up every mount point, which for one
//! inside the dead mount waits on its server, so the shell gives a listing five seconds, and tries
//! again two seconds later, by when macOS has marked the mount unresponsive and, as it has a dead
//! timeout, answers such lookups from its cache. Should that listing be held up too, as with
//! `deadtimeout=0`, the shell unmounts the mount without one, twelve to sixteen seconds on, as a
//! listing that waits on the server may outlive its kill by up to two seconds, though should a hung
//! mount elsewhere hold both up while another filesystem is mounted over the mount, it is that
//! filesystem that the shell unmounts. The kernel closes a process's descriptors from the highest
//! down, and the pipe is kept as high as the process's limit on them allows, up to 1023, above the
//! files the process opens: a file open on the mount is closed after it, and that close, which
//! waits on the mount, ends once the shell has unmounted it. An exit that waits on the mount
//! itself, as with a thread inside an open, close or lock there, or a file open there above the
//! pipe, ends only when macOS drops the mount, or with `umount -f`. Should the shell be killed
//! first, the mount stays until then too, and a child that the process forks without exec holds the
//! pipe, and so keeps the mount until it ends.
//!
//! Each call's AUTH_SYS credentials are passed on as the FUSE request's uid and gid, so the
//! filesystem checks permissions against the user who made the call, and `ACCESS` asks it
//! with `FUSE_ACCESS`. What the kernel checks before it asks a FUSE filesystem, [`fuse`]
//! checks in its place: a sticky directory's entries, that no directory is moved below itself,
//! that nothing more is asked of the entries of a directory once it is removed through the
//! server, by `rmdir` or by a `rename` over it, whose handle is then stale, and that a node is
//! not linked once the filesystem answers that it is a directory, or has no links. It also locks
//! a node as the kernel locks its inode, so that a file's writes, syncs, changes of attributes,
//! renames, links and removals, which the client may send without waiting for each other, reach
//! the filesystem one at a time, as do a directory's `readdir`s and changes of entries or
//! attributes. What was checked of an entry thus still holds when the filesystem is asked to
//! change it. A filesystem that orders these itself asks at INIT for
//! `InitFlags::FUSE_NODE_RWLOCK`, as with macFUSE: all but changes of entries then reach it as
//! they come, those ordered on their directories, and on a directory they rename or remove. A
//! filesystem whose names match whatever their case, as a passthrough's over a default APFS volume
//! do, asks at INIT for `InitFlags::FUSE_CASE_INSENSITIVE`, as with macFUSE: the client is told
//! that it is case-insensitive, and a rename between two names of one node, as one that changes
//! only the case of a name, reaches it as from macOS's kernel, which leaves the filesystem to tell
//! that from a rename between hard links. Any other filesystem is presented as case-sensitive, and
//! such a rename does nothing, as POSIX has it.
//! What NFS, or this server, does not carry is lost:
//! - Supplementary groups: a FUSE request names one group.
//! - `MountOption::DefaultPermissions`: nothing checks file modes but the filesystem, so it
//!   is refused together with `SessionACL::All`. A filesystem that admits other users checks
//!   them itself, and should answer `access`, which is what the client asks before it lets a
//!   user open a file or search a directory.
//! - `fsync` reaches the filesystem when the client commits, which NFS clients also do on
//!   `close`.
//! - What `flush` fails with is logged, and does not reach `close`: the macOS client loses
//!   count of a file's opens when closing one fails. `write` and `fsync` are where to report
//!   that data was not written.
//! - A listing whose handle is no longer kept, or that another user reads on, is read through
//!   a new open, from where the client got to: `readdir` offsets should hold from one open to
//!   the next, as for any NFS export. So is a listing that a walk last read before listing 64
//!   other directories, not counting those it removed. Through one open, the client may also
//!   ask again from offsets answered before the last `readdir` reply, as an application that
//!   seeks may through the kernel: after the listing's end, as above, and where a READDIR's
//!   reply ends before the last `readdir` reply read for it, as when its entries take long to
//!   look up. A directory handle that can only read on fails there.
//! - No extended attributes. Of notifications, only what they invalidate: see below.
//! - Node ids are never forgotten: NFS has no counterpart to `FUSE_FORGET`. A filesystem may
//!   still give a removed node's id to a new node, as one that frees ids as it removes nodes
//!   does, though that of a file removed while open only as above. The id is then taken for a
//!   node of the type that the filesystem answered to the request sent last, as the kernel
//!   takes it, and a removed directory's for a new directory once an entry of it is answered
//!   to a request sent since. A file handle is only a node id, though, without its
//!   generation: a client that still holds the removed node's handle reaches the new node.
//!
//! The client is an NFS client, which caches and waits by its own rules:
//! - Attributes are cached for a second (`actimeo=1`), whatever the filesystem's replies say
//!   they are good for.
//! - Data and directory listings are cached until the size or a time of the file or directory
//!   changes. As with FUSE, an open answered without `FOPEN_KEEP_CACHE` drops what was cached
//!   of the file's data. `FOPEN_DIRECT_IO` does not keep the client from caching, though, and
//!   a file reads only as far as the size in its attributes.
//! - A notification that invalidates a file, or an entry of a directory, changes the change
//!   attribute of the file or directory, which has the client drop what it cached of it once
//!   it next asks for attributes: within a second, rather than at once. Data stored with
//!   `Notifier::store` is not cached: the file is invalidated instead.
//! - A file removed, or renamed over, while it is open only to users other than the one
//!   removing it, as `SessionACL::All` and `RootAndOwner` allow, is renamed to
//!   `.nfs.<number>.<number>` first, and removed by that name once closed: the client looks
//!   only at the remover's opens. Likewise between a user's processes, with
//!   `vfs.generic.nfs.client.split_open_owner` set. The directory cannot be removed meanwhile,
//!   and the file is left behind if the mount is unmounted by force first, as one in use is
//!   when its session ends.
//! - The mount is hard and interruptible, as a FUSE mount is: a request waits for the filesystem
//!   however long it takes, unless macOS drops the mount, as below, but one whose caller gets a
//!   termination signal (SIGINT, SIGTERM, SIGHUP, SIGQUIT or SIGKILL) fails with EINTR within a
//!   moment. Not so opening, closing and locking a file: the client sends OPEN, CLOSE, LOCK and
//!   LOCKU uninterruptibly, so those wait for the filesystem whatever the signal, as a request that
//!   a FUSE filesystem has read does. Only `statfs`, which the client asks with a timeout of its
//!   own, fails with ETIMEDOUT after some seconds. A request that takes the filesystem some
//!   seconds, while nothing else is answered, has macOS report the server as not responding, as for
//!   any hard NFS mount, which may bring up the system's alert offering to
//!   disconnect it. The client may still wait for the filesystem's answer: it finishes an
//!   interrupted read itself, and closing the file waits for that. When the client gives up on a
//!   request, and sends another in its place, the session is sent `FUSE_INTERRUPT` for the request
//!   it is running, as by the kernel, which reaches `Filesystem::interrupt()` as with FUSE: only
//!   once the session has read that request, and not once it has answered it. The call begins no
//!   more NFS operations: one begun finishes, with what it sends to undo a change, and a file it
//!   opened is closed again, as the client never learns of the open. The requests that it sends
//!   from then on are interrupted likewise, as the kernel interrupts those made while a signal is
//!   pending. None that drops a lock, or flushes or releases a file, is interrupted: the filesystem
//!   gets those whole. One waiting for a node that another request has locked, or for its turn to
//!   move an entry to another directory, stops waiting, and fails. The server learns that a request
//!   was given up on only from the next request on its slot, which after an interrupt has the next
//!   sequence id: all this as soon as it reads that, even while every thread is taken. A request
//!   given up on while it waits its turn is then not run at all; until then, it runs when its turn
//!   comes, as one already begun finishes.
//!   No more than 16 requests run at once, those waiting among them, so should the filesystem hold
//!   up that many, or one that the others wait for, the mount stalls until it answers, or until the
//!   client gives up on those waiting. The client can still renew its lease meanwhile, which is
//!   answered apart, so that it does not take the server for gone, but only on a session slot that
//!   no request holds: should requests waiting their turn hold the rest of the 32 that the server
//!   grants, as one large copy can have them, nothing is answered. Requests that wait for a slot
//!   then fail after about 200 seconds, and the client's recovery from the failed renewal loses the
//!   opens that hold byte-range locks or deny others access, as the server grants no grace period
//!   to reclaim them in. While macOS reports the server as not responding, on a mount with
//!   a dead timeout, as this one has unless given `deadtimeout=0`, or on a Mac that macOS takes for
//!   a mobile one, as one with a battery (`nfs.client.is_mobile` in nfs.conf), the client takes the
//!   attributes and access rights it cached as current, however old; elsewhere, a `stat` waits for
//!   the filesystem like any other call. Should nothing be answered for as long as the dead
//!   timeout, five minutes, with `MountOption::AutoUnmount` too, as in such a stall, or while
//!   the process is stopped in a debugger, macOS drops the mount as `umount -f` would: calls to it
//!   fail, what applications wrote there but the client had not yet sent to the filesystem is lost,
//!   though write(2) succeeded, and the mount goes, and the session ends with it. With
//!   `MountOption::CUSTOM("deadtimeout=0")`, macOS keeps the mount, and its calls wait, however
//!   long that lasts.
//!
//! macOS's client cannot send owner or group 0 while it maps ids through its identity service
//! (`vfs.generic.nfs.client.idmap_ctrl` 1, the default): chown to root fails with ENOSPC
//! before any request is made. With `idmap_ctrl` 0 it sends "root" and "wheel", which this
//! server looks up.

mod exit_watcher;
pub(crate) mod fuse;
#[cfg(fuser_mount_impl = "nfs")]
mod mount;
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
