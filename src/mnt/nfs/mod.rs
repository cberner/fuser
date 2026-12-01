//! Experimental macOS mount backend: mount through macOS's own NFSv4.1 client, without
//! macFUSE.
//!
//! The session talks FUSE as it always does, but over an in-process [`transport`] rather than
//! `/dev/fuse`. On the other side of it is an NFS server of its own, answering only
//! 127.0.0.1: [`rpc`] takes the calls, [`nfs4`] answers each with FUSE requests, which
//! [`fuse`] sends as the kernel module would. `mount_nfs` mounts that server. The kernel thus
//! speaks NFS to this process, which speaks FUSE to the filesystem.
//!
//! OPEN and CLOSE reach the filesystem as open and release, byte-range locks as getlk and
//! setlk, and each session's reply cache keeps a retransmitted request from running twice.
//!
//! Any local user can connect to the server. The export's path holds a secret made up for the
//! server, and the first client to look it up, `mount_nfs`'s, has the server to itself: every
//! other client and session is dropped, and no new client is taken. File handles carry a key
//! made up for the server too, and work only in the mount's sessions, whose ids are random. So
//! no request but the mount's can name a file. Some limits remain:
//! - The secret shows in `mount_nfs`'s arguments while it runs. Someone who reads it there and
//!   looks the export up first makes the mount fail, but gets nothing from it.
//! - Others can still tie up the server's connections (16 at most), which denies service.
//! - Should the process die without unmounting, another user could take over the port, which
//!   the kernel would then talk to on the mount's behalf. `MountOption::AutoUnmount` has macOS
//!   drop such a mount after a few seconds.
//!
//! Each call's AUTH_SYS credentials are passed on as the FUSE request's uid and gid, so the
//! filesystem checks permissions against the user who made the call, and `ACCESS` asks it
//! with `FUSE_ACCESS`. What NFS, or this server, does not carry is lost:
//! - Supplementary groups: a FUSE request names one group.
//! - `fsync` reaches the filesystem when the client commits, which NFS clients also do on
//!   `close`.
//! - No extended attributes or notifications.
//! - Node ids are never forgotten. NFS has no counterpart to `FUSE_FORGET`, and a file handle
//!   is only a node id: were it forgotten, the filesystem could give the id to a new file,
//!   which a client holding the old handle would then reach.
//!
//! macOS's client cannot send owner or group 0 while it maps ids through its identity service
//! (`vfs.generic.nfs.client.idmap_ctrl` 1, the default): chown to root fails with ENOSPC
//! before any request is made. With `idmap_ctrl` 0 it sends "root" and "wheel", which this
//! server looks up.

pub(crate) mod fuse;
#[cfg(all(fuser_mount_impl = "nfs", not(fuser_nfs_serve_only)))]
mod mount;
pub(crate) mod nfs4;
pub(crate) mod rpc;
#[cfg(fuser_nfs_serve_only)]
mod serve_only;
pub(crate) mod transport;
mod xdr;

#[cfg(all(fuser_mount_impl = "nfs", not(fuser_nfs_serve_only)))]
pub(crate) use mount::MountImpl;
#[cfg(fuser_nfs_serve_only)]
pub(crate) use serve_only::MountImpl;

use std::io;

use log::warn;

use crate::MountOption;
use crate::SessionACL;

/// The largest read or write one NFS call may carry. Larger than one FUSE request may be:
/// calls are split to fit, so that clients are not held to a small FUSE `max_write`
pub(crate) const MAX_IO: u32 = 1024 * 1024;

/// The `mount_nfs` options for a server on `port`.
///
/// Attributes are cached for a second, as FUSE does by default: with none cached, each
/// operation costs the client several calls to revalidate every directory on the way.
/// `MountOption::CUSTOM("actimeo=0")` turns it off, for a filesystem that changes behind the
/// client's back. Missing names are not cached. Soft and interruptible, so that a session which
/// stopped answering fails calls rather than hanging them.
#[cfg_attr(
    any(not(fuser_mount_impl = "nfs"), fuser_nfs_serve_only),
    allow(dead_code)
)]
pub(crate) fn mount_nfs_options(options: &[MountOption], port: u16) -> Vec<String> {
    let mut opts: Vec<String> = [
        "vers=4.1",
        "tcp",
        &format!("port={port}"),
        // Reads and writes as large as the server takes, rather than the client's 32 KiB
        &format!("rsize={MAX_IO}"),
        &format!("wsize={MAX_IO}"),
        "actimeo=1",
        "nonegnamecache",
        "soft",
        "intr",
        // Keep Finder and Spotlight from crawling it
        "nobrowse",
    ]
    .map(String::from)
    .to_vec();
    for option in options {
        match option {
            MountOption::RO => {
                // Soft read-only mounts get locallocks by default, which NFSv4 refuses
                opts.extend(["rdonly".to_string(), "nolocallocks".to_string()]);
            }
            MountOption::NoDev => opts.push("nodev".to_string()),
            MountOption::NoSuid => opts.push("nosuid".to_string()),
            MountOption::NoExec => opts.push("noexec".to_string()),
            MountOption::NoAtime => opts.push("noatime".to_string()),
            MountOption::Sync => opts.push("sync".to_string()),
            // The server answers NFSv4.1 only
            MountOption::CUSTOM(value) if is_version(value) => {
                if !matches!(value.split_once('=').map(|(_, v)| v), Some("4" | "4.1")) {
                    warn!("MountOption::CUSTOM({value:?}) is ignored: the NFS backend is NFSv4.1");
                }
            }
            // Passed through verbatim, so that any mount_nfs option can be given
            MountOption::CUSTOM(value) => opts.push(value.clone()),
            // Best effort: macOS unmounts a mount whose server has stopped answering for
            // this long, as it does once this process has gone
            MountOption::AutoUnmount => opts.push("deadtimeout=5".to_string()),
            // The defaults, or named in the mount table instead
            MountOption::RW
            | MountOption::Dev
            | MountOption::Suid
            | MountOption::Exec
            | MountOption::Atime
            | MountOption::Async
            | MountOption::FSName(_)
            | MountOption::Subtype(_) => {}
            // Refused with other users admitted, by check_options
            MountOption::DefaultPermissions => warn!(
                "MountOption::DefaultPermissions is ignored by the NFS backend: \
                 nothing checks file modes but the filesystem"
            ),
            MountOption::DirSync => warn!("MountOption::DirSync is ignored by the NFS backend"),
        }
    }
    opts
}

/// Refuses what the backend cannot do safely: `MountOption::DefaultPermissions` has the kernel
/// check each file's mode, which nothing does here, so admitting other users with it would let
/// them past modes the filesystem relies on the kernel to enforce
#[cfg_attr(not(fuser_mount_impl = "nfs"), allow(dead_code))]
pub(crate) fn check_options(options: &[MountOption], acl: SessionACL) -> io::Result<()> {
    if acl == SessionACL::All && options.contains(&MountOption::DefaultPermissions) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MountOption::DefaultPermissions with SessionACL::All is not supported by the NFS \
             backend, which does not check file modes: the filesystem must check them itself",
        ));
    }
    Ok(())
}

/// Whether a `mount_nfs` option names the NFS version
fn is_version(value: &str) -> bool {
    ["vers=", "nfsvers="]
        .iter()
        .any(|prefix| value.starts_with(prefix))
}

/// The export to mount, which the mount table shows after "127.0.0.1:": the filesystem's name,
/// where it is one that needs no quoting
#[cfg_attr(not(fuser_mount_impl = "nfs"), allow(dead_code))]
pub(crate) fn export_name(options: &[MountOption]) -> String {
    options
        .iter()
        .rev()
        .find_map(|option| match option {
            MountOption::FSName(name)
                if !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) =>
            {
                Some(name.clone())
            }
            _ => None,
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod test;
