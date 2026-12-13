//! What `MountOption`s mean to this backend: which it refuses, what `mount_nfs` is run with,
//! and how the export is named.

use std::io;

use log::warn;

use super::MAX_IO;
use super::nfs4::LEASE_TIME;
use crate::MountOption;
use crate::SessionACL;

/// Refuses what the backend cannot do safely: `MountOption::DefaultPermissions` has the kernel
/// check each file's mode, which nothing does here, so admitting other users with it would let
/// them past modes the filesystem relies on the kernel to enforce
pub(super) fn validate(options: &[MountOption], acl: SessionACL) -> io::Result<()> {
    if acl == SessionACL::All && options.contains(&MountOption::DefaultPermissions) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MountOption::DefaultPermissions with SessionACL::All is not supported by the NFS \
             backend, which does not check file modes: the filesystem must check them itself",
        ));
    }
    Ok(())
}

/// The `mount_nfs` options for a server on a Unix-domain socket, which `ticotsord` is
/// `mount_nfs`'s name for.
///
/// Attributes are cached for a second, as FUSE does by default: with none cached, each
/// operation costs the client several calls to revalidate every directory on the way.
/// `MountOption::CUSTOM("actimeo=0")` turns it off, for a filesystem that changes behind the
/// client's back. Missing names are not cached. Hard and interruptible, as a FUSE mount is: a
/// call waits for the filesystem however long it takes, unless macOS drops the mount, as it
/// does once nothing has been answered for as long as its dead timeout, below, or a termination
/// signal interrupts its caller, which the client does not let happen while it opens, closes or
/// locks a file. A soft mount would fail calls that take more than some seconds, though the
/// filesystem goes on to do what they asked, and may drop data written behind.
pub(super) fn mount_nfs(options: &[MountOption]) -> Vec<String> {
    let mut nfs_options: Vec<String> = [
        "vers=4.1",
        "proto=ticotsord",
        // Reads and writes as large as the server takes, rather than the client's 32 KiB
        &format!("rsize={MAX_IO}"),
        &format!("wsize={MAX_IO}"),
        "actimeo=1",
        "nonegnamecache",
        "hard",
        "intr",
        // Keep Finder and Spotlight from crawling it
        "nobrowse",
    ]
    .map(String::from)
    .to_vec();
    let mut add = |option: &str| nfs_options.push(option.to_string());
    if is_read_only(options) {
        add("rdonly");
        // Read-only mounts made soft, as `MountOption::CUSTOM("soft")` may, get locallocks by
        // default, which NFSv4 refuses
        add("nolocallocks");
    }
    // Neither devices nor set-user-ID files unless asked for, as for any FUSE mount
    if !options.contains(&MountOption::Dev) {
        add("nodev");
    }
    if !options.contains(&MountOption::Suid) {
        add("nosuid");
    }
    // Have macOS drop the mount of a process that has gone, as it finds once the mount is next
    // used: calls to it would otherwise wait for good, and those that open, close or lock a file
    // whatever the signal. With AutoUnmount too, whose watcher acts only once this process, as it
    // exits, closes the watcher's pipe, which such a call of its own to the mount keeps it from
    // doing. Given either way, so that neither mount_nfs's default for soft read-only mounts nor
    // nfs.conf's applies, and before the options, so that theirs wins: mount_nfs takes the last
    add(&format!("deadtimeout={DEAD_TIMEOUT}"));
    for option in options {
        match option {
            MountOption::NoExec => add("noexec"),
            MountOption::NoAtime => add("noatime"),
            MountOption::Sync => add("sync"),
            // The server answers NFSv4.1 only
            MountOption::CUSTOM(value) if is_version(value) => {
                if !matches!(
                    value.split_once('=').map(|(_, version)| version),
                    Some("4" | "4.1")
                ) {
                    warn!("MountOption::CUSTOM({value:?}) is ignored: the NFS backend is NFSv4.1");
                }
            }
            // Added above, as `MountOption::RO` is
            MountOption::CUSTOM(value) if is_read_only_word(value) => {}
            // Passed through verbatim, so that any mount_nfs option can be given
            MountOption::CUSTOM(value) => add(value),
            // Seen to by the watcher that the mount forks, not by mount_nfs
            MountOption::AutoUnmount => {}
            // Added above, the defaults, or named in the mount table instead
            MountOption::RO
            | MountOption::RW
            | MountOption::Dev
            | MountOption::NoDev
            | MountOption::Suid
            | MountOption::NoSuid
            | MountOption::Exec
            | MountOption::Atime
            | MountOption::Async
            | MountOption::FSName(_)
            | MountOption::Subtype(_) => {}
            // Refused by `validate` where other users are admitted
            MountOption::DefaultPermissions => warn!(
                "MountOption::DefaultPermissions is ignored by the NFS backend: \
                 nothing checks file modes but the filesystem"
            ),
            MountOption::DirSync => warn!("MountOption::DirSync is ignored by the NFS backend"),
        }
    }
    nfs_options
}

/// How long macOS waits, in seconds, to drop a mount whose server it found unresponsive, as it
/// finds that of a process that has gone once the mount is next used, should nothing be
/// answered meanwhile.
///
/// - Longer than the client goes without renewing its lease, which it does twice in each while
///   it has a session slot free.
/// - Longer than the client waits for a slot before it fails a call, a hundred times two
///   seconds, so that no stall is dropped that the client waits out without failing a call.
///
/// A filesystem that holds up every call that the client has a slot for, which leaves it none
/// to renew its lease with, is dropped all the same once this has passed, as one stopped in a
/// debugger is: the calls in flight fail, and writes not yet sent are lost, which a hard mount
/// without a dead timeout keeps until the filesystem answers
const DEAD_TIMEOUT: u32 = 300;
const _: () = assert!(DEAD_TIMEOUT > LEASE_TIME / 2);

/// Whether a `mount_nfs` option names the NFS version
fn is_version(value: &str) -> bool {
    value.starts_with("vers=") || value.starts_with("nfsvers=")
}

/// Whether a `mount_nfs` option is one of its words for a read-only mount
fn is_read_only_word(value: &str) -> bool {
    matches!(value, "ro" | "rdonly")
}

/// Whether the mount is to be read-only, which the server then enforces too: asked for with
/// `MountOption::RO`, or in `mount_nfs`'s own words
pub(super) fn is_read_only(options: &[MountOption]) -> bool {
    options.iter().any(|option| match option {
        MountOption::RO => true,
        MountOption::CUSTOM(value) => is_read_only_word(value),
        _ => false,
    })
}

/// The most of a filesystem's name that the export's takes: a file name, short enough for the
/// mount table to hold after the server's socket
const EXPORT_NAME_MAX: usize = 128;
/// What the export is named when the filesystem's name cannot be it
const DEFAULT_EXPORT_NAME: &str = "fuser";

/// What the export is named, which the mount table shows after the server's socket: the
/// filesystem's name, or what fits of it, where it is one that needs no quoting
pub(super) fn export_name(options: &[MountOption]) -> String {
    let plain = |name: &str| {
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
        !name.is_empty() && name.bytes().all(plain)
    };
    let names = options.iter().filter_map(|option| match option {
        MountOption::FSName(name) => Some(name),
        _ => None,
    });
    // The last of them, if several are given
    let name = names.filter(|name| plain(name)).last();
    // ASCII, so cut anywhere
    name.map_or(DEFAULT_EXPORT_NAME, |name| {
        &name[..name.len().min(EXPORT_NAME_MAX)]
    })
    .to_string()
}

#[cfg(test)]
mod test {
    use super::*;

    fn custom(option: &str) -> MountOption {
        MountOption::CUSTOM(option.to_string())
    }

    fn fsname(name: &str) -> MountOption {
        MountOption::FSName(name.to_string())
    }

    #[test]
    fn mount_options_map_to_mount_nfs() {
        let nfs_options = mount_nfs(&[
            MountOption::RO,
            MountOption::NoSuid,
            fsname("hello"),
            custom("rsize=4096"),
            custom("vers=3"),
            MountOption::DefaultPermissions,
        ]);
        assert_eq!(&nfs_options[..2], ["vers=4.1", "proto=ticotsord"]);
        for expected in [
            "rdonly",
            // Soft read-only mounts would get locallocks, which NFSv4 refuses
            "nolocallocks",
            "nosuid",
            "rsize=1048576",
            "wsize=1048576",
            "rsize=4096",
        ] {
            assert!(
                nfs_options.iter().any(|option| option == expected),
                "{expected} in {nfs_options:?}"
            );
        }
        // The server answers NFSv4.1 only: other versions are dropped
        assert_eq!(
            nfs_options
                .iter()
                .filter(|option| option.starts_with("vers="))
                .count(),
            1
        );
        let has = |nfs_options: &[String], expected: &str| {
            nfs_options.iter().any(|option| option == expected)
        };
        let plain = mount_nfs(&[]);
        assert!(!has(&plain, "rdonly") && !has(&plain, "nolocallocks"));
        // Hard, as FUSE mounts are: calls wait for the filesystem
        assert!(has(&plain, "hard") && !has(&plain, "soft"));
        // But not for good on the mount of a process that has gone, which is dropped after five
        // minutes, with AutoUnmount too, whose exit may wait on the mount, unless the options
        // say otherwise, wherever given: mount_nfs takes the last
        let deadtimeout = |options: &[MountOption]| -> Vec<String> {
            mount_nfs(options)
                .into_iter()
                .filter(|option| option.starts_with("deadtimeout="))
                .collect()
        };
        assert_eq!(deadtimeout(&[]), ["deadtimeout=300"]);
        assert_eq!(
            deadtimeout(&[MountOption::AutoUnmount]),
            ["deadtimeout=300"]
        );
        assert_eq!(
            deadtimeout(&[custom("deadtimeout=0"), MountOption::AutoUnmount]),
            ["deadtimeout=300", "deadtimeout=0"]
        );
        assert_eq!(
            deadtimeout(&[MountOption::AutoUnmount, custom("deadtimeout=600")]),
            ["deadtimeout=300", "deadtimeout=600"]
        );
        // Given, so that mount_nfs gives a soft read-only mount no shorter one of its own
        assert_eq!(
            deadtimeout(&[MountOption::AutoUnmount, MountOption::RO, custom("soft")]),
            ["deadtimeout=300"]
        );
        // Neither devices nor set-user-ID files, unless asked for
        assert!(has(&plain, "nodev") && has(&plain, "nosuid"));
        let trusting = mount_nfs(&[MountOption::Dev, MountOption::Suid]);
        assert!(!has(&trusting, "nodev") && !has(&trusting, "nosuid"));
        // Read-only in mount_nfs's own words is read-only all the same
        for word in ["ro", "rdonly"] {
            let read_only = [custom(word)];
            assert!(is_read_only(&read_only));
            let nfs_options = mount_nfs(&read_only);
            assert!(has(&nfs_options, "rdonly") && has(&nfs_options, "nolocallocks"));
            assert!(!has(&nfs_options, "ro"));
        }
        assert!(is_read_only(&[MountOption::RO]));
        assert!(!is_read_only(&[MountOption::RW, custom("rsize=4096")]));
        // Attributes are cached for a second, unless the options say otherwise: mount_nfs takes
        // the last of each
        let nfs_options = mount_nfs(&[custom("actimeo=0")]);
        let actimeo: Vec<_> = nfs_options
            .iter()
            .filter(|option| option.starts_with("actimeo="))
            .collect();
        assert_eq!(actimeo, ["actimeo=1", "actimeo=0"]);
    }

    #[test]
    fn the_export_is_named_after_the_filesystem() {
        assert_eq!(export_name(&[fsname("hello")]), "hello");
        // The last of several
        assert_eq!(export_name(&[fsname("hello"), fsname("other")]), "other");
        // Names the mount table would need quoted for are left out
        assert_eq!(export_name(&[fsname("a b")]), "fuser");
        assert_eq!(export_name(&[fsname("hello"), fsname("a b")]), "hello");
        assert_eq!(export_name(&[]), "fuser");
        // No more of a long one than leaves the export's name one a client can look up
        assert_eq!(export_name(&[fsname(&"x".repeat(300))]), "x".repeat(128));
    }

    #[test]
    fn default_permissions_are_refused_with_other_users_admitted() {
        // Nothing checks modes for them
        let options = [MountOption::DefaultPermissions];
        assert!(validate(&options, SessionACL::All).is_err());
        assert!(validate(&options, SessionACL::Owner).is_ok());
    }
}
