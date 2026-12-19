#![allow(clippy::needless_return)]
#![allow(clippy::unnecessary_cast)] // libc::S_* are u16 or u32 depending on the platform

use std::cmp::min;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::io::BufRead;
use std::io::BufReader;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use clap::Parser;
use fuser::AccessFlags;
use fuser::BsdFileFlags;
use fuser::Config;
use fuser::Errno;
use fuser::FileAttr;
use fuser::FileHandle;
use fuser::Filesystem;
use fuser::FopenFlags;
use fuser::Generation;
use fuser::INodeNo;
#[cfg(not(target_os = "macos"))]
use fuser::InitFlags;
use fuser::KernelConfig;
use fuser::LockOwner;
use fuser::MountOption;
use fuser::OpenAccMode;
use fuser::OpenFlags;
use fuser::Owner;
use fuser::RenameFlags;
use fuser::ReplyAttr;
use fuser::ReplyCopyFileRange;
use fuser::ReplyCreate;
use fuser::ReplyData;
use fuser::ReplyDirectory;
use fuser::ReplyEmpty;
use fuser::ReplyEntry;
use fuser::ReplyOpen;
use fuser::ReplyStatfs;
use fuser::ReplyWrite;
use fuser::ReplyXattr;
use fuser::Request;
use fuser::SecurityContext;
use fuser::SessionACL;
use fuser::TimeOrNow;
use fuser::TimeOrNow::Now;
use fuser::WriteFlags;
use log::LevelFilter;
use log::debug;
use log::error;
use log::info;
use log::warn;
use serde::Deserialize;
use serde::Serialize;

#[derive(Parser)]
#[command(version, author = "Christopher Berner")]
struct Args {
    /// Set local directory used to store data
    #[clap(long, default_value = "/tmp/fuser")]
    data_dir: String,

    // TODO: make positional like other examples.
    /// Act as a client, and mount FUSE at given path
    #[clap(long, default_value = "")]
    mount_point: String,

    /// Mount FUSE with direct IO
    #[clap(long, requires = "mount_point")]
    direct_io: bool,

    /// Automatically unmount FUSE when process exits
    #[clap(long)]
    auto_unmount: bool,

    /// Run a filesystem check
    #[clap(long)]
    fsck: bool,

    /// Enable setuid support when run as root
    #[clap(long)]
    suid: bool,

    /// Allow device files on this filesystem to be opened, when run as root. Off by default,
    /// as it is for any other filesystem: a device node the mount's own users can create is a
    /// way to reach hardware the kernel would not otherwise let them touch
    #[clap(long)]
    dev: bool,

    /// Allow this mount to be idmapped, which needs the kernel to make the access checks
    /// this filesystem otherwise makes: an idmapped mount has no caller for it to check
    #[clap(long)]
    idmap: bool,

    /// Support POSIX ACLs. The kernel then makes the access checks this filesystem otherwise
    /// makes, as only it knows what the ACLs allow
    #[clap(long)]
    posix_acl: bool,

    #[clap(long, default_value_t = 1)]
    n_threads: usize,

    /// Serve the filesystem through the async API instead of through `Filesystem`. The
    /// filesystem is the same one either way. Built with the `tokio` feature, its methods run
    /// on a tokio runtime, and otherwise on the session threads
    #[clap(long = "async")]
    async_api: bool,

    /// Extra mount option passed through verbatim, e.g. `-o noatime`
    #[clap(short = 'o', long = "option")]
    options: Vec<String>,

    /// Sets the level of verbosity
    #[clap(short, action = clap::ArgAction::Count)]
    v: u8,
}

const BLOCK_SIZE: u32 = 512;

// Inode flags, as `chattr` sets them and `lsattr` reports them. Only these three change
// behavior, and only Linux has the ioctls that set them - but the fields they gate are not
// themselves Linux-only, so the constants are not gated either
const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
const FS_APPEND_FL: u32 = 0x0000_0020;
const FS_NOATIME_FL: u32 = 0x0000_0080;

// The rest are stored and reported so that they round-trip, which only the Linux ioctls do
#[cfg(target_os = "linux")]
const FS_SECRM_FL: u32 = 0x0000_0001;
#[cfg(target_os = "linux")]
const FS_UNRM_FL: u32 = 0x0000_0002;
#[cfg(target_os = "linux")]
const FS_SYNC_FL: u32 = 0x0000_0008;
#[cfg(target_os = "linux")]
const FS_NODUMP_FL: u32 = 0x0000_0040;
#[cfg(target_os = "linux")]
const FS_DIRSYNC_FL: u32 = 0x0001_0000;
#[cfg(target_os = "linux")]
const FS_TOPDIR_FL: u32 = 0x0002_0000;
const MAX_NAME_LENGTH: u32 = 255;
const MAX_FILE_SIZE: u64 = 1024 * 1024 * 1024 * 1024;

// Top two file handle bits are used to store permissions
// Note: This isn't safe, since the client can modify those bits. However, this implementation
// is just a toy
const FILE_HANDLE_READ_BIT: u64 = 1 << 63;
const FILE_HANDLE_WRITE_BIT: u64 = 1 << 62;

/// The flags above are the whole set this filesystem accepts. Refusing the others is what
/// tells `chattr` that, say, compression is unavailable here
#[cfg(target_os = "linux")]
const SUPPORTED_FS_FLAGS: u32 = FS_SECRM_FL
    | FS_UNRM_FL
    | FS_SYNC_FL
    | FS_IMMUTABLE_FL
    | FS_APPEND_FL
    | FS_NODUMP_FL
    | FS_NOATIME_FL
    | FS_DIRSYNC_FL
    | FS_TOPDIR_FL;

// The same flags in the unrelated encoding that `fsxattr` uses, which is the one `xfs_io
// chattr` and `xfs_io lsattr` speak
#[cfg(target_os = "linux")]
const FS_XFLAG_IMMUTABLE: u32 = 0x0000_0008;
#[cfg(target_os = "linux")]
const FS_XFLAG_APPEND: u32 = 0x0000_0010;
#[cfg(target_os = "linux")]
const FS_XFLAG_SYNC: u32 = 0x0000_0020;
#[cfg(target_os = "linux")]
const FS_XFLAG_NOATIME: u32 = 0x0000_0040;
#[cfg(target_os = "linux")]
const FS_XFLAG_NODUMP: u32 = 0x0000_0080;

/// `struct fsxattr`, of which only the leading `fsx_xflags` is meaningful here
#[cfg(target_os = "linux")]
const FSXATTR_SIZE: usize = 28;

// The kernel turns chattr(1), lsattr(1) and their xfs_io equivalents into these four ioctls
#[cfg(target_os = "linux")]
const FS_IOC_GETFLAGS: u32 = nix::request_code_read!('f', 1, size_of::<libc::c_long>()) as u32;
#[cfg(target_os = "linux")]
const FS_IOC_SETFLAGS: u32 = nix::request_code_write!('f', 2, size_of::<libc::c_long>()) as u32;
#[cfg(target_os = "linux")]
const FS_IOC_FSGETXATTR: u32 = nix::request_code_read!('X', 31, FSXATTR_SIZE) as u32;
#[cfg(target_os = "linux")]
const FS_IOC_FSSETXATTR: u32 = nix::request_code_write!('X', 32, FSXATTR_SIZE) as u32;

/// The `FS_*_FL` flags this filesystem honors, in the `fsxattr` encoding
#[cfg(target_os = "linux")]
const FLAG_TO_XFLAG: [(u32, u32); 5] = [
    (FS_IMMUTABLE_FL, FS_XFLAG_IMMUTABLE),
    (FS_APPEND_FL, FS_XFLAG_APPEND),
    (FS_SYNC_FL, FS_XFLAG_SYNC),
    (FS_NOATIME_FL, FS_XFLAG_NOATIME),
    (FS_NODUMP_FL, FS_XFLAG_NODUMP),
];

#[cfg(target_os = "linux")]
fn xflags_from_flags(flags: u32) -> u32 {
    FLAG_TO_XFLAG
        .iter()
        .filter(|(flag, _)| flags & flag != 0)
        .fold(0, |xflags, (_, xflag)| xflags | xflag)
}

/// The inverse of [`xflags_from_flags`], or `None` if a flag with no counterpart was asked for
#[cfg(target_os = "linux")]
fn flags_from_xflags(xflags: u32) -> Option<u32> {
    let known = FLAG_TO_XFLAG
        .iter()
        .fold(0, |known, (_, xflag)| known | xflag);
    (xflags & !known == 0).then(|| {
        FLAG_TO_XFLAG
            .iter()
            .filter(|(_, xflag)| xflags & xflag != 0)
            .fold(0, |flags, (flag, _)| flags | flag)
    })
}

const FMODE_EXEC: i32 = 0x20;

type DirectoryDescriptor = BTreeMap<Vec<u8>, (u64, FileKind)>;

#[derive(Serialize, Deserialize, Copy, Clone, PartialEq)]
enum FileKind {
    File,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    NamedPipe,
    Socket,
}

impl From<FileKind> for fuser::FileType {
    fn from(kind: FileKind) -> Self {
        match kind {
            FileKind::File => fuser::FileType::RegularFile,
            FileKind::Directory => fuser::FileType::Directory,
            FileKind::Symlink => fuser::FileType::Symlink,
            FileKind::CharDevice => fuser::FileType::CharDevice,
            FileKind::BlockDevice => fuser::FileType::BlockDevice,
            FileKind::NamedPipe => fuser::FileType::NamedPipe,
            FileKind::Socket => fuser::FileType::Socket,
        }
    }
}

#[derive(Debug)]
enum XattrNamespace {
    Security,
    System,
    Trusted,
    User,
}

fn parse_xattr_namespace(key: &[u8]) -> Result<XattrNamespace, Errno> {
    let user = b"user.";
    if key.len() < user.len() {
        return Err(Errno::ENOTSUP);
    }
    if key[..user.len()].eq(user) {
        return Ok(XattrNamespace::User);
    }

    let system = b"system.";
    if key.len() < system.len() {
        return Err(Errno::ENOTSUP);
    }
    if key[..system.len()].eq(system) {
        return Ok(XattrNamespace::System);
    }

    let trusted = b"trusted.";
    if key.len() < trusted.len() {
        return Err(Errno::ENOTSUP);
    }
    if key[..trusted.len()].eq(trusted) {
        return Ok(XattrNamespace::Trusted);
    }

    let security = b"security";
    if key.len() < security.len() {
        return Err(Errno::ENOTSUP);
    }
    if key[..security.len()].eq(security) {
        return Ok(XattrNamespace::Security);
    }

    return Err(Errno::ENOTSUP);
}

/// Set once the kernel makes the access checks, with POSIX ACLs. The caller is then treated as
/// on an idmapped mount, as one this filesystem has nothing to check against
static KERNEL_CHECKS_ACCESS: AtomicBool = AtomicBool::new(false);

/// Who makes a request, which is who this filesystem makes its checks against. Each of fuser's
/// two APIs says so with a type of its own, and this holds what both of them say
#[derive(Clone, Copy)]
struct Caller {
    /// The user id of the caller. `None` where the kernel makes the access checks itself: on an
    /// idmapped mount, which names no caller, and with POSIX ACLs
    uid: Option<u32>,
    /// The group id of the caller, which is `None` whenever `uid` is
    gid: Option<u32>,
    /// The process id of the caller
    pid: u32,
}

impl From<&Request> for Caller {
    fn from(request: &Request) -> Self {
        Caller::new(request.uid(), request.gid(), request.pid())
    }
}

impl Caller {
    fn new(uid: Option<u32>, gid: Option<u32>, pid: u32) -> Self {
        if KERNEL_CHECKS_ACCESS.load(Ordering::Relaxed) {
            return Caller {
                uid: None,
                gid: None,
                pid,
            };
        }
        Caller { uid, gid, pid }
    }
}

/// POSIX ACLs, in the form the kernel passes them in once `FUSE_POSIX_ACL` is negotiated. The
/// kernel enforces them, but leaves this filesystem to keep the permission bits and the access ACL
/// in step, and to give a new inode what its directory's default ACL calls for
mod posix_acl {
    pub(crate) const ACCESS: &[u8] = b"system.posix_acl_access";
    pub(crate) const DEFAULT: &[u8] = b"system.posix_acl_default";

    const VERSION: u32 = 2;
    const USER_OBJ: u16 = 0x01;
    const GROUP_OBJ: u16 = 0x04;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;

    #[derive(Clone, Copy)]
    struct Entry {
        tag: u16,
        perm: u16,
        id: u32,
    }

    /// The entries of an ACL, which the kernel has checked and sorted by tag
    #[derive(Clone)]
    pub(crate) struct Acl(Vec<Entry>);

    impl Acl {
        /// `None` if `value` is not an ACL
        pub(crate) fn parse(value: &[u8]) -> Option<Acl> {
            let (version, entries) = value.split_at_checked(4)?;
            if u32::from_le_bytes(version.try_into().ok()?) != VERSION || entries.len() % 8 != 0 {
                return None;
            }
            let entries = entries
                .chunks_exact(8)
                .map(|entry| Entry {
                    tag: u16::from_le_bytes([entry[0], entry[1]]),
                    perm: u16::from_le_bytes([entry[2], entry[3]]),
                    id: u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]),
                })
                .collect();
            Some(Acl(entries))
        }

        pub(crate) fn to_bytes(&self) -> Vec<u8> {
            let mut value = VERSION.to_le_bytes().to_vec();
            for entry in &self.0 {
                value.extend(entry.tag.to_le_bytes());
                value.extend(entry.perm.to_le_bytes());
                value.extend(entry.id.to_le_bytes());
            }
            value
        }

        /// The permission bits that the ACL stands for, and whether they say all that it does,
        /// which they do unless it names a user or a group. The group bits are the mask's, where
        /// there is one
        pub(crate) fn mode(&self) -> (u16, bool) {
            let mut mode = 0;
            let mut equivalent = true;
            for entry in &self.0 {
                let perm = entry.perm & 0o7;
                match entry.tag {
                    USER_OBJ => mode |= perm << 6,
                    GROUP_OBJ => mode |= perm << 3,
                    OTHER => mode |= perm,
                    MASK => {
                        mode = (mode & !0o070) | (perm << 3);
                        equivalent = false;
                    }
                    _ => equivalent = false,
                }
            }
            (mode, equivalent)
        }

        /// Gives the entries that the permission bits stand for the bits of `mode`, as chmod
        /// does
        pub(crate) fn chmod(&mut self, mode: u16) {
            let group_class = if self.0.iter().any(|entry| entry.tag == MASK) {
                MASK
            } else {
                GROUP_OBJ
            };
            for entry in &mut self.0 {
                match entry.tag {
                    USER_OBJ => entry.perm = (mode >> 6) & 0o7,
                    OTHER => entry.perm = mode & 0o7,
                    tag if tag == group_class => entry.perm = (mode >> 3) & 0o7,
                    _ => {}
                }
            }
        }

        /// What a new inode gets from its directory's default ACL, this one, when created with
        /// the permission bits `mode`: the bits it is given, which are those both allow, and
        /// its access ACL, unless those bits say all of it
        pub(crate) fn inherit(&self, mode: u16) -> (u16, Option<Acl>) {
            let mut acl = self.clone();
            let mut bits = mode & 0o777;
            let mut equivalent = true;
            let mut group_class = None;
            for (index, entry) in acl.0.iter_mut().enumerate() {
                match entry.tag {
                    USER_OBJ => {
                        entry.perm &= bits >> 6;
                        bits &= (entry.perm << 6) | 0o077;
                    }
                    OTHER => {
                        entry.perm &= bits & 0o7;
                        bits &= entry.perm | 0o770;
                    }
                    GROUP_OBJ => {
                        group_class.get_or_insert(index);
                    }
                    MASK => {
                        group_class = Some(index);
                        equivalent = false;
                    }
                    _ => equivalent = false,
                }
            }
            if let Some(index) = group_class {
                let entry = &mut acl.0[index];
                entry.perm &= (bits >> 3) & 0o7;
                bits &= (entry.perm << 3) | 0o707;
            }
            ((mode & !0o777) | bits, (!equivalent).then_some(acl))
        }
    }
}

/// Strip suid, and sgid where the kernel would, from a file the caller has just modified.
///
/// Two independent rules decide sgid. The killpriv rule drops it from a group-executable file,
/// where it means setgid-on-exec rather than the old mandatory-locking mark. Separately, a
/// caller outside the file's group drops it, which is why an unprivileged write to a root-owned
/// setgid file clears the bit whatever its exec bits are. Either rule alone is enough, so a
/// `02666` file loses the bit to an outside-group caller despite having no exec bits and no
/// suid to clear alongside it.
///
/// The group tested is the one the file has now, not the one a chown in the same request is
/// about to give it: chgrp'ing a setgid file to a group the caller is in still clears the bit
/// when the caller was outside the group it is moving away from.
fn clear_suid_sgid(attr: &mut InodeAttributes, caller: &Caller, privilege: Privilege) {
    attr.mode &= !libc::S_ISUID as u16;

    let sgid_exec = attr.mode & (libc::S_ISGID | libc::S_IXGRP) as u16
        == (libc::S_ISGID | libc::S_IXGRP) as u16;
    let outside_group =
        privilege.lacks_fsetid(caller, attr) && caller_outside_group(caller, attr.gid);
    if sgid_exec || outside_group {
        attr.mode &= !libc::S_ISGID as u16;
    }
}

/// Whether the request already establishes that the caller lacks `CAP_FSETID`, which decides
/// whether the outside-group half of the sgid rule applies.
enum Privilege {
    /// The kernel worked `CAP_FSETID` into `kill_suid_gid` itself, as `write` and `truncate`
    /// do via `setattr_should_drop_suidgid()`. Being asked at all proves the caller lacks it,
    /// so the capability set does not have to be read back
    KnownLacking,
    /// The request settles nothing: `chown` asks whatever the caller holds, and `fallocate`
    /// and `copy_file_range` carry no signal at all. The caller has to be inspected
    Unknown,
}

impl Privilege {
    fn lacks_fsetid(&self, caller: &Caller, attr: &InodeAttributes) -> bool {
        match self {
            Privilege::KnownLacking => true,
            Privilege::Unknown => !has_fsetid(caller, attr),
        }
    }
}

/// Both killpriv capabilities make the kernel stop removing file capabilities, so they have to
/// go on every write, chown and truncate. Unlike suid and sgid, no request flag reports this:
/// the operation is itself the signal
fn clear_file_capabilities(attr: &mut InodeAttributes) {
    attr.xattrs.remove(b"security.capability".as_slice());
}

/// Drop privileges for an operation the kernel hands over without saying whether to.
///
/// Negotiating either killpriv capability stops the kernel removing privileges itself, but
/// `FUSE_FALLOCATE` and `FUSE_COPY_FILE_RANGE` carry nothing like the `kill_suid_gid` argument
/// that write, setattr, open and create get, so the filesystem has to work out for itself
/// whether the caller holds `CAP_FSETID`, and leave suid and sgid alone if it does.
///
/// File capabilities go regardless, as they do on write, chown and truncate: `CAP_FSETID` covers
/// suid and sgid only.
///
/// Call this only when a killpriv capability was negotiated: without one the kernel still
/// removes privileges itself, and clearing here as well would strip bits it had decided to keep
fn clear_privileges_unprompted(attr: &mut InodeAttributes, caller: &Caller) {
    if !has_fsetid(caller, attr) {
        // The capability set has just answered the question, so do not read it a second time
        clear_suid_sgid(attr, caller, Privilege::KnownLacking);
    }
    clear_file_capabilities(attr);
}

/// Whether the caller may act on an inode with these attributes.
///
/// True without looking when there is no caller to look at. That happens only on an idmapped
/// mount, which this filesystem allows only with `default_permissions`, so the kernel has
/// already made this decision against ids it can map and this one cannot.
fn may_access(caller: &Caller, attrs: &InodeAttributes, mask: AccessFlags) -> bool {
    let (Some(uid), Some(gid)) = (caller.uid, caller.gid) else {
        return true;
    };
    check_access(attrs.uid, attrs.gid, attrs.mode, uid, gid, mask)
}

/// Whether the caller may override an ownership rule, which an unknown caller may: the kernel
/// has already decided, for the reason in [`may_access`]
fn caller_is_root(caller: &Caller) -> bool {
    caller.uid.is_none_or(|uid| uid == 0)
}

/// Whether the caller owns an inode, which an unknown caller does, for the same reason
fn caller_owns(caller: &Caller, uid: u32) -> bool {
    caller.uid.is_none_or(|caller_uid| caller_uid == uid)
}

/// Whether the caller is privileged enough to keep a file's setuid and setgid bits through a
/// change to it.
///
/// An unknown caller is not, which is the opposite of what the checks above answer, and for a
/// reason they do not share: `default_permissions` decides who may act, not whose privileges
/// survive acting, so nothing has decided this on the filesystem's behalf. A privilege bit
/// that cannot be shown to have been earned is one to drop.
fn caller_keeps_privileges(caller: &Caller) -> bool {
    caller.uid.is_some_and(|uid| uid == 0)
}

/// Whether the caller is outside an inode's group, which an unknown caller is: its own groups
/// are named in a mapping this filesystem cannot read, so being in the group cannot be shown
fn caller_outside_group(caller: &Caller, gid: u32) -> bool {
    caller
        .gid
        .is_none_or(|caller_gid| caller_gid != gid && !get_groups(caller.pid).contains(&gid))
}

fn creation_gid(parent: &InodeAttributes, gid: u32) -> u32 {
    if parent.mode & libc::S_ISGID as u16 != 0 {
        return parent.gid;
    }

    gid
}

fn xattr_access_check(
    key: &[u8],
    access_mask: i32,
    inode_attrs: &InodeAttributes,
    caller: &Caller,
) -> Result<(), Errno> {
    // Extended attributes are part of the inode, so both flags cover them: neither an
    // immutable nor an append-only inode accepts a change to one
    if access_mask != libc::R_OK {
        inode_attrs.check_removable()?;
    }

    match parse_xattr_namespace(key)? {
        XattrNamespace::Security => {
            if access_mask != libc::R_OK && !caller_is_root(caller) {
                return Err(Errno::EPERM);
            }
        }
        XattrNamespace::Trusted => {
            if !caller_is_root(caller) {
                return Err(Errno::EPERM);
            }
        }
        XattrNamespace::System => {
            if key.eq(b"system.posix_acl_access") {
                if !may_access(
                    caller,
                    inode_attrs,
                    AccessFlags::from_bits_retain(access_mask),
                ) {
                    return Err(Errno::EPERM);
                }
            } else if !caller_is_root(caller) {
                return Err(Errno::EPERM);
            }
        }
        XattrNamespace::User => {
            if !may_access(
                caller,
                inode_attrs,
                AccessFlags::from_bits_retain(access_mask),
            ) {
                return Err(Errno::EPERM);
            }
        }
    }

    Ok(())
}

fn time_now() -> (i64, u32) {
    time_from_system_time(&SystemTime::now())
}

// As in a timespec, nanoseconds count forward from the whole second even when it
// is negative: the represented time is secs + nsecs / 1e9
fn system_time_from_time(secs: i64, nsecs: u32) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nsecs)
    } else if nsecs == 0 {
        UNIX_EPOCH - Duration::new(secs.unsigned_abs(), 0)
    } else {
        UNIX_EPOCH - Duration::new(secs.unsigned_abs() - 1, 1_000_000_000 - nsecs)
    }
}

fn time_from_system_time(system_time: &SystemTime) -> (i64, u32) {
    // Convert to signed 64-bit time with epoch at 0
    match system_time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs() as i64, duration.subsec_nanos()),
        Err(before_epoch_error) => {
            let d = before_epoch_error.duration();
            if d.subsec_nanos() == 0 {
                (-(d.as_secs() as i64), 0)
            } else {
                (-(d.as_secs() as i64) - 1, 1_000_000_000 - d.subsec_nanos())
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct InodeAttributes {
    pub inode: u64,
    pub open_file_handles: u64, // Ref count of open file handles to this inode
    pub size: u64,
    pub last_accessed: (i64, u32),
    pub last_modified: (i64, u32),
    pub last_metadata_changed: (i64, u32),
    /// Time of creation, which `statx(2)` reports as `stx_btime` and nothing ever changes
    pub created: (i64, u32),
    pub kind: FileKind,
    // Permissions and special mode bits
    pub mode: u16,
    pub hardlinks: u32,
    pub uid: u32,
    pub gid: u32,
    /// Device number, which only a character or block device carries
    pub rdev: u32,
    /// Inode flags, in the `FS_*_FL` encoding that `chattr` uses
    pub flags: u32,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl InodeAttributes {
    fn is_immutable(&self) -> bool {
        self.flags & FS_IMMUTABLE_FL != 0
    }

    fn is_append_only(&self) -> bool {
        self.flags & FS_APPEND_FL != 0
    }

    fn is_noatime(&self) -> bool {
        self.flags & FS_NOATIME_FL != 0
    }

    /// Nothing writes to an immutable inode. A directory counts: adding an entry to one is a
    /// write to the directory, so a create inside it fails before permissions are consulted
    fn check_writable(&self) -> Result<(), Errno> {
        if self.is_immutable() {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Unlinking or renaming needs this of both the entry and its parent. Append-only refuses
    /// as well, since it exists to keep what has already been written
    fn check_removable(&self) -> Result<(), Errno> {
        if self.is_immutable() || self.is_append_only() {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
}

impl From<InodeAttributes> for fuser::FileAttr {
    fn from(attrs: InodeAttributes) -> Self {
        fuser::FileAttr {
            ino: INodeNo(attrs.inode),
            size: attrs.size,
            blocks: attrs.size.div_ceil(u64::from(BLOCK_SIZE)),
            atime: system_time_from_time(attrs.last_accessed.0, attrs.last_accessed.1),
            mtime: system_time_from_time(attrs.last_modified.0, attrs.last_modified.1),
            ctime: system_time_from_time(
                attrs.last_metadata_changed.0,
                attrs.last_metadata_changed.1,
            ),
            crtime: system_time_from_time(attrs.created.0, attrs.created.1),
            kind: attrs.kind.into(),
            perm: attrs.mode,
            nlink: attrs.hardlinks,
            uid: attrs.uid,
            gid: attrs.gid,
            rdev: attrs.rdev,
            blksize: BLOCK_SIZE,
            flags: 0,
        }
    }
}

/// Parse a record read for `inode`. One that does not parse - written by a version of this
/// example with a different layout, such as one from before it stored records with MessagePack
/// - is reported as EIO rather than taken down the filesystem with it
fn read_record<T: for<'de> Deserialize<'de>>(file: File, inode: INodeNo) -> Result<T, Errno> {
    rmp_serde::from_read(BufReader::new(file)).map_err(|error| {
        error!("Unreadable record for inode {inode}: {error}");
        Errno::EIO
    })
}

/// Tells apart the temporary files of concurrent [`write_record`] calls
static NEXT_RECORD_WRITE: AtomicU64 = AtomicU64::new(0);

/// Store `value` at `path` by writing it to a temporary file and renaming that into place.
///
/// A reader then finds either the old record or the new one. Rewriting the file in place would
/// let a concurrent reader find it truncated and fail to parse it, and a write that fails part
/// way would leave it truncated for good.
///
/// The exception is a backing store with no room for the second copy that replacing takes,
/// where the record is rewritten in place instead. It usually fits where the old one was, and
/// refusing would leave a full filesystem with no way to free space, since even deleting a file
/// first updates its parent's record
fn write_record(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(
        ".{}.tmp",
        NEXT_RECORD_WRITE.fetch_add(1, Ordering::Relaxed)
    ));
    let temporary = path.with_file_name(name);
    // Encoded up front, so that a failure to store it surfaces as the OS error it is
    let encoded = rmp_serde::to_vec(value).map_err(io::Error::other)?;
    let Err(error) = fs::write(&temporary, &encoded).and_then(|()| fs::rename(&temporary, path))
    else {
        return Ok(());
    };
    let _ = fs::remove_file(&temporary);
    if matches!(error.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
        fs::write(path, &encoded)
    } else {
        Err(error)
    }
}

/// What a `setattr()` asks to change, of the attributes that this filesystem changes
struct AttrChanges {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    size: Option<u64>,
    atime: Option<TimeOrNow>,
    mtime: Option<TimeOrNow>,
}

/// A file or a directory that has been opened: the handle to it, and how the kernel is to treat
/// what it reads and writes through that handle
struct Opened {
    file_handle: FileHandle,
    flags: FopenFlags,
}

/// How much the filesystem holds and how much of that is free, which is what `statfs()` asks
/// for. The blocks are of [`BLOCK_SIZE`] bytes
struct Capacity {
    blocks: u64,
    blocks_free: u64,
    blocks_available: u64,
    files: u64,
    files_free: u64,
}

// Stores inode metadata data in "$data_dir/inodes" and file contents in "$data_dir/contents"
// Directory data is stored in the file's contents, as a serialized DirectoryDescriptor
struct SimpleFS {
    data_dir: String,
    next_file_handle: AtomicU64,
    direct_io: bool,
    suid_support: bool,
    /// Whether a killpriv capability was negotiated, and so whether removing privileges is
    /// this filesystem's job rather than the kernel's. Distinct from `suid_support`, which
    /// only says whether the caller asked for setuid support
    killpriv_negotiated: bool,
    /// Whether the mount may be idmapped, and so whether it has a caller to check at all
    idmapped: bool,
    /// Whether POSIX ACLs are supported
    posix_acl: bool,
}

impl SimpleFS {
    fn new(
        data_dir: String,
        direct_io: bool,
        suid_support: bool,
        idmap: bool,
        posix_acl: bool,
    ) -> SimpleFS {
        SimpleFS {
            data_dir,
            next_file_handle: AtomicU64::new(1),
            direct_io,
            suid_support,
            killpriv_negotiated: false,
            // Not settled until init(), where the kernel says whether it offers the capability
            idmapped: idmap,
            posix_acl,
        }
    }

    /// The extended attributes that a new inode gets from its directory, and the permission
    /// bits it is created with. With POSIX ACLs the kernel leaves the umask to the filesystem,
    /// which applies the directory's default ACL in its place where it has one. A directory
    /// inherits the default ACL itself as well
    fn inherit_acls(
        &self,
        parent: &InodeAttributes,
        kind: FileKind,
        mode: &mut u32,
        umask: u32,
    ) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut xattrs = BTreeMap::new();
        if !self.posix_acl || kind == FileKind::Symlink {
            return xattrs;
        }
        let default = parent.xattrs.get(posix_acl::DEFAULT);
        match default.and_then(|value| posix_acl::Acl::parse(value)) {
            Some(acl) => {
                let (bits, access) = acl.inherit(*mode as u16);
                *mode = (*mode & !0o777) | u32::from(bits & 0o777);
                if let Some(access) = access {
                    xattrs.insert(posix_acl::ACCESS.to_vec(), access.to_bytes());
                }
                if kind == FileKind::Directory {
                    xattrs.insert(posix_acl::DEFAULT.to_vec(), acl.to_bytes());
                }
            }
            None => *mode &= !umask,
        }
        xattrs
    }

    fn creation_mode(&self, mode: u32) -> u16 {
        if self.suid_support {
            mode as u16
        } else {
            (mode & !(libc::S_ISUID | libc::S_ISGID) as u32) as u16
        }
    }

    fn allocate_next_inode(&self) -> INodeNo {
        let path = Path::new(&self.data_dir).join("superblock");
        let current_inode = match File::open(&path) {
            Ok(file) => INodeNo(rmp_serde::from_read(file).unwrap()),
            _ => INodeNo::ROOT,
        };

        write_record(&path, &(current_inode.0 + 1)).unwrap();

        INodeNo(current_inode.0 + 1)
    }

    fn allocate_next_file_handle(&self, read: bool, write: bool) -> u64 {
        let mut fh = self.next_file_handle.fetch_add(1, Ordering::SeqCst);
        // Assert that we haven't run out of file handles
        assert!(fh < FILE_HANDLE_READ_BIT.min(FILE_HANDLE_WRITE_BIT));
        if read {
            fh |= FILE_HANDLE_READ_BIT;
        }
        if write {
            fh |= FILE_HANDLE_WRITE_BIT;
        }

        fh
    }

    fn check_file_handle_read(file_handle: u64) -> bool {
        (file_handle & FILE_HANDLE_READ_BIT) != 0
    }

    fn check_file_handle_write(file_handle: u64) -> bool {
        (file_handle & FILE_HANDLE_WRITE_BIT) != 0
    }

    /// A new handle to a file or a directory that `open()` or `opendir()` has just opened, for
    /// reading, for writing or for both
    fn opened(&self, read: bool, write: bool) -> Opened {
        Opened {
            file_handle: FileHandle(self.allocate_next_file_handle(read, write)),
            flags: if self.direct_io {
                FopenFlags::FOPEN_DIRECT_IO
            } else {
                FopenFlags::empty()
            },
        }
    }

    fn content_path(&self, inode: INodeNo) -> PathBuf {
        Path::new(&self.data_dir)
            .join("contents")
            .join(inode.to_string())
    }

    /// Whether the backing directory looks able to take a preallocation of `length` bytes at
    /// `offset`.
    ///
    /// The range is rounded out to whole backing blocks before being compared, since a range
    /// that starts mid-block touches one more block than its length alone implies.
    ///
    /// This is a preflight rather than a reservation, and cannot be exact: the backing
    /// filesystem spends blocks on its own metadata, and nothing holds the space between this
    /// answer and the call it guards. It exists to refuse the requests that are impossible by
    /// orders of magnitude, not to predict the last block. An unreadable backing store is
    /// therefore allowed through rather than refused, so that a `statvfs` this filesystem
    /// cannot answer does not turn every preallocation into ENOSPC.
    ///
    /// The counts widen to `u64` explicitly because `statvfs` reports them in types whose
    /// width varies by platform: 64 bits on Linux, 32 on macOS.
    ///
    /// Gated to match its only caller, the `fallocate` that FUSE offers on Linux alone
    #[cfg(target_os = "linux")]
    fn backing_store_can_take(&self, offset: u64, length: u64) -> bool {
        let Ok(stat) = nix::sys::statvfs::statvfs(Path::new(&self.data_dir)) else {
            return true;
        };
        let block_size = (stat.fragment_size() as u64).max(1);
        let first_block = offset / block_size;
        let last_block = offset.saturating_add(length).div_ceil(block_size);
        last_block.saturating_sub(first_block) <= stat.blocks_available() as u64
    }

    /// Attributes as the kernel sees them. The block count comes from the backing file rather
    /// than from the size, so that a file with holes reports the space it actually occupies
    fn file_attr(&self, attrs: InodeAttributes) -> fuser::FileAttr {
        let fallback = attrs.size.div_ceil(u64::from(BLOCK_SIZE));
        let blocks = fs::metadata(self.content_path(INodeNo(attrs.inode)))
            .map_or(fallback, |metadata| metadata.blocks());
        fuser::FileAttr {
            blocks,
            ..attrs.into()
        }
    }

    fn get_directory_content(&self, inode: INodeNo) -> Result<DirectoryDescriptor, Errno> {
        let path = Path::new(&self.data_dir)
            .join("contents")
            .join(inode.to_string());
        match File::open(path) {
            Ok(file) => read_record(file, inode),
            _ => Err(Errno::ENOENT),
        }
    }

    fn write_directory_content(&self, inode: INodeNo, entries: &DirectoryDescriptor) {
        let path = Path::new(&self.data_dir)
            .join("contents")
            .join(inode.to_string());
        write_record(&path, entries).unwrap();
    }

    fn get_inode(&self, inode: INodeNo) -> Result<InodeAttributes, Errno> {
        let path = Path::new(&self.data_dir)
            .join("inodes")
            .join(inode.to_string());
        match File::open(path) {
            Ok(file) => read_record(file, inode),
            _ => Err(Errno::ENOENT),
        }
    }

    /// Record that an inode was read, following the kernel's default `relatime` policy.
    ///
    /// Moving atime on every read would mean a write per read, so it only moves when it is no
    /// newer than mtime or ctime - that is, when nothing has read the inode since it last
    /// changed - or when it has gone stale by more than a day. That preserves the one thing a
    /// reader can draw from atime: an atime older than mtime means nobody has looked since the
    /// last write.
    ///
    /// A mount can ask for `noatime` or `strictatime` instead, but no FUSE request reports
    /// which the mount used and this example takes no option for it, so the kernel's default
    /// is the only policy on offer.
    ///
    /// `O_NOATIME` on the caller's handle is honored by `read()`, which is given the flag, on
    /// Linux - neither macOS nor FreeBSD has the flag.
    /// `readdir()` and `copy_file_range()` are not, and would have to carry it over from the
    /// `open()` that set it, so a caller using it there still moves atime
    fn touch_atime(&self, attrs: &mut InodeAttributes) {
        // `chattr +A` asks for exactly this: leave the access time alone. Honoring it here
        // covers every caller, including the readdir and copy_file_range that cannot see the
        // opener's O_NOATIME
        if attrs.is_noatime() {
            return;
        }
        let now = time_now();
        let a_day_ago = now.0 - 24 * 60 * 60;
        if attrs.last_accessed <= attrs.last_modified
            || attrs.last_accessed <= attrs.last_metadata_changed
            || attrs.last_accessed.0 < a_day_ago
        {
            attrs.last_accessed = now;
            // A read that succeeded is not failed for want of recording it, as on a backing
            // store that has filled up or gone read-only
            if let Err(error) = self.try_write_inode(attrs) {
                warn!("Not recording the access to inode {}: {error}", attrs.inode);
            }
        }
    }

    fn write_inode(&self, inode: &InodeAttributes) {
        self.try_write_inode(inode).unwrap();
    }

    /// Set each directory's link count from what it holds: 2, for its "." and its entry in
    /// its parent, plus one for the ".." of each subdirectory.
    ///
    /// Earlier versions of this example stored 2 for every directory. Decrementing such a
    /// count could reach 0 while the directory is still linked, which frees it and its
    /// contents. A directory already at 0 has been removed and is kept only until its last
    /// handle closes, so it is left alone
    fn reconcile_directory_link_counts(&self) -> io::Result<()> {
        for entry in fs::read_dir(Path::new(&self.data_dir).join("inodes"))? {
            let name = entry?.file_name();
            let Some(inode) = name.to_str().and_then(|name| name.parse().ok()) else {
                continue;
            };
            let inode = INodeNo(inode);
            let Ok(mut attrs) = self.get_inode(inode) else {
                continue;
            };
            if attrs.kind != FileKind::Directory || attrs.hardlinks == 0 {
                continue;
            }
            let Ok(entries) = self.get_directory_content(inode) else {
                continue;
            };
            let subdirectories = entries
                .iter()
                .filter(|(name, (_, kind))| {
                    *kind == FileKind::Directory
                        && name.as_slice() != b"."
                        && name.as_slice() != b".."
                })
                .count();
            let hardlinks = u32::try_from(subdirectories)
                .unwrap_or(u32::MAX)
                .saturating_add(2);
            if attrs.hardlinks != hardlinks {
                attrs.hardlinks = hardlinks;
                self.try_write_inode(&attrs)?;
            }
        }
        Ok(())
    }

    fn try_write_inode(&self, inode: &InodeAttributes) -> io::Result<()> {
        let path = Path::new(&self.data_dir)
            .join("inodes")
            .join(inode.inode.to_string());
        write_record(&path, inode)
    }

    /// Drops one open handle and reclaims the inode if that was the last thing keeping it.
    /// The decrement has to be written back before [`Self::gc_inode`] is consulted, since an
    /// inode with no links is held on disk only by its open handles - an anonymous file from
    /// [`Filesystem::tmpfile`] has never had a link, and a file unlinked while open has lost
    /// its last one, and either way closing the final handle is what makes it collectable
    fn close_handle(&self, attrs: &mut InodeAttributes) {
        attrs.open_file_handles = attrs.open_file_handles.saturating_sub(1);
        // A close cannot usefully fail. If the count cannot be recorded, on a full backing
        // store, the inode is at worst kept past its last handle rather than lost
        if let Err(error) = self.try_write_inode(attrs) {
            warn!(
                "Not recording a closed handle of inode {}: {error}",
                attrs.inode
            );
        }
        self.gc_inode(attrs);
    }

    // Check whether a file should be removed from storage. Should be called after decrementing
    // the link count, or closing a file handle
    fn gc_inode(&self, inode: &InodeAttributes) -> bool {
        if inode.hardlinks == 0 && inode.open_file_handles == 0 {
            let inode_path = Path::new(&self.data_dir)
                .join("inodes")
                .join(inode.inode.to_string());
            fs::remove_file(inode_path).unwrap();
            let content_path = Path::new(&self.data_dir)
                .join("contents")
                .join(inode.inode.to_string());
            fs::remove_file(content_path).unwrap();

            return true;
        }

        return false;
    }

    /// `uid` and `gid` are the identity the access check runs against, which a caller holding a
    /// write file handle deliberately bypasses; `caller` is always the real caller
    /// `enforce_access` says whether the caller's permission still has to be checked. A file
    /// handle that was granted write access carries that permission with it, so a truncate
    /// through one is not checked again even if the mode has changed since
    fn truncate(
        &self,
        caller: &Caller,
        inode: INodeNo,
        new_length: u64,
        kill_suid_gid: bool,
        enforce_access: bool,
    ) -> Result<InodeAttributes, Errno> {
        if new_length > MAX_FILE_SIZE {
            return Err(Errno::EFBIG);
        }

        let mut attrs = self.get_inode(inode)?;

        // Both flags refuse a truncate: immutable admits no change at all, and append-only
        // admits none that could drop what is already there
        if attrs.is_immutable() || attrs.is_append_only() {
            return Err(Errno::EPERM);
        }

        if enforce_access && !may_access(caller, &attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }

        let path = self.content_path(inode);
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_len(new_length).unwrap();

        let now = time_now();
        attrs.size = new_length;
        attrs.last_metadata_changed = now;
        attrs.last_modified = now;

        // Clear SETUID & SETGID on truncate, but only when the kernel asks: under killpriv v2
        // it does so exactly when the caller lacks CAP_FSETID
        if kill_suid_gid {
            clear_suid_sgid(&mut attrs, caller, Privilege::KnownLacking);
        }
        clear_file_capabilities(&mut attrs);

        self.write_inode(&attrs);

        Ok(attrs)
    }

    fn lookup_name(&self, parent: INodeNo, name: &OsStr) -> Result<InodeAttributes, Errno> {
        let entries = self.get_directory_content(parent)?;
        if let Some((inode, _)) = entries.get(name.as_bytes()) {
            return self.get_inode(INodeNo(*inode));
        }
        return Err(Errno::ENOENT);
    }

    fn insert_link(
        &self,
        caller: &Caller,
        parent: INodeNo,
        name: &OsStr,
        inode: INodeNo,
        kind: FileKind,
    ) -> Result<(), Errno> {
        if self.lookup_name(parent, name).is_ok() {
            return Err(Errno::EEXIST);
        }

        let mut parent_attrs = self.get_inode(parent)?;
        parent_attrs.check_writable()?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }
        let now = time_now();
        parent_attrs.last_modified = now;
        parent_attrs.last_metadata_changed = now;
        self.write_inode(&parent_attrs);

        let mut entries = self.get_directory_content(parent).unwrap();
        entries.insert(name.as_bytes().to_vec(), (inode.0, kind));
        self.write_directory_content(parent, &entries);

        Ok(())
    }
}

/// The operations of the filesystem. Each answers with what its reply is to hold, or with the
/// error to reply with, and none of them knows which of fuser's two APIs the request came
/// through: [`SyncSimpleFS`] serves them through the one and `AsyncSimpleFS` through the other
impl SimpleFS {
    fn init(&mut self, #[allow(unused_variables)] config: &mut KernelConfig) -> io::Result<()> {
        // Refused unless the mount can honor it, so what was asked for is not what is in force.
        // A kernel that does not offer the capability at all refuses it the same way
        // macFUSE has no FUSE_ALLOW_IDMAP
        #[cfg(target_os = "macos")]
        if self.idmapped {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "idmapped mounts need Linux",
            ));
        }
        // macFUSE has no FUSE_POSIX_ACL
        #[cfg(target_os = "macos")]
        if self.posix_acl {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "POSIX ACLs need Linux",
            ));
        }
        // Asked for before idmapping, which takes it in place of default_permissions. The
        // umask is left to this filesystem, which applies a default ACL in its place
        #[cfg(not(target_os = "macos"))]
        if self.posix_acl {
            let capabilities = InitFlags::FUSE_POSIX_ACL | InitFlags::FUSE_DONT_MASK;
            if config.add_capabilities(capabilities).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the kernel does not offer FUSE_POSIX_ACL and FUSE_DONT_MASK",
                ));
            }
            info!("POSIX ACLs enabled; the kernel makes the access checks");
            KERNEL_CHECKS_ACCESS.store(true, Ordering::Relaxed);
        }
        #[cfg(not(target_os = "macos"))]
        if self.idmapped {
            self.idmapped = config.add_capabilities(InitFlags::FUSE_ALLOW_IDMAP).is_ok();
            if self.idmapped {
                info!("idmapped mounts enabled; the kernel makes the access checks");
            } else {
                // The mount is already up, and already carries the allow_other that asking for
                // the capability required. Serving on would leave it reachable by every local
                // user without the thing that was traded for, so end it instead
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the kernel does not offer FUSE_ALLOW_IDMAP",
                ));
            }
        }

        // Taking privilege stripping on needs a caller to judge, and an idmapped mount has
        // none: not every operation that drops suid and sgid carries a flag saying so, and the
        // rest is decided from the caller's capabilities and groups. The kernel can still do
        // it, knowing the mapping this filesystem does not, so leave it there.
        //
        // v2 otherwise reports per request whether suid and sgid must go, rather than asking
        // for them to be cleared on every write, chown and truncate as FUSE_HANDLE_KILLPRIV does
        #[cfg(target_os = "macos")]
        {
            info!("FUSE_HANDLE_KILLPRIV_V2 not supported");
            self.suid_support = false;
        }
        #[cfg(not(target_os = "macos"))]
        if self.idmapped || self.posix_acl {
            info!("privilege stripping left to the kernel, there being no caller to judge");
            self.suid_support = false;
        } else if config
            .add_capabilities(InitFlags::FUSE_HANDLE_KILLPRIV_V2)
            .is_err()
        {
            info!("FUSE_HANDLE_KILLPRIV_V2 not supported");
            self.suid_support = false;
        } else {
            self.killpriv_negotiated = true;
        }

        fs::create_dir_all(Path::new(&self.data_dir).join("inodes")).unwrap();
        fs::create_dir_all(Path::new(&self.data_dir).join("contents")).unwrap();
        // Only a missing root means an empty filesystem. One that is there but unreadable holds
        // a tree this version cannot read, and starting afresh would write over it
        let root = self.get_inode(INodeNo::ROOT);
        if let Err(error) = root {
            if error != Errno::ENOENT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} holds a filesystem in a format this version cannot read; \
                         use another --data-dir",
                        self.data_dir
                    ),
                ));
            }
        }
        if root.is_err() {
            // Initialize with empty filesystem
            let now = time_now();
            let root = InodeAttributes {
                inode: INodeNo::ROOT.0,
                open_file_handles: 0,
                size: 0,
                last_accessed: now,
                last_modified: now,
                last_metadata_changed: now,
                created: now,
                kind: FileKind::Directory,
                mode: 0o777,
                hardlinks: 2,
                uid: 0,
                gid: 0,
                rdev: 0,
                flags: 0,
                xattrs: BTreeMap::default(),
            };
            self.write_inode(&root);
            let mut entries = BTreeMap::new();
            entries.insert(b".".to_vec(), (INodeNo::ROOT.0, FileKind::Directory));
            self.write_directory_content(INodeNo::ROOT, &entries);
        } else {
            self.reconcile_directory_link_counts()?;
        }
        Ok(())
    }

    fn lookup(&self, caller: &Caller, parent: INodeNo, name: &OsStr) -> Result<FileAttr, Errno> {
        if name.len() > MAX_NAME_LENGTH as usize {
            return Err(Errno::ENAMETOOLONG);
        }
        let parent_attrs = self.get_inode(parent)?;
        if !may_access(caller, &parent_attrs, AccessFlags::X_OK) {
            return Err(Errno::EACCES);
        }

        let attrs = self.lookup_name(parent, name)?;
        Ok(self.file_attr(attrs))
    }

    fn getattr(&self, ino: INodeNo) -> Result<FileAttr, Errno> {
        let attrs = self.get_inode(ino)?;
        Ok(self.file_attr(attrs))
    }

    fn setattr(
        &self,
        caller: &Caller,
        ino: INodeNo,
        changes: AttrChanges,
        fh: Option<FileHandle>,
        kill_suid_gid: bool,
    ) -> Result<FileAttr, Errno> {
        let AttrChanges {
            mode,
            uid,
            gid,
            size,
            atime,
            mtime,
        } = changes;
        let mut attrs = self.get_inode(ino)?;

        // An immutable inode takes no attribute change at all. An append-only one takes only
        // the timestamp updates that writing it produces, not an explicit time, mode or owner
        if attrs.is_immutable()
            || (attrs.is_append_only()
                && (mode.is_some()
                    || uid.is_some()
                    || gid.is_some()
                    || size.is_some()
                    || matches!(atime, Some(TimeOrNow::SpecificTime(_)))
                    || matches!(mtime, Some(TimeOrNow::SpecificTime(_)))))
        {
            return Err(Errno::EPERM);
        }

        // Without a killpriv capability the kernel clears suid and sgid itself, by folding the
        // cleared mode into the chown or truncate that calls for it. That mode is the kernel's
        // own calculation rather than a chmod the caller asked for, so it is checked only as
        // part of the change it came with, and applied alongside it
        let (mode, cleared_mode) = if uid.is_some() || gid.is_some() || size.is_some() {
            (None, mode)
        } else {
            (mode, None)
        };

        if let Some(mode) = mode {
            debug!("chmod() called with {ino:?}, {mode:o}");
            #[cfg(target_os = "freebsd")]
            {
                // FreeBSD: sticky bit only valid on directories; otherwise EFTYPE
                if !caller_is_root(caller)
                    && (mode as u16 & libc::S_ISVTX as u16) != 0
                    && attrs.kind != FileKind::Directory
                {
                    return Err(Errno::EFTYPE);
                }
            }
            if !caller_is_root(caller) && !caller_owns(caller, attrs.uid) {
                return Err(Errno::EPERM);
            }
            // Without caller ids the mount is idmapped and so has default_permissions, under
            // which the kernel's setattr_prepare() has already dropped sgid from the mode if the
            // caller may not set it. Judging again here, with no caller to judge, would drop it
            // from everyone's chmod, root's included
            let kernel_decided = caller.uid.is_none();
            if !kernel_decided
                && !caller_keeps_privileges(caller)
                && caller_outside_group(caller, attrs.gid)
            {
                // If SGID is set and the file belongs to a group that the caller is not part of
                // then the SGID bit is suppose to be cleared during chmod
                attrs.mode = (mode & !libc::S_ISGID as u32) as u16;
            } else {
                attrs.mode = mode as u16;
            }
            if self.posix_acl {
                let access = attrs.xattrs.get(posix_acl::ACCESS);
                if let Some(mut acl) = access.and_then(|value| posix_acl::Acl::parse(value)) {
                    acl.chmod(attrs.mode);
                    attrs
                        .xattrs
                        .insert(posix_acl::ACCESS.to_vec(), acl.to_bytes());
                }
            }
            attrs.last_metadata_changed = time_now();
            self.write_inode(&attrs);
            return Ok(self.file_attr(attrs));
        }

        if uid.is_some() || gid.is_some() {
            debug!("chown() called with {ino:?} {uid:?} {gid:?}");
            if let Some(gid) = gid {
                // Non-root users can only change gid to a group they're in, which as in Linux's
                // in_group_p() includes the one they act as
                if !caller_is_root(caller)
                    && caller.gid != Some(gid)
                    && !get_groups(caller.pid).contains(&gid)
                {
                    return Err(Errno::EPERM);
                }
            }
            if let Some(uid) = uid {
                // A no-op change by the owner is not an error, unlike any other change of owner
                let no_op_by_owner = uid == attrs.uid && caller_owns(caller, attrs.uid);
                if !caller_is_root(caller) && !no_op_by_owner {
                    return Err(Errno::EPERM);
                }
            }
            // Only owner may change the group
            if gid.is_some() && !caller_is_root(caller) && !caller_owns(caller, attrs.uid) {
                return Err(Errno::EPERM);
            }

            // Under killpriv v2 the kernel sends this for every chown of a non-directory, so
            // the filesystem no longer has to work out when the bits should go
            if kill_suid_gid {
                clear_suid_sgid(&mut attrs, caller, Privilege::Unknown);
            }
            clear_file_capabilities(&mut attrs);

            if let Some(uid) = uid {
                attrs.uid = uid;
            }
            if let Some(gid) = gid {
                attrs.gid = gid;
            }
            if let Some(mode) = cleared_mode {
                attrs.mode = mode as u16;
            }
            attrs.last_metadata_changed = time_now();
            self.write_inode(&attrs);
            return Ok(self.file_attr(attrs));
        }

        if let Some(size) = size {
            debug!("truncate() called with {ino:?} {size:?}");
            // If the file handle is available, check access locally.
            // This is important as it preserves the semantic that a file handle opened
            // with W_OK will never fail to truncate, even if the file has been subsequently
            // chmod'ed
            let enforce_access = match fh {
                Some(handle) if Self::check_file_handle_write(handle.into()) => false,
                Some(_) => {
                    return Err(Errno::EACCES);
                }
                None => true,
            };
            // The truncate writes the inode back itself, so carry on from what it wrote
            attrs = self.truncate(caller, ino, size, kill_suid_gid, enforce_access)?;
            if let Some(mode) = cleared_mode {
                attrs.mode = mode as u16;
                self.write_inode(&attrs);
            }
        }

        let now = time_now();
        if let Some(atime) = atime {
            debug!("utimens() called with {ino:?}, atime={atime:?}");

            if !caller_owns(caller, attrs.uid) && !caller_is_root(caller) && atime != Now {
                return Err(Errno::EPERM);
            }

            if !caller_owns(caller, attrs.uid) && !may_access(caller, &attrs, AccessFlags::W_OK) {
                return Err(Errno::EACCES);
            }

            attrs.last_accessed = match atime {
                TimeOrNow::SpecificTime(time) => time_from_system_time(&time),
                Now => now,
            };
            attrs.last_metadata_changed = now;
            self.write_inode(&attrs);
        }
        if let Some(mtime) = mtime {
            debug!("utimens() called with {ino:?}, mtime={mtime:?}");

            if !caller_owns(caller, attrs.uid) && !caller_is_root(caller) && mtime != Now {
                return Err(Errno::EPERM);
            }

            if !caller_owns(caller, attrs.uid) && !may_access(caller, &attrs, AccessFlags::W_OK) {
                return Err(Errno::EACCES);
            }

            attrs.last_modified = match mtime {
                TimeOrNow::SpecificTime(time) => time_from_system_time(&time),
                Now => now,
            };
            attrs.last_metadata_changed = now;
            self.write_inode(&attrs);
        }

        let attrs = self.get_inode(ino).unwrap();
        Ok(self.file_attr(attrs))
    }

    fn readlink(&self, ino: INodeNo) -> Result<Vec<u8>, Errno> {
        debug!("readlink() called on {ino:?}");
        let path = self.content_path(ino);
        match File::open(path) {
            Ok(mut file) => {
                let file_size = file.metadata().unwrap().len();
                let mut buffer = vec![0; file_size as usize];
                file.read_exact(&mut buffer).unwrap();
                if let Ok(mut attrs) = self.get_inode(ino) {
                    self.touch_atime(&mut attrs);
                }
                Ok(buffer)
            }
            _ => Err(Errno::ENOENT),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mknod(
        &self,
        caller: &Caller,
        parent: INodeNo,
        name: &OsStr,
        mut mode: u32,
        umask: u32,
        rdev: u32,
        owner: Owner,
    ) -> Result<FileAttr, Errno> {
        let file_type = mode & libc::S_IFMT as u32;

        if file_type != libc::S_IFREG as u32
            && file_type != libc::S_IFLNK as u32
            && file_type != libc::S_IFDIR as u32
            && file_type != libc::S_IFCHR as u32
            && file_type != libc::S_IFBLK as u32
            && file_type != libc::S_IFIFO as u32
            && file_type != libc::S_IFSOCK as u32
        {
            warn!("mknod() got a mode with no recognized file type: {mode:o}");
            return Err(Errno::EPERM);
        }

        if self.lookup_name(parent, name).is_ok() {
            return Err(Errno::EEXIST);
        }

        let mut parent_attrs = self.get_inode(parent)?;

        parent_attrs.check_writable()?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }
        let now = time_now();
        parent_attrs.last_modified = now;
        parent_attrs.last_metadata_changed = now;
        self.write_inode(&parent_attrs);

        if !caller_is_root(caller) {
            mode &= !(libc::S_ISUID | libc::S_ISGID) as u32;
        }

        #[cfg(target_os = "freebsd")]
        {
            let kind = as_file_kind(mode);
            // FreeBSD: sticky bit only valid on directories; otherwise EFTYPE
            if !caller_is_root(caller)
                && (mode as u16 & libc::S_ISVTX as u16) != 0
                && kind != FileKind::Directory
            {
                return Err(Errno::EFTYPE);
            }
        }

        let acls = self.inherit_acls(&parent_attrs, as_file_kind(mode), &mut mode, umask);
        let inode = self.allocate_next_inode();
        let attrs = InodeAttributes {
            inode: inode.0,
            open_file_handles: 0,
            size: 0,
            last_accessed: now,
            last_modified: now,
            last_metadata_changed: now,
            created: now,
            kind: as_file_kind(mode),
            mode: self.creation_mode(mode),
            hardlinks: 1,
            uid: owner.uid,
            gid: creation_gid(&parent_attrs, owner.gid),
            rdev: match as_file_kind(mode) {
                FileKind::CharDevice | FileKind::BlockDevice => rdev,
                // Every other type reports 0, as a local filesystem does
                _ => 0,
            },
            flags: 0,
            xattrs: acls,
        };
        self.write_inode(&attrs);
        // A fifo, socket or device node holds no data of its own - the kernel services reads
        // and writes without ever reaching this filesystem - but the empty file keeps unlink
        // and the garbage collector uniform across every kind
        File::create(self.content_path(inode)).unwrap();

        if as_file_kind(mode) == FileKind::Directory {
            let mut entries = BTreeMap::new();
            entries.insert(b".".to_vec(), (inode.0, FileKind::Directory));
            entries.insert(b"..".to_vec(), (parent.0, FileKind::Directory));
            self.write_directory_content(inode, &entries);
        }

        let mut entries = self.get_directory_content(parent).unwrap();
        entries.insert(name.as_bytes().to_vec(), (inode.0, attrs.kind));
        self.write_directory_content(parent, &entries);

        // TODO: implement flags
        Ok(self.file_attr(attrs))
    }

    fn mkdir(
        &self,
        caller: &Caller,
        parent: INodeNo,
        name: &OsStr,
        mut mode: u32,
        umask: u32,
        owner: Owner,
    ) -> Result<FileAttr, Errno> {
        debug!("mkdir() called with {parent:?} {name:?} {mode:o}");
        if self.lookup_name(parent, name).is_ok() {
            return Err(Errno::EEXIST);
        }

        let mut parent_attrs = self.get_inode(parent)?;

        parent_attrs.check_writable()?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }
        let now = time_now();
        parent_attrs.last_modified = now;
        parent_attrs.last_metadata_changed = now;
        // The new directory's ".." is a link to the parent
        parent_attrs.hardlinks += 1;
        self.write_inode(&parent_attrs);

        if !caller_is_root(caller) {
            mode &= !(libc::S_ISUID | libc::S_ISGID) as u32;
        }
        // A directory inherits sgid from its parent so that what is created inside keeps the
        // parent's group. That is not a privilege the caller asked for, so it is added after
        // creation_mode() has decided which of the caller's bits to keep
        let inherited = if parent_attrs.mode & libc::S_ISGID as u16 != 0 {
            libc::S_ISGID as u16
        } else {
            0
        };

        let acls = self.inherit_acls(&parent_attrs, FileKind::Directory, &mut mode, umask);
        let inode = self.allocate_next_inode();
        let attrs = InodeAttributes {
            inode: inode.0,
            open_file_handles: 0,
            size: u64::from(BLOCK_SIZE),
            last_accessed: now,
            last_modified: now,
            last_metadata_changed: now,
            created: now,
            kind: FileKind::Directory,
            mode: self.creation_mode(mode) | inherited,
            hardlinks: 2, // Directories start with link count of 2, since they have a self link
            uid: owner.uid,
            gid: creation_gid(&parent_attrs, owner.gid),
            rdev: 0,
            flags: 0,
            xattrs: acls,
        };
        self.write_inode(&attrs);

        let mut entries = BTreeMap::new();
        entries.insert(b".".to_vec(), (inode.0, FileKind::Directory));
        entries.insert(b"..".to_vec(), (parent.0, FileKind::Directory));
        self.write_directory_content(inode, &entries);

        let mut entries = self.get_directory_content(parent).unwrap();
        entries.insert(name.as_bytes().to_vec(), (inode.0, FileKind::Directory));
        self.write_directory_content(parent, &entries);

        Ok(self.file_attr(attrs))
    }

    fn unlink(&self, caller: &Caller, parent: INodeNo, name: &OsStr) -> Result<(), Errno> {
        debug!("unlink() called with {parent:?} {name:?}");
        let mut attrs = self.lookup_name(parent, name)?;

        let mut parent_attrs = self.get_inode(parent)?;

        parent_attrs.check_removable()?;
        attrs.check_removable()?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }

        // "Sticky bit" handling. An unknown caller passes it for the reason in may_access:
        // with default_permissions in force the kernel has already applied it
        if parent_attrs.mode & libc::S_ISVTX as u16 != 0
            && !caller_is_root(caller)
            && !caller_owns(caller, parent_attrs.uid)
            && !caller_owns(caller, attrs.uid)
        {
            return Err(Errno::EACCES);
        }

        let now = time_now();
        parent_attrs.last_metadata_changed = now;
        parent_attrs.last_modified = now;
        self.write_inode(&parent_attrs);

        attrs.hardlinks -= 1;
        attrs.last_metadata_changed = now;
        self.write_inode(&attrs);
        self.gc_inode(&attrs);

        let mut entries = self.get_directory_content(parent).unwrap();
        entries.remove(name.as_bytes());
        self.write_directory_content(parent, &entries);

        Ok(())
    }

    fn rmdir(&self, caller: &Caller, parent: INodeNo, name: &OsStr) -> Result<(), Errno> {
        debug!("rmdir() called with {parent:?} {name:?}");
        let mut attrs = self.lookup_name(parent, name)?;

        let mut parent_attrs = self.get_inode(parent)?;

        // Ahead of the emptiness check, as Linux tests the flags before it reaches the
        // filesystem at all: an immutable directory refuses the removal whatever is in it
        parent_attrs.check_removable()?;
        attrs.check_removable()?;

        // Directories always have a self and parent link
        if self
            .get_directory_content(INodeNo(attrs.inode))
            .unwrap()
            .len()
            > 2
        {
            return Err(Errno::ENOTEMPTY);
        }

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }

        // "Sticky bit" handling
        if parent_attrs.mode & libc::S_ISVTX as u16 != 0
            && !caller_is_root(caller)
            && !caller_owns(caller, parent_attrs.uid)
            && !caller_owns(caller, attrs.uid)
        {
            return Err(Errno::EACCES);
        }

        let now = time_now();
        parent_attrs.last_metadata_changed = now;
        parent_attrs.last_modified = now;
        // Removing the directory removes its ".." link to the parent
        parent_attrs.hardlinks -= 1;
        self.write_inode(&parent_attrs);

        attrs.hardlinks = 0;
        attrs.last_metadata_changed = now;
        self.write_inode(&attrs);
        self.gc_inode(&attrs);

        let mut entries = self.get_directory_content(parent).unwrap();
        entries.remove(name.as_bytes());
        self.write_directory_content(parent, &entries);

        Ok(())
    }

    fn symlink(
        &self,
        caller: &Caller,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        owner: Owner,
    ) -> Result<FileAttr, Errno> {
        debug!("symlink() called with {parent:?} {link_name:?} {target:?}");
        let mut parent_attrs = self.get_inode(parent)?;

        parent_attrs.check_writable()?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }
        let now = time_now();
        parent_attrs.last_modified = now;
        parent_attrs.last_metadata_changed = now;
        self.write_inode(&parent_attrs);

        let inode = self.allocate_next_inode();
        let attrs = InodeAttributes {
            inode: inode.0,
            open_file_handles: 0,
            size: target.as_os_str().as_bytes().len() as u64,
            last_accessed: now,
            last_modified: now,
            last_metadata_changed: now,
            created: now,
            kind: FileKind::Symlink,
            mode: 0o777,
            hardlinks: 1,
            uid: owner.uid,
            gid: creation_gid(&parent_attrs, owner.gid),
            rdev: 0,
            flags: 0,
            xattrs: BTreeMap::default(),
        };

        self.insert_link(caller, parent, link_name, inode, FileKind::Symlink)?;
        self.write_inode(&attrs);

        let path = self.content_path(inode);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .unwrap();
        file.write_all(target.as_os_str().as_bytes()).unwrap();

        Ok(self.file_attr(attrs))
    }

    #[allow(clippy::too_many_arguments)]
    fn rename(
        &self,
        caller: &Caller,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        owner: Option<Owner>,
    ) -> Result<(), Errno> {
        debug!(
            "rename() called with: source {parent:?} {name:?}, \
            destination {newparent:?} {newname:?}, flags {flags:#b}",
        );
        let mut inode_attrs = self.lookup_name(parent, name)?;

        let mut parent_attrs = self.get_inode(parent)?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }

        // "Sticky bit" handling
        if parent_attrs.mode & libc::S_ISVTX as u16 != 0
            && !caller_is_root(caller)
            && !caller_owns(caller, parent_attrs.uid)
            && !caller_owns(caller, inode_attrs.uid)
        {
            return Err(Errno::EACCES);
        }

        let mut new_parent_attrs = self.get_inode(newparent)?;

        if !may_access(caller, &new_parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }

        // "Sticky bit" handling in new_parent
        if new_parent_attrs.mode & libc::S_ISVTX as u16 != 0 {
            if let Ok(existing_attrs) = self.lookup_name(newparent, newname) {
                if !caller_is_root(caller)
                    && !caller_owns(caller, new_parent_attrs.uid)
                    && !caller_owns(caller, existing_attrs.uid)
                {
                    return Err(Errno::EACCES);
                }
            }
        }

        // A rename removes an entry from one directory and creates one in another, so every
        // inode it touches has to allow its side of that
        let destination = self.lookup_name(newparent, newname);
        parent_attrs.check_removable()?;
        inode_attrs.check_removable()?;
        new_parent_attrs.check_writable()?;
        if let Ok(destination) = &destination {
            destination.check_removable()?;
        }

        // Linux's RENAME_EXCHANGE and macOS's RENAME_SWAP both mean: atomically exchange the
        // two entries instead of replacing the destination. Linux's RENAME_NOREPLACE and
        // macOS's RENAME_EXCL both mean: fail instead of replacing an existing destination
        #[cfg(target_os = "linux")]
        let (exchange, no_replace) = (
            flags.contains(RenameFlags::RENAME_EXCHANGE),
            flags.contains(RenameFlags::RENAME_NOREPLACE),
        );
        #[cfg(target_os = "macos")]
        let (exchange, no_replace) = (
            flags.contains(RenameFlags::RENAME_SWAP),
            flags.contains(RenameFlags::RENAME_EXCL),
        );
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let (exchange, no_replace) = (false, false);

        // Leaving a whiteout behind is Linux-only; macOS has no equivalent
        #[cfg(target_os = "linux")]
        let whiteout = flags.contains(RenameFlags::RENAME_WHITEOUT);
        #[cfg(not(target_os = "linux"))]
        let whiteout = false;

        // Exchanging and refusing to replace are contradictory: renameat2(2) and
        // renamex_np(2) both reject the combination
        if exchange && no_replace {
            return Err(Errno::EINVAL);
        }

        // An exchange leaves nothing behind to white out, so renameat2(2) refuses the pair
        if exchange && whiteout {
            return Err(Errno::EINVAL);
        }

        if exchange {
            let mut new_inode_attrs = self.lookup_name(newparent, newname)?;

            let mut entries = self.get_directory_content(newparent).unwrap();
            entries.insert(
                newname.as_bytes().to_vec(),
                (inode_attrs.inode, inode_attrs.kind),
            );
            self.write_directory_content(newparent, &entries);

            let mut entries = self.get_directory_content(parent).unwrap();
            entries.insert(
                name.as_bytes().to_vec(),
                (new_inode_attrs.inode, new_inode_attrs.kind),
            );
            self.write_directory_content(parent, &entries);

            // Each directory's ".." is a link to its parent, so swapping a directory with a
            // non-directory across two parents moves one link between them
            if parent != newparent {
                match (
                    inode_attrs.kind == FileKind::Directory,
                    new_inode_attrs.kind == FileKind::Directory,
                ) {
                    (true, false) => {
                        parent_attrs.hardlinks -= 1;
                        new_parent_attrs.hardlinks += 1;
                    }
                    (false, true) => {
                        parent_attrs.hardlinks += 1;
                        new_parent_attrs.hardlinks -= 1;
                    }
                    _ => {}
                }
            }

            let now = time_now();
            parent_attrs.last_metadata_changed = now;
            parent_attrs.last_modified = now;
            self.write_inode(&parent_attrs);
            new_parent_attrs.last_metadata_changed = now;
            new_parent_attrs.last_modified = now;
            self.write_inode(&new_parent_attrs);
            inode_attrs.last_metadata_changed = now;
            self.write_inode(&inode_attrs);
            new_inode_attrs.last_metadata_changed = now;
            self.write_inode(&new_inode_attrs);

            if inode_attrs.kind == FileKind::Directory {
                let mut entries = self
                    .get_directory_content(INodeNo(inode_attrs.inode))
                    .unwrap();
                entries.insert(b"..".to_vec(), (newparent.0, FileKind::Directory));
                self.write_directory_content(INodeNo(inode_attrs.inode), &entries);
            }
            if new_inode_attrs.kind == FileKind::Directory {
                let mut entries = self
                    .get_directory_content(INodeNo(new_inode_attrs.inode))
                    .unwrap();
                entries.insert(b"..".to_vec(), (parent.0, FileKind::Directory));
                self.write_directory_content(INodeNo(new_inode_attrs.inode), &entries);
            }

            return Ok(());
        }

        if no_replace && self.lookup_name(newparent, newname).is_ok() {
            return Err(Errno::EEXIST);
        }

        // Only overwrite an existing directory if it's empty
        if let Ok(new_name_attrs) = self.lookup_name(newparent, newname) {
            if new_name_attrs.kind == FileKind::Directory
                && self
                    .get_directory_content(INodeNo(new_name_attrs.inode))
                    .unwrap()
                    .len()
                    > 2
            {
                return Err(Errno::ENOTEMPTY);
            }
        }

        // Only move an existing directory to a new parent, if we have write access to it,
        // because that will change the ".." link in it
        if inode_attrs.kind == FileKind::Directory
            && parent != newparent
            && !may_access(caller, &inode_attrs, AccessFlags::W_OK)
        {
            return Err(Errno::EACCES);
        }

        let now = time_now();

        // If target already exists decrement its hardlink count
        let mut replaced_directory = false;
        if let Ok(mut existing_inode_attrs) = self.lookup_name(newparent, newname) {
            let mut entries = self.get_directory_content(newparent).unwrap();
            entries.remove(newname.as_bytes());
            self.write_directory_content(newparent, &entries);

            if existing_inode_attrs.kind == FileKind::Directory {
                replaced_directory = true;
                existing_inode_attrs.hardlinks = 0;
            } else {
                existing_inode_attrs.hardlinks -= 1;
            }
            existing_inode_attrs.last_metadata_changed = now;
            self.write_inode(&existing_inode_attrs);
            self.gc_inode(&existing_inode_attrs);
        }

        let mut entries = self.get_directory_content(parent).unwrap();
        entries.remove(name.as_bytes());
        // A whiteout rename puts a placeholder where the entry was, so a filesystem stacked
        // above this one can tell "removed here" apart from "never existed". The kernel's own
        // is a character device with device number 0 and no permission bits, which is not a
        // node anything can be read from or written to
        if whiteout {
            // The kernel names the owner for exactly this case: a rename creates an inode
            // only here, and this is the only rename it sends ids for
            let Some(owner) = owner else {
                return Err(Errno::EIO);
            };
            let whiteout_inode = self.allocate_next_inode();
            let whiteout_attrs = InodeAttributes {
                inode: whiteout_inode.0,
                open_file_handles: 0,
                size: 0,
                last_accessed: now,
                last_modified: now,
                last_metadata_changed: now,
                created: now,
                kind: FileKind::CharDevice,
                mode: 0,
                hardlinks: 1,
                uid: owner.uid,
                gid: creation_gid(&parent_attrs, owner.gid),
                rdev: 0,
                flags: 0,
                xattrs: BTreeMap::default(),
            };
            self.write_inode(&whiteout_attrs);
            File::create(self.content_path(whiteout_inode)).unwrap();
            entries.insert(
                name.as_bytes().to_vec(),
                (whiteout_attrs.inode, whiteout_attrs.kind),
            );
        }
        self.write_directory_content(parent, &entries);

        let mut entries = self.get_directory_content(newparent).unwrap();
        entries.insert(
            newname.as_bytes().to_vec(),
            (inode_attrs.inode, inode_attrs.kind),
        );
        self.write_directory_content(newparent, &entries);

        // Each directory's ".." is a link to its parent, so moving one out of a parent or
        // replacing one changes the parents' counts. Within one directory parent_attrs and
        // new_parent_attrs are two copies of the same inode, so both get the net change
        if parent == newparent {
            if replaced_directory {
                parent_attrs.hardlinks -= 1;
                new_parent_attrs.hardlinks -= 1;
            }
        } else {
            if inode_attrs.kind == FileKind::Directory {
                parent_attrs.hardlinks -= 1;
                new_parent_attrs.hardlinks += 1;
            }
            if replaced_directory {
                new_parent_attrs.hardlinks -= 1;
            }
        }

        parent_attrs.last_metadata_changed = now;
        parent_attrs.last_modified = now;
        self.write_inode(&parent_attrs);
        new_parent_attrs.last_metadata_changed = now;
        new_parent_attrs.last_modified = now;
        self.write_inode(&new_parent_attrs);
        inode_attrs.last_metadata_changed = now;
        self.write_inode(&inode_attrs);

        if inode_attrs.kind == FileKind::Directory {
            let mut entries = self
                .get_directory_content(INodeNo(inode_attrs.inode))
                .unwrap();
            entries.insert(b"..".to_vec(), (newparent.0, FileKind::Directory));
            self.write_directory_content(INodeNo(inode_attrs.inode), &entries);
        }

        Ok(())
    }

    fn link(
        &self,
        caller: &Caller,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
    ) -> Result<FileAttr, Errno> {
        debug!("link() called for {ino}, {newparent}, {newname:?}");
        let mut attrs = self.get_inode(ino)?;
        attrs.check_removable()?;
        self.insert_link(caller, newparent, newname, ino, attrs.kind)?;
        attrs.hardlinks += 1;
        attrs.last_metadata_changed = time_now();
        self.write_inode(&attrs);
        Ok(self.file_attr(attrs))
    }

    fn open(&self, caller: &Caller, ino: INodeNo, flags: OpenFlags) -> Result<Opened, Errno> {
        debug!("open() called for {ino:?}");
        let (access_mask, read, write) = match flags.acc_mode() {
            OpenAccMode::O_RDONLY => {
                // Behavior is undefined, but most filesystems return EACCES
                if flags.0 & libc::O_TRUNC != 0 {
                    return Err(Errno::EACCES);
                }
                if flags.0 & FMODE_EXEC != 0 {
                    // Open is from internal exec syscall
                    (libc::X_OK, true, false)
                } else {
                    (libc::R_OK, true, false)
                }
            }
            OpenAccMode::O_WRONLY => (libc::W_OK, false, true),
            OpenAccMode::O_RDWR => (libc::R_OK | libc::W_OK, true, true),
        };

        let mut attr = self.get_inode(ino)?;
        // Opening for write is where both flags bite. Linux checks here rather than on
        // every write, so a file made immutable afterwards stays writable through a
        // descriptor that was already open
        if write && attr.is_immutable() {
            return Err(Errno::EPERM);
        }
        if attr.is_append_only()
            && ((write && flags.0 & libc::O_APPEND == 0) || flags.0 & libc::O_TRUNC != 0)
        {
            return Err(Errno::EPERM);
        }
        if !may_access(caller, &attr, AccessFlags::from_bits_retain(access_mask)) {
            return Err(Errno::EACCES);
        }
        attr.open_file_handles += 1;
        self.write_inode(&attr);
        Ok(self.opened(read, write))
    }

    fn read(
        &self,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
    ) -> Result<Vec<u8>, Errno> {
        debug!("read() called on {ino:?} offset={offset:?} size={size:?}");
        if !Self::check_file_handle_read(fh.into()) {
            return Err(Errno::EACCES);
        }

        let path = self.content_path(ino);
        match File::open(path) {
            Ok(file) => {
                let file_size = file.metadata().unwrap().len();
                // Compared as u64: what remains of a large file need not fit the request's u32
                let read_size = min(u64::from(size), file_size.saturating_sub(offset)) as u32;

                let mut buffer = vec![0; read_size as usize];
                // The file can shrink between the size check and the read, under a truncate on
                // another thread
                if let Err(error) = file.read_exact_at(&mut buffer, offset) {
                    return Err(error.into());
                }
                // A reader that asked for O_NOATIME wants to leave no trace, and a read
                // request carries the flag, so it can be honored here. The flag is Linux's;
                // neither macOS nor FreeBSD defines it
                #[cfg(target_os = "linux")]
                let no_atime = _flags.0 & libc::O_NOATIME != 0;
                #[cfg(not(target_os = "linux"))]
                let no_atime = false;
                if !no_atime {
                    if let Ok(mut attrs) = self.get_inode(ino) {
                        self.touch_atime(&mut attrs);
                    }
                }
                Ok(buffer)
            }
            _ => Err(Errno::ENOENT),
        }
    }

    fn write(
        &self,
        caller: &Caller,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        write_flags: WriteFlags,
    ) -> Result<u32, Errno> {
        debug!("write() called with {:?} size={:?}", ino, data.len());
        if !Self::check_file_handle_write(fh.into()) {
            return Err(Errno::EACCES);
        }

        // open() refuses to open an append-only file for writing without O_APPEND, but nothing
        // stops the caller clearing O_APPEND with fcntl() afterwards: the kernel would refuse
        // that for a file it knew to be append-only, and does not know this one is. So what
        // the flag protects - the data already written - is checked here instead
        if self
            .get_inode(ino)
            .is_ok_and(|attrs| attrs.is_append_only() && offset < attrs.size)
        {
            return Err(Errno::EPERM);
        }

        let path = self.content_path(ino);
        match OpenOptions::new().write(true).open(path) {
            Ok(mut file) => {
                let Ok(offset_usize): Result<usize, _> = offset.try_into() else {
                    return Err(Errno::EFBIG);
                };
                let Some(end_offset) = data.len().checked_add(offset_usize) else {
                    return Err(Errno::EFBIG);
                };

                // A full or failing backing store is the caller's error to see, not a reason to
                // bring the filesystem down
                if let Err(error) = file
                    .seek(SeekFrom::Start(offset))
                    .and_then(|_| file.write_all(data))
                {
                    return Err(error.into());
                }
                // Release the descriptor before opening the inode. Near RLIMIT_NOFILE this write
                // may hold the last one, and get_inode() reports the resulting EMFILE as ENOENT,
                // which would fail a write whose data already landed.
                drop(file);

                // Read the inode only once the data is written. Holding a copy across the write
                // would let this write back a record that a setattr() completing in the meantime
                // had already updated. Contents and metadata are separate files, so the inode can
                // be unreadable even though the write itself succeeded.
                let mut attrs = self.get_inode(ino)?;
                let now = time_now();
                attrs.last_metadata_changed = now;
                attrs.last_modified = now;
                if end_offset > attrs.size as usize {
                    attrs.size = end_offset as u64;
                }
                // Only killpriv v2 sets this on a buffered write, which is why honoring it
                // requires negotiating v2 rather than FUSE_HANDLE_KILLPRIV
                if write_flags.contains(WriteFlags::FUSE_WRITE_KILL_SUIDGID) {
                    clear_suid_sgid(&mut attrs, caller, Privilege::KnownLacking);
                }
                clear_file_capabilities(&mut attrs);
                // The data can fill the backing store, leaving no room to record its new size
                if let Err(error) = self.try_write_inode(&attrs) {
                    return Err(error.into());
                }

                Ok(data.len() as u32)
            }
            _ => Err(Errno::EBADF),
        }
    }

    /// Closes a handle of a file or of a directory
    fn release(&self, ino: INodeNo) {
        if let Ok(mut attrs) = self.get_inode(ino) {
            self.close_handle(&mut attrs);
        }
    }

    fn opendir(&self, caller: &Caller, ino: INodeNo, flags: OpenFlags) -> Result<Opened, Errno> {
        debug!("opendir() called on {ino:?}");
        let (access_mask, read, write) = match flags.acc_mode() {
            OpenAccMode::O_RDONLY => {
                // Behavior is undefined, but most filesystems return EACCES
                if flags.0 & libc::O_TRUNC != 0 {
                    return Err(Errno::EACCES);
                }
                (libc::R_OK, true, false)
            }
            OpenAccMode::O_WRONLY => (libc::W_OK, false, true),
            OpenAccMode::O_RDWR => (libc::R_OK | libc::W_OK, true, true),
        };

        let mut attr = self.get_inode(ino)?;
        if !may_access(caller, &attr, AccessFlags::from_bits_retain(access_mask)) {
            return Err(Errno::EACCES);
        }
        attr.open_file_handles += 1;
        self.write_inode(&attr);
        Ok(self.opened(read, write))
    }

    /// Reads a directory from `offset` on. `add` is given each entry in turn - its inode, the
    /// offset to read on from after it, its kind and its name - and answers whether the reply
    /// is full, in which case the entry is not in it and no more are added
    fn readdir(
        &self,
        ino: INodeNo,
        offset: u64,
        mut add: impl FnMut(INodeNo, u64, fuser::FileType, &OsStr) -> bool,
    ) -> Result<(), Errno> {
        debug!("readdir() called with {ino:?}");
        let entries = self.get_directory_content(ino)?;
        if let Ok(mut attrs) = self.get_inode(ino) {
            self.touch_atime(&mut attrs);
        }

        for (index, entry) in entries.iter().skip(offset as usize).enumerate() {
            let (name, (inode, file_type)) = entry;

            let buffer_full: bool = add(
                INodeNo(*inode),
                offset + index as u64 + 1,
                (*file_type).into(),
                OsStr::from_bytes(name),
            );

            if buffer_full {
                break;
            }
        }

        Ok(())
    }

    fn statfs(&self) -> Result<Capacity, Errno> {
        // Pass through the backing directory's capacity, rescaled to this filesystem's block
        // size. Callers that size their work to the free space, `df` among them, read this
        let stat = nix::sys::statvfs::statvfs(Path::new(&self.data_dir))
            .map_err(|error| Errno::from(io::Error::from(error)))?;
        // Widened explicitly: statvfs reports these in types whose width varies by platform,
        // 64 bits on Linux and 32 on macOS
        let fragment_size = stat.fragment_size() as u64;
        let in_blocks = |count: u64| count.saturating_mul(fragment_size) / u64::from(BLOCK_SIZE);
        // Every inode here costs two in the backing directory, one under `inodes` for the
        // metadata and one under `contents` for the data, so the backing store runs out of
        // them twice as fast as a pass-through count would suggest
        let in_inodes = |count: u64| count / 2;
        Ok(Capacity {
            blocks: in_blocks(stat.blocks() as u64),
            blocks_free: in_blocks(stat.blocks_free() as u64),
            blocks_available: in_blocks(stat.blocks_available() as u64),
            files: in_inodes(stat.files() as u64),
            files_free: in_inodes(stat.files_free() as u64),
        })
    }

    fn setxattr(
        &self,
        caller: &Caller,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        kill_sgid: bool,
    ) -> Result<(), Errno> {
        let Ok(mut attrs) = self.get_inode(ino) else {
            return Err(Errno::EBADF);
        };
        xattr_access_check(name.as_bytes(), libc::W_OK, &attrs, caller)?;

        if self.posix_acl && name.as_bytes() == posix_acl::ACCESS {
            // The permission bits follow the ACL, which is kept only if it says more than they do
            let acl = posix_acl::Acl::parse(value).ok_or(Errno::EINVAL)?;
            let (mode, equivalent) = acl.mode();
            attrs.mode = (attrs.mode & !0o777) | mode;
            if kill_sgid {
                attrs.mode &= !libc::S_ISGID as u16;
            }
            if equivalent {
                attrs.xattrs.remove(posix_acl::ACCESS);
            } else {
                attrs
                    .xattrs
                    .insert(posix_acl::ACCESS.to_vec(), value.to_vec());
            }
        } else {
            attrs
                .xattrs
                .insert(name.as_bytes().to_vec(), value.to_vec());
        }
        attrs.last_metadata_changed = time_now();
        self.write_inode(&attrs);
        Ok(())
    }

    fn getxattr(&self, caller: &Caller, inode: INodeNo, key: &OsStr) -> Result<Vec<u8>, Errno> {
        let Ok(attrs) = self.get_inode(inode) else {
            return Err(Errno::EBADF);
        };
        xattr_access_check(key.as_bytes(), libc::R_OK, &attrs, caller)?;

        attrs
            .xattrs
            .get(key.as_bytes())
            .cloned()
            .ok_or(Errno::NO_XATTR)
    }

    /// The names of the extended attributes of an inode
    fn listxattr(&self, ino: INodeNo) -> Result<Vec<OsString>, Errno> {
        let Ok(attrs) = self.get_inode(ino) else {
            return Err(Errno::EBADF);
        };
        Ok(attrs.xattrs.into_keys().map(OsString::from_vec).collect())
    }

    fn removexattr(&self, caller: &Caller, inode: INodeNo, key: &OsStr) -> Result<(), Errno> {
        let Ok(mut attrs) = self.get_inode(inode) else {
            return Err(Errno::EBADF);
        };
        // The kernel drops `security.capability` on behalf of whoever is writing the file,
        // and sends that removal under their credentials rather than its own. Refusing it
        // because they are not root fails the operation it was part of - a `fallocate` by
        // an unprivileged user returns EPERM without ever reaching this filesystem. So
        // this one key is removable by anyone: doing so only ever takes privilege away.
        // Setting it still needs root, as it does for any other `security.*` key
        //
        // An immutable inode still refuses it: nothing can write, chown or truncate one, so
        // no removal on such an operation's behalf can be pending. An append-only one cannot
        // refuse, since appending to it is exactly such an operation
        if key.as_bytes() == b"security.capability" {
            attrs.check_writable()?;
        } else {
            xattr_access_check(key.as_bytes(), libc::W_OK, &attrs, caller)?;
        }

        if attrs.xattrs.remove(key.as_bytes()).is_none() {
            return Err(Errno::NO_XATTR);
        }
        attrs.last_metadata_changed = time_now();
        self.write_inode(&attrs);
        Ok(())
    }

    fn access(&self, caller: &Caller, ino: INodeNo, mask: AccessFlags) -> Result<(), Errno> {
        debug!("access() called with {ino:?} {mask:?}");
        let attr = self.get_inode(ino)?;
        if may_access(caller, &attr, mask) {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &self,
        caller: &Caller,
        parent: INodeNo,
        name: &OsStr,
        mut mode: u32,
        umask: u32,
        flags: i32,
        owner: Owner,
    ) -> Result<(FileAttr, Opened), Errno> {
        debug!("create() called with {parent:?} {name:?}");
        if self.lookup_name(parent, name).is_ok() {
            return Err(Errno::EEXIST);
        }

        let (read, write) = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => (true, false),
            libc::O_WRONLY => (false, true),
            libc::O_RDWR => (true, true),
            // Exactly one access mode flag must be specified
            _ => {
                return Err(Errno::EINVAL);
            }
        };

        let mut parent_attrs = self.get_inode(parent)?;

        parent_attrs.check_writable()?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK) {
            return Err(Errno::EACCES);
        }
        let now = time_now();
        parent_attrs.last_modified = now;
        parent_attrs.last_metadata_changed = now;
        self.write_inode(&parent_attrs);

        if !caller_is_root(caller) {
            mode &= !(libc::S_ISUID | libc::S_ISGID) as u32;
        }

        #[cfg(target_os = "freebsd")]
        {
            let kind = as_file_kind(mode);
            // FreeBSD: sticky bit only valid on directories; otherwise EFTYPE
            if !caller_is_root(caller)
                && (mode as u16 & libc::S_ISVTX as u16) != 0
                && kind != FileKind::Directory
            {
                return Err(Errno::EFTYPE);
            }
        }

        let acls = self.inherit_acls(&parent_attrs, as_file_kind(mode), &mut mode, umask);
        let inode = self.allocate_next_inode();
        let attrs = InodeAttributes {
            inode: inode.0,
            open_file_handles: 1,
            size: 0,
            last_accessed: now,
            last_modified: now,
            last_metadata_changed: now,
            created: now,
            kind: as_file_kind(mode),
            mode: self.creation_mode(mode),
            hardlinks: 1,
            uid: owner.uid,
            gid: creation_gid(&parent_attrs, owner.gid),
            rdev: 0,
            flags: 0,
            xattrs: acls,
        };
        self.write_inode(&attrs);
        File::create(self.content_path(inode)).unwrap();

        if as_file_kind(mode) == FileKind::Directory {
            let mut entries = BTreeMap::new();
            entries.insert(b".".to_vec(), (inode.0, FileKind::Directory));
            entries.insert(b"..".to_vec(), (parent.0, FileKind::Directory));
            self.write_directory_content(inode, &entries);
        }

        let mut entries = self.get_directory_content(parent).unwrap();
        entries.insert(name.as_bytes().to_vec(), (inode.0, attrs.kind));
        self.write_directory_content(parent, &entries);

        // TODO: implement flags
        Ok((
            self.file_attr(attrs),
            Opened {
                file_handle: FileHandle(self.allocate_next_file_handle(read, write)),
                flags: FopenFlags::empty(),
            },
        ))
    }

    /// Answers `statx(2)`, which differs from `getattr()` in carrying a creation time. That
    /// is the whole reason to implement it: `fuse_attr` has no field for one on Linux, so
    /// without this the kernel reports whatever it last cached
    #[cfg(target_os = "linux")]
    fn statx(&self, ino: INodeNo) -> Result<fuser::StatxAttr, Errno> {
        debug!("statx() called with {ino:?}");
        let attrs = self.get_inode(ino)?;

        // The inode flags this filesystem honors, in the encoding statx uses. The kernel
        // discards them, so `chattr +i` stays invisible to statx(2) whatever is reported here
        // - see StatxAttr::attributes. Filled in because that is what the field is for, and
        // so nothing has to change should the kernel start reading it
        let mut attributes = fuser::StatxAttributes::empty();
        attributes.set(fuser::StatxAttributes::IMMUTABLE, attrs.is_immutable());
        attributes.set(fuser::StatxAttributes::APPEND, attrs.is_append_only());
        attributes.set(
            fuser::StatxAttributes::NODUMP,
            attrs.flags & FS_NODUMP_FL != 0,
        );

        let btime = system_time_from_time(attrs.created.0, attrs.created.1);
        Ok(fuser::StatxAttr {
            btime: Some(btime),
            attributes,
            // The three above are the ones this filesystem can speak to. Leaving the rest
            // out is what tells a caller "cannot say" rather than "not set"
            attributes_mask: fuser::StatxAttributes::IMMUTABLE
                | fuser::StatxAttributes::APPEND
                | fuser::StatxAttributes::NODUMP,
            ..self.file_attr(attrs).into()
        })
    }

    /// Serves the four ioctls the kernel turns chattr(1) and lsattr(1) into. The kernel does
    /// the ownership and `CAP_LINUX_IMMUTABLE` checks before sending them, so all that is left
    /// here is to store the flags and to refuse the ones this filesystem does not honor.
    /// Answers with the data to reply with
    #[cfg(target_os = "linux")]
    fn ioctl(&self, ino: INodeNo, cmd: u32, in_data: &[u8]) -> Result<Vec<u8>, Errno> {
        let mut attrs = self.get_inode(ino)?;

        // Both setters arrive as the full new flag set, not as a delta
        let new_flags = match cmd {
            FS_IOC_GETFLAGS => {
                return Ok(attrs.flags.to_ne_bytes().to_vec());
            }
            FS_IOC_FSGETXATTR => {
                let mut fsxattr = [0; FSXATTR_SIZE];
                fsxattr[..size_of::<u32>()]
                    .copy_from_slice(&xflags_from_flags(attrs.flags).to_ne_bytes());
                return Ok(fsxattr.to_vec());
            }
            FS_IOC_SETFLAGS => {
                let Ok(requested) = in_data.try_into().map(u32::from_ne_bytes) else {
                    return Err(Errno::EINVAL);
                };
                if requested & !SUPPORTED_FS_FLAGS != 0 {
                    return Err(Errno::EOPNOTSUPP);
                }
                requested
            }
            FS_IOC_FSSETXATTR => {
                if in_data.len() != FSXATTR_SIZE {
                    return Err(Errno::EINVAL);
                }
                let xflags = u32::from_ne_bytes(in_data[..size_of::<u32>()].try_into().unwrap());
                let Some(flags) = flags_from_xflags(xflags) else {
                    return Err(Errno::EOPNOTSUPP);
                };
                flags
            }
            _ => {
                return Err(Errno::ENOTTY);
            }
        };

        if new_flags != attrs.flags {
            attrs.flags = new_flags;
            attrs.last_metadata_changed = time_now();
            self.write_inode(&attrs);
        }
        Ok(Vec::new())
    }

    /// Creates a file that no name reaches, for `open(..., O_TMPFILE)`. It belongs to
    /// `parent`'s directory - that is where its space is accounted, and where it will live if
    /// `link()` later gives it a name - but no entry points at it, so the descriptor replied
    /// with here is the only way to it. Answering at all is what keeps the kernel offering
    /// O_TMPFILE on this connection: the default ENOSYS turns it off permanently
    fn tmpfile(
        &self,
        caller: &Caller,
        parent: INodeNo,
        mut mode: u32,
        umask: u32,
        flags: i32,
        owner: Owner,
    ) -> Result<(FileAttr, Opened), Errno> {
        debug!("tmpfile() called with {parent:?} {mode:o}");
        let (read, write) = match flags & libc::O_ACCMODE {
            libc::O_WRONLY => (false, true),
            libc::O_RDWR => (true, true),
            // An anonymous file that cannot be written is of no use, and the kernel rejects
            // the combination before it reaches a filesystem
            _ => {
                return Err(Errno::EINVAL);
            }
        };

        let parent_attrs = self.get_inode(parent)?;

        if parent_attrs.kind != FileKind::Directory {
            return Err(Errno::ENOTDIR);
        }

        // The directory has to be writable even though nothing is written to it, and
        // searchable even though nothing is looked up in it: `vfs_tmpfile` asks its own
        // filesystems for `MAY_WRITE | MAY_EXEC`. The directory is this request's operand
        // rather than a component of a path, so no lookup has passed through it and nothing
        // the kernel has already checked implies either
        parent_attrs.check_writable()?;

        if !may_access(caller, &parent_attrs, AccessFlags::W_OK | AccessFlags::X_OK) {
            return Err(Errno::EACCES);
        }

        // The parent's timestamps are left alone, since no entry is added to it

        if !caller_is_root(caller) {
            mode &= !(libc::S_ISUID | libc::S_ISGID) as u32;
        }

        let now = time_now();
        let acls = self.inherit_acls(&parent_attrs, FileKind::File, &mut mode, umask);
        let inode = self.allocate_next_inode();
        let attrs = InodeAttributes {
            inode: inode.0,
            open_file_handles: 1,
            size: 0,
            last_accessed: now,
            last_modified: now,
            last_metadata_changed: now,
            created: now,
            // The kernel only ever asks for a regular file here
            kind: FileKind::File,
            mode: self.creation_mode(mode),
            // What makes it anonymous. Closing the last handle without linking it collects it,
            // and link() takes it from here to 1
            hardlinks: 0,
            uid: owner.uid,
            gid: creation_gid(&parent_attrs, owner.gid),
            rdev: 0,
            flags: 0,
            xattrs: acls,
        };
        self.write_inode(&attrs);
        File::create(self.content_path(inode)).unwrap();

        Ok((
            self.file_attr(attrs),
            Opened {
                file_handle: FileHandle(self.allocate_next_file_handle(read, write)),
                flags: FopenFlags::empty(),
            },
        ))
    }

    #[cfg(target_os = "linux")]
    fn fallocate(
        &self,
        caller: &Caller,
        ino: INodeNo,
        offset: u64,
        length: u64,
        mode: i32,
    ) -> Result<(), Errno> {
        let attrs = self.get_inode(ino)?;
        // Preallocation past the end is the one mode an append-only file accepts, since it
        // adds space without touching what is there. An immutable one accepts none
        if attrs.is_immutable()
            || (attrs.is_append_only() && mode & !libc::FALLOC_FL_KEEP_SIZE != 0)
        {
            return Err(Errno::EPERM);
        }

        let path = self.content_path(ino);

        // A filesystem knows roughly what it has and refuses an impossible request outright.
        // Handing it to the backing store instead fills the disk before failing, and this
        // filesystem cannot write even its own metadata once that has happened.
        //
        // The whole range is charged for, without crediting what the file already occupies.
        // Only the blocks inside the requested range are free to reuse, and working out which
        // those are needs a SEEK_HOLE/SEEK_DATA walk of the range. Crediting the file's total
        // block count instead would let through exactly what this rejects: a 1 GiB file whose
        // blocks all sit below the offset can ask for another 1 GiB on a device with less than
        // that free. Erring towards ENOSPC costs a preallocation that would have fit.
        //
        // The modes that give space back are exempt, since they need none to succeed. Only
        // punching can arrive here today - the FUSE kernel driver forwards KEEP_SIZE,
        // PUNCH_HOLE and ZERO_RANGE and refuses the rest before the filesystem sees them -
        // but the condition is written about what the modes mean rather than about what the
        // driver currently sends
        const FREES_SPACE: i32 = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_COLLAPSE_RANGE;
        if mode & FREES_SPACE == 0 && !self.backing_store_can_take(offset, length) {
            return Err(Errno::ENOSPC);
        }

        match OpenOptions::new().write(true).open(&path) {
            Ok(file) => {
                // Must not consume `file`, otherwise its descriptor is leaked. Tests that punch
                // thousands of holes exhaust RLIMIT_NOFILE within a single run.
                let result = unsafe {
                    libc::fallocate64(file.as_raw_fd(), mode, offset as i64, length as i64)
                };
                if result < 0 {
                    return Err(io::Error::last_os_error().into());
                }
                let mut attrs = self.get_inode(ino).unwrap();
                // Every fallocate mode changes the file, so the times move even when the size
                // is pinned: a punch-hole rewrites content, and preallocation commits blocks
                let now = time_now();
                attrs.last_metadata_changed = now;
                attrs.last_modified = now;
                if mode & libc::FALLOC_FL_KEEP_SIZE == 0 && offset + length > attrs.size {
                    attrs.size = (offset + length) as u64;
                }
                if self.killpriv_negotiated {
                    clear_privileges_unprompted(&mut attrs, caller);
                }
                self.write_inode(&attrs);
                Ok(())
            }
            _ => Err(Errno::ENOENT),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_file_range(
        &self,
        caller: &Caller,
        src_inode: INodeNo,
        src_fh: FileHandle,
        src_offset: u64,
        dest_inode: INodeNo,
        dest_fh: FileHandle,
        dest_offset: u64,
        size: u64,
    ) -> Result<u64, Errno> {
        debug!(
            "copy_file_range() called with src=({src_fh}, {src_inode}, {src_offset}) dest=({dest_fh}, {dest_inode}, {dest_offset}) size={size}"
        );
        if !Self::check_file_handle_read(src_fh.into()) {
            return Err(Errno::EACCES);
        }
        if !Self::check_file_handle_write(dest_fh.into()) {
            return Err(Errno::EACCES);
        }
        // Checked on every call rather than at open, which is where the flags are otherwise
        // enforced: `generic_copy_file_checks` rejects an immutable destination each time
        self.get_inode(dest_inode)?.check_writable()?;

        let src_path = self.content_path(src_inode);
        match File::open(src_path) {
            Ok(file) => {
                let file_size = file.metadata().unwrap().len();
                // Could underflow if file length is less than local_start
                let read_size = min(size, file_size.saturating_sub(src_offset));

                let mut data = vec![0; read_size as usize];
                if let Err(error) = file.read_exact_at(&mut data, src_offset) {
                    return Err(error.into());
                }
                // Copying reads the source, and Linux moves its atime accordingly
                if let Ok(mut src_attrs) = self.get_inode(src_inode) {
                    self.touch_atime(&mut src_attrs);
                }

                let dest_path = self.content_path(dest_inode);
                match OpenOptions::new().write(true).open(dest_path) {
                    Ok(mut file) => {
                        if let Err(error) = file
                            .seek(SeekFrom::Start(dest_offset))
                            .and_then(|_| file.write_all(&data))
                        {
                            return Err(error.into());
                        }

                        let mut attrs = self.get_inode(dest_inode).unwrap();
                        let now = time_now();
                        attrs.last_metadata_changed = now;
                        attrs.last_modified = now;
                        let Ok(dest_offset_usize): Result<usize, _> = dest_offset.try_into() else {
                            return Err(Errno::EFBIG);
                        };
                        let Some(end_offset) = data.len().checked_add(dest_offset_usize) else {
                            return Err(Errno::EFBIG);
                        };
                        if end_offset > attrs.size as usize {
                            attrs.size = end_offset as u64;
                        }
                        if self.killpriv_negotiated {
                            clear_privileges_unprompted(&mut attrs, caller);
                        }
                        if let Err(error) = self.try_write_inode(&attrs) {
                            return Err(error.into());
                        }

                        Ok(data.len() as u64)
                    }
                    _ => Err(Errno::EBADF),
                }
            }
            _ => Err(Errno::ENOENT),
        }
    }
}

/// How long the kernel may cache what a reply says of an inode or of a name: not at all, so
/// that every request reaches the filesystem
const TTL: Duration = Duration::ZERO;

/// Serves a [`SimpleFS`] through [`Filesystem`]. Each method has the operation of its name
/// answer the request, and replies with what the operation answers
struct SyncSimpleFS(SimpleFS);

fn reply_entry(reply: ReplyEntry, result: Result<FileAttr, Errno>) {
    match result {
        Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
        Err(error) => reply.error(error),
    }
}

fn reply_attr(reply: ReplyAttr, result: Result<FileAttr, Errno>) {
    match result {
        Ok(attr) => reply.attr(&TTL, &attr),
        Err(error) => reply.error(error),
    }
}

fn reply_empty(reply: ReplyEmpty, result: Result<(), Errno>) {
    match result {
        Ok(()) => reply.ok(),
        Err(error) => reply.error(error),
    }
}

fn reply_opened(reply: ReplyOpen, result: Result<Opened, Errno>) {
    match result {
        Ok(opened) => reply.opened(opened.file_handle, opened.flags),
        Err(error) => reply.error(error),
    }
}

fn reply_created(reply: ReplyCreate, result: Result<(FileAttr, Opened), Errno>) {
    match result {
        Ok((attr, opened)) => {
            reply.created(&TTL, &attr, Generation(0), opened.file_handle, opened.flags)
        }
        Err(error) => reply.error(error),
    }
}

fn reply_data(reply: ReplyData, result: Result<Vec<u8>, Errno>) {
    match result {
        Ok(data) => reply.data(&data),
        Err(error) => reply.error(error),
    }
}

fn reply_written(reply: ReplyWrite, result: Result<u32, Errno>) {
    match result {
        Ok(written) => reply.written(written),
        Err(error) => reply.error(error),
    }
}

/// Replies to a `getxattr()` or to a `listxattr()`, which ask in one of two ways. A `size` of 0
/// asks how large a buffer the data needs, and the reply is the size of the data. Any other
/// `size` is that of the buffer the caller brought, and the reply is the data, if it fits
fn reply_xattr(reply: ReplyXattr, result: Result<Vec<u8>, Errno>, size: u32) {
    match result {
        Ok(data) if size == 0 => reply.size(data.len() as u32),
        Ok(data) if data.len() <= size as usize => reply.data(&data),
        Ok(_) => reply.error(Errno::ERANGE),
        Err(error) => reply.error(error),
    }
}

impl Filesystem for SyncSimpleFS {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        self.0.init(config)
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        reply_entry(reply, self.0.lookup(&req.into(), parent, name));
    }

    fn forget(&self, _req: &Request, _ino: INodeNo, _nlookup: u64) {}

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        reply_attr(reply, self.0.getattr(ino));
    }

    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<BsdFileFlags>,
        kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let changes = AttrChanges {
            mode,
            uid,
            gid,
            size,
            atime,
            mtime,
        };
        reply_attr(
            reply,
            self.0.setattr(&req.into(), ino, changes, fh, kill_suid_gid),
        );
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        reply_data(reply, self.0.readlink(ino));
    }

    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        rdev: u32,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        reply_entry(
            reply,
            self.0
                .mknod(&req.into(), parent, name, mode, umask, rdev, owner),
        );
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        reply_entry(
            reply,
            self.0.mkdir(&req.into(), parent, name, mode, umask, owner),
        );
    }

    fn unlink(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        reply_empty(reply, self.0.unlink(&req.into(), parent, name));
    }

    fn rmdir(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        reply_empty(reply, self.0.rmdir(&req.into(), parent, name));
    }

    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        reply_entry(
            reply,
            self.0
                .symlink(&req.into(), parent, link_name, target, owner),
        );
    }

    fn rename(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        reply_empty(
            reply,
            self.0
                .rename(&req.into(), parent, name, newparent, newname, flags, owner),
        );
    }

    fn link(
        &self,
        req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        reply_entry(reply, self.0.link(&req.into(), ino, newparent, newname));
    }

    fn open(
        &self,
        req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        reply_opened(reply, self.0.open(&req.into(), ino, flags));
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        reply_data(reply, self.0.read(ino, fh, offset, size, flags));
    }

    fn write(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        reply_written(
            reply,
            self.0
                .write(&req.into(), ino, fh, offset, data, write_flags),
        );
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.0.release(ino);
        reply.ok();
    }

    fn opendir(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        reply_opened(reply, self.0.opendir(&req.into(), ino, flags));
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let read = self.0.readdir(ino, offset, |ino, offset, kind, name| {
            reply.add(ino, offset, kind, name)
        });
        match read {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(error),
        }
    }

    fn releasedir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.0.release(ino);
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        match self.0.statfs() {
            Ok(capacity) => reply.statfs(
                capacity.blocks,
                capacity.blocks_free,
                capacity.blocks_available,
                capacity.files,
                capacity.files_free,
                BLOCK_SIZE,
                MAX_NAME_LENGTH,
                BLOCK_SIZE,
            ),
            Err(error) => reply.error(error),
        }
    }

    fn setxattr(
        &self,
        req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        _flags: i32,
        _position: u32,
        kill_sgid: bool,
        reply: ReplyEmpty,
    ) {
        reply_empty(
            reply,
            self.0.setxattr(&req.into(), ino, name, value, kill_sgid),
        );
    }

    fn getxattr(&self, req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        reply_xattr(reply, self.0.getxattr(&req.into(), ino, name), size);
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let names = self.0.listxattr(ino).map(|names| {
            // Convert to concatenated null-terminated strings
            let mut bytes = vec![];
            for name in names {
                bytes.extend(name.as_bytes());
                bytes.push(0);
            }
            bytes
        });
        reply_xattr(reply, names, size);
    }

    fn removexattr(&self, req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        reply_empty(reply, self.0.removexattr(&req.into(), ino, name));
    }

    fn access(&self, req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        reply_empty(reply, self.0.access(&req.into(), ino, mask));
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        reply_created(
            reply,
            self.0
                .create(&req.into(), parent, name, mode, umask, flags, owner),
        );
    }

    #[cfg(target_os = "linux")]
    fn statx(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: Option<FileHandle>,
        _flags: u32,
        _mask: fuser::StatxMask,
        reply: fuser::ReplyStatx,
    ) {
        match self.0.statx(ino) {
            Ok(attr) => reply.statx(&TTL, &attr),
            Err(error) => reply.error(error),
        }
    }

    #[cfg(target_os = "linux")]
    fn ioctl(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _flags: fuser::IoctlFlags,
        cmd: u32,
        in_data: &[u8],
        _out_size: u32,
        reply: fuser::ReplyIoctl,
    ) {
        match self.0.ioctl(ino, cmd, in_data) {
            Ok(data) => reply.ioctl(0, &data),
            Err(error) => reply.error(error),
        }
    }

    fn tmpfile(
        &self,
        req: &Request,
        parent: INodeNo,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        owner: Owner,
        _security_contexts: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        reply_created(
            reply,
            self.0
                .tmpfile(&req.into(), parent, mode, umask, flags, owner),
        );
    }

    #[cfg(target_os = "linux")]
    fn fallocate(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        length: u64,
        mode: i32,
        reply: ReplyEmpty,
    ) {
        reply_empty(
            reply,
            self.0.fallocate(&req.into(), ino, offset, length, mode),
        );
    }

    fn copy_file_range(
        &self,
        req: &Request,
        src_inode: INodeNo,
        src_fh: FileHandle,
        src_offset: u64,
        dest_inode: INodeNo,
        dest_fh: FileHandle,
        dest_offset: u64,
        size: u64,
        _flags: fuser::CopyFileRangeFlags,
        reply: ReplyCopyFileRange,
    ) {
        match self.0.copy_file_range(
            &req.into(),
            src_inode,
            src_fh,
            src_offset,
            dest_inode,
            dest_fh,
            dest_offset,
            size,
        ) {
            Ok(copied) => reply.copied(copied),
            Err(error) => reply.error(error),
        }
    }
}

/// Serves a [`SimpleFS`] through the async API, so that the suites which test
/// `Filesystem` with this filesystem test `AsyncFilesystem` with it too.
///
/// This is not the example to learn the async API from: that is `async_hello.rs`. The operations
/// here are the ones that `Filesystem` is served with. They block the thread they run on, and
/// they do not lock what they read and change, because the session runs one request at a time.
/// Async requests run side by side, so every method here first takes one lock for the whole
/// filesystem, and holds it until its operation is done.
mod async_api {
    use std::ffi::OsStr;
    use std::ffi::OsString;
    use std::io;
    use std::os::unix::ffi::OsStringExt;
    use std::path::Path;
    use std::path::PathBuf;

    use fuser::AccessFlags;
    use fuser::CopyFileRangeFlags;
    use fuser::FileAttr;
    use fuser::FileHandle;
    use fuser::FileType;
    use fuser::Generation;
    use fuser::INodeNo;
    use fuser::KernelConfig;
    use fuser::LockOwner;
    use fuser::OpenFlags;
    use fuser::Owner;
    use fuser::RenameFlags;
    use fuser::SecurityContext;
    use fuser::WriteFlags;
    use fuser::asynchronous::AsyncFilesystem;
    use fuser::asynchronous::AttrResponse;
    use fuser::asynchronous::DirEntList;
    use fuser::asynchronous::DirEntListBuilder;
    use fuser::asynchronous::EntryResponse;
    use fuser::asynchronous::OpenResponse;
    use fuser::asynchronous::ReadResponse;
    use fuser::asynchronous::RequestContext;
    use fuser::asynchronous::Result;
    use fuser::asynchronous::SetAttr;
    use fuser::asynchronous::StatfsResponse;
    use fuser::asynchronous::WriteData;
    use tokio::sync::Mutex;

    use super::AttrChanges;
    use super::BLOCK_SIZE;
    use super::Caller;
    use super::MAX_NAME_LENGTH;
    use super::Opened;
    use super::SimpleFS;
    use super::TTL;

    pub(crate) struct AsyncSimpleFS(Mutex<SimpleFS>);

    impl AsyncSimpleFS {
        pub(crate) fn new(fs: SimpleFS) -> Self {
            Self(Mutex::new(fs))
        }
    }

    impl From<&RequestContext> for Caller {
        fn from(context: &RequestContext) -> Self {
            Caller::new(context.uid(), context.gid(), context.pid())
        }
    }

    fn entry_response(attr: FileAttr) -> EntryResponse {
        EntryResponse::new(TTL, TTL, attr, Generation(0))
    }

    fn attr_response(attr: FileAttr) -> AttrResponse {
        AttrResponse::new(TTL, attr)
    }

    fn open_response(opened: Opened) -> OpenResponse {
        OpenResponse::new(opened.file_handle, opened.flags)
    }

    fn create_response((attr, opened): (FileAttr, Opened)) -> (EntryResponse, OpenResponse) {
        (entry_response(attr), open_response(opened))
    }

    /// The mode of an inode of `kind` with `permissions`. The async API gives the two apart, and
    /// the operations take them as `Filesystem` gives them: as the one number that `mknod(2)`
    /// takes
    fn mode_of(kind: FileType, permissions: fuser::Mode) -> u32 {
        let kind = match kind {
            FileType::NamedPipe => libc::S_IFIFO,
            FileType::CharDevice => libc::S_IFCHR,
            FileType::BlockDevice => libc::S_IFBLK,
            FileType::Directory => libc::S_IFDIR,
            FileType::RegularFile => libc::S_IFREG,
            FileType::Symlink => libc::S_IFLNK,
            FileType::Socket => libc::S_IFSOCK,
        };
        kind as u32 | u32::from(permissions.bits())
    }

    impl AsyncFilesystem for AsyncSimpleFS {
        async fn init(&self, config: &mut KernelConfig) -> io::Result<()> {
            self.0.lock().await.init(config)
        }

        async fn lookup(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
        ) -> Result<EntryResponse> {
            let fs = self.0.lock().await;
            fs.lookup(&context.into(), parent, name).map(entry_response)
        }

        async fn getattr(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
            _file_handle: Option<FileHandle>,
        ) -> Result<AttrResponse> {
            let fs = self.0.lock().await;
            fs.getattr(ino).map(attr_response)
        }

        #[cfg(target_os = "linux")]
        async fn statx(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
            _file_handle: Option<FileHandle>,
            _mask: fuser::StatxMask,
        ) -> Result<fuser::asynchronous::StatxResponse> {
            let fs = self.0.lock().await;
            fs.statx(ino)
                .map(|attr| fuser::asynchronous::StatxResponse::new(TTL, attr))
        }

        async fn setattr(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            changes: SetAttr,
            file_handle: Option<FileHandle>,
            kill_suid_gid: bool,
        ) -> Result<AttrResponse> {
            let changes = AttrChanges {
                mode: changes.mode.map(|mode| u32::from(mode.bits())),
                uid: changes.uid,
                gid: changes.gid,
                size: changes.size,
                atime: changes.atime,
                mtime: changes.mtime,
            };
            let fs = self.0.lock().await;
            fs.setattr(&context.into(), ino, changes, file_handle, kill_suid_gid)
                .map(attr_response)
        }

        async fn readlink(&self, _context: &RequestContext, ino: INodeNo) -> Result<PathBuf> {
            let fs = self.0.lock().await;
            fs.readlink(ino)
                .map(|target| PathBuf::from(OsString::from_vec(target)))
        }

        async fn mknod(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            kind: FileType,
            mode: fuser::Mode,
            umask: fuser::Mode,
            rdev: u32,
            owner: Owner,
            _security_contexts: &[SecurityContext<'_>],
        ) -> Result<EntryResponse> {
            let fs = self.0.lock().await;
            fs.mknod(
                &context.into(),
                parent,
                name,
                mode_of(kind, mode),
                umask.bits().into(),
                rdev,
                owner,
            )
            .map(entry_response)
        }

        async fn mkdir(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            mode: fuser::Mode,
            umask: fuser::Mode,
            owner: Owner,
            _security_contexts: &[SecurityContext<'_>],
        ) -> Result<EntryResponse> {
            let fs = self.0.lock().await;
            // The kernel names no type for a directory to make, so `Filesystem` gives none
            fs.mkdir(
                &context.into(),
                parent,
                name,
                mode.bits().into(),
                umask.bits().into(),
                owner,
            )
            .map(entry_response)
        }

        async fn symlink(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            link_name: &OsStr,
            target: &Path,
            owner: Owner,
            _security_contexts: &[SecurityContext<'_>],
        ) -> Result<EntryResponse> {
            let fs = self.0.lock().await;
            fs.symlink(&context.into(), parent, link_name, target, owner)
                .map(entry_response)
        }

        async fn create(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            mode: fuser::Mode,
            umask: fuser::Mode,
            flags: OpenFlags,
            _kill_suid_gid: bool,
            owner: Owner,
            _security_contexts: &[SecurityContext<'_>],
        ) -> Result<(EntryResponse, OpenResponse)> {
            let fs = self.0.lock().await;
            fs.create(
                &context.into(),
                parent,
                name,
                mode_of(FileType::RegularFile, mode),
                umask.bits().into(),
                flags.0,
                owner,
            )
            .map(create_response)
        }

        async fn tmpfile(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            mode: fuser::Mode,
            umask: fuser::Mode,
            flags: OpenFlags,
            _kill_suid_gid: bool,
            owner: Owner,
            _security_contexts: &[SecurityContext<'_>],
        ) -> Result<(EntryResponse, OpenResponse)> {
            let fs = self.0.lock().await;
            fs.tmpfile(
                &context.into(),
                parent,
                mode_of(FileType::RegularFile, mode),
                umask.bits().into(),
                flags.0,
                owner,
            )
            .map(create_response)
        }

        async fn unlink(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
        ) -> Result<()> {
            let fs = self.0.lock().await;
            fs.unlink(&context.into(), parent, name)
        }

        async fn rmdir(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
        ) -> Result<()> {
            let fs = self.0.lock().await;
            fs.rmdir(&context.into(), parent, name)
        }

        async fn rename(
            &self,
            context: &RequestContext,
            parent: INodeNo,
            name: &OsStr,
            new_parent: INodeNo,
            new_name: &OsStr,
            flags: RenameFlags,
            owner: Option<Owner>,
        ) -> Result<()> {
            let fs = self.0.lock().await;
            fs.rename(
                &context.into(),
                parent,
                name,
                new_parent,
                new_name,
                flags,
                owner,
            )
        }

        async fn link(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            new_parent: INodeNo,
            new_name: &OsStr,
        ) -> Result<EntryResponse> {
            let fs = self.0.lock().await;
            fs.link(&context.into(), ino, new_parent, new_name)
                .map(entry_response)
        }

        async fn open(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            flags: OpenFlags,
            _kill_suid_gid: bool,
        ) -> Result<OpenResponse> {
            let fs = self.0.lock().await;
            fs.open(&context.into(), ino, flags).map(open_response)
        }

        async fn release(
            &self,
            ino: INodeNo,
            _file_handle: FileHandle,
            _flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
            _flush: bool,
        ) -> Result<()> {
            self.0.lock().await.release(ino);
            Ok(())
        }

        async fn read(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            offset: u64,
            size: u32,
            flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
        ) -> Result<ReadResponse> {
            let fs = self.0.lock().await;
            fs.read(ino, file_handle, offset, size, flags)
                .map(ReadResponse::new)
        }

        async fn write(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            file_handle: FileHandle,
            offset: u64,
            data: WriteData,
            write_flags: WriteFlags,
            _flags: OpenFlags,
            _lock_owner: Option<LockOwner>,
        ) -> Result<u32> {
            let fs = self.0.lock().await;
            fs.write(
                &context.into(),
                ino,
                file_handle,
                offset,
                &data,
                write_flags,
            )
        }

        async fn readdir(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
            _file_handle: FileHandle,
            offset: u64,
            mut builder: DirEntListBuilder,
        ) -> Result<DirEntList> {
            let fs = self.0.lock().await;
            fs.readdir(ino, offset, |ino, offset, kind, name| {
                builder.add(offset, name, ino, kind).is_err()
            })?;
            Ok(builder.build())
        }

        async fn opendir(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            flags: OpenFlags,
        ) -> Result<OpenResponse> {
            let fs = self.0.lock().await;
            fs.opendir(&context.into(), ino, flags).map(open_response)
        }

        async fn releasedir(
            &self,
            ino: INodeNo,
            _file_handle: FileHandle,
            _flags: OpenFlags,
        ) -> Result<()> {
            self.0.lock().await.release(ino);
            Ok(())
        }

        async fn statfs(&self, _context: &RequestContext, _ino: INodeNo) -> Result<StatfsResponse> {
            let capacity = self.0.lock().await.statfs()?;
            let mut response = StatfsResponse::default();
            response.blocks = capacity.blocks;
            response.bfree = capacity.blocks_free;
            response.bavail = capacity.blocks_available;
            response.files = capacity.files;
            response.ffree = capacity.files_free;
            response.bsize = BLOCK_SIZE;
            response.namelen = MAX_NAME_LENGTH;
            response.frsize = BLOCK_SIZE;
            Ok(response)
        }

        async fn access(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            mask: AccessFlags,
        ) -> Result<()> {
            let fs = self.0.lock().await;
            fs.access(&context.into(), ino, mask)
        }

        async fn setxattr(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            name: &OsStr,
            value: &[u8],
            _flags: fuser::XattrFlags,
            kill_sgid: bool,
        ) -> Result<()> {
            let fs = self.0.lock().await;
            fs.setxattr(&context.into(), ino, name, value, kill_sgid)
        }

        async fn getxattr(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            name: &OsStr,
        ) -> Result<Vec<u8>> {
            let fs = self.0.lock().await;
            fs.getxattr(&context.into(), ino, name)
        }

        async fn listxattr(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
        ) -> Result<Vec<OsString>> {
            let fs = self.0.lock().await;
            fs.listxattr(ino)
        }

        async fn removexattr(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            name: &OsStr,
        ) -> Result<()> {
            let fs = self.0.lock().await;
            fs.removexattr(&context.into(), ino, name)
        }

        #[cfg(target_os = "linux")]
        async fn fallocate(
            &self,
            context: &RequestContext,
            ino: INodeNo,
            _file_handle: FileHandle,
            offset: u64,
            length: u64,
            mode: fuser::FallocateFlags,
        ) -> Result<()> {
            let fs = self.0.lock().await;
            fs.fallocate(&context.into(), ino, offset, length, mode.bits())
        }

        async fn copy_file_range(
            &self,
            context: &RequestContext,
            ino_in: INodeNo,
            file_handle_in: FileHandle,
            offset_in: u64,
            ino_out: INodeNo,
            file_handle_out: FileHandle,
            offset_out: u64,
            len: u64,
            _flags: CopyFileRangeFlags,
        ) -> Result<u64> {
            let fs = self.0.lock().await;
            fs.copy_file_range(
                &context.into(),
                ino_in,
                file_handle_in,
                offset_in,
                ino_out,
                file_handle_out,
                offset_out,
                len,
            )
        }

        #[cfg(target_os = "linux")]
        async fn ioctl(
            &self,
            _context: &RequestContext,
            ino: INodeNo,
            _file_handle: FileHandle,
            _flags: fuser::IoctlFlags,
            command: u32,
            in_data: &[u8],
            _out_size: u32,
        ) -> Result<fuser::asynchronous::IoctlResponse> {
            let fs = self.0.lock().await;
            fs.ioctl(ino, command, in_data)
                .map(|data| fuser::asynchronous::IoctlResponse::new(0, data))
        }
    }
}

pub fn check_access(
    file_uid: u32,
    file_gid: u32,
    file_mode: u16,
    uid: u32,
    gid: u32,
    mut access_mask: AccessFlags,
) -> bool {
    // F_OK tests for existence of file
    if access_mask == AccessFlags::F_OK {
        return true;
    }
    let file_mode = i32::from(file_mode);

    // root is allowed to read & write anything
    if uid == 0 {
        // root only allowed to exec if one of the X bits is set
        // TODO: this code is no-op: `X_OK` is zero.
        access_mask &= AccessFlags::X_OK;
        access_mask &= !AccessFlags::from_bits_retain(access_mask.bits() & (file_mode >> 6));
        access_mask &= !AccessFlags::from_bits_retain(access_mask.bits() & (file_mode >> 3));
        access_mask &= !AccessFlags::from_bits_retain(access_mask.bits() & file_mode);
        return access_mask.is_empty();
    }

    if uid == file_uid {
        access_mask &= !AccessFlags::from_bits_retain(access_mask.bits() & (file_mode >> 6));
    } else if gid == file_gid {
        access_mask &= !AccessFlags::from_bits_retain(access_mask.bits() & (file_mode >> 3));
    } else {
        access_mask &= !AccessFlags::from_bits_retain(access_mask.bits() & file_mode);
    }

    return access_mask.is_empty();
}

fn as_file_kind(mut mode: u32) -> FileKind {
    mode &= libc::S_IFMT as u32;

    if mode == libc::S_IFREG as u32 {
        return FileKind::File;
    } else if mode == libc::S_IFLNK as u32 {
        return FileKind::Symlink;
    } else if mode == libc::S_IFDIR as u32 {
        return FileKind::Directory;
    } else if mode == libc::S_IFCHR as u32 {
        return FileKind::CharDevice;
    } else if mode == libc::S_IFBLK as u32 {
        return FileKind::BlockDevice;
    } else if mode == libc::S_IFIFO as u32 {
        return FileKind::NamedPipe;
    } else if mode == libc::S_IFSOCK as u32 {
        return FileKind::Socket;
    }
    unimplemented!("{mode}");
}

/// Whether the caller holds `CAP_FSETID` over a file, and so keeps its suid and sgid when
/// modifying it.
///
/// Read from the caller's effective capability set rather than guessed at from its uid, so that
/// a root process which dropped the capability is treated as the unprivileged caller it is.
/// As in the kernel's `capable_wrt_inode_uidgid()`, the capability counts only if the file's
/// owner and group are mapped in the caller's user namespace: root in a namespace of its own,
/// which holds every capability there, has none over files owned by ids outside it.
/// Falls back to the uid where the capability set cannot be read, which is all a request alone
/// would have supported
fn has_fsetid(caller: &Caller, attr: &InodeAttributes) -> bool {
    // From linux/capability.h; the libc crate does not export the capability numbers
    const CAP_FSETID: u32 = 4;

    if cfg!(target_os = "linux") {
        let pid = caller.pid;
        let path = format!("/proc/{pid}/task/{pid}/status");
        if let Ok(file) = File::open(path) {
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                if let Some(caps) = line.strip_prefix("CapEff:") {
                    if let Ok(caps) = u64::from_str_radix(caps.trim(), 16) {
                        return caps & (1 << CAP_FSETID) != 0
                            && owner_mapped_for(pid, attr.uid, attr.gid);
                    }
                }
            }
        }
    }

    // Reached only where the capability set could not be read. An unknown caller cannot be
    // shown to hold the capability, and privileges that cannot be shown to be earned go
    caller.uid.is_some_and(|uid| uid == 0)
}

/// Whether `uid` and `gid`, as this filesystem sees them, are mapped in the user namespace of
/// the task `pid`. A task in this process's own namespace sees every id this process does.
/// Otherwise its maps are read from here, where each line is "inside outside count" with the
/// outside ids in this process's terms. A map that cannot be read maps nothing
fn owner_mapped_for(pid: u32, uid: u32, gid: u32) -> bool {
    let namespace = |path: &str| fs::read_link(path).ok();
    let theirs = namespace(&format!("/proc/{pid}/task/{pid}/ns/user"));
    if theirs.is_some() && theirs == namespace("/proc/self/ns/user") {
        return true;
    }
    let maps = |which: &str, id: u32| {
        fs::read_to_string(format!("/proc/{pid}/task/{pid}/{which}_map")).is_ok_and(|map| {
            map.lines().any(|line| {
                let mut fields = line.split_whitespace().map(str::parse::<u64>);
                match (fields.next(), fields.next(), fields.next()) {
                    (Some(Ok(_)), Some(Ok(outside)), Some(Ok(count))) => {
                        (outside..outside.saturating_add(count)).contains(&u64::from(id))
                    }
                    _ => false,
                }
            })
        })
    };
    maps("uid", uid) && maps("gid", gid)
}

/// The caller's supplementary groups.
///
/// None are known for a caller this process cannot see in `/proc`: one outside its pid
/// namespace, which the kernel reports as pid 0, or one that has already exited. Every caller
/// treats an unknown group as one the caller is not in, which refuses rather than grants
fn get_groups(pid: u32) -> Vec<u32> {
    if cfg!(target_os = "linux") {
        let path = format!("/proc/{pid}/task/{pid}/status");
        let Ok(file) = File::open(path) else {
            return Vec::new();
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if let Some(groups) = line.strip_prefix("Groups:") {
                return groups
                    .split_whitespace()
                    .filter_map(|group| group.parse::<u32>().ok())
                    .collect();
            }
        }
    }

    #[cfg(target_os = "freebsd")]
    {
        // Use libprocstat to query the kernel for the process's groups.
        // Link with: #[link(name = "procstat")]
        use libc::c_int;
        use libc::c_uint;
        use libc::gid_t;

        #[repr(C)]
        struct procstat {
            _priv: [u8; 0],
        }
        #[repr(C)]
        struct kinfo_proc {
            _priv: [u8; 0],
        }

        #[link(name = "procstat")]
        unsafe extern "C" {
            fn procstat_open_sysctl() -> *mut procstat;
            fn procstat_close(ps: *mut procstat);

            fn procstat_getprocs(
                ps: *mut procstat,
                what: c_int,
                arg: c_int,
                count: *mut c_uint,
            ) -> *mut kinfo_proc;
            fn procstat_freeprocs(ps: *mut procstat, kp: *mut kinfo_proc);

            fn procstat_getgroups(
                ps: *mut procstat,
                kp: *mut kinfo_proc,
                count: *mut c_uint,
            ) -> *mut gid_t;
            fn procstat_freegroups(ps: *mut procstat, groups: *mut gid_t);
        }

        // From sys/sysctl.h (KERN_PROC_PID == 1)
        // https://fxr-style headers and manpages document this constant.
        const KERN_PROC_PID: c_int = 1;

        unsafe {
            let ps = procstat_open_sysctl();
            if ps.is_null() {
                return vec![];
            }

            let mut nprocs: c_uint = 0;
            let kps = procstat_getprocs(ps, KERN_PROC_PID, pid as c_int, &mut nprocs);
            if kps.is_null() || nprocs == 0 {
                procstat_close(ps);
                return vec![];
            }

            let mut ngroups: c_uint = 0;
            let groups_ptr = procstat_getgroups(ps, kps, &mut ngroups);

            let mut out = Vec::new();
            if !groups_ptr.is_null() && ngroups > 0 {
                let slice = std::slice::from_raw_parts(groups_ptr, ngroups as usize);
                out.extend(slice.iter().map(|&g| g as u32));
                procstat_freegroups(ps, groups_ptr);
            }

            procstat_freeprocs(ps, kps);
            procstat_close(ps);

            return out;
        }
    }

    #[cfg(not(target_os = "freebsd"))]
    vec![]
}

fn fuse_allow_other_enabled() -> io::Result<bool> {
    let file = File::open("/etc/fuse.conf")?;
    for line in BufReader::new(file).lines() {
        if line?.trim_start().starts_with("user_allow_other") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn main() {
    let args = Args::parse();

    let log_level = match args.v {
        0 => LevelFilter::Error,
        1 => LevelFilter::Warn,
        2 => LevelFilter::Info,
        3 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    };
    env_logger::builder()
        .format_timestamp_nanos()
        .filter_level(log_level)
        .init();

    let mut cfg = Config::default();
    cfg.mount_options = vec![MountOption::FSName("fuser".to_string())];

    if args.suid {
        info!("setuid bit support enabled");
        cfg.mount_options.push(MountOption::Suid);
    }
    if args.dev {
        info!("device file support enabled");
        cfg.mount_options.push(MountOption::Dev);
    }
    if args.idmap {
        // Both are what the capability requires: the kernel refuses the connection without
        // default_permissions, and fuser refuses the capability without allow_other
        cfg.mount_options.push(MountOption::DefaultPermissions);
        cfg.acl = SessionACL::All;
    }
    if args.auto_unmount {
        cfg.mount_options.push(MountOption::AutoUnmount);
    }
    cfg.mount_options
        .extend(args.options.iter().cloned().map(MountOption::CUSTOM));
    if let Ok(enabled) = fuse_allow_other_enabled() {
        if enabled {
            cfg.acl = SessionACL::All;
        }
    } else {
        eprintln!("Unable to read /etc/fuse.conf");
    }
    if cfg.mount_options.contains(&MountOption::AutoUnmount) && cfg.acl != SessionACL::RootAndOwner
    {
        cfg.acl = SessionACL::All;
    }

    cfg.n_threads = Some(args.n_threads);
    let fs = SimpleFS::new(
        args.data_dir,
        args.direct_io,
        args.suid,
        args.idmap,
        args.posix_acl,
    );
    let result = if args.async_api {
        info!("serving through the async API");
        let fs = async_api::AsyncSimpleFS::new(fs);
        #[cfg(feature = "tokio")]
        let fs = fuser::asynchronous::AsyncAdapter::with_own_runtime(fs);
        #[cfg(not(feature = "tokio"))]
        let fs = fuser::asynchronous::AsyncAdapter::on_session_threads(fs);
        fuser::mount(fs, &args.mount_point, &cfg)
    } else {
        fuser::mount(SyncSimpleFS(fs), &args.mount_point, &cfg)
    };
    if let Err(e) = result {
        // Return a special error code for permission denied, which usually indicates that
        // "user_allow_other" is missing from /etc/fuse.conf
        if e.kind() == ErrorKind::PermissionDenied {
            error!("{e}");
            std::process::exit(2);
        } else {
            error!("{e}");
            std::process::exit(1);
        }
    }
}
