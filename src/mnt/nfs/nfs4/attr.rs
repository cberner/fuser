//! File attributes: GETATTR, SETATTR and ACCESS, and fattr4 as READDIR, CREATE and OPEN use it
//! too.

use log::debug;
use zerocopy::FromZeros;

use super::super::MAX_IO;
use super::super::fuse::S_IFBLK;
use super::super::fuse::S_IFCHR;
use super::super::fuse::S_IFDIR;
use super::super::fuse::S_IFIFO;
use super::super::fuse::S_IFLNK;
use super::super::fuse::S_IFMT;
use super::super::fuse::S_IFREG;
use super::super::fuse::S_IFSOCK;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Context;
use super::Error;
use super::LEASE_TIME;
use super::Nfs4;
use super::OFFSET_MAX;
use super::PSEUDO_ROOT;
use super::Result;
use super::open::Handle;
use super::proto::*;
use super::put_handle;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::fuse_abi::fuse_attr;
use crate::ll::fuse_abi::fuse_entry_out;
use crate::ll::fuse_abi::fuse_kstatfs;
use crate::ll::fuse_abi::fuse_setattr_in;

// ACCESS bits
const ACCESS4_READ: u32 = 0x1;
const ACCESS4_LOOKUP: u32 = 0x2;
const ACCESS4_MODIFY: u32 = 0x4;
const ACCESS4_EXTEND: u32 = 0x8;
const ACCESS4_DELETE: u32 = 0x10;
const ACCESS4_EXECUTE: u32 = 0x20;
/// The rights that change what they are asked of
const ACCESS4_CHANGES: u32 = ACCESS4_MODIFY | ACCESS4_EXTEND | ACCESS4_DELETE;
const ACCESS4_ALL: u32 = ACCESS4_READ | ACCESS4_LOOKUP | ACCESS4_EXECUTE | ACCESS4_CHANGES;

// nfs_ftype4
pub(super) const NF4REG: u32 = 1;
pub(super) const NF4DIR: u32 = 2;
pub(super) const NF4BLK: u32 = 3;
pub(super) const NF4CHR: u32 = 4;
pub(super) const NF4LNK: u32 = 5;
pub(super) const NF4SOCK: u32 = 6;
pub(super) const NF4FIFO: u32 = 7;

// Attributes, by their bit in a bitmap4
const FATTR4_SUPPORTED_ATTRS: u32 = 0;
const FATTR4_TYPE: u32 = 1;
const FATTR4_FH_EXPIRE_TYPE: u32 = 2;
const FATTR4_CHANGE: u32 = 3;
pub(super) const FATTR4_SIZE: u32 = 4;
const FATTR4_LINK_SUPPORT: u32 = 5;
const FATTR4_SYMLINK_SUPPORT: u32 = 6;
const FATTR4_NAMED_ATTR: u32 = 7;
const FATTR4_FSID: u32 = 8;
const FATTR4_UNIQUE_HANDLES: u32 = 9;
const FATTR4_LEASE_TIME: u32 = 10;
pub(super) const FATTR4_RDATTR_ERROR: u32 = 11;
const FATTR4_ARCHIVE: u32 = 14;
const FATTR4_CANSETTIME: u32 = 15;
const FATTR4_CASE_INSENSITIVE: u32 = 16;
const FATTR4_CASE_PRESERVING: u32 = 17;
const FATTR4_CHOWN_RESTRICTED: u32 = 18;
const FATTR4_FILEHANDLE: u32 = 19;
const FATTR4_FILEID: u32 = 20;
const FATTR4_FILES_AVAIL: u32 = 21;
const FATTR4_FILES_FREE: u32 = 22;
const FATTR4_FILES_TOTAL: u32 = 23;
const FATTR4_HIDDEN: u32 = 25;
const FATTR4_HOMOGENEOUS: u32 = 26;
const FATTR4_MAXFILESIZE: u32 = 27;
const FATTR4_MAXLINK: u32 = 28;
const FATTR4_MAXNAME: u32 = 29;
const FATTR4_MAXREAD: u32 = 30;
const FATTR4_MAXWRITE: u32 = 31;
const FATTR4_MODE: u32 = 33;
const FATTR4_NO_TRUNC: u32 = 34;
const FATTR4_NUMLINKS: u32 = 35;
const FATTR4_OWNER: u32 = 36;
const FATTR4_OWNER_GROUP: u32 = 37;
const FATTR4_RAWDEV: u32 = 41;
const FATTR4_SPACE_AVAIL: u32 = 42;
const FATTR4_SPACE_FREE: u32 = 43;
const FATTR4_SPACE_TOTAL: u32 = 44;
const FATTR4_SPACE_USED: u32 = 45;
const FATTR4_SYSTEM: u32 = 46;
const FATTR4_TIME_ACCESS: u32 = 47;
const FATTR4_TIME_ACCESS_SET: u32 = 48;
const FATTR4_TIME_CREATE: u32 = 50;
const FATTR4_TIME_DELTA: u32 = 51;
const FATTR4_TIME_METADATA: u32 = 52;
const FATTR4_TIME_MODIFY: u32 = 53;
const FATTR4_TIME_MODIFY_SET: u32 = 54;
const FATTR4_MOUNTED_ON_FILEID: u32 = 55;
const FATTR4_SUPPATTR_EXCLCREAT: u32 = 75;

/// Attributes an EXCLUSIVE4_1 create sets
const EXCLUSIVE_CREATE_ATTRS: &[u32] = &[
    FATTR4_SIZE,
    FATTR4_MODE,
    FATTR4_OWNER,
    FATTR4_OWNER_GROUP,
    FATTR4_TIME_ACCESS_SET,
    FATTR4_TIME_MODIFY_SET,
];

/// The attributes known, in the order of their bits, which is that of their values in an
/// fattr4. GETATTR answers all but the two `_SET` ones, which can only be set
const SUPPORTED_ATTRS: &[u32] = &[
    FATTR4_SUPPORTED_ATTRS,
    FATTR4_TYPE,
    FATTR4_FH_EXPIRE_TYPE,
    FATTR4_CHANGE,
    FATTR4_SIZE,
    FATTR4_LINK_SUPPORT,
    FATTR4_SYMLINK_SUPPORT,
    FATTR4_NAMED_ATTR,
    FATTR4_FSID,
    FATTR4_UNIQUE_HANDLES,
    FATTR4_LEASE_TIME,
    FATTR4_RDATTR_ERROR,
    FATTR4_CANSETTIME,
    FATTR4_CASE_INSENSITIVE,
    FATTR4_CASE_PRESERVING,
    FATTR4_CHOWN_RESTRICTED,
    FATTR4_FILEHANDLE,
    FATTR4_FILEID,
    FATTR4_FILES_AVAIL,
    FATTR4_FILES_FREE,
    FATTR4_FILES_TOTAL,
    FATTR4_HOMOGENEOUS,
    FATTR4_MAXFILESIZE,
    FATTR4_MAXLINK,
    FATTR4_MAXNAME,
    FATTR4_MAXREAD,
    FATTR4_MAXWRITE,
    FATTR4_MODE,
    FATTR4_NO_TRUNC,
    FATTR4_NUMLINKS,
    FATTR4_OWNER,
    FATTR4_OWNER_GROUP,
    FATTR4_RAWDEV,
    FATTR4_SPACE_AVAIL,
    FATTR4_SPACE_FREE,
    FATTR4_SPACE_TOTAL,
    FATTR4_SPACE_USED,
    FATTR4_TIME_ACCESS,
    FATTR4_TIME_ACCESS_SET,
    FATTR4_TIME_DELTA,
    FATTR4_TIME_METADATA,
    FATTR4_TIME_MODIFY,
    FATTR4_TIME_MODIFY_SET,
    FATTR4_MOUNTED_ON_FILEID,
    FATTR4_SUPPATTR_EXCLCREAT,
];

/// A bitmap4 of attributes, of the words this server knows
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Bitmap([u32; 3]);

impl Bitmap {
    pub(super) fn from_attrs(attrs: &[u32]) -> Self {
        let mut bitmap = Self::default();
        for &attr in attrs {
            bitmap.insert(attr);
        }
        bitmap
    }

    pub(super) fn insert(&mut self, attr: u32) {
        self.0[(attr / 32) as usize] |= 1 << (attr % 32);
    }

    pub(super) fn remove(&mut self, attr: u32) {
        self.0[(attr / 32) as usize] &= !(1 << (attr % 32));
    }

    pub(super) fn contains(&self, attr: u32) -> bool {
        self.0
            .get((attr / 32) as usize)
            .is_some_and(|word| word & (1 << (attr % 32)) != 0)
    }

    /// Decodes a bitmap4, dropping the words past those known
    pub(super) fn decode(args: &mut Reader<'_>) -> Result<Self> {
        let mut bitmap = Self::default();
        for index in 0..args.u32()? {
            let word = args.u32()?;
            if let Some(known) = bitmap.0.get_mut(index as usize) {
                *known = word;
            }
        }
        Ok(bitmap)
    }

    /// Encodes it, without the words after the last bit set
    pub(super) fn put(&self, out: &mut Vec<u8>) {
        let words = self
            .0
            .iter()
            .rposition(|word| *word != 0)
            .map_or(0, |last| last + 1);
        out.put_u32(words as u32);
        for word in &self.0[..words] {
            out.put_u32(*word);
        }
    }
}

/// Encodes the fattr4 of a READDIR entry whose attributes could not be had: why, alone
pub(super) fn put_rdattr_error(out: &mut Vec<u8>, status: Status) {
    Bitmap::from_attrs(&[FATTR4_RDATTR_ERROR]).put(out);
    out.put_opaque(&status.0.to_be_bytes());
}

/// When a client asks for a time to be set to
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum SetTime {
    #[default]
    Keep,
    Now,
    At(i64, u32),
}

impl SetTime {
    /// What is left to set on a node just made, whose times are now as it is
    fn on_new_node(self) -> Self {
        match self {
            SetTime::Keep | SetTime::Now => SetTime::Keep,
            at @ SetTime::At(..) => at,
        }
    }
}

/// Attributes a client asks to set
#[derive(Debug, Default, Clone)]
pub(super) struct NewAttrs {
    pub(super) mode: Option<u32>,
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
    pub(super) size: Option<u64>,
    pub(super) atime: SetTime,
    pub(super) mtime: SetTime,
}

impl NewAttrs {
    /// The `FUSE_SETATTR` that sets these. None if there is nothing to set
    pub(super) fn to_setattr_in(&self) -> Option<fuse_setattr_in> {
        let mut arg = fuse_setattr_in::new_zeroed();
        let mut valid = FattrFlags::empty();
        if let Some(mode) = self.mode {
            valid |= FattrFlags::FATTR_MODE;
            arg.mode = mode & 0o7777;
        }
        if let Some(uid) = self.uid {
            valid |= FattrFlags::FATTR_UID;
            arg.uid = uid;
        }
        if let Some(gid) = self.gid {
            valid |= FattrFlags::FATTR_GID;
            arg.gid = gid;
        }
        if let Some(size) = self.size {
            valid |= FattrFlags::FATTR_SIZE;
            arg.size = size;
        }
        match self.atime {
            SetTime::Keep => {}
            SetTime::Now => valid |= FattrFlags::FATTR_ATIME | FattrFlags::FATTR_ATIME_NOW,
            SetTime::At(seconds, nanoseconds) => {
                valid |= FattrFlags::FATTR_ATIME;
                arg.atime = seconds;
                arg.atimensec = nanoseconds;
            }
        }
        match self.mtime {
            SetTime::Keep => {}
            SetTime::Now => valid |= FattrFlags::FATTR_MTIME | FattrFlags::FATTR_MTIME_NOW,
            SetTime::At(seconds, nanoseconds) => {
                valid |= FattrFlags::FATTR_MTIME;
                arg.mtime = seconds;
                arg.mtimensec = nanoseconds;
            }
        }
        arg.valid = valid.bits();
        (!valid.is_empty()).then_some(arg)
    }
}

/// An fattr4 of attributes to set: the attributes, and which of them the client gave, which
/// is what it is told were set
#[derive(Debug, Default)]
pub(super) struct SetAttrArgs {
    pub(super) attrs: NewAttrs,
    pub(super) mask: Bitmap,
}

impl SetAttrArgs {
    /// Decodes an fattr4 of attributes to set. Those with no counterpart in FUSE but harmless
    /// to drop, such as the archive bit, are taken and dropped
    pub(super) fn decode(args: &mut Reader<'_>) -> Result<Self> {
        let mask = Bitmap::decode(args)?;
        let values = &mut Reader::new(args.opaque()?);
        let mut attrs = NewAttrs::default();
        // In the order of their bits, as the values are
        for attr in (0..96).filter(|attr| mask.contains(*attr)) {
            match attr {
                FATTR4_SIZE => {
                    let size = values.u64()?;
                    // Beyond what FUSE's signed offsets reach, which the kernel would refuse
                    // likewise
                    if size > OFFSET_MAX {
                        return Err(NFS4ERR_FBIG.into());
                    }
                    attrs.size = Some(size);
                }
                FATTR4_MODE => attrs.mode = Some(values.u32()?),
                FATTR4_OWNER => attrs.uid = Some(decode_owner(values.opaque()?, false)?),
                FATTR4_OWNER_GROUP => attrs.gid = Some(decode_owner(values.opaque()?, true)?),
                FATTR4_TIME_ACCESS_SET => attrs.atime = decode_settime(values)?,
                FATTR4_TIME_MODIFY_SET => attrs.mtime = decode_settime(values)?,
                FATTR4_ARCHIVE | FATTR4_HIDDEN | FATTR4_SYSTEM => {
                    values.bool()?;
                }
                FATTR4_TIME_CREATE => {
                    values.u64()?;
                    values.u32()?;
                }
                _ => return Err(NFS4ERR_ATTRNOTSUPP.into()),
            }
        }
        Ok(Self { attrs, mask })
    }
}

/// An owner or group: numeric, as this server sends them, or a name the host's user database
/// knows, as macOS sends root, either perhaps with a domain. macOS writes an id as a signed
/// number, so those past `i32::MAX` come negative
fn decode_owner(name: &[u8], group: bool) -> Result<u32> {
    let name = std::str::from_utf8(name).map_err(|_| NFS4ERR_BADOWNER)?;
    let name = name.split('@').next().unwrap_or_default();
    if let Ok(number) = name.parse::<i64>() {
        let id = u32::try_from(number).or_else(|_| i32::try_from(number).map(|id| id as u32));
        return match id {
            // All ones is chown's "leave it as it is", which the kernel would not send as an id
            Ok(u32::MAX) | Err(_) => Err(NFS4ERR_BADOWNER.into()),
            Ok(id) => Ok(id),
        };
    }
    let id = if group {
        nix::unistd::Group::from_name(name)
            .ok()
            .flatten()
            .map(|entry| entry.gid.as_raw())
    } else {
        nix::unistd::User::from_name(name)
            .ok()
            .flatten()
            .map(|entry| entry.uid.as_raw())
    };
    Ok(id.ok_or(NFS4ERR_BADOWNER)?)
}

/// Decodes a settime4
fn decode_settime(values: &mut Reader<'_>) -> Result<SetTime> {
    match values.u32()? {
        // SET_TO_SERVER_TIME4
        0 => Ok(SetTime::Now),
        // SET_TO_CLIENT_TIME4
        1 => {
            let seconds = values.u64()? as i64;
            let nanoseconds = values.u32()?;
            if nanoseconds >= 1_000_000_000 {
                return Err(NFS4ERR_INVAL.into());
            }
            Ok(SetTime::At(seconds, nanoseconds))
        }
        _ => Err(Error::BadXdr),
    }
}

fn put_time(out: &mut Vec<u8>, seconds: i64, nanoseconds: u32) {
    out.put_u64(seconds as u64);
    out.put_u32(nanoseconds);
}

/// The nfs_ftype4 of a mode
fn file_type(mode: u32) -> u32 {
    match mode & S_IFMT {
        S_IFDIR => NF4DIR,
        S_IFLNK => NF4LNK,
        S_IFBLK => NF4BLK,
        S_IFCHR => NF4CHR,
        S_IFSOCK => NF4SOCK,
        S_IFIFO => NF4FIFO,
        _ => NF4REG,
    }
}

/// The change attribute, by which a client tells that what it cached of a file no longer
/// holds. It differs whenever the file's change time, modification time or size does, as the
/// kernel drops a file's cached pages then, and with each open that drops them
/// (`cache_drop`, the number of the last). Not the later of the two times, which a
/// modification time set in the future would hold still.
///
/// One of these changing always changes it. Several changing at once could leave it as it was
/// only by a chance of one in 2^64
fn change_attr(attr: &fuse_attr, cache_drop: u64) -> u64 {
    let parts = [
        attr.ctime as u64,
        attr.ctimensec.into(),
        attr.mtime as u64,
        attr.mtimensec.into(),
        attr.size,
        cache_drop,
    ];
    // Each step is one-to-one in the part it takes and in what came before it
    parts.iter().fold(0, |change: u64, part| {
        (change ^ part)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(29)
    })
}

impl Nfs4 {
    pub(super) fn getattr(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let requested = Bitmap::decode(args)?;
        let node = context.current()?;
        let attr = self.attr(node)?;
        self.put_fattr(out, node, &attr, &requested)
    }

    pub(super) fn setattr(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let stateid = context.stateid(args)?;
        let SetAttrArgs { attrs, mask } = SetAttrArgs::decode(args)?;
        let node = context.file()?;
        // Its handle for writing, which only a size is set through
        let open = self.open_handle(stateid, node, true)?;
        self.set_attrs(node, &attrs, open.as_deref())?;
        mask.put(out);
        Ok(())
    }

    /// Sets attributes of a node, through `open` if the client named one. A size set through
    /// an open for writing is an ftruncate: the filesystem is told the handle, as it may allow
    /// what the file's mode would not
    pub(super) fn set_attrs(&self, node: u64, attrs: &NewAttrs, open: Option<&Handle>) -> Result {
        let Some(mut arg) = attrs.to_setattr_in() else {
            return Ok(());
        };
        // Only a regular file is given a size, as truncate(2) has it
        if attrs.size.is_some() {
            match self.fuse.file_type(node) {
                S_IFREG => {}
                S_IFDIR => return Err(NFS4ERR_ISDIR.into()),
                _ => return Err(NFS4ERR_INVAL.into()),
            }
        }
        let truncate_handle = open.filter(|handle| attrs.size.is_some() && handle.file.writable());
        if let Some(handle) = truncate_handle {
            arg.fh = handle.file.fh;
            arg.valid |= FattrFlags::FATTR_FH.bits();
        }
        self.fuse.setattr(node, arg)?;
        Ok(())
    }

    /// Sets what making a node could not carry of the attributes its client asked for, and
    /// returns those it has as asked: the ones the client is told were set. The node is made
    /// whatever becomes of the rest, so an attribute that cannot be set is left out of the
    /// answer rather than fail it: a client then sets it itself, or goes without
    pub(super) fn set_created_attrs(&self, made: &fuse_entry_out, setattr: &SetAttrArgs) -> Bitmap {
        let SetAttrArgs { attrs, mask } = setattr;
        // The mode went with the request that made the node. Its owner, group and size need
        // not be set to what they are
        let remaining = NewAttrs {
            mode: None,
            uid: attrs.uid.filter(|uid| *uid != made.attr.uid),
            gid: attrs.gid.filter(|gid| *gid != made.attr.gid),
            size: attrs.size.filter(|size| *size != made.attr.size),
            atime: attrs.atime.on_new_node(),
            mtime: attrs.mtime.on_new_node(),
        };
        let mut attrset = *mask;
        if let Err(error) = self.set_attrs(made.nodeid, &remaining, None) {
            let node = made.nodeid;
            debug!("NFSv4: attributes not set on the new node {node}: {error:?}");
            let not_set = [
                (FATTR4_OWNER, remaining.uid.is_some()),
                (FATTR4_OWNER_GROUP, remaining.gid.is_some()),
                (FATTR4_SIZE, remaining.size.is_some()),
                (FATTR4_TIME_ACCESS_SET, remaining.atime != SetTime::Keep),
                (FATTR4_TIME_MODIFY_SET, remaining.mtime != SetTime::Keep),
            ];
            for (attr, asked) in not_set {
                if asked {
                    attrset.remove(attr);
                }
            }
        }
        attrset
    }

    /// ACCESS: which of the rights asked about the filesystem grants the caller, through
    /// FUSE_ACCESS. Clients check these before operations they send no request for, such as
    /// opening a file.
    ///
    /// DELETE is always granted. macOS asks it of the node to be removed or renamed, which
    /// only its directory (and that directory's sticky bit) decides, and this server does not
    /// know which directory is meant. The REMOVE or RENAME that follows is refused where the
    /// sticky bit says so, and else is the filesystem's to refuse.
    ///
    /// EXECUTE is not granted of a regular file that no one may execute, whatever the
    /// filesystem says, as the kernel will not execute one
    pub(super) fn access(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        // Those supported: every right asked about that is one
        let supported = args.u32()? & ACCESS4_ALL;
        let node = context.current()?;
        // Neither the pseudo-root nor a read-only export may be changed
        let unchanging = node == PSEUDO_ROOT || self.read_only;
        let requested = if unchanging {
            supported & !ACCESS4_CHANGES
        } else {
            supported
        };
        let granted = if node == PSEUDO_ROOT {
            // Anyone may read and search it
            requested
        } else {
            let mut granted = requested & ACCESS4_DELETE;
            for (rights, mask) in [
                (ACCESS4_READ, libc::R_OK),
                (ACCESS4_LOOKUP | ACCESS4_EXECUTE, libc::X_OK),
                (ACCESS4_MODIFY | ACCESS4_EXTEND, libc::W_OK),
            ] {
                if requested & rights != 0 && self.fuse.access(node, mask)? {
                    granted |= requested & rights;
                }
            }
            if granted & ACCESS4_EXECUTE != 0 && !self.fuse.is_dir(node) {
                let mode = self.fuse.getattr(node)?.mode;
                if mode & S_IFMT == S_IFREG && mode & 0o111 == 0 {
                    granted &= !ACCESS4_EXECUTE;
                }
            }
            granted
        };
        out.put_u32(supported);
        out.put_u32(granted);
        Ok(())
    }

    /// The attributes of a node. The pseudo-root's are made up: it is no node of the
    /// filesystem's, which is not asked
    fn attr(&self, node: u64) -> Result<fuse_attr> {
        if node != PSEUDO_ROOT {
            return Ok(self.fuse.getattr(node)?);
        }
        Ok(fuse_attr {
            ino: u64::MAX,
            mode: S_IFDIR | 0o555,
            nlink: 2,
            ..fuse_attr::new_zeroed()
        })
    }

    /// Encodes an fattr4: those of the attributes in `requested` that are known, of a node whose
    /// FUSE attributes are `attr`
    pub(super) fn put_fattr(
        &self,
        out: &mut Vec<u8>,
        node: u64,
        attr: &fuse_attr,
        requested: &Bitmap,
    ) -> Result {
        // Asked of the filesystem only for the attributes that need it, and never for the
        // pseudo-root
        let statfs_attrs = [
            FATTR4_FILES_AVAIL,
            FATTR4_FILES_FREE,
            FATTR4_FILES_TOTAL,
            FATTR4_MAXNAME,
            FATTR4_SPACE_AVAIL,
            FATTR4_SPACE_FREE,
            FATTR4_SPACE_TOTAL,
        ];
        let needs_statfs = statfs_attrs.iter().any(|attr| requested.contains(*attr));
        let statfs = if needs_statfs && node != PSEUDO_ROOT {
            self.fuse.statfs(node)?
        } else {
            fuse_kstatfs::new_zeroed()
        };
        let block_size = u64::from(if statfs.frsize == 0 {
            statfs.bsize
        } else {
            statfs.frsize
        });
        let mut encoded = Bitmap::default();
        let mut values = Vec::new();
        for &bit in SUPPORTED_ATTRS {
            if !requested.contains(bit)
                || bit == FATTR4_TIME_ACCESS_SET
                || bit == FATTR4_TIME_MODIFY_SET
            {
                continue;
            }
            encoded.insert(bit);
            match bit {
                FATTR4_SUPPORTED_ATTRS => Bitmap::from_attrs(SUPPORTED_ATTRS).put(&mut values),
                FATTR4_SUPPATTR_EXCLCREAT => {
                    Bitmap::from_attrs(EXCLUSIVE_CREATE_ATTRS).put(&mut values)
                }
                FATTR4_TYPE => values.put_u32(file_type(attr.mode)),
                // FH4_PERSISTENT
                FATTR4_FH_EXPIRE_TYPE => values.put_u32(0),
                FATTR4_CHANGE => {
                    let cache_drop = self.state.lock().cache_drop(node);
                    values.put_u64(change_attr(attr, cache_drop));
                }
                FATTR4_SIZE => values.put_u64(attr.size),
                FATTR4_LINK_SUPPORT
                | FATTR4_SYMLINK_SUPPORT
                | FATTR4_UNIQUE_HANDLES
                | FATTR4_CANSETTIME
                | FATTR4_CASE_PRESERVING
                | FATTR4_CHOWN_RESTRICTED
                | FATTR4_HOMOGENEOUS
                | FATTR4_NO_TRUNC => {
                    values.put_bool(true);
                }
                FATTR4_NAMED_ATTR => values.put_bool(false),
                // As the filesystem asked at INIT: see `fuse::CASE_INSENSITIVE`
                FATTR4_CASE_INSENSITIVE => values.put_bool(self.fuse.is_case_insensitive()?),
                // One filesystem, whose id is "fuse" and 1
                FATTR4_FSID => {
                    values.put_u64(0x6675_7365);
                    values.put_u64(1);
                }
                FATTR4_LEASE_TIME => values.put_u32(LEASE_TIME),
                FATTR4_RDATTR_ERROR => values.put_u32(NFS4_OK.0),
                FATTR4_FILEHANDLE => put_handle(&mut values, node),
                FATTR4_FILEID | FATTR4_MOUNTED_ON_FILEID => values.put_u64(attr.ino),
                FATTR4_FILES_AVAIL | FATTR4_FILES_FREE => values.put_u64(statfs.ffree),
                FATTR4_FILES_TOTAL => values.put_u64(statfs.files),
                FATTR4_MAXFILESIZE => values.put_u64(i64::MAX as u64),
                FATTR4_MAXLINK => values.put_u32(u32::from(u16::MAX)),
                FATTR4_MAXNAME => values.put_u32(if statfs.namelen == 0 {
                    255
                } else {
                    statfs.namelen
                }),
                FATTR4_MAXREAD | FATTR4_MAXWRITE => values.put_u64(MAX_IO.into()),
                FATTR4_MODE => values.put_u32(attr.mode & 0o7777),
                FATTR4_NUMLINKS => values.put_u32(attr.nlink),
                FATTR4_OWNER => values.put_opaque(attr.uid.to_string().as_bytes()),
                FATTR4_OWNER_GROUP => values.put_opaque(attr.gid.to_string().as_bytes()),
                FATTR4_RAWDEV => {
                    let rdev = attr.rdev as libc::dev_t;
                    values.put_u32(libc::major(rdev) as u32);
                    values.put_u32(libc::minor(rdev) as u32);
                }
                FATTR4_SPACE_AVAIL => values.put_u64(statfs.bavail.saturating_mul(block_size)),
                FATTR4_SPACE_FREE => values.put_u64(statfs.bfree.saturating_mul(block_size)),
                FATTR4_SPACE_TOTAL => values.put_u64(statfs.blocks.saturating_mul(block_size)),
                FATTR4_SPACE_USED => values.put_u64(attr.blocks.saturating_mul(512)),
                FATTR4_TIME_ACCESS => put_time(&mut values, attr.atime, attr.atimensec),
                FATTR4_TIME_DELTA => put_time(&mut values, 0, 1),
                FATTR4_TIME_METADATA => put_time(&mut values, attr.ctime, attr.ctimensec),
                FATTR4_TIME_MODIFY => put_time(&mut values, attr.mtime, attr.mtimensec),
                _ => unreachable!("every supported attribute is encoded"),
            }
        }
        encoded.put(out);
        out.put_opaque(&values);
        Ok(())
    }
}
