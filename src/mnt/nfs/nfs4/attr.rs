//! File attributes: fattr4 as GETATTR and READDIR answer it, and as SETATTR, CREATE and OPEN
//! give it.

use zerocopy::FromZeros;

use super::super::MAX_IO;
use super::super::fuse::ROOT;
use super::super::fuse::S_IFDIR;
use super::super::fuse::S_IFMT;
use super::super::fuse::S_IFREG;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Error;
use super::NFS4_OK;
use super::NFS4ERR_ATTRNOTSUPP;
use super::NFS4ERR_BADOWNER;
use super::NFS4ERR_INVAL;
use super::Nfs4;
use super::PSEUDO;
use super::Result;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::fuse_abi::fuse_attr;
use crate::ll::fuse_abi::fuse_setattr_in;

const LEASE_TIME: u32 = 90;

// nfs_ftype4
const NF4REG: u32 = 1;
pub(super) const NF4DIR: u32 = 2;
pub(super) const NF4BLK: u32 = 3;
pub(super) const NF4CHR: u32 = 4;
pub(super) const NF4LNK: u32 = 5;
pub(super) const NF4SOCK: u32 = 6;
pub(super) const NF4FIFO: u32 = 7;

// Attributes, by bit
const A_SUPPORTED_ATTRS: u32 = 0;
const A_TYPE: u32 = 1;
const A_FH_EXPIRE_TYPE: u32 = 2;
const A_CHANGE: u32 = 3;
pub(super) const A_SIZE: u32 = 4;
const A_LINK_SUPPORT: u32 = 5;
const A_SYMLINK_SUPPORT: u32 = 6;
const A_NAMED_ATTR: u32 = 7;
const A_FSID: u32 = 8;
const A_UNIQUE_HANDLES: u32 = 9;
const A_LEASE_TIME: u32 = 10;
const A_RDATTR_ERROR: u32 = 11;
const A_ARCHIVE: u32 = 14;
const A_CANSETTIME: u32 = 15;
const A_CASE_INSENSITIVE: u32 = 16;
const A_CASE_PRESERVING: u32 = 17;
const A_CHOWN_RESTRICTED: u32 = 18;
const A_FILEHANDLE: u32 = 19;
const A_FILEID: u32 = 20;
const A_FILES_AVAIL: u32 = 21;
const A_FILES_FREE: u32 = 22;
const A_FILES_TOTAL: u32 = 23;
const A_HIDDEN: u32 = 25;
const A_HOMOGENEOUS: u32 = 26;
const A_MAXFILESIZE: u32 = 27;
const A_MAXLINK: u32 = 28;
const A_MAXNAME: u32 = 29;
const A_MAXREAD: u32 = 30;
const A_MAXWRITE: u32 = 31;
const A_MODE: u32 = 33;
const A_NO_TRUNC: u32 = 34;
const A_NUMLINKS: u32 = 35;
const A_OWNER: u32 = 36;
const A_OWNER_GROUP: u32 = 37;
const A_RAWDEV: u32 = 41;
const A_SPACE_AVAIL: u32 = 42;
const A_SPACE_FREE: u32 = 43;
const A_SPACE_TOTAL: u32 = 44;
const A_SPACE_USED: u32 = 45;
const A_SYSTEM: u32 = 46;
const A_TIME_ACCESS: u32 = 47;
const A_TIME_ACCESS_SET: u32 = 48;
const A_TIME_CREATE: u32 = 50;
const A_TIME_DELTA: u32 = 51;
const A_TIME_METADATA: u32 = 52;
const A_TIME_MODIFY: u32 = 53;
const A_TIME_MODIFY_SET: u32 = 54;
const A_MOUNTED_ON_FILEID: u32 = 55;
const A_SUPPATTR_EXCLCREAT: u32 = 75;

/// Attributes an EXCLUSIVE4_1 create sets
const EXCLCREAT: &[u32] = &[
    A_SIZE,
    A_MODE,
    A_OWNER,
    A_OWNER_GROUP,
    A_TIME_ACCESS_SET,
    A_TIME_MODIFY_SET,
];

/// An attribute bitmap4, of the words this server knows
type Bitmap = [u32; 3];

/// What GETATTR answers. The two `_SET` attributes are settable only
const SUPPORTED: &[u32] = &[
    A_SUPPORTED_ATTRS,
    A_TYPE,
    A_FH_EXPIRE_TYPE,
    A_CHANGE,
    A_SIZE,
    A_LINK_SUPPORT,
    A_SYMLINK_SUPPORT,
    A_NAMED_ATTR,
    A_FSID,
    A_UNIQUE_HANDLES,
    A_LEASE_TIME,
    A_RDATTR_ERROR,
    A_CANSETTIME,
    A_CASE_INSENSITIVE,
    A_CASE_PRESERVING,
    A_CHOWN_RESTRICTED,
    A_FILEHANDLE,
    A_FILEID,
    A_FILES_AVAIL,
    A_FILES_FREE,
    A_FILES_TOTAL,
    A_HOMOGENEOUS,
    A_MAXFILESIZE,
    A_MAXLINK,
    A_MAXNAME,
    A_MAXREAD,
    A_MAXWRITE,
    A_MODE,
    A_NO_TRUNC,
    A_NUMLINKS,
    A_OWNER,
    A_OWNER_GROUP,
    A_RAWDEV,
    A_SPACE_AVAIL,
    A_SPACE_FREE,
    A_SPACE_TOTAL,
    A_SPACE_USED,
    A_TIME_ACCESS,
    A_TIME_ACCESS_SET,
    A_TIME_DELTA,
    A_TIME_METADATA,
    A_TIME_MODIFY,
    A_TIME_MODIFY_SET,
    A_MOUNTED_ON_FILEID,
    A_SUPPATTR_EXCLCREAT,
];

/// Attributes a client asks to set
#[derive(Debug, Default, Clone)]
pub(super) struct Sattr {
    pub(super) mode: Option<u32>,
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
    pub(super) size: Option<u64>,
    pub(super) atime: SetTime,
    pub(super) mtime: SetTime,
}

#[derive(Debug, Default, Clone)]
pub(super) enum SetTime {
    #[default]
    Keep,
    Now,
    At(i64, u32),
}

/// The `FUSE_SETATTR` that sets `attr`, but for its mode with `skip_mode`. None if there is
/// nothing to set
pub(super) fn setattr_in(attr: &Sattr, skip_mode: bool) -> Option<fuse_setattr_in> {
    let mut arg = fuse_setattr_in::new_zeroed();
    let mut valid = FattrFlags::empty();
    if let Some(mode) = attr.mode.filter(|_| !skip_mode) {
        valid |= FattrFlags::FATTR_MODE;
        arg.mode = mode & 0o7777;
    }
    if let Some(uid) = attr.uid {
        valid |= FattrFlags::FATTR_UID;
        arg.uid = uid;
    }
    if let Some(gid) = attr.gid {
        valid |= FattrFlags::FATTR_GID;
        arg.gid = gid;
    }
    if let Some(size) = attr.size {
        valid |= FattrFlags::FATTR_SIZE;
        arg.size = size;
    }
    match attr.atime {
        SetTime::Keep => {}
        SetTime::Now => valid |= FattrFlags::FATTR_ATIME | FattrFlags::FATTR_ATIME_NOW,
        SetTime::At(seconds, nanoseconds) => {
            valid |= FattrFlags::FATTR_ATIME;
            arg.atime = seconds;
            arg.atimensec = nanoseconds;
        }
    }
    match attr.mtime {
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

/// Attributes a client asks to set, and the mask of those it gave
#[derive(Debug, Default)]
pub(super) struct Settable {
    pub(super) sattr: Sattr,
    pub(super) mask: Bitmap,
}

/// Decodes an fattr4 of attributes to set. Those with no counterpart in FUSE but harmless to
/// drop, such as the archive bit, are taken and dropped
pub(super) fn settable(a: &mut Reader<'_>) -> Result<Settable> {
    let mask = bitmap(a)?;
    let values = a.opaque()?;
    let r = &mut Reader::new(values);
    let mut sattr = Sattr::default();
    for bit in 0..96 {
        if !is_set(&mask, bit) {
            continue;
        }
        match bit {
            A_SIZE => sattr.size = Some(r.u64()?),
            A_MODE => sattr.mode = Some(r.u32()?),
            A_OWNER => sattr.uid = Some(owner(r.opaque()?, false)?),
            A_OWNER_GROUP => sattr.gid = Some(owner(r.opaque()?, true)?),
            A_TIME_ACCESS_SET => sattr.atime = settime(r)?,
            A_TIME_MODIFY_SET => sattr.mtime = settime(r)?,
            A_ARCHIVE | A_HIDDEN | A_SYSTEM => {
                r.bool()?;
            }
            A_TIME_CREATE => {
                r.u64()?;
                r.u32()?;
            }
            _ => return Err(Error::Status(NFS4ERR_ATTRNOTSUPP)),
        }
    }
    Ok(Settable { sattr, mask })
}

/// An owner or group: numeric, as this server sends them, or a name the host's user database
/// knows, as macOS sends root, either perhaps with a domain
pub(super) fn owner(name: &[u8], group: bool) -> Result<u32> {
    let name = std::str::from_utf8(name).map_err(|_| Error::Status(NFS4ERR_BADOWNER))?;
    let name = name.split('@').next().unwrap_or_default();
    if let Ok(id) = name.parse() {
        return Ok(id);
    }
    let id = if group {
        nix::unistd::Group::from_name(name)
            .ok()
            .flatten()
            .map(|g| g.gid.as_raw())
    } else {
        nix::unistd::User::from_name(name)
            .ok()
            .flatten()
            .map(|u| u.uid.as_raw())
    };
    id.ok_or(Error::Status(NFS4ERR_BADOWNER))
}

fn settime(r: &mut Reader<'_>) -> Result<SetTime> {
    Ok(match r.u32()? {
        // SET_TO_SERVER_TIME4
        0 => SetTime::Now,
        _ => {
            let seconds = r.u64()? as i64;
            let nanoseconds = r.u32()?;
            if nanoseconds >= 1_000_000_000 {
                return Err(Error::Status(NFS4ERR_INVAL));
            }
            SetTime::At(seconds, nanoseconds)
        }
    })
}

pub(super) fn bitmap(a: &mut Reader<'_>) -> Result<Bitmap> {
    let words = a.u32()?;
    let mut mask = [0; 3];
    for i in 0..words {
        let word = a.u32()?;
        if let Some(slot) = mask.get_mut(i as usize) {
            *slot = word;
        }
    }
    Ok(mask)
}

pub(super) fn put_bitmap(out: &mut Vec<u8>, mask: &Bitmap) {
    let words = mask
        .iter()
        .rposition(|word| *word != 0)
        .map_or(0, |i| i + 1);
    out.put_u32(words as u32);
    for word in &mask[..words] {
        out.put_u32(*word);
    }
}

pub(super) fn bits(attrs: &[u32]) -> Bitmap {
    let mut mask = [0; 3];
    for &bit in attrs {
        mask[(bit / 32) as usize] |= 1 << (bit % 32);
    }
    mask
}

fn is_set(mask: &Bitmap, bit: u32) -> bool {
    mask.get((bit / 32) as usize)
        .is_some_and(|word| word & (1 << (bit % 32)) != 0)
}

fn put_time(out: &mut Vec<u8>, seconds: i64, nanoseconds: u32) {
    out.put_u64(seconds as u64);
    out.put_u32(nanoseconds);
}

fn ftype(mode: u32) -> u32 {
    match mode & S_IFMT {
        S_IFDIR => NF4DIR,
        S_IFREG => NF4REG,
        0o120000 => NF4LNK,
        0o060000 => NF4BLK,
        0o020000 => NF4CHR,
        0o140000 => NF4SOCK,
        0o010000 => NF4FIFO,
        _ => NF4REG,
    }
}

/// The change attribute: the later of the modification and change times, in nanoseconds
fn change(attr: &fuse_attr) -> u64 {
    let ns = |seconds: i64, nanoseconds: u32| {
        (seconds.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nanoseconds.into())
    };
    ns(attr.mtime, attr.mtimensec).max(ns(attr.ctime, attr.ctimensec))
}

impl Nfs4 {
    /// The attributes of a node, or made up for the pseudo-root
    pub(super) fn attr(&self, node: u64) -> Result<fuse_attr> {
        if node != PSEUDO {
            return Ok(self.fuse.getattr(node)?);
        }
        let root = self.fuse.getattr(ROOT)?;
        Ok(fuse_attr {
            ino: u64::MAX,
            mode: S_IFDIR | 0o555,
            nlink: 2,
            size: 0,
            blocks: 0,
            ..root
        })
    }

    pub(super) fn put_fattr(&self, out: &mut Vec<u8>, node: u64, request: &Bitmap) -> Result {
        let attr = self.attr(node)?;
        self.put_fattr_of(out, node, &attr, request)
    }

    pub(super) fn put_fattr_of(
        &self,
        out: &mut Vec<u8>,
        node: u64,
        attr: &fuse_attr,
        request: &Bitmap,
    ) -> Result {
        let wanted = |bit: u32| is_set(request, bit);
        let needs_fs = [
            A_FILES_AVAIL,
            A_FILES_FREE,
            A_FILES_TOTAL,
            A_MAXNAME,
            A_SPACE_AVAIL,
            A_SPACE_FREE,
            A_SPACE_TOTAL,
        ]
        .into_iter()
        .any(wanted);
        let st = if needs_fs {
            Some(self.fuse.statfs(if node == PSEUDO { ROOT } else { node })?)
        } else {
            None
        };
        let mut mask = [0; 3];
        let mut v = Vec::new();
        for &bit in SUPPORTED {
            if !wanted(bit) || bit == A_TIME_ACCESS_SET || bit == A_TIME_MODIFY_SET {
                continue;
            }
            mask[(bit / 32) as usize] |= 1 << (bit % 32);
            let unit = st.as_ref().map_or(512, |st| {
                u64::from(if st.frsize == 0 { st.bsize } else { st.frsize })
            });
            match bit {
                A_SUPPORTED_ATTRS => put_bitmap(&mut v, &bits(SUPPORTED)),
                A_SUPPATTR_EXCLCREAT => put_bitmap(&mut v, &bits(EXCLCREAT)),
                A_TYPE => v.put_u32(ftype(attr.mode)),
                // FH4_PERSISTENT
                A_FH_EXPIRE_TYPE => v.put_u32(0),
                A_CHANGE => v.put_u64(change(attr)),
                A_SIZE => v.put_u64(attr.size),
                A_LINK_SUPPORT | A_SYMLINK_SUPPORT | A_UNIQUE_HANDLES | A_CANSETTIME
                | A_CASE_PRESERVING | A_CHOWN_RESTRICTED | A_HOMOGENEOUS | A_NO_TRUNC => {
                    v.put_bool(true);
                }
                A_NAMED_ATTR | A_CASE_INSENSITIVE => v.put_bool(false),
                A_FSID => {
                    v.put_u64(0x6675_7365);
                    v.put_u64(1);
                }
                A_LEASE_TIME => v.put_u32(LEASE_TIME),
                A_RDATTR_ERROR => v.put_u32(NFS4_OK),
                A_FILEHANDLE => self.put_handle(&mut v, node),
                A_FILEID | A_MOUNTED_ON_FILEID => v.put_u64(attr.ino),
                A_FILES_AVAIL | A_FILES_FREE => v.put_u64(st.as_ref().map_or(0, |st| st.ffree)),
                A_FILES_TOTAL => v.put_u64(st.as_ref().map_or(0, |st| st.files)),
                A_MAXFILESIZE => v.put_u64(i64::MAX as u64),
                A_MAXLINK => v.put_u32(u32::from(u16::MAX)),
                A_MAXNAME => v.put_u32(
                    st.as_ref()
                        .map_or(255, |st| if st.namelen == 0 { 255 } else { st.namelen }),
                ),
                A_MAXREAD | A_MAXWRITE => v.put_u64(MAX_IO.into()),
                A_MODE => v.put_u32(attr.mode & 0o7777),
                A_NUMLINKS => v.put_u32(attr.nlink),
                A_OWNER => v.put_opaque(attr.uid.to_string().as_bytes()),
                A_OWNER_GROUP => v.put_opaque(attr.gid.to_string().as_bytes()),
                A_RAWDEV => {
                    let rdev = attr.rdev as libc::dev_t;
                    v.put_u32(libc::major(rdev) as u32);
                    v.put_u32(libc::minor(rdev) as u32);
                }
                A_SPACE_AVAIL => {
                    v.put_u64(st.as_ref().map_or(0, |st| st.bavail.saturating_mul(unit)))
                }
                A_SPACE_FREE => {
                    v.put_u64(st.as_ref().map_or(0, |st| st.bfree.saturating_mul(unit)))
                }
                A_SPACE_TOTAL => {
                    v.put_u64(st.as_ref().map_or(0, |st| st.blocks.saturating_mul(unit)))
                }
                A_SPACE_USED => v.put_u64(attr.blocks.saturating_mul(512)),
                A_TIME_ACCESS => put_time(&mut v, attr.atime, attr.atimensec),
                A_TIME_DELTA => put_time(&mut v, 0, 1),
                A_TIME_METADATA => put_time(&mut v, attr.ctime, attr.ctimensec),
                A_TIME_MODIFY => put_time(&mut v, attr.mtime, attr.mtimensec),
                _ => unreachable!("every supported attribute is encoded"),
            }
        }
        put_bitmap(out, &mask);
        out.put_opaque(&v);
        Ok(())
    }
}
