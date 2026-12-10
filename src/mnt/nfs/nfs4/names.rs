//! The namespace: LOOKUP, LOOKUPP, CREATE, REMOVE, RENAME, LINK, READDIR and READLINK.

use std::time::Duration;
use std::time::Instant;

use log::warn;

use super::super::fuse::DirEntry;
use super::super::fuse::Listing;
use super::super::fuse::ROOT;
use super::super::fuse::S_IFBLK;
use super::super::fuse::S_IFCHR;
use super::super::fuse::S_IFIFO;
use super::super::fuse::S_IFLNK;
use super::super::fuse::S_IFSOCK;
use super::super::fuse::is_call_given_up;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Context;
use super::Error;
use super::Nfs4;
use super::PSEUDO_ROOT;
use super::Result;
use super::attr::Bitmap;
use super::attr::FATTR4_RDATTR_ERROR;
use super::attr::NF4BLK;
use super::attr::NF4CHR;
use super::attr::NF4DIR;
use super::attr::NF4FIFO;
use super::attr::NF4LNK;
use super::attr::NF4SOCK;
use super::attr::SetAttrArgs;
use super::attr::put_rdattr_error;
use super::proto::*;
use super::put_change_info;

/// The longest name taken, as Linux's and macOS's NAME_MAX
const NAME_MAX: usize = 255;

/// How long a listing may spend looking its entries up before it answers with those it has:
/// its caller waits, and clients take a server that is seconds over a call for one that is not
/// responding. Tests count on one READDIR reading all that fits in its reply, however slowly
/// they run
const READDIR_BUDGET: Duration = Duration::from_millis(if cfg!(test) { 10_000 } else { 100 });

/// How long a listing may go on finding nothing to answer with, where the filesystem lists
/// what cannot be looked up, before it fails: there may be no end to such entries
const READDIR_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });

/// What a name in a request is for, which decides what "." and ".." get
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NameUse {
    Lookup,
    Create,
    Open,
    Rmdir,
    Rename,
}

/// A name from a request (a component4), checked as the kernel would before passing it on: not
/// empty, without '/' or NUL, and no longer than NAME_MAX. NFSv4 has no "." or ".." entries to
/// look up; as targets they get what POSIX says, rather than reaching the filesystem, which
/// might act on the parent. A REMOVE's "." and ".." are directories, as are an OPEN's
pub(super) fn checked_name(name: &[u8], name_use: NameUse) -> Result<&[u8]> {
    if name.is_empty() {
        return Err(NFS4ERR_INVAL.into());
    }
    let is_dot = name == b".";
    let is_dot_or_dotdot = is_dot || name == b"..";
    if name.contains(&b'/')
        || name.contains(&0)
        || (is_dot_or_dotdot && name_use == NameUse::Lookup)
    {
        return Err(NFS4ERR_BADNAME.into());
    }
    if name.len() > NAME_MAX {
        return Err(NFS4ERR_NAMETOOLONG.into());
    }
    if !is_dot_or_dotdot {
        return Ok(name);
    }
    Err(Error::Errno(match name_use {
        NameUse::Lookup | NameUse::Rename => libc::EINVAL,
        NameUse::Create => libc::EEXIST,
        NameUse::Open => libc::EISDIR,
        NameUse::Rmdir if is_dot => libc::EINVAL,
        NameUse::Rmdir => libc::ENOTEMPTY,
    }))
}

/// A symlink's target from a request, checked as the system call would: not empty, without
/// NUL, which would end it early in a FUSE request, and shorter than PATH_MAX
fn checked_target(target: &[u8]) -> Result<&[u8]> {
    if target.is_empty() || target.contains(&0) {
        return Err(NFS4ERR_INVAL.into());
    }
    if target.len() >= libc::PATH_MAX as usize {
        return Err(NFS4ERR_NAMETOOLONG.into());
    }
    Ok(target)
}

impl Nfs4 {
    /// LOOKUP. Under the pseudo-root there is the export alone, which is the filesystem's root
    pub(super) fn lookup(&self, args: &mut Reader<'_>, context: &mut Context) -> Result {
        let name = checked_name(args.opaque()?, NameUse::Lookup)?;
        let found = match context.current()? {
            PSEUDO_ROOT if name == self.export => ROOT,
            PSEUDO_ROOT => return Err(NFS4ERR_NOENT.into()),
            dir => self.fuse.lookup(dir, name)?.nodeid,
        };
        context.set_current(found);
        Ok(())
    }

    /// LOOKUPP: the parent, which of the filesystem's root is the pseudo-root. Only a
    /// directory has one
    pub(super) fn lookupp(&self, context: &mut Context) -> Result {
        let parent = match context.current()? {
            PSEUDO_ROOT => return Err(NFS4ERR_NOENT.into()),
            ROOT => PSEUDO_ROOT,
            dir => self.fuse.parent(dir)?,
        };
        context.set_current(parent);
        Ok(())
    }

    /// CREATE, of anything but a regular file, which OPEN makes
    pub(super) fn create(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        let kind = args.u32()?;
        let target = match kind {
            NF4LNK => checked_target(args.opaque()?)?,
            _ => &[][..],
        };
        let rdev = match kind {
            NF4BLK | NF4CHR => {
                let (major, minor) = (args.u32()?, args.u32()?);
                // u32 on Linux, i32 on macOS
                libc::makedev(major as _, minor as _) as u32
            }
            _ => 0,
        };
        let name = checked_name(args.opaque()?, NameUse::Create)?;
        let setattr = SetAttrArgs::decode(args)?;
        let dir = context.file()?;
        let default_mode = if kind == NF4DIR { 0o755 } else { 0o644 };
        let mode = setattr.attrs.mode.unwrap_or(default_mode) & 0o7777;
        let entry = match kind {
            NF4DIR => self.fuse.mkdir(dir, name, mode)?,
            NF4LNK => self.fuse.symlink(dir, name, target)?,
            NF4BLK => self.fuse.mknod(dir, name, S_IFBLK | mode, rdev)?,
            NF4CHR => self.fuse.mknod(dir, name, S_IFCHR | mode, rdev)?,
            NF4SOCK => self.fuse.mknod(dir, name, S_IFSOCK | mode, 0)?,
            NF4FIFO => self.fuse.mknod(dir, name, S_IFIFO | mode, 0)?,
            _ => return Err(NFS4ERR_BADTYPE.into()),
        };
        // A link has no mode to set, and takes the rest as any other node does: FUSE sets
        // attributes on the node named, without following it
        let attrset = self.set_created_attrs(&entry, &setattr);
        context.set_current(entry.nodeid);
        put_change_info(out);
        attrset.put(out);
        Ok(())
    }

    /// REMOVE, of a file or of a directory, which FUSE tells apart
    pub(super) fn remove(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let name = checked_name(args.opaque()?, NameUse::Rmdir)?;
        self.fuse.remove(context.file()?, name)?;
        put_change_info(out);
        Ok(())
    }

    /// RENAME, from the saved directory to the current one
    pub(super) fn rename(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let from = checked_name(args.opaque()?, NameUse::Rename)?;
        let to = checked_name(args.opaque()?, NameUse::Rename)?;
        let from_dir = context.saved_file()?;
        let to_dir = context.file()?;
        self.fuse.rename(from_dir, from, to_dir, to)?;
        // Of the source directory and of the target
        put_change_info(out);
        put_change_info(out);
        Ok(())
    }

    /// LINK, of the saved file into the current directory
    pub(super) fn link(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let name = checked_name(args.opaque()?, NameUse::Create)?;
        let node = context.saved_file()?;
        self.fuse.link(node, context.file()?, name)?;
        put_change_info(out);
        Ok(())
    }

    /// READLINK, of symlinks alone, as RFC 8881 has it and as the kernel asks a filesystem
    pub(super) fn readlink(&self, out: &mut Vec<u8>, context: &Context) -> Result {
        let node = context.file()?;
        if self.fuse.file_type(node) != S_IFLNK {
            return Err(NFS4ERR_WRONG_TYPE.into());
        }
        out.put_opaque(&self.fuse.readlink(node)?);
        Ok(())
    }

    /// READDIR: as many entries, with the attributes asked for, as fit `maxcount`
    pub(super) fn readdir(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &Context,
    ) -> Result {
        let dir = context.current()?;
        let cookie = args.u64()?;
        // The cookie verifier, 8 bytes that name the listing the cookie is of: see
        // `Fuse::listing`
        let verifier = args.u64()?;
        // dircount is a hint; maxcount bounds the reply
        args.u32()?;
        let maxcount = args.u32()? as usize;
        let requested = Bitmap::decode(args)?;
        if dir == PSEUDO_ROOT {
            // The export is not listed: a client mounts it by its name
            out.put_fixed(&[0; 8]);
            out.put_bool(false);
            out.put_bool(true);
            return Ok(());
        }
        // Cookies 1 and 2 are reserved, so FUSE offsets are shifted past them
        let offset = match cookie {
            0 => 0,
            1 | 2 => return Err(NFS4ERR_BAD_COOKIE.into()),
            cookie => cookie - 2,
        };
        // A listing whose verifier names none kept is read through a new open, not refused:
        // macOS's client takes NFS4ERR_BAD_COOKIE for the end of the listing, and fails on
        // NFS4ERR_NOT_SAME. One read from the start is a new listing
        let named = if cookie == 0 { 0 } else { verifier };
        let mut listing = self.fuse.listing(dir, named)?;
        out.put_u64(listing.id);
        let listed = self.put_entries(dir, &listing, offset, maxcount, &requested, out);
        // Kept for the listing's next READDIR, which comes with the verifier answered here,
        // unless this fails. A client that gave this READDIR up sees nothing of what came of
        // it, though, and reads on with the verifier it has: the listing that names is kept
        // whatever came of it, as by a READDIR that ran to its end, but not one begun here,
        // whose verifier the client never learns
        let keep = if context.call.is_given_up() {
            listing.id == named
        } else {
            listed.is_ok()
        };
        if keep {
            listing.keep();
        }
        let eof = listed?;
        out.put_bool(false);
        out.put_bool(eof);
        Ok(())
    }

    /// Puts READDIR's entries, those of `listing` of `dir` from `offset` on with the attributes
    /// `requested`, as many as fit `maxcount`: returns whether they reach the end
    fn put_entries(
        &self,
        dir: u64,
        listing: &Listing<'_>,
        mut offset: u64,
        maxcount: usize,
        requested: &Bitmap,
        out: &mut Vec<u8>,
    ) -> Result<bool> {
        // status, verifier, the list's end and eof
        let fixed_size = 4 + 8 + 4 + 4;
        // NFSv4 lists neither "." nor "..", which clients make up themselves
        let is_dot_or_dotdot = |name: &[u8]| name == b"." || name == b"..";
        let start = out.len();
        let started = Instant::now();
        let mut listed = 0;
        let eof = 'listing: loop {
            // Stops reading about where the reply would be full: each entry takes its cookie,
            // its name and, at a guess, 200 bytes of attributes. The first is taken whatever
            // the guess, as its attributes may be fewer: whether it fits is known once it is
            // encoded
            let mut estimate = fixed_size;
            let mut candidates = 0;
            let mut dots = 0;
            let (entries, eof) = listing.read(offset, |name| {
                if is_dot_or_dotdot(name) {
                    // One of each, of a filesystem that lists them: more are not read on and
                    // on, as they take no room in the reply
                    dots += 1;
                    return dots <= 2;
                }
                estimate += 4 + 8 + 4 + name.len().next_multiple_of(4) + 200;
                candidates += 1;
                candidates == 1 || estimate <= maxcount
            })?;
            for DirEntry { name, cookie } in &entries {
                if is_dot_or_dotdot(name) {
                    continue;
                }
                // Nothing more of it reaches a client that gave it up, which may wait to read on
                // through the listing's handle
                if is_call_given_up() {
                    break 'listing false;
                }
                // Looking each entry up may take long: the client asks again for the rest
                if listed > 0 && started.elapsed() > READDIR_BUDGET {
                    break 'listing false;
                }
                // Past the last FUSE offsets that leave room for the reserved cookies, the
                // listing cannot go on
                let Some(cookie) = cookie.checked_add(2) else {
                    warn!("NFSv4 READDIR: the filesystem's directory offset {cookie} is too large");
                    return Err(NFS4ERR_IO.into());
                };
                let mut entry = Vec::new();
                entry.put_bool(true);
                entry.put_u64(cookie);
                entry.put_opaque(name);
                match self.fuse.lookup(dir, name) {
                    Ok(found) => {
                        self.put_fattr(&mut entry, found.nodeid, &found.attr, requested)?;
                    }
                    // Gone since it was listed
                    Err(libc::ENOENT) => continue,
                    // A name may be listed where it cannot be looked up, as in a directory
                    // that the caller may read but not search. It is listed without
                    // attributes, if the client asked to be told why
                    Err(errno) if requested.contains(FATTR4_RDATTR_ERROR) => {
                        put_rdattr_error(&mut entry, Status::of_errno(errno));
                    }
                    Err(errno) => return Err(errno.into()),
                }
                if fixed_size + (out.len() - start) + entry.len() > maxcount {
                    if listed == 0 {
                        return Err(NFS4ERR_TOOSMALL.into());
                    }
                    break 'listing false;
                }
                out.extend_from_slice(&entry);
                listed += 1;
            }
            // Every entry read may have gone before it was looked up. An answer with none
            // would be the directory's end: so on to those after them, if there are any
            let next = entries.last().map(|last| last.cookie);
            match next.filter(|next| *next != offset) {
                Some(next) if listed == 0 && !eof => offset = next,
                _ => break eof || listed == 0,
            }
            if is_call_given_up() {
                break 'listing false;
            }
            if started.elapsed() > READDIR_LIMIT {
                warn!("NFSv4 READDIR: the filesystem lists no entry that can be looked up");
                return Err(NFS4ERR_IO.into());
            }
        };
        Ok(eof)
    }
}
