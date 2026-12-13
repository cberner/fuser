//! Directories: their listings, which READDIRs read through

use std::time::Duration;

use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

use super::CALL;
use super::DIRENT_NAME_MAX;
use super::DirEntry;
use super::Fuse;
use super::FuseResult;
use super::OpenFile;
use super::READDIR_SIZE;
use super::handles::EvictedHandle;
use crate::ll::fuse_abi::fuse_dirent;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_read_in;

/// A listing of a directory, which a READDIR reads through an open of it: a new one, or the
/// one kept since the listing's last READDIR. Released once dropped, unless kept
#[derive(Debug)]
pub(crate) struct Listing<'a> {
    fuse: &'a Fuse,
    dir: u64,
    /// The cookie verifier that names it to its client
    pub(crate) id: u64,
    /// None where the filesystem has no opendir
    opened: Option<OpenFile>,
    keep: bool,
    /// The removals of its directory's id counted as it began: see `read`
    removals: u64,
}

impl Listing<'_> {
    /// Lists the directory from `cookie` on, while `accept` accepts each entry's name. Returns
    /// the entries, "." and ".." among them where the filesystem lists them, and whether they
    /// reach the end. The directory is locked meanwhile, as for getdents(2): see `lock_node`.
    /// One removed since the listing began fails with ESTALE once locked, as the kernel reads
    /// nothing of a dead directory, so that no handle of it is kept, even should the filesystem
    /// have given its id to a new directory since, or with ENOTDIR, should it have given the id
    /// to a node of another type: see `Fuse::check_dir`, `Fuse::note_node` and
    /// `Fuse::note_removed`. Once shut down, fails with ENOTCONN, asking nothing: see
    /// `ListingCache::close`
    pub(crate) fn read(
        &self,
        cookie: u64,
        accept: impl FnMut(&[u8]) -> bool,
    ) -> FuseResult<(Vec<DirEntry>, bool)> {
        let (fuse, dir) = (self.fuse, self.dir);
        let _lock = fuse.lock_node(dir)?;
        fuse.check_dir(dir)?;
        if fuse.removals(dir) != self.removals {
            return Err(libc::ESTALE);
        }
        let reading = self.opened.map(|_| fuse.0.listings.reading(self.id));
        let _reading = reading.transpose()?;
        fuse.read_dir_with(dir, self.opened, cookie, accept)
    }

    /// Keeps the handle once dropped, for the listing's next READDIR: see `Fuse::listing`
    pub(crate) fn keep(&mut self) {
        self.keep = true;
    }
}

impl Drop for Listing<'_> {
    fn drop(&mut self) {
        if self.opened.is_none() {
            return;
        }
        let release = self.fuse.release_listed();
        self.fuse.0.listings.done(self.id, self.keep, release);
    }
}

impl Fuse {
    /// The listing of `dir` that a client names by `verifier`, for a READDIR to read through.
    /// Through the kernel, one open serves every read of a directory stream, so a filesystem's
    /// offsets need hold within that open alone. So a listing's handle is kept from one READDIR
    /// to the next, and past its end, as a client reads a listing again from where its
    /// application has got to once it drops what it cached of it. A client keeps one verifier
    /// for each directory, that of the READDIR reply it took last: a handle is kept until a
    /// listing of its directory begun since is kept in its place (see `ListingCache::done`),
    /// the directory is removed, or its id given to another node (see `KnownNode::removals`),
    /// the handle goes unused for `LISTING_IDLE`, or 64 others read through more recently are
    /// kept. A listing whose handle is no longer kept, is in use by another READDIR (see
    /// `ListingCache::take`), or was opened by another user, is read through a new open, from
    /// the same offset, which must then hold from one open to the next, as for any NFS export. A
    /// verifier of 0, with which a listing starts, names none
    pub(crate) fn listing(&self, dir: u64, verifier: u64) -> FuseResult<Listing<'_>> {
        self.check_dir(dir)?;
        let removals = self.removals(dir);
        let caller = self.caller();
        let owner = (caller.uid, caller.gid);
        let call = CALL.with_borrow(Clone::clone);
        let listings = &self.0.listings;
        let kept = match verifier {
            0 => None,
            verifier => listings.take(verifier, dir, owner, &call)?,
        };
        let (id, opened) = match kept {
            Some(file) => (verifier, Some(file)),
            None => match self.open(fuse_opcode::FUSE_OPENDIR, dir, libc::O_RDONLY) {
                Ok(file) => {
                    let id = listings.insert(dir, owner, file, call).map_err(|file| {
                        // Shut down meanwhile
                        self.release(fuse_opcode::FUSE_RELEASEDIR, dir, file);
                        libc::ENOTCONN
                    })?;
                    (id, Some(file))
                }
                // As the kernel does, carry on without opening
                Err(libc::ENOSYS) => (listings.new_id(), None),
                Err(errno) => return Err(errno),
            },
        };
        Ok(Listing {
            fuse: self,
            dir,
            id,
            opened,
            keep: false,
            removals,
        })
    }

    /// Lists the directory through a new open of it, as `Listing::read` does
    #[cfg(test)]
    pub(crate) fn read_dir(
        &self,
        dir: u64,
        cookie: u64,
        accept: impl FnMut(&[u8]) -> bool,
    ) -> FuseResult<(Vec<DirEntry>, bool)> {
        self.listing(dir, 0)?.read(cookie, accept)
    }

    /// Releases the handles kept for listings that went unused for `idle`
    pub(crate) fn release_idle_listings(&self, idle: Duration) {
        self.0.listings.evict_idle(idle, self.release_listed());
    }

    /// Releases the handles of the listings of `dir`, which was removed, or whose id went to
    /// another node, as no client reads it on: those kept, and those that READDIRs read through
    /// once they are done
    pub(super) fn release_listings(&self, dir: u64) {
        self.0.listings.release_dir(dir, self.release_listed());
    }

    /// Releases each directory handle that the listings let go, as they hand it over: before
    /// they are unlocked, so that `close_listings` finds each one kept or released
    pub(super) fn release_listed(&self) -> impl Fn(EvictedHandle) + '_ {
        |EvictedHandle { node, file }| self.release(fuse_opcode::FUSE_RELEASEDIR, node, file)
    }

    /// `Listing::read`, through `opened`, with the directory locked
    fn read_dir_with(
        &self,
        dir: u64,
        opened: Option<OpenFile>,
        cookie: u64,
        mut accept: impl FnMut(&[u8]) -> bool,
    ) -> FuseResult<(Vec<DirEntry>, bool)> {
        let mut entries = Vec::new();
        let mut offset = cookie;
        let result = 'pages: loop {
            let mut arg = fuse_read_in::new_zeroed();
            arg.fh = opened.map_or(0, |opened| opened.fh);
            arg.offset = offset;
            arg.size = READDIR_SIZE;
            arg.flags = libc::O_RDONLY;
            let data = match self.call(fuse_opcode::FUSE_READDIR, dir, &[arg.as_bytes()]) {
                Ok(data) => data,
                Err(errno) => break Err(errno),
            };
            let start = offset;
            let mut remaining = &data[..];
            while let Ok((dirent, after)) = fuse_dirent::read_from_prefix(remaining) {
                let Some(name) = after.get(..dirent.namelen as usize) else {
                    break;
                };
                // As the kernel has it: a listing with a name that no entry could have is none
                let is_name = !name.is_empty()
                    && name.len() <= DIRENT_NAME_MAX
                    && !name.contains(&b'/')
                    && !name.contains(&0);
                if !is_name {
                    break 'pages Err(libc::EIO);
                }
                if !accept(name) {
                    break 'pages Ok(false);
                }
                entries.push(DirEntry {
                    name: name.to_vec(),
                    cookie: dirent.off,
                });
                offset = dirent.off;
                // Each entry is padded to 8 bytes
                let entry_size = (size_of::<fuse_dirent>() + name.len()).next_multiple_of(8);
                remaining = remaining.get(entry_size..).unwrap_or_default();
            }
            // The end, or no progress, which would otherwise loop forever
            if offset == start {
                break Ok(true);
            }
        };
        result.map(|eof| (entries, eof))
    }

    /// How many READDIRs wait for the handle of a listing right now
    #[cfg(test)]
    pub(crate) fn listing_waiters(&self) -> usize {
        self.0.listings.waiting()
    }
}
