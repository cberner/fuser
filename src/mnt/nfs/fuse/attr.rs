//! Attributes, and what the kernel does by them: access checks, and taking privileges away

use std::sync::atomic::Ordering;

use zerocopy::FromZeros;
use zerocopy::IntoBytes;

use super::super::transport::Caller;
use super::Fuse;
use super::FuseResult;
use super::S_IFDIR;
use super::S_IFMT;
use super::S_IFREG;
use super::S_ISGID;
use super::S_ISUID;
use super::S_ISVTX;
use super::S_IXGRP;
use super::check_attr;
use super::decode;
use super::nodes::Answer;
use crate::SessionACL;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::fuse_abi::fuse_access_in;
use crate::ll::fuse_abi::fuse_attr;
use crate::ll::fuse_abi::fuse_attr_out;
use crate::ll::fuse_abi::fuse_getattr_in;
use crate::ll::fuse_abi::fuse_kstatfs;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_setattr_in;
use crate::ll::fuse_abi::fuse_statfs_out;

impl Fuse {
    pub(crate) fn getattr(&self, nodeid: u64) -> FuseResult<fuse_attr> {
        let arg = fuse_getattr_in::new_zeroed();
        let (sent, reply) =
            self.call_numbered(fuse_opcode::FUSE_GETATTR, nodeid, &[arg.as_bytes()])?;
        let out: fuse_attr_out = decode(&reply)?;
        check_attr(&out.attr)?;
        self.note_node(nodeid, &out.attr, Answer::Attributes { sent });
        self.track_attr(nodeid, &out.attr, sent);
        Ok(out.attr)
    }

    /// Sets attributes, with the node locked: see `lock_node`. A change of owner, or of size by
    /// anyone but root, takes a file's privileges away, unless it sets the mode itself, which
    /// is then the one the file is to have
    pub(crate) fn setattr(&self, nodeid: u64, mut arg: fuse_setattr_in) -> FuseResult<fuse_attr> {
        let _lock = self.lock_node(nodeid)?;
        let valid = FattrFlags::from_bits_retain(arg.valid);
        let chown = valid.intersects(FattrFlags::FATTR_UID | FattrFlags::FATTR_GID);
        let truncate = valid.contains(FattrFlags::FATTR_SIZE) && self.caller().uid != 0;
        if (chown || truncate) && !valid.contains(FattrFlags::FATTR_MODE) {
            // The mode without them is set along with the change, as the kernel does
            if let Some(mode) = self.without_privileges(nodeid)? {
                arg.valid |= FattrFlags::FATTR_MODE.bits();
                arg.mode = mode;
            }
        }
        self.send_setattr(nodeid, &arg)
    }

    fn send_setattr(&self, nodeid: u64, arg: &fuse_setattr_in) -> FuseResult<fuse_attr> {
        let (sent, reply) =
            self.call_numbered(fuse_opcode::FUSE_SETATTR, nodeid, &[arg.as_bytes()])?;
        let out: fuse_attr_out = decode(&reply)?;
        check_attr(&out.attr)?;
        self.note_node(nodeid, &out.attr, Answer::Attributes { sent });
        self.track_attr(nodeid, &out.attr, sent);
        Ok(out.attr)
    }

    /// Notes whether attributes that the filesystem just answered, to the request `sent`,
    /// have a mode bit that a later check goes by: a file's set-user-ID or set-group-ID bit,
    /// which a change to the file may take away, or a directory's sticky bit. The kernel has
    /// these in its cache of attributes, which takes none older than those it has. Here
    /// answers are noted in any order, as threads come to them, and a filesystem may answer a
    /// request before one sent earlier. So a bit seen is always noted, and the check then
    /// asks the node anew: a note that no longer holds costs that request, and no more. And
    /// attributes without one take the note away only if their request was sent after the
    /// bit was last noted: sent before, it may have been answered before the node had the bit
    pub(super) fn track_attr(&self, nodeid: u64, attr: &fuse_attr, sent: u64) {
        let file_type = attr.mode & S_IFMT;
        let privileged = file_type == S_IFREG && attr.mode & (S_ISUID | S_ISGID) != 0;
        let sticky = file_type == S_IFDIR && attr.mode & S_ISVTX != 0;
        if privileged || sticky {
            let noted = self.0.transport.last_unique();
            self.0.special_modes.lock().insert(nodeid, noted);
            return;
        }
        let mut special = self.0.special_modes.lock();
        if special.get(&nodeid).is_some_and(|noted| sent > *noted) {
            special.remove(&nodeid);
        }
    }

    /// The mode of a file without the privileges that a change by the caller takes away: its
    /// set-user-ID bit, and its set-group-ID bit if the file is group-executable, or the
    /// caller neither root nor of its group. None if it has none of these, which is so of all
    /// but the files seen with such a bit: see `track_attr`
    fn without_privileges(&self, nodeid: u64) -> FuseResult<Option<u32>> {
        if !self.0.special_modes.lock().contains_key(&nodeid) {
            return Ok(None);
        }
        // Asked anew, as what was seen may have changed since
        let attr = self.getattr(nodeid)?;
        let caller = self.caller();
        let outside_group = caller.uid != 0 && caller.gid != attr.gid;
        let mut cleared = attr.mode & S_ISUID;
        if attr.mode & S_IXGRP != 0 || outside_group {
            cleared |= attr.mode & S_ISGID;
        }
        let regular = attr.mode & S_IFMT == S_IFREG;
        Ok((regular && cleared != 0).then_some(attr.mode & 0o7777 & !cleared))
    }

    /// Has a write by the caller take the file's privileges away, unless the caller is root:
    /// by a change of mode made as the caller, which a filesystem may refuse one who is not the
    /// file's owner, failing the write
    pub(super) fn kill_priv_for_write(&self, nodeid: u64) -> FuseResult<()> {
        if self.caller().uid == 0 {
            return Ok(());
        }
        if let Some(mode) = self.without_privileges(nodeid)? {
            let mut arg = fuse_setattr_in::new_zeroed();
            arg.valid = FattrFlags::FATTR_MODE.bits();
            arg.mode = mode;
            self.send_setattr(nodeid, &arg)?;
        }
        Ok(())
    }

    pub(crate) fn statfs(&self, nodeid: u64) -> FuseResult<fuse_kstatfs> {
        let out: fuse_statfs_out = decode(&self.call(fuse_opcode::FUSE_STATFS, nodeid, &[])?)?;
        Ok(out.st)
    }

    /// Whether the filesystem grants the caller `mask` (R_OK, W_OK or X_OK) on a node, through
    /// FUSE_ACCESS. A filesystem without it grants everything, and is not asked again, as the
    /// kernel does: to those whose requests the session answers, as it is the session that
    /// refuses the others, before the filesystem is asked
    pub(crate) fn access(&self, nodeid: u64, mask: i32) -> FuseResult<bool> {
        if self.0.no_access.load(Ordering::Relaxed) {
            return Ok(self.session_answers(self.caller()));
        }
        let arg = fuse_access_in { mask, padding: 0 };
        match self.call(fuse_opcode::FUSE_ACCESS, nodeid, &[arg.as_bytes()]) {
            Ok(_) => Ok(true),
            Err(libc::EACCES | libc::EPERM | libc::EROFS) => Ok(false),
            Err(libc::ENOSYS) => {
                self.0.no_access.store(true, Ordering::Relaxed);
                Ok(true)
            }
            Err(errno) => Err(errno),
        }
    }

    /// Whether the session answers what `caller` asks of the filesystem, rather than refuse
    /// it: anyone's requests, or only its owner's, and perhaps root's
    fn session_answers(&self, caller: Caller) -> bool {
        let is_owner = caller.uid == self.0.caller.uid;
        match self.0.acl {
            SessionACL::All => true,
            SessionACL::RootAndOwner => is_owner || caller.uid == 0,
            SessionACL::Owner => is_owner,
        }
    }
}
