//! Names: the requests that look up, make, link, rename and remove entries

use zerocopy::IntoBytes;

use super::Fuse;
use super::FuseResult;
use super::S_IFDIR;
use super::S_IFLNK;
use super::S_IFMT;
use super::S_ISVTX;
use super::check_entry;
use super::decode;
use super::nodes::Answer;
use crate::ll::fuse_abi::fuse_attr;
use crate::ll::fuse_abi::fuse_entry_out;
use crate::ll::fuse_abi::fuse_link_in;
use crate::ll::fuse_abi::fuse_mkdir_in;
use crate::ll::fuse_abi::fuse_mknod_in;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_rename_in;

impl Fuse {
    /// Sends a request that is answered with an entry in `dir`, noting the node's type: a LOOKUP,
    /// or one that makes the entry, with `dir` locked, of a node of the type `made`: a new node,
    /// unless a LINK makes it. An entry of another type fails with EIO, as the kernel fails it,
    /// and is not noted
    fn call_for_entry(
        &self,
        opcode: fuse_opcode,
        dir: u64,
        made: Option<u32>,
        args: &[&[u8]],
    ) -> FuseResult<fuse_entry_out> {
        let links = matches!(opcode, fuse_opcode::FUSE_LINK);
        let (sent, reply) = self.call_numbered(opcode, dir, args)?;
        let entry: fuse_entry_out = decode(&reply)?;
        check_entry(&entry, made.is_none())?;
        let answer = match made {
            None => Answer::Found { dir, sent },
            Some(file_type) if entry.attr.mode & S_IFMT != file_type => return Err(libc::EIO),
            Some(_) if links => Answer::Moved { dir },
            Some(_) => Answer::Made { dir },
        };
        self.note_node(entry.nodeid, &entry.attr, answer);
        self.track_attr(entry.nodeid, &entry.attr, sent);
        Ok(entry)
    }

    /// Sends a request that makes an entry in `dir`, which is locked meanwhile, of a node of the
    /// type `file_type`
    fn make_entry(
        &self,
        opcode: fuse_opcode,
        dir: u64,
        file_type: u32,
        args: &[&[u8]],
    ) -> FuseResult<fuse_entry_out> {
        self.check_dir(dir)?;
        let _lock = self.lock_dir(dir)?;
        self.call_for_entry(opcode, dir, Some(file_type), args)
    }

    /// Looks `name` up in `dir`, which must be a directory that was not removed: see
    /// `check_dir`. It is not locked, as the kernel locks a directory for lookups only as one
    /// that they share. So a lookup that comes as the directory is being removed may still
    /// reach the filesystem, which then finds nothing in it
    pub(crate) fn lookup(&self, dir: u64, name: &[u8]) -> FuseResult<fuse_entry_out> {
        self.check_dir(dir)?;
        self.call_for_entry(fuse_opcode::FUSE_LOOKUP, dir, None, &[name, b"\0"])
    }

    /// Whether the caller may remove or rename the entry of `dir` whose attributes are
    /// `entry`. In a directory with the sticky bit only root may, the directory's owner and
    /// the entry's. The kernel checks so before it asks the filesystem, which may count on
    /// it. The directory must be locked, for the entry to stay the one checked. Only a
    /// directory seen with the bit is asked whether it has it, and whose it is: see
    /// `track_attr`
    fn check_sticky(&self, dir: u64, entry: &fuse_attr) -> FuseResult<()> {
        let uid = self.caller().uid;
        if uid == 0 || uid == entry.uid || !self.0.special_modes.lock().contains_key(&dir) {
            return Ok(());
        }
        // Asked anew, as what was seen may have changed since
        let attr = self.getattr(dir)?;
        let sticky = attr.mode & S_IFMT == S_IFDIR && attr.mode & S_ISVTX != 0;
        if sticky && uid != attr.uid {
            Err(libc::EPERM)
        } else {
            Ok(())
        }
    }

    pub(crate) fn mkdir(&self, dir: u64, name: &[u8], mode: u32) -> FuseResult<fuse_entry_out> {
        let arg = fuse_mkdir_in { mode, umask: 0 };
        let args = [arg.as_bytes(), name, b"\0"];
        self.make_entry(fuse_opcode::FUSE_MKDIR, dir, S_IFDIR, &args)
    }

    pub(crate) fn symlink(
        &self,
        dir: u64,
        name: &[u8],
        target: &[u8],
    ) -> FuseResult<fuse_entry_out> {
        let args = [name, b"\0", target, b"\0"];
        self.make_entry(fuse_opcode::FUSE_SYMLINK, dir, S_IFLNK, &args)
    }

    /// Makes a node of the type in `mode`: a regular file, or a special one
    pub(crate) fn mknod(
        &self,
        dir: u64,
        name: &[u8],
        mode: u32,
        rdev: u32,
    ) -> FuseResult<fuse_entry_out> {
        let arg = fuse_mknod_in {
            mode,
            rdev,
            umask: 0,
            padding: 0,
        };
        let args = [arg.as_bytes(), name, b"\0"];
        self.make_entry(fuse_opcode::FUSE_MKNOD, dir, mode & S_IFMT, &args)
    }

    /// Makes `name` in `dir` another name of `nodeid`, which a directory cannot have, and which
    /// is to stay of its type. The node is locked along with the directory (see `entry_node`),
    /// and its attributes asked for then, whose type it is taken for: while the locks were
    /// waited for, the node may have been removed, and its id given to another, even one that
    /// nothing here noted, as one the filesystem made itself. A directory fails with EPERM, and
    /// a node without links, as no name leads to it any more, with ENOENT, as the kernel refuses
    /// to link such an inode, which a filesystem may free
    pub(crate) fn link(&self, nodeid: u64, dir: u64, name: &[u8]) -> FuseResult<fuse_entry_out> {
        if self.is_dir(nodeid) {
            return Err(libc::EPERM);
        }
        self.check_dir(dir)?;
        let file = self.entry_node(nodeid, false)?;
        let _lock = self.lock_dirs(&[dir], file.as_slice())?;
        let attr = self.getattr(nodeid)?;
        let file_type = attr.mode & S_IFMT;
        if file_type == S_IFDIR {
            return Err(libc::EPERM);
        }
        if attr.nlink == 0 {
            return Err(libc::ENOENT);
        }
        let arg = fuse_link_in { oldnodeid: nodeid };
        let args = [arg.as_bytes(), name, b"\0"];
        self.call_for_entry(fuse_opcode::FUSE_LINK, dir, Some(file_type), &args)
    }

    /// Removes the entry `name` of `dir`, if the caller may: see `check_sticky`. It is looked
    /// up for that, and to tell a directory, which FUSE removes with RMDIR, from a file. Its
    /// node is locked along with the directory (see `entry_node`), and a directory noted removed
    /// once it is: see `note_removed`
    pub(crate) fn remove(&self, dir: u64, name: &[u8]) -> FuseResult<()> {
        self.check_dir(dir)?;
        // The entry's node as last looked up, to lock along with the directory
        let mut entries = Vec::new();
        loop {
            let mut lock = self.lock_dirs(&[dir], &entries)?;
            let entry = self.lookup(dir, name)?;
            self.check_sticky(dir, &entry.attr)?;
            let is_dir = entry.attr.mode & S_IFMT == S_IFDIR;
            entries = Vec::from_iter(self.entry_node(entry.nodeid, is_dir)?);
            if !lock.lock_also(&entries) {
                continue;
            }
            let opcode = if is_dir {
                fuse_opcode::FUSE_RMDIR
            } else {
                fuse_opcode::FUSE_UNLINK
            };
            // Locked, a directory found has the id, and is in `dir`, until it is removed
            let removals = is_dir.then(|| self.note_found_to_remove(entry.nodeid, dir));
            let removed = self.call(opcode, dir, &[name, b"\0"]).map(drop);
            if let Some(removals) = removals {
                self.note_removed(entry.nodeid, dir, removals, removed.is_ok());
            }
            return removed;
        }
    }

    /// Renames `from` in `from_dir` to `to` in `to_dir`, once checked as the kernel checks
    /// before it asks the filesystem: both are directories, a directory is not moved into
    /// itself or below, and what is renamed replaces only its like, a directory a directory and
    /// anything else anything but one. Two names of the same node are left as they are, unless
    /// the filesystem is case-insensitive (see `CASE_INSENSITIVE`) and they are not the same
    /// name in the same directory: as macOS's kernel does, the filesystem is then asked to
    /// rename, which replaces nothing. A directory with the sticky bit lets its entries go only
    /// to those it should. A directory moved to another one has its parent recorded anew, for
    /// "..". The node renamed, and one replaced, are locked along with the directories (see
    /// `entry_node`), and a directory replaced noted removed: see `note_removed`
    pub(crate) fn rename(
        &self,
        from_dir: u64,
        from: &[u8],
        to_dir: u64,
        to: &[u8],
    ) -> FuseResult<()> {
        self.check_dir(from_dir)?;
        self.check_dir(to_dir)?;
        let moves = from_dir != to_dir;
        let _moving = moves.then(|| self.start_moving()).transpose()?;
        // The nodes of the entries as last looked up, to lock along with the directories
        let mut entries = Vec::new();
        loop {
            let mut lock = self.lock_dirs(&[from_dir, to_dir], &entries)?;
            let source = self.lookup(from_dir, from)?;
            let is_dir = |attr: &fuse_attr| attr.mode & S_IFMT == S_IFDIR;
            let moved_dir = (moves && is_dir(&source.attr)).then_some(source.nodeid);
            if moved_dir.is_some_and(|moved_dir| self.is_within(to_dir, moved_dir)) {
                return Err(libc::EINVAL);
            }
            // What the rename would replace is removed by it
            let replaced = match self.lookup(to_dir, to) {
                Ok(replaced) => Some(replaced),
                Err(libc::ENOENT) => None,
                Err(errno) => return Err(errno),
            };
            // Two names of one node: the kernel leaves them as they are, as POSIX has it, unless
            // the filesystem is case-insensitive, when one may be the other in another case:
            // macOS's then asks the filesystem, unless they are the same name in the same
            // directory, and nothing is replaced
            let same_node = replaced
                .as_ref()
                .is_some_and(|replaced| replaced.nodeid == source.nodeid);
            if same_node && (!self.is_case_insensitive()? || (from_dir == to_dir && from == to)) {
                return Ok(());
            }
            self.check_sticky(from_dir, &source.attr)?;
            if let Some(replaced) = &replaced {
                match (is_dir(&source.attr), is_dir(&replaced.attr)) {
                    (true, false) => return Err(libc::ENOTDIR),
                    (false, true) => return Err(libc::EISDIR),
                    _ => self.check_sticky(to_dir, &replaced.attr)?,
                }
            }
            let replaced = replaced.filter(|_| !same_node);
            entries.clear();
            for entry in std::iter::once(&source).chain(&replaced) {
                entries.extend(self.entry_node(entry.nodeid, is_dir(&entry.attr))?);
            }
            if !lock.lock_also(&entries) {
                continue;
            }
            let arg = fuse_rename_in { newdir: to_dir };
            // Locked, a directory found has the id, and is in `to_dir`, until it is removed
            let removed = replaced
                .filter(|replaced| is_dir(&replaced.attr))
                .map(|replaced| replaced.nodeid)
                .map(|removed| (removed, self.note_found_to_remove(removed, to_dir)));
            let args = [arg.as_bytes(), from, b"\0", to, b"\0"];
            let renamed = self.call(fuse_opcode::FUSE_RENAME, from_dir, &args);
            if let Some((removed, removals)) = removed {
                self.note_removed(removed, to_dir, removals, renamed.is_ok());
            }
            renamed?;
            if let Some(moved_dir) = moved_dir {
                let moved = Answer::Moved { dir: to_dir };
                self.note_node(moved_dir, &source.attr, moved);
            }
            return Ok(());
        }
    }

    /// The target of a symbolic link
    pub(crate) fn readlink(&self, nodeid: u64) -> FuseResult<Vec<u8>> {
        self.call(fuse_opcode::FUSE_READLINK, nodeid, &[])
    }
}
