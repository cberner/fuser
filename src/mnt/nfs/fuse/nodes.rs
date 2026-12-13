//! What is known of each node from what the filesystem answered of it, as the kernel knows
//! it from its inode: its type, where it is, and whether it was removed

use super::Fuse;
use super::FuseResult;
use super::ROOT;
use super::S_IFDIR;
use super::S_IFMT;
use super::S_IFREG;
use crate::ll::fuse_abi::fuse_attr;

/// What the kernel knows of a node from its inode, of one that the filesystem answered was not a
/// regular file: see `Fuse::note_node`
#[derive(Debug, Clone, Copy)]
pub(super) struct KnownNode {
    /// Of `S_IFMT`: a regular file's only where the node was known as another type
    file_type: u32,
    /// The directory that the last entry answered of it is in, unless only attributes were
    /// answered of it since it became of this type: of a directory, its parent, for "..",
    /// which FUSE filesystems need not answer. Of a directory being removed, the one that the
    /// request found it in (see `Fuse::note_found_to_remove`), and once noted removed, the one
    /// it was removed from
    dir: Option<u64>,
    /// The `unique` of the request whose answer this is, or the last one sent once the request
    /// that made, moved or removed an entry of it was answered: see `Answer`. Of a directory
    /// noted removed, the last one sent once that was, whatever attributes were answered since
    sent: u64,
    /// Of a directory: removed, by RMDIR or by a RENAME over it, so that nothing more is asked of
    /// its entries: see `Fuse::note_removed`
    removed: bool,
    /// Of a directory: a request that has `dir` locked is removing it, and is yet to be
    /// answered: see `Fuse::note_found_to_remove`. Until it is, the directory does not leave
    /// `dir`, so one found elsewhere is another, given its id
    removing: bool,
    /// How many directories with this id went: each counted as it was noted removed, or as
    /// another node was noted to have its id, should that come first (see `Fuse::note_node`).
    /// Kept on for the nodes given the id since. It tells a removal whether the directory it
    /// found still has the id (see `Fuse::note_removed`), and a listing whether its directory
    /// went since it began (see `Listing::read`)
    removals: u64,
}

/// An answer of the filesystem's that says what a node is: see `Fuse::note_node`
#[derive(Debug, Clone, Copy)]
pub(super) enum Answer {
    /// Its attributes, which do not say where it is, answered to the request `sent`
    Attributes { sent: u64 },
    /// An entry of it in `dir`, answered to the LOOKUP `sent`
    Found { dir: u64, sent: u64 },
    /// The node made in `dir`, by a request that had `dir` locked: a new one, whatever is known
    /// of its id, but for a directory found in `dir`, which is the one made, found before the
    /// request was answered
    Made { dir: u64 },
    /// An entry of it in `dir` that a request made with `dir` locked, of a node that there was:
    /// moved there, or linked
    Moved { dir: u64 },
}

impl Fuse {
    /// Notes the type of a node that the filesystem answered an entry or attributes of, and the
    /// directory that an entry of it is in. The type answered to the request sent last holds, as
    /// the kernel takes a node whose type changed for a new one: a filesystem may give a removed
    /// node's id to a new node. Answers are noted in any order, as threads come to them, so one
    /// to a request sent before that of the answer noted, which may be of the node that had the
    /// id before, is not taken, as the kernel takes no attributes older than those it has. An
    /// entry made or moved counts as answered to the request sent last when it is noted, as does
    /// a directory's removal: see `Answer` and `note_removed`. A directory goes, for its
    /// listings and for a removal of it yet to be noted, once another node is noted to have its
    /// id: one of another type, one made elsewhere than it was found, which is new, or one
    /// found elsewhere than it is being removed from
    pub(super) fn note_node(&self, nodeid: u64, attr: &fuse_attr, answer: Answer) {
        if nodeid == ROOT {
            return;
        }
        let (dir, sent, latest) = match answer {
            Answer::Attributes { sent } => (None, sent, false),
            Answer::Found { dir, sent } => (Some(dir), sent, false),
            Answer::Made { dir } | Answer::Moved { dir } => {
                (Some(dir), self.0.transport.last_unique(), true)
            }
        };
        let file_type = attr.mode & S_IFMT;
        let mut nodes = self.0.nodes.lock();
        let known = nodes.get(&nodeid).copied();
        if !latest && known.is_some_and(|known| sent <= known.sent) {
            return;
        }
        // A regular file is recorded only over a record of another type, to tell the answers to
        // requests sent before by: NFS forgets no node, so a record of every file would be kept
        // for good
        if file_type == S_IFREG && known.is_none() {
            return;
        }
        // Attributes do not say where a node is, nor whether it was removed: what was known
        // holds, unless it is another node. Of a directory noted removed, so does when that was,
        // as they may be of the removed one: only an entry answered to a request sent since is
        // of a new one given its id
        if let Some(known) = known.filter(|known| known.file_type == file_type && dir.is_none()) {
            let sent = if known.removed { known.sent } else { sent };
            nodes.insert(nodeid, KnownNode { sent, ..known });
            return;
        }
        // Another node than the one known has the id: one of another type, or one made. Not one
        // made where the directory known was found, though: that is the one made, which a
        // LOOKUP found before the request that made it was answered. A directory removed from
        // there would have been noted so by then, as its removal has `dir` locked too. Or a
        // directory found elsewhere than the one known is being removed from: this answer is to
        // a request sent since that was locked, or it would not be taken over what the removal
        // found. So a directory known went, unless it was noted removed, which counted it
        let went = known.is_some_and(|known| {
            let elsewhere = known.dir != dir;
            let made = matches!(answer, Answer::Made { .. }) && elsewhere;
            let found = matches!(answer, Answer::Found { .. }) && known.removing && elsewhere;
            let another = made || found || known.file_type != file_type;
            another && known.file_type == S_IFDIR && !known.removed
        });
        let node = KnownNode {
            file_type,
            dir,
            sent,
            removed: false,
            // Found again where it is being removed from, it still is
            removing: !went && known.is_some_and(|known| known.removing && known.dir == dir),
            removals: known.map_or(0, |known| known.removals) + u64::from(went),
        };
        nodes.insert(nodeid, node);
        if went {
            // With `nodes` still locked, as in `note_removed`
            self.release_listings(nodeid);
        }
        drop(nodes);
    }

    /// Notes that the filesystem answered the request that was to remove the directory `node`
    /// from `dir`, an RMDIR or a RENAME over it, sent with both locked: the directory is no
    /// longer being removed (see `note_found_to_remove`), and is `removed`, unless the request
    /// failed. The kernel marks a directory dead as it removes it, and asks nothing more of its
    /// entries: `check_dir` refuses it likewise. The removal counts as answered to the request
    /// sent last, so that only an entry answered to a request sent since takes its id for a new
    /// directory. The id's removals are counted, and the handles of its listings released, as
    /// no client reads the directory on, at once under the lock that READDIRs check the
    /// directory under: a READDIR that began before reads nothing more, even one too late for
    /// the release to find, and one that begins after takes none of them (see `Listing::read`).
    /// Unless another node was noted to have its id meanwhile, and the id's record and listings
    /// are that node's since. One that the directory went for, by the `removals` that the id
    /// had when the request found it (see `note_found_to_remove`), which counted it, and
    /// released the handles, then. Or a directory elsewhere than in `dir`, which the one
    /// removed did not leave while the request had `dir` locked
    pub(super) fn note_removed(&self, node: u64, dir: u64, removals: u64, removed: bool) {
        let mut nodes = self.0.nodes.lock();
        let found = |known: &&mut KnownNode| {
            let live = known.file_type == S_IFDIR && !known.removed;
            live && known.removals == removals && known.dir == Some(dir)
        };
        let Some(known) = nodes.get_mut(&node).filter(found) else {
            return;
        };
        known.removing = false;
        if !removed {
            return;
        }
        known.removed = true;
        known.removals += 1;
        known.dir = Some(dir);
        known.sent = self.0.transport.last_unique();
        // With `nodes` still locked
        self.release_listings(node);
        drop(nodes);
    }

    /// Whether the node is a directory: the root, or one the filesystem answered was one (see
    /// `note_node`)
    pub(crate) fn is_dir(&self, nodeid: u64) -> bool {
        self.file_type(nodeid) == S_IFDIR
    }

    /// The node's type, of `S_IFMT`, as the filesystem answered it, in an entry or with
    /// attributes, to the request sent last: see `note_node`. The kernel asks a filesystem for
    /// data, locks and a size of regular files alone, and for the target of symlinks alone, by
    /// the type its inode has. A node nothing was answered of, which only a handle a client made
    /// up could name, is taken for a regular file
    pub(crate) fn file_type(&self, nodeid: u64) -> u32 {
        if nodeid == ROOT {
            return S_IFDIR;
        }
        let known = self.0.nodes.lock().get(&nodeid).copied();
        known.map_or(S_IFREG, |known| known.file_type)
    }

    /// Fails with ENOTDIR unless the node is a directory, and with ESTALE if it was removed (see
    /// `note_removed`): the filesystem is asked of the entries of directories only, and not of
    /// removed ones, as the kernel asks. The kernel's error would be ENOENT, which a client
    /// takes for a name that is not there: a removed directory's handle is stale, rather
    pub(super) fn check_dir(&self, nodeid: u64) -> FuseResult<()> {
        if nodeid == ROOT {
            return Ok(());
        }
        let known = self.0.nodes.lock().get(&nodeid).copied();
        match known.filter(|known| known.file_type == S_IFDIR) {
            Some(known) if known.removed => Err(libc::ESTALE),
            Some(_) => Ok(()),
            None => Err(libc::ENOTDIR),
        }
    }

    /// How often a directory with the id `dir` went: see `KnownNode::removals`
    pub(super) fn removals(&self, dir: u64) -> u64 {
        let known = self.0.nodes.lock().get(&dir).copied();
        known.map_or(0, |known| known.removals)
    }

    /// Notes where a request that is about to remove the directory `node` found it: in `dir`,
    /// which it has locked, so the directory is there until it is removed, whatever was known
    /// of it, should the answer that found it not have been taken (see `note_node`). Returns
    /// the removals of its id till then. By both, `note_removed` tells whether the id is still
    /// that directory's once the request is answered. Until it is told so, whether the request
    /// removed the directory or failed, the directory is being removed, and one found
    /// elsewhere is another, given its id (see `note_node`)
    pub(super) fn note_found_to_remove(&self, node: u64, dir: u64) -> u64 {
        let mut nodes = self.0.nodes.lock();
        let Some(known) = nodes.get_mut(&node) else {
            return 0;
        };
        if known.file_type == S_IFDIR && !known.removed {
            known.dir = Some(dir);
            known.removing = true;
        }
        known.removals
    }

    /// The directory that a directory's entry is in, as noted from what the filesystem answered
    /// (see `note_node`): its "..", which the filesystem is not asked for, as the kernel does not
    /// ask. The root is its own. A removed directory keeps the one it was removed from, as the
    /// kernel's does
    pub(crate) fn parent(&self, dir: u64) -> FuseResult<u64> {
        if dir == ROOT {
            return Ok(ROOT);
        }
        let known = self.0.nodes.lock().get(&dir).copied();
        match known {
            Some(KnownNode {
                file_type: S_IFDIR,
                dir: Some(parent),
                ..
            }) => Ok(parent),
            // A directory by its attributes alone, which took the id of a node of another type:
            // where it is is not known, and a handle of that node, which is gone, names it too
            Some(KnownNode {
                file_type: S_IFDIR,
                dir: None,
                ..
            }) => Err(libc::ENOENT),
            _ => Err(libc::ENOTDIR),
        }
    }

    /// Whether `dir` is `ancestor`, or may be somewhere below it, by the parents recorded. Where
    /// a directory's parent is not known, it may be: so no move that might put a directory below
    /// itself is let through
    pub(super) fn is_within(&self, dir: u64, ancestor: u64) -> bool {
        let nodes = self.0.nodes.lock();
        let mut dir = dir;
        // No more steps than there are nodes, should the parents recorded go round
        for _ in 0..=nodes.len() {
            if dir == ancestor {
                return true;
            }
            if dir == ROOT {
                return false;
            }
            match nodes.get(&dir) {
                Some(KnownNode {
                    file_type: S_IFDIR,
                    dir: Some(parent),
                    ..
                }) => dir = *parent,
                _ => return true,
            }
        }
        true
    }
}
