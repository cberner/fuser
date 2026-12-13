//! Node identity, directory lifetimes and the permissions needed between requests.

use std::collections::BTreeSet;
use std::collections::HashMap;

use super::Fuse;
use super::FuseResult;
use super::ROOT;
use super::S_IFDIR;
use super::S_IFMT;
use super::S_IFREG;
use super::S_ISGID;
use super::S_ISUID;
use super::S_ISVTX;
use crate::ll::fuse_abi::fuse_attr;

#[derive(Debug, Default)]
pub(super) struct Nodes {
    known: HashMap<u64, KnownNode>,
    /// Last request sent before each outstanding attribute or entry request.
    observing: Vec<u64>,
    /// Ordinary files need an ordering record only until earlier replies have
    /// arrived. NFS sends no FORGET, so retaining every file would be unbounded.
    temporary: BTreeSet<(u64, u64)>,
}

#[derive(Debug, Clone, Copy)]
struct KnownNode {
    file_type: u32,
    dir: Option<u64>,
    /// The request up to which observations are superseded.
    sent: u64,
    privileged: bool,
    sticky_owner: Option<u32>,
    lifetime: Lifetime,
    /// A listing belongs to this generation even if its node ID is reused.
    removals: u64,
}

#[derive(Debug, Clone, Copy)]
enum Lifetime {
    Live,
    /// The last request sent when the parent was locked. A subsequent
    /// LOOKUP in another parent proves reuse, even before removal completes.
    Removing {
        locked: u64,
    },
    Removed {
        locked: u64,
    },
}

impl KnownNode {
    fn removed(self) -> bool {
        matches!(self.lifetime, Lifetime::Removed { .. })
    }

    fn temporary(self) -> bool {
        self.file_type == S_IFREG && !self.privileged && self.removals == 0
    }
}

pub(super) struct Observation<'a> {
    fuse: &'a Fuse,
    before: u64,
}

impl Drop for Observation<'_> {
    fn drop(&mut self) {
        let mut nodes = self.fuse.0.nodes.lock();
        let index = nodes
            .observing
            .iter()
            .position(|&id| id == self.before)
            .unwrap();
        nodes.observing.swap_remove(index);
        let oldest = nodes.observing.iter().copied().min().unwrap_or(u64::MAX);
        while let Some(&(sent, id)) = nodes.temporary.first() {
            if sent > oldest {
                break;
            }
            nodes.temporary.pop_first();
            nodes.known.remove(&id);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Answer {
    Attributes {
        sent: u64,
    },
    Found {
        dir: u64,
        sent: u64,
    },
    Made {
        dir: u64,
        sent: u64,
    },
    /// RENAME returns no attributes. Its source was looked up before the move.
    Moved {
        dir: u64,
    },
}

impl Fuse {
    /// Register before submission, including for LOOKUP where the ID is unknown.
    pub(super) fn observe(&self) -> Observation<'_> {
        let mut nodes = self.0.nodes.lock();
        let before = self.0.transport.last_unique();
        nodes.observing.push(before);
        Observation { fuse: self, before }
    }

    pub(super) fn privileged(&self, id: u64) -> bool {
        self.0
            .nodes
            .lock()
            .known
            .get(&id)
            .is_some_and(|node| node.privileged)
    }

    pub(super) fn sticky_owner(&self, id: u64) -> Option<u32> {
        self.0.nodes.lock().known.get(&id)?.sticky_owner
    }

    /// Apply type and permission changes under one ordering check. A namespace
    /// mutation also supersedes lookups sent while its parent was locked.
    pub(super) fn note_node(&self, nodeid: u64, attr: &fuse_attr, answer: Answer) {
        let mut nodes = self.0.nodes.lock();
        let known = nodes.known.get(&nodeid).copied();
        let (dir, sent) = match answer {
            Answer::Attributes { sent } => (None, sent),
            Answer::Found { dir, sent } | Answer::Made { dir, sent } => (Some(dir), sent),
            Answer::Moved { dir } => (Some(dir), 0),
        };
        let file_type = attr.mode & S_IFMT;
        let mutation = matches!(answer, Answer::Made { .. } | Answer::Moved { .. });
        let reuse = known.is_some_and(|old| {
            let locked = match old.lifetime {
                Lifetime::Live => return false,
                Lifetime::Removing { locked } | Lifetime::Removed { locked } => locked,
            };
            sent > locked && (old.file_type != file_type || (dir.is_some() && dir != old.dir))
        });
        if !mutation && !reuse && known.is_some_and(|old| sent <= old.sent) {
            return;
        }

        let same_type = known.filter(|old| old.file_type == file_type);
        // Attributes alone cannot revive a removed directory or date its removal.
        if dir.is_none() && same_type.is_some_and(KnownNode::removed) {
            return;
        }
        // A LOOKUP may have identified the new directory before MKDIR replied.
        // Retire the old generation once, at the first proof of replacement.
        let replaced = known.is_some_and(|old| {
            let made_elsewhere = matches!(answer, Answer::Made { .. }) && dir != old.dir;
            old.file_type == S_IFDIR
                && !old.removed()
                && (reuse || made_elsewhere || file_type != S_IFDIR)
        });
        let mut node = KnownNode {
            file_type,
            dir,
            sent,
            privileged: file_type == S_IFREG && attr.mode & (S_ISUID | S_ISGID) != 0,
            sticky_owner: (file_type == S_IFDIR && attr.mode & S_ISVTX != 0).then_some(attr.uid),
            lifetime: Lifetime::Live,
            removals: known.map_or(0, |old| old.removals) + u64::from(replaced),
        };
        if let Some(old) = same_type.filter(|old| !replaced && !old.removed()) {
            node.dir = dir.or(old.dir);
            node.lifetime = old.lifetime;
            if mutation && sent <= old.sent {
                node.privileged = old.privileged;
                node.sticky_owner = old.sticky_owner;
            }
        }
        if mutation || (reuse && replaced) {
            node.sent = self.0.transport.last_unique();
        } else if let Some(old) = known {
            node.sent = sent.max(old.sent);
        }
        if let Some(old) = known.filter(|old| old.temporary()) {
            nodes.temporary.remove(&(old.sent, nodeid));
        }
        if node.temporary() {
            if nodes.observing.len() == 1 {
                // No other reply can arrive late. The default is a plain file.
                nodes.known.remove(&nodeid);
                return;
            }
            nodes.temporary.insert((node.sent, nodeid));
        }
        nodes.known.insert(nodeid, node);
        if replaced {
            self.release_listings(nodeid);
        }
    }

    /// RMDIR and a replacing RENAME hold both the parent and child locked.
    /// Only the lifetime marked here can be retired by this request.
    pub(super) fn with_removal(
        &self,
        removed: Option<(u64, u64)>,
        locked: u64,
        send: impl FnOnce() -> FuseResult<Vec<u8>>,
    ) -> FuseResult<()> {
        let Some((node, parent)) = removed else {
            return send().map(drop);
        };
        if let Some(old) = self.0.nodes.lock().known.get_mut(&node) {
            if old.file_type == S_IFDIR && !old.removed() {
                old.dir = Some(parent);
                old.lifetime = Lifetime::Removing { locked };
            }
        }
        let result = send().map(drop);
        let mut nodes = self.0.nodes.lock();
        let pending = |old: &&mut KnownNode| matches!(old.lifetime, Lifetime::Removing { .. });
        let Some(old) = nodes.known.get_mut(&node).filter(pending) else {
            return result;
        };
        if result.is_ok() {
            old.lifetime = Lifetime::Removed { locked };
            old.removals += 1;
            old.sent = self.0.transport.last_unique();
            self.release_listings(node);
        } else {
            old.lifetime = Lifetime::Live;
        }
        result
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
        let known = self.0.nodes.lock().known.get(&nodeid).copied();
        known.map_or(S_IFREG, |known| known.file_type)
    }

    /// Fails with ENOTDIR unless the node is a directory, and with ESTALE if it was removed (see
    /// `with_removal`): the filesystem is asked of the entries of directories only, and not of
    /// removed ones, as the kernel asks. The kernel's error would be ENOENT, which a client
    /// takes for a name that is not there: a removed directory's handle is stale, rather
    pub(super) fn check_dir(&self, nodeid: u64) -> FuseResult<()> {
        if nodeid == ROOT {
            return Ok(());
        }
        let known = self.0.nodes.lock().known.get(&nodeid).copied();
        match known.filter(|known| known.file_type == S_IFDIR) {
            Some(known) if known.removed() => Err(libc::ESTALE),
            Some(_) => Ok(()),
            None => Err(libc::ENOTDIR),
        }
    }

    /// How often a directory with the id `dir` went: see `KnownNode::removals`
    pub(super) fn removals(&self, dir: u64) -> u64 {
        let known = self.0.nodes.lock().known.get(&dir).copied();
        known.map_or(0, |known| known.removals)
    }

    /// The directory that a directory's entry is in, as noted from what the filesystem answered
    /// (see `note_node`): its "..", which the filesystem is not asked for, as the kernel does not
    /// ask. The root is its own. A removed directory keeps the one it was removed from, as the
    /// kernel's does
    pub(crate) fn parent(&self, dir: u64) -> FuseResult<u64> {
        if dir == ROOT {
            return Ok(ROOT);
        }
        let known = self.0.nodes.lock().known.get(&dir).copied();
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
        for _ in 0..=nodes.known.len() {
            if dir == ancestor {
                return true;
            }
            if dir == ROOT {
                return false;
            }
            match nodes.known.get(&dir) {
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
