//! File handles kept open for the reads and writes NFS clients make without an open of their
//! own, so that these do not each open and release the file.

use std::collections::HashMap;
use std::time::Duration;
use std::time::Instant;

use parking_lot::Mutex;

use super::Fuse;
use super::OpenFile;

#[derive(Debug)]
struct CachedHandle {
    /// Tells it from the node's others, as `fh` need not: a filesystem may answer every open
    /// with the same one
    id: u64,
    file: OpenFile,
    /// The uid and gid it was opened as: only their calls use it
    owner: (u32, u32),
    /// Reads and writes using it right now
    users: u32,
    last_used: Instant,
    /// Written through since it was last synced
    dirty: bool,
}

/// A handle taken out of the cache, to be released
#[derive(Debug)]
pub(super) struct EvictedHandle {
    pub(super) node: u64,
    pub(super) file: OpenFile,
}

#[derive(Debug, Default)]
struct Table {
    by_node: HashMap<u64, Vec<CachedHandle>>,
    last_id: u64,
    /// No handle is cached any more: those left are in use, each released by whoever uses
    /// it last
    closed: bool,
}

/// File handles kept open for I/O that names no open, by node
#[derive(Debug, Default)]
pub(super) struct HandleCache(Mutex<Table>);

/// A cached handle in use, which keeps it from being released until dropped: as idle, or as
/// the cache closes, after which the last to use it releases it
#[derive(Debug)]
pub(super) struct HandleGuard<'a> {
    /// Whose cache it is in, to release it through
    fuse: &'a Fuse,
    pub(super) node: u64,
    id: u64,
    pub(super) file: OpenFile,
}

impl HandleCache {
    /// A handle of `node` that `owner` opened and that can read, or write, if one is cached.
    /// `fuse` is whose cache this is, here as below
    pub(super) fn find<'a>(
        &self,
        fuse: &'a Fuse,
        node: u64,
        owner: (u32, u32),
        write: bool,
    ) -> Option<HandleGuard<'a>> {
        let mut table = self.0.lock();
        let cached = table.by_node.get_mut(&node)?.iter_mut().find(|cached| {
            let usable = if write {
                cached.file.writable()
            } else {
                cached.file.readable()
            };
            usable && cached.owner == owner
        })?;
        cached.users += 1;
        cached.last_used = Instant::now();
        Some(HandleGuard {
            fuse,
            node,
            id: cached.id,
            file: cached.file,
        })
    }

    /// Every cached handle of `node` that can write, whoever opened it
    pub(super) fn writable_handles<'a>(&self, fuse: &'a Fuse, node: u64) -> Vec<HandleGuard<'a>> {
        let mut table = self.0.lock();
        let handles = table.by_node.get_mut(&node).into_iter().flatten();
        handles
            .filter(|cached| cached.file.writable())
            .map(|cached| {
                cached.users += 1;
                HandleGuard {
                    fuse,
                    node,
                    id: cached.id,
                    file: cached.file,
                }
            })
            .collect()
    }

    /// Caches a handle that `owner` just opened, in use. Once closed, the cache takes none: it
    /// is handed back, to be released
    pub(super) fn insert<'a>(
        &self,
        fuse: &'a Fuse,
        node: u64,
        owner: (u32, u32),
        file: OpenFile,
    ) -> Result<HandleGuard<'a>, OpenFile> {
        let mut table = self.0.lock();
        if table.closed {
            return Err(file);
        }
        table.last_id += 1;
        let id = table.last_id;
        table.by_node.entry(node).or_default().push(CachedHandle {
            id,
            file,
            owner,
            users: 1,
            last_used: Instant::now(),
            dirty: false,
        });
        Ok(HandleGuard {
            fuse,
            node,
            id,
            file,
        })
    }

    /// The handles unused for `idle` that were written through since they were last synced,
    /// which are to be synced before they are let go. In use and still cached, so that whoever
    /// syncs the node meanwhile finds them too
    pub(super) fn idle_dirty<'a>(&self, fuse: &'a Fuse, idle: Duration) -> Vec<HandleGuard<'a>> {
        let mut table = self.0.lock();
        let mut guards = Vec::new();
        for (&node, handles) in &mut table.by_node {
            for cached in handles
                .iter_mut()
                .filter(|cached| cached.dirty && cached.idle(idle))
            {
                cached.users += 1;
                guards.push(HandleGuard {
                    fuse,
                    node,
                    id: cached.id,
                    file: cached.file,
                });
            }
        }
        guards
    }

    /// Takes out the handles unused for `idle` that hold nothing unsynced: returns them, to be
    /// released
    pub(super) fn evict_idle(&self, idle: Duration) -> Vec<EvictedHandle> {
        let mut evicted = Vec::new();
        self.0.lock().by_node.retain(|&node, handles| {
            handles.retain(|cached| {
                let stays = cached.dirty || !cached.idle(idle);
                if !stays {
                    evicted.push(cached.evicted(node));
                }
                stays
            });
            !handles.is_empty()
        });
        evicted
    }

    /// Closes the cache, which takes no more: returns the handles that no one is using, to be
    /// released. One in use, which the filesystem may be working through, is released by
    /// whoever uses it last, once done: see `HandleGuard`
    pub(super) fn close(&self) -> Vec<EvictedHandle> {
        let mut table = self.0.lock();
        table.closed = true;
        let mut unused = Vec::new();
        table.by_node.retain(|&node, handles| {
            handles.retain(|cached| {
                if cached.users == 0 {
                    unused.push(cached.evicted(node));
                }
                cached.users > 0
            });
            !handles.is_empty()
        });
        unused
    }
}

impl Table {
    /// The handle `id` of `node`, if still cached
    fn cached(&mut self, node: u64, id: u64) -> Option<&mut CachedHandle> {
        let handles = self.by_node.get_mut(&node)?;
        handles.iter_mut().find(|cached| cached.id == id)
    }

    /// Takes a handle out, to be released
    fn evict(&mut self, node: u64, id: u64) -> Option<EvictedHandle> {
        let handles = self.by_node.get_mut(&node)?;
        let index = handles.iter().position(|cached| cached.id == id)?;
        let evicted = handles.remove(index).evicted(node);
        if handles.is_empty() {
            self.by_node.remove(&node);
        }
        Some(evicted)
    }
}

impl CachedHandle {
    /// Whether no one has used it for `idle`
    fn idle(&self, idle: Duration) -> bool {
        self.users == 0 && self.last_used.elapsed() >= idle
    }

    fn evicted(&self, node: u64) -> EvictedHandle {
        EvictedHandle {
            node,
            file: self.file,
        }
    }
}

impl HandleGuard<'_> {
    /// Notes whether something written through the handle has yet to be synced. A write says
    /// so once it is done, and a sync says not before it starts: so what is written meanwhile
    /// still counts
    pub(super) fn set_dirty(&self, dirty: bool) {
        self.update(|cached| cached.dirty = dirty);
    }

    /// Takes the handle out of the cache: returns it, to be released. Unless someone else is
    /// using it, or wrote through it since it was last synced: it then stays cached
    pub(super) fn evict(self) -> Option<EvictedHandle> {
        let mut table = self.fuse.0.handles.0.lock();
        let cached = table.cached(self.node, self.id)?;
        if cached.users > 1 || cached.dirty {
            return None;
        }
        // Dropped with the table unlocked again, and finding nothing cached to change
        table.evict(self.node, self.id)
    }

    /// Changes the handle's entry in the cache, unless it was taken out meanwhile
    fn update(&self, change: impl FnOnce(&mut CachedHandle)) {
        if let Some(cached) = self.fuse.0.handles.0.lock().cached(self.node, self.id) {
            change(cached);
        }
    }
}

impl Drop for HandleGuard<'_> {
    fn drop(&mut self) {
        let mut table = self.fuse.0.handles.0.lock();
        let closed = table.closed;
        let Some(cached) = table.cached(self.node, self.id) else {
            return;
        };
        cached.users -= 1;
        cached.last_used = Instant::now();
        if !closed || cached.users > 0 {
            return;
        }
        // Closed while in use, and this used it last: the filesystem has answered whatever
        // it was asked through it
        let evicted = table.evict(self.node, self.id);
        drop(table);
        if let Some(EvictedHandle { node, file }) = evicted {
            self.fuse.close_file_no_wait(node, file);
        }
    }
}
