//! Locks, which order the requests on a node as the kernel's lock of its inode does

use std::collections::HashSet;

use parking_lot::MutexGuard;

use super::CALL;
use super::Fuse;
use super::FuseResult;

/// What requests have locked, under one mutex, so that whoever waits for any of it is woken alike
#[derive(Debug, Default)]
pub(super) struct Locks {
    /// The nodes locked by the requests that are writing, syncing, changing, listing, renaming,
    /// linking or removing them: see `Fuse::lock_nodes`
    nodes: HashSet<u64>,
    /// A rename is moving an entry from one directory to another: see `Fuse::start_moving`
    moving: bool,
    /// How many requests wait for what is locked, for tests to tell when one does
    #[cfg(test)]
    waiting: usize,
}

/// A request's lock on the nodes it is writing, syncing, changing, listing, renaming, linking
/// or removing, until dropped
#[derive(Debug)]
pub(super) struct NodeLock<'a> {
    fuse: &'a Fuse,
    /// The nodes locked, one perhaps more than once
    nodes: Vec<u64>,
}

impl NodeLock<'_> {
    /// Locks those of `nodes` that this does not hold yet, should no other request have any of
    /// them locked. Else locks none, and returns false, as no request waits for a node while it
    /// holds one (see `Fuse::lock_nodes`): the caller is to drop this, lock these along with the
    /// rest, and look up anew the entries it locks them for
    pub(super) fn lock_also(&mut self, nodes: &[u64]) -> bool {
        let new: Vec<u64> = nodes
            .iter()
            .copied()
            .filter(|node| !self.nodes.contains(node))
            .collect();
        let mut locks = self.fuse.0.locks.lock();
        if new.iter().any(|node| locks.nodes.contains(node)) {
            return false;
        }
        locks.nodes.extend(&new);
        self.nodes.extend(new);
        true
    }
}

impl Drop for NodeLock<'_> {
    fn drop(&mut self) {
        let mut locks = self.fuse.0.locks.lock();
        for node in &self.nodes {
            locks.nodes.remove(node);
        }
        drop(locks);
        self.fuse.0.unlocked.notify_all();
    }
}

/// A rename's turn to move an entry from one directory to another, until dropped: see
/// `Fuse::start_moving`
#[derive(Debug)]
pub(super) struct Moving<'a> {
    fuse: &'a Fuse,
}

impl Drop for Moving<'_> {
    fn drop(&mut self) {
        self.fuse.0.locks.lock().moving = false;
        self.fuse.0.unlocked.notify_all();
    }
}

impl Fuse {
    /// Locks a directory for a request that changes its entries: see `lock_dirs`
    pub(super) fn lock_dir(&self, dir: u64) -> FuseResult<NodeLock<'_>> {
        self.lock_dirs(&[dir], &[])
    }

    /// Locks `dirs` for a request that changes their entries, along with `entries`, the nodes
    /// of the entries that it renames, links or removes (see `entry_node`): see `lock_nodes`.
    /// The directories must not have been removed (see `check_dir`), which is checked again
    /// once they are locked, as a request that removes a directory locks it
    pub(super) fn lock_dirs(&self, dirs: &[u64], entries: &[u64]) -> FuseResult<NodeLock<'_>> {
        let lock = self.lock_nodes(&[dirs, entries].concat())?;
        for dir in dirs {
            self.check_dir(*dir)?;
        }
        Ok(lock)
    }

    /// Locks `nodes`, some perhaps the same, once no other request has any of them locked, as
    /// the kernel locks their inodes. So the filesystem is asked to change a directory's
    /// entries by one request at a time, and what was checked of an entry before asking still
    /// holds when it is asked. No request waits for a node while it holds one, so that none
    /// waits for another that waits for it: what a request finds it is to lock once it holds
    /// nodes, it locks only if it is free (see `NodeLock::lock_also`). A rename that moves an
    /// entry to another directory waits for nodes in its turn to move, though (see
    /// `start_moving`), which no request that holds a node waits for. A call its client gives
    /// up on stops waiting: see `wait_while`
    fn lock_nodes(&self, nodes: &[u64]) -> FuseResult<NodeLock<'_>> {
        let mut locks = self.0.locks.lock();
        self.wait_while(&mut locks, |locks| {
            nodes.iter().any(|node| locks.nodes.contains(node))
        })?;
        locks.nodes.extend(nodes);
        let nodes = nodes.to_vec();
        Ok(NodeLock { fuse: self, nodes })
    }

    /// Locks a node for a request that writes or syncs it, changes its attributes or lists its
    /// entries, as the kernel locks an inode for write(2), fsync(2), a change of attributes or
    /// getdents(2). Filesystems count on it: one that records a file's size as it writes would
    /// otherwise lose some. Unless the filesystem orders these itself, as it may say at INIT
    /// with `NODE_RWLOCK`: they then reach it as they come, and nothing is locked
    pub(super) fn lock_node(&self, node: u64) -> FuseResult<Option<NodeLock<'_>>> {
        if self.init_settings()?.node_rwlock {
            return Ok(None);
        }
        self.lock_nodes(&[node]).map(Some)
    }

    /// Locks a node as `lock_node` does, should no other request have it locked: else fails
    /// with EBUSY, rather than wait
    pub(super) fn try_lock_node(&self, node: u64) -> FuseResult<Option<NodeLock<'_>>> {
        if self.init_settings()?.node_rwlock {
            return Ok(None);
        }
        if !self.0.locks.lock().nodes.insert(node) {
            return Err(libc::EBUSY);
        }
        let nodes = vec![node];
        Ok(Some(NodeLock { fuse: self, nodes }))
    }

    /// The node of an entry that a request renames, links or removes, should the request lock
    /// it along with the directories, as the kernel locks the entry's inode: whatever its type.
    /// Where the filesystem orders the requests on a node itself, only a directory's, whose
    /// changes of entries are still locked: a file is not, as for a write (see `lock_node`)
    pub(super) fn entry_node(&self, node: u64, is_dir: bool) -> FuseResult<Option<u64>> {
        let locked = is_dir || !self.init_settings()?.node_rwlock;
        Ok(locked.then_some(node))
    }

    /// Waits for no other rename to be moving an entry from one directory to another, then
    /// takes the turn to: one at a time, as the kernel has it, so that two cannot move
    /// directories into each other. A call its client gives up on stops waiting: see
    /// `wait_while`
    pub(super) fn start_moving(&self) -> FuseResult<Moving<'_>> {
        let mut locks = self.0.locks.lock();
        self.wait_while(&mut locks, |locks| locks.moving)?;
        locks.moving = true;
        Ok(Moving { fuse: self })
    }

    /// Waits while `busy` holds of `locks`. A call its client gives up on stops waiting, and
    /// fails with EINTR, so as to keep no thread that answers the client from others. It is
    /// told as soon as the next request on its slot is read, even with every thread waiting,
    /// unless that has the same sequence id: then once a thread takes it up (see
    /// `Nfs4::place_request`). Whether it was given up on is checked each time the wait ends,
    /// before what is waited for: that may have been let go just as it was
    fn wait_while(
        &self,
        locks: &mut MutexGuard<'_, Locks>,
        busy: impl Fn(&Locks) -> bool,
    ) -> FuseResult<()> {
        let call = CALL.with_borrow(Clone::clone);
        let given_up = || call.as_ref().is_some_and(|call| call.is_given_up());
        while busy(locks) {
            if given_up() {
                return Err(libc::EINTR);
            }
            #[cfg(test)]
            {
                locks.waiting += 1;
            }
            self.0.unlocked.wait(locks);
            #[cfg(test)]
            {
                locks.waiting -= 1;
            }
            if given_up() {
                return Err(libc::EINTR);
            }
        }
        Ok(())
    }

    /// How many requests wait for a node to be unlocked, or for a rename to move its entry,
    /// right now
    #[cfg(test)]
    pub(crate) fn lock_waiters(&self) -> usize {
        self.0.locks.lock().waiting
    }
}
