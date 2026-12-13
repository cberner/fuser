//! Reading and writing through cached handles, for I/O that names no open

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::Fuse;
use super::FuseResult;
use super::HANDLE_IDLE;
use super::LISTING_IDLE;
use super::handles::EvictedHandle;
use super::handles::HandleGuard;

impl Fuse {
    /// A file handle that can read, or write, the node as the caller: a cached one, or a new
    /// one, which is then cached
    pub(super) fn acquire(&self, nodeid: u64, write: bool) -> FuseResult<HandleGuard<'_>> {
        let caller = self.caller();
        let owner = (caller.uid, caller.gid);
        if let Some(handle) = self.0.handles.find(self, nodeid, owner, write) {
            return Ok(handle);
        }
        let flags = if write {
            libc::O_WRONLY
        } else {
            libc::O_RDONLY
        };
        let file = self.open_file(nodeid, flags)?;
        let cached = self.0.handles.insert(self, nodeid, owner, file);
        cached.map_err(|file| {
            // Shut down meanwhile
            self.close_file_no_wait(nodeid, file);
            libc::ENOTCONN
        })
    }

    /// Closes the cached handles that went unused for `idle`. One written through and not synced
    /// since is synced first: the COMMIT its client may yet send could no longer reach it. One
    /// whose node a request has locked is left for a later round, rather than have the others
    /// wait for that request, which may take its time
    pub(crate) fn release_idle(&self, idle: Duration) {
        // Cached until synced, so that a COMMIT that comes meanwhile still finds the handle, and
        // is not answered before the filesystem has synced through it
        for handle in self.0.handles.idle_dirty(self, idle) {
            let node = handle.node;
            // Marked synced only once locked, so that one left for a later round is synced then
            let Ok(_lock) = self.try_lock_node(node) else {
                continue;
            };
            handle.set_dirty(false);
            if let Err(errno) = self.fsync_locked(node, handle.file) {
                // Counted before the handle is let go, and a COMMIT can pass it by
                self.0.writes_lost.fetch_add(1, Ordering::SeqCst);
                log::warn!("Syncing node {node} before releasing its handle: errno {errno}");
            }
            // Unless used meanwhile: it is then left for a later round
            if let Some(EvictedHandle { node, file }) = handle.evict() {
                self.close_file_no_wait(node, file);
            }
        }
        for EvictedHandle { node, file } in self.0.handles.evict_idle(idle) {
            self.close_file_no_wait(node, file);
        }
    }

    /// How often a handle written through was let go although the filesystem failed to sync
    /// it, so that what was written may not last, and no later sync could tell
    pub(crate) fn writes_lost(&self) -> u64 {
        self.0.writes_lost.load(Ordering::SeqCst)
    }

    /// Runs `release_idle` and `release_idle_listings` periodically, until the connection
    /// closes
    pub(crate) fn run_idle_sweep(&self) {
        while !self.0.transport.is_closed() {
            std::thread::sleep(HANDLE_IDLE / 2);
            self.release_idle(HANDLE_IDLE);
            self.release_idle_listings(LISTING_IDLE);
        }
    }

    /// Reads up to `count` bytes. Returns the data and whether it ends at the end of the file
    pub(crate) fn read(&self, nodeid: u64, offset: u64, count: u32) -> FuseResult<(Vec<u8>, bool)> {
        let handle = self.acquire(nodeid, false)?;
        self.read_with(nodeid, handle.file, offset, count)
    }

    /// Writes all of `data`
    pub(crate) fn write(&self, nodeid: u64, offset: u64, data: &[u8]) -> FuseResult<()> {
        self.write_cached(nodeid, offset, data).map(drop)
    }

    /// Writes all of `data` and has the filesystem make it durable. Synced through the handle
    /// it was written through, as another cached for the node need not reach it
    pub(crate) fn write_synced(&self, nodeid: u64, offset: u64, data: &[u8]) -> FuseResult<()> {
        let handle = self.write_cached(nodeid, offset, data)?;
        self.fsync_cached_handle(nodeid, &handle)
    }

    /// Writes all of `data` through a cached handle, which is returned still in use
    fn write_cached(&self, nodeid: u64, offset: u64, data: &[u8]) -> FuseResult<HandleGuard<'_>> {
        let handle = self.acquire(nodeid, true)?;
        let write_result = self.write_with(nodeid, handle.file, offset, data);
        // Even if it failed, as some of it may have been written
        handle.set_dirty(true);
        write_result.map(|()| handle)
    }

    /// Has the filesystem make what was written to the node durable, through a handle that
    /// wrote to it if one is cached
    pub(crate) fn fsync(&self, nodeid: u64) -> FuseResult<()> {
        if self.0.no_fsync.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Whichever the caller may open: syncing takes neither permission, and a file is not
        // opened for writing where it need not be
        let handle = self
            .acquire(nodeid, false)
            .or_else(|_| self.acquire(nodeid, true))?;
        self.fsync_cached_handle(nodeid, &handle)
    }

    /// Syncs the node through every cached handle that can write it, which is where the
    /// filesystem may hold what was written without an open. False if none is cached
    pub(crate) fn fsync_cached(&self, nodeid: u64) -> FuseResult<bool> {
        let handles = self.0.handles.writable_handles(self, nodeid);
        for handle in &handles {
            self.fsync_cached_handle(nodeid, handle)?;
        }
        Ok(!handles.is_empty())
    }

    /// Syncs the node through a cached handle, which then holds nothing unsynced but what is
    /// written meanwhile
    fn fsync_cached_handle(&self, nodeid: u64, handle: &HandleGuard<'_>) -> FuseResult<()> {
        handle.set_dirty(false);
        self.fsync_with(nodeid, handle.file)
            .inspect_err(|_| handle.set_dirty(true))
    }
}
