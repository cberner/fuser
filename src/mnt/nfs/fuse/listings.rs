//! Directory handles kept from one READDIR of a listing to the next. NFS has no open of a
//! directory, but a filesystem may keep a listing's state with the handle opendir answered, as
//! fuser's docs advise, so that its offsets hold within that open alone: through the kernel, one
//! open serves every read of a directory stream. A client names the listing it reads on by the
//! cookie verifier that its last READDIR of the directory was answered with. The handles that
//! READDIRs read through are known here too, so that none is kept once its directory is removed,
//! but one opened as it is removed or after, and so that the connection's end releases them. A
//! handle let go is released before the table is unlocked, so that `close` finds each one here or
//! released.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use parking_lot::Condvar;
use parking_lot::Mutex;

use super::FuseResult;
use super::OpenFile;
use super::PendingCall;
use super::handles::EvictedHandle;

/// How many handles are kept at most: the least recently used beyond them are released. Few, as
/// a filesystem that passes directories through to another holds a descriptor open for each
const MAX_KEPT: usize = 64;

#[derive(Debug)]
struct Listed {
    /// The cookie verifier that names the listing
    id: u64,
    dir: u64,
    /// The uid and gid it was opened as: only their calls read through it
    owner: (u32, u32),
    file: OpenFile,
    /// When it was kept for the listing's next READDIR, or None while a READDIR reads through it
    kept: Option<Instant>,
    /// The call of the READDIR that reads through it, if any: see `ListingCache::take`
    holder: Option<Arc<PendingCall>>,
    /// The READDIR is asking the filesystem to read through it right now: see `close`
    reading: bool,
    /// Its directory was removed while a READDIR read through it: it is not kept
    removed: bool,
}

#[derive(Debug, Default)]
struct Table {
    /// Those kept least recently used first
    listings: Vec<Listed>,
    last_id: u64,
    /// No handle is kept any more
    closed: bool,
    /// How many READDIRs wait in `take`, for tests to tell when one does
    #[cfg(test)]
    waiting: usize,
}

/// The handles of listings, kept between their READDIRs
#[derive(Debug, Default)]
pub(super) struct ListingCache {
    table: Mutex<Table>,
    /// Notified as READDIRs are done with handles, and as the cache closes: see `take`
    handed_back: Condvar,
}

/// A READDIR asking the filesystem to read through a listing's handle, until dropped
#[derive(Debug)]
pub(super) struct Reading<'a> {
    cache: &'a ListingCache,
    id: u64,
}

impl ListingCache {
    /// A verifier for a new listing. Never 0, which clients send with a listing's start
    pub(super) fn new_id(&self) -> u64 {
        self.table.lock().new_id()
    }

    /// Notes that a READDIR, of `call`, reads through `file`, which `owner` just opened `dir`
    /// with for a new listing: returns the listing's verifier. Once closed, the cache takes
    /// none: it is handed back, to be released
    pub(super) fn insert(
        &self,
        dir: u64,
        owner: (u32, u32),
        file: OpenFile,
        call: Option<Arc<PendingCall>>,
    ) -> Result<u64, OpenFile> {
        let mut table = self.table.lock();
        if table.closed {
            return Err(file);
        }
        let id = table.new_id();
        table.listings.push(Listed {
            id,
            dir,
            owner,
            file,
            kept: None,
            holder: call,
            reading: false,
            removed: false,
        });
        Ok(id)
    }

    /// Takes the handle of the listing `id` of `dir`, if one is kept that `owner` opened, for a
    /// READDIR, of `call`, to read through until `done`. Meanwhile no other READDIR reads through
    /// it, as no two reads of a directory stream run at once: one that comes meanwhile reads
    /// through an open of its own. But should the READDIR reading through it be one that its client
    /// gave up on, which hands it back once the request it has in flight is answered, this waits
    /// for that, as getdents(2) does for one interrupted on the same open: so the client's next
    /// READDIR of the listing, as when its process reads on after EINTR, still reads through it. A
    /// call given up on stops waiting, and fails with EINTR. Once the cache is closed, fails with
    /// ENOTCONN
    pub(super) fn take(
        &self,
        id: u64,
        dir: u64,
        owner: (u32, u32),
        call: &Option<Arc<PendingCall>>,
    ) -> FuseResult<Option<OpenFile>> {
        let given_up =
            |call: &Option<Arc<PendingCall>>| call.as_ref().is_some_and(|call| call.is_given_up());
        let mut table = self.table.lock();
        loop {
            if table.closed {
                return Err(libc::ENOTCONN);
            }
            let Some(listed) = table
                .listings
                .iter_mut()
                .find(|listed| (listed.id, listed.dir, listed.owner) == (id, dir, owner))
            else {
                return Ok(None);
            };
            if listed.kept.is_some() {
                listed.kept = None;
                listed.holder = call.clone();
                return Ok(Some(listed.file));
            }
            if !given_up(&listed.holder) {
                return Ok(None);
            }
            if given_up(call) {
                return Err(libc::EINTR);
            }
            #[cfg(test)]
            {
                table.waiting += 1;
            }
            self.handed_back.wait(&mut table);
            #[cfg(test)]
            {
                table.waiting -= 1;
            }
        }
    }

    /// How many READDIRs wait in `take` right now
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.table.lock().waiting
    }

    /// Wakes the READDIRs waiting in `take`, to see whether their calls were given up on: under
    /// the lock that they look under, so that none misses it
    pub(super) fn wake(&self) {
        let _table = self.table.lock();
        self.handed_back.notify_all();
    }

    /// Notes that the READDIR that reads through the listing `id` asks the filesystem to, until
    /// the guard returned is dropped. Fails with ENOTCONN once the cache is closed: `close` may
    /// have released the handle
    pub(super) fn reading(&self, id: u64) -> FuseResult<Reading<'_>> {
        let mut table = self.table.lock();
        if table.closed {
            return Err(libc::ENOTCONN);
        }
        let listed = table.in_use(id).ok_or(libc::ENOTCONN)?;
        listed.reading = true;
        Ok(Reading { cache: self, id })
    }

    /// The READDIR that read through the listing `id` is done with its handle, which is kept for
    /// the listing's next READDIR if `keep`, unless the directory was removed or the cache
    /// closed. A client has one verifier for each directory, that of the READDIR reply it took
    /// last: so the handle is kept in place of those of the directory's listings begun before,
    /// but alongside any begun since, as the client may yet go on with either should their
    /// READDIRs have overlapped. `release` is handed the handles let go: this one if not kept,
    /// else those it replaces, and the least recently used beyond `MAX_KEPT`
    pub(super) fn done(&self, id: u64, keep: bool, mut release: impl FnMut(EvictedHandle)) {
        let mut table = self.table.lock();
        let index = table
            .listings
            .iter()
            .position(|listed| listed.is_in_use(id));
        // None if released by `close`
        if let Some(listed) = index.map(|index| table.listings.remove(index)) {
            if keep && !listed.removed && !table.closed {
                table.keep(listed, &mut release);
            } else {
                release(listed.evicted());
            }
        }
        drop(table);
        self.handed_back.notify_all();
    }

    /// Takes out the handles kept for listings of `dir`, which was removed, handing them to
    /// `release`. Those that READDIRs read through are released once they are done. No client
    /// reads a removed directory on
    pub(super) fn release_dir(&self, dir: u64, mut release: impl FnMut(EvictedHandle)) {
        self.table.lock().listings.retain_mut(|listed| {
            if listed.dir != dir {
                return true;
            }
            if listed.kept.is_none() {
                listed.removed = true;
                return true;
            }
            release(listed.evicted());
            false
        });
    }

    /// Takes out the handles kept that went unused for `idle`, handing them to `release`
    pub(super) fn evict_idle(&self, idle: Duration, mut release: impl FnMut(EvictedHandle)) {
        self.table.lock().listings.retain(|listed| {
            let stays = listed.kept.is_none_or(|kept| kept.elapsed() < idle);
            if !stays {
                release(listed.evicted());
            }
            stays
        });
    }

    /// Closes the cache: hands `release` the handles it kept, and those that READDIRs are not
    /// reading through right now, and keeps no more. A READDIR whose handle was released reads
    /// nothing more through it: `reading` fails with ENOTCONN. One reading through its handle
    /// meanwhile releases it once done, which comes too late should the connection have closed
    /// by then
    pub(super) fn close(&self, mut release: impl FnMut(EvictedHandle)) {
        let mut table = self.table.lock();
        table.closed = true;
        table.listings.retain(|listed| {
            if !listed.reading {
                release(listed.evicted());
            }
            listed.reading
        });
        drop(table);
        self.handed_back.notify_all();
    }
}

impl Table {
    fn new_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    /// The listing `id`, if a READDIR reads through it
    fn in_use(&mut self, id: u64) -> Option<&mut Listed> {
        self.listings.iter_mut().find(|listed| listed.is_in_use(id))
    }

    /// Keeps `listed`, as `ListingCache::done` does
    fn keep(&mut self, listed: Listed, release: &mut impl FnMut(EvictedHandle)) {
        let (id, dir) = (listed.id, listed.dir);
        self.listings.retain(|other| {
            let replaced = other.dir == dir && other.kept.is_some() && other.id < id;
            if replaced {
                release(other.evicted());
            }
            !replaced
        });
        self.listings.push(Listed {
            kept: Some(Instant::now()),
            holder: None,
            ..listed
        });
        let kept = self.listings.iter().filter(|listed| listed.kept.is_some());
        let mut excess = kept.count().saturating_sub(MAX_KEPT);
        self.listings.retain(|listed| {
            let stays = excess == 0 || listed.kept.is_none();
            if !stays {
                excess -= 1;
                release(listed.evicted());
            }
            stays
        });
    }
}

impl Listed {
    fn is_in_use(&self, id: u64) -> bool {
        self.id == id && self.kept.is_none()
    }

    fn evicted(&self) -> EvictedHandle {
        EvictedHandle {
            node: self.dir,
            file: self.file,
        }
    }
}

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        if let Some(listed) = self.cache.table.lock().in_use(self.id) {
            listed.reading = false;
        }
    }
}

#[cfg(test)]
mod test {
    use std::cell::Cell;
    use std::sync::mpsc;

    use super::*;

    const OWNER: (u32, u32) = (501, 20);

    /// The handle `fh`, as opendir answers it
    fn opened(fh: u64) -> OpenFile {
        OpenFile {
            fh,
            flags: libc::O_RDONLY,
            direct_io: false,
            keep_cache: false,
        }
    }

    /// A listing of `dir` read through `fh`, and kept, as by its first READDIR: its verifier
    fn kept_listing(cache: &ListingCache, dir: u64, fh: u64) -> u64 {
        let id = cache.insert(dir, OWNER, opened(fh), None).unwrap();
        cache.done(id, true, |handle| panic!("{handle:?} released"));
        id
    }

    /// The handles that `let_go` hands the `release` it is given, by fh, sorted
    fn released(let_go: impl FnOnce(&mut dyn FnMut(EvictedHandle))) -> Vec<u64> {
        let mut released = Vec::new();
        let_go(&mut |handle| released.push(handle.file.fh));
        released.sort_unstable();
        released
    }

    /// Closing hands over the handles kept, and those of READDIRs not reading through them right
    /// now, once each: such a READDIR reads nothing more through its handle, nor has it released
    /// again. One reading through its handle meanwhile releases it once done
    #[test]
    fn a_closed_cache_releases_each_handle_once() {
        let cache = ListingCache::default();
        let kept = kept_listing(&cache, 1, 10);
        let held = cache.insert(2, OWNER, opened(20), None).unwrap();
        let read = cache.insert(3, OWNER, opened(30), None).unwrap();
        let reading = cache.reading(read).unwrap();
        assert_eq!(released(|release| cache.close(release)), [10, 20]);
        assert_eq!(cache.reading(held).err(), Some(libc::ENOTCONN));
        assert!(released(|release| cache.done(held, true, release)).is_empty());
        drop(reading);
        assert_eq!(released(|release| cache.done(read, true, release)), [30]);
        // Nor is any taken or kept from then on
        assert_eq!(cache.take(kept, 1, OWNER, &None), Err(libc::ENOTCONN));
        assert_eq!(cache.insert(4, OWNER, opened(40), None), Err(opened(40)));
    }

    /// A client has one verifier for each directory, that of the READDIR reply it took last. So
    /// a listing kept replaces those of its directory begun before it, but not one begun since,
    /// which a READDIR that overlapped its own may have kept first
    #[test]
    fn a_listing_is_kept_in_place_of_older_ones_of_its_directory() {
        let cache = ListingCache::default();
        let older = cache.insert(1, OWNER, opened(10), None).unwrap();
        let newer = kept_listing(&cache, 1, 20);
        assert!(released(|release| cache.done(older, true, release)).is_empty());
        assert_eq!(cache.take(older, 1, OWNER, &None), Ok(Some(opened(10))));
        assert!(released(|release| cache.done(older, true, release)).is_empty());
        // One begun since both is kept in their place
        let newest = cache.insert(1, OWNER, opened(30), None).unwrap();
        let replaced = released(|release| cache.done(newest, true, release));
        assert_eq!(replaced, [10, 20]);
        assert_eq!(cache.take(newer, 1, OWNER, &None), Ok(None));
        assert_eq!(cache.take(newest, 1, OWNER, &None), Ok(Some(opened(30))));
    }

    /// Each handle let go is handed over to be released before the table is unlocked, so that
    /// `close` finds it either still here or released already
    #[test]
    fn handles_are_let_go_with_the_table_locked() {
        let cache = ListingCache::default();
        let count = Cell::new(0);
        let release = |_: EvictedHandle| {
            assert!(cache.table.try_lock().is_none());
            count.set(count.get() + 1);
        };
        let released = |let_go: &dyn Fn()| {
            count.set(0);
            let_go();
            count.get()
        };
        // One not kept, one that a newer listing replaces, and one whose directory is removed
        let id = cache.insert(1, OWNER, opened(1), None).unwrap();
        assert_eq!(released(&|| cache.done(id, false, release)), 1);
        kept_listing(&cache, 2, 2);
        let id = cache.insert(2, OWNER, opened(3), None).unwrap();
        assert_eq!(released(&|| cache.done(id, true, release)), 1);
        assert_eq!(released(&|| cache.release_dir(2, release)), 1);
        // The least recently used beyond those kept, those gone idle, and those left at the end
        for dir in 100..100 + MAX_KEPT as u64 {
            kept_listing(&cache, dir, dir);
        }
        let id = cache.insert(1, OWNER, opened(4), None).unwrap();
        assert_eq!(released(&|| cache.done(id, true, release)), 1);
        let idle = || cache.evict_idle(Duration::ZERO, release);
        assert_eq!(released(&idle), MAX_KEPT);
        kept_listing(&cache, 1, 5);
        assert_eq!(released(&|| cache.close(release)), 1);
    }

    /// A READDIR that names a listing whose handle another reads through reads through an open
    /// of its own, but waits for the handle while that other READDIR is one that its client gave
    /// up on: until the handle is handed back, the client gives the waiting READDIR up too, or
    /// the cache closes
    #[test]
    fn a_handle_held_for_a_call_given_up_on_is_waited_for() {
        let cache = Arc::new(ListingCache::default());
        let id = kept_listing(&cache, 1, 10);
        let holder = Some(Arc::new(PendingCall::default()));
        assert_eq!(cache.take(id, 1, OWNER, &holder), Ok(Some(opened(10))));
        assert_eq!(cache.take(id, 1, OWNER, &None), Ok(None));
        holder.as_ref().unwrap().note_given_up();
        let (answer, answered) = mpsc::channel();
        let take = |call: Option<Arc<PendingCall>>| {
            let (cache, answer) = (cache.clone(), answer.clone());
            std::thread::spawn(move || {
                let _ = answer.send(cache.take(id, 1, OWNER, &call));
            });
        };
        let waits = || answered.recv_timeout(Duration::from_millis(100)).is_err();
        let taken = || answered.recv_timeout(Duration::from_secs(10)).ok();
        take(None);
        assert!(waits());
        cache.done(id, true, |handle| panic!("{handle:?} released"));
        assert_eq!(taken(), Some(Ok(Some(opened(10)))));
        cache.done(id, true, |handle| panic!("{handle:?} released"));
        assert_eq!(cache.take(id, 1, OWNER, &holder), Ok(Some(opened(10))));
        let waiter = Arc::new(PendingCall::default());
        take(Some(waiter.clone()));
        assert!(waits());
        // As `Fuse::give_up` tells it
        waiter.note_given_up();
        cache.wake();
        assert_eq!(taken(), Some(Err(libc::EINTR)));
        take(None);
        assert!(waits());
        assert_eq!(released(|release| cache.close(release)), [10]);
        assert_eq!(taken(), Some(Err(libc::ENOTCONN)));
    }
}
