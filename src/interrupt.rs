//! Which requests `FUSE_INTERRUPT` reaches, and when.
//!
//! The kernel sends an interrupt as soon as the request it names has been read, and with several
//! event loops another one often reads it before that request reaches its handler. As libfuse
//! does, a session tracks the requests it has passed to their handlers and not yet answered: an
//! interrupt is passed on to the filesystem only for one of those, and one that comes sooner is
//! held until its request is. Each event loop keeps the requests that it passed on, which their
//! replies mostly take out on the same thread, so that tracking costs requests little: it is
//! interrupts, which are rare, that look through every event loop's.
//!
//! The filesystem answers `EAGAIN` for a request it has not recorded yet. The kernel would send
//! such an interrupt again at once, ahead of every other request, so that an event loop could
//! read it over and over while nothing else is read. The session therefore never answers the
//! kernel `EAGAIN`: it passes the interrupt on again itself, from a thread of its own, a little
//! later each time.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::hash::BuildHasherDefault;
use std::hash::Hasher;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use log::debug;
use log::error;
use parking_lot::Condvar;
use parking_lot::Mutex;
use parking_lot::MutexGuard;

use crate::Filesystem;
use crate::Request;
use crate::channel::ChannelSender;
use crate::ll::Errno;
use crate::ll::RequestId;
use crate::ll::ResponseErrno;
use crate::ll::fuse_abi::fuse_in_header;
use crate::reply::Reply;
use crate::reply::ReplyRaw;
use crate::reply::ReplySender;
use crate::session::FilesystemHolder;

/// How long after the filesystem answered `EAGAIN` the interrupt of a request is passed on
/// again, the first time. Each later time waits twice as long, up to `AGAIN_MAX`
pub(crate) const AGAIN_FIRST: Duration = Duration::from_millis(10);

/// The longest wait before an interrupt is passed on again
const AGAIN_MAX: Duration = Duration::from_secs(1);

/// How long the thread that passes interrupts on again waits for more before it ends
const LINGER: Duration = Duration::from_secs(1);

/// How long an interrupt is kept, at least, for a request that is not tracked: long enough for
/// the event loop that read the request to say that it is dispatching it, which it does
/// microseconds after reading it. It is then kept for as long as the request is being
/// dispatched, and otherwise let go of: the request was answered as it came
const PARKED_FOR: Duration = Duration::from_secs(1);

/// The most interrupts kept for requests that are neither tracked nor being dispatched
const PARKED_MAX: usize = 256;

/// The requests of a session that are being handled and have not been answered, as interrupts
/// need them. Shared by the session's event loops, and by the replies to those requests, which
/// take them out
#[derive(Debug)]
pub(crate) struct InFlight {
    /// By event loop
    loops: Box<[Arc<LoopRequests>]>,
    /// Interrupts of requests that are not tracked, oldest first
    parked: Mutex<VecDeque<Parked>>,
    /// How many there are, as read without the lock
    parked_len: AtomicUsize,
    retry: Mutex<Retry>,
    /// Wakes the thread that passes interrupts on again
    wake: Condvar,
    /// That thread is no longer passing one on
    idle: Condvar,
    /// The filesystem answered an interrupt `ENOSYS`, and is not asked again
    unsupported: AtomicBool,
    /// The kernel took an `ENOSYS` answer, and sends no more interrupts: nothing is tracked
    off: AtomicBool,
}

/// The requests that one event loop has passed to their handlers and that have not been
/// answered: all but forgets, which take no answer
#[derive(Debug)]
pub(crate) struct LoopRequests {
    /// The device that read them, the only one through which the kernel takes an answer to
    /// their interrupts with `clone_fd`
    sender: ChannelSender,
    /// By `unique`, with the interrupt last read for each, if any
    requests: Mutex<RequestMap>,
    /// How many of them have an interrupt, as read without the lock
    interrupted: AtomicUsize,
    /// The request that this event loop read and is dispatching, or 0, which none has
    dispatching: AtomicU64,
}

/// An event loop is dispatching a request until this is dropped
pub(crate) struct Dispatching<'a>(&'a LoopRequests);

type RequestMap = HashMap<u64, Option<Box<Interrupt>>, BuildHasherDefault<UniqueHasher>>;

#[derive(Debug)]
struct Interrupt {
    /// As the filesystem is passed it
    header: fuse_in_header,
    /// When it is next passed on again, if it is to be
    again_at: Option<Instant>,
    /// How long the wait after the next `EAGAIN` is
    again_after: Duration,
}

#[derive(Debug, Default)]
struct Retry {
    /// When to pass an interrupt on again, and of which request of which event loop
    due: BinaryHeap<Reverse<(Instant, usize, u64)>>,
    /// A thread passes interrupts on again
    retrying: bool,
    /// That thread is passing one on
    passing_on: bool,
    /// The session's event loops have ended: no interrupt is passed on again
    ended: bool,
}

#[derive(Debug)]
struct Parked {
    target: u64,
    interrupt: fuse_in_header,
    at: Instant,
}

/// Hashes the `unique` of a request in a few cycles. The default hasher resists keys chosen to
/// collide, which these are not: the kernel numbers requests
#[derive(Default)]
struct UniqueHasher(u64);

impl Hasher for UniqueHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(self.0.rotate_left(8) ^ u64::from(byte));
        }
    }

    fn write_u64(&mut self, n: u64) {
        // splitmix64's finalizer
        let mut z = n.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        self.0 = z ^ (z >> 31);
    }
}

/// What to do with an interrupt that was read
#[derive(Debug)]
pub(crate) enum Interrupted {
    /// Pass it to the filesystem: its request is being handled, by this event loop
    PassOn(usize),
    /// Nothing yet: it is held until its request is passed to its handler
    Held,
    /// Answer it `ENOSYS` through this sender, without asking the filesystem
    Unsupported(ChannelSender),
}

impl InFlight {
    /// For the event loops that read requests through `senders`, in order
    pub(crate) fn new(senders: impl IntoIterator<Item = ChannelSender>) -> Self {
        let loops = senders
            .into_iter()
            .map(|sender| {
                Arc::new(LoopRequests {
                    sender,
                    requests: Mutex::default(),
                    interrupted: AtomicUsize::new(0),
                    dispatching: AtomicU64::new(0),
                })
            })
            .collect();
        Self {
            loops,
            parked: Mutex::default(),
            parked_len: AtomicUsize::new(0),
            retry: Mutex::default(),
            wake: Condvar::new(),
            idle: Condvar::new(),
            unsupported: AtomicBool::new(false),
            off: AtomicBool::new(false),
        }
    }

    /// The requests of the event loop `index`, which the replies to tracked ones take them out of
    pub(crate) fn requests(&self, index: usize) -> &Arc<LoopRequests> {
        &self.loops[index]
    }

    /// The event loop `index` read the request `unique`, and is dispatching it until what this
    /// returns is dropped. Meanwhile an interrupt of it that comes before it is tracked is kept
    /// for it, however long that takes
    pub(crate) fn dispatching(&self, index: usize, unique: u64) -> Dispatching<'_> {
        let requests = &self.loops[index];
        requests.dispatching.store(unique, Ordering::Relaxed);
        Dispatching(requests)
    }

    /// The event loop `index` is about to pass the request `unique` to its handler. Returns
    /// whether it is tracked, and so whether its reply is to say when it is answered. An
    /// interrupt that came for it sooner is passed on a little later
    pub(crate) fn begin(&self, index: usize, unique: u64) -> Begun {
        if self.off.load(Ordering::Relaxed) {
            return Begun::Untracked;
        }
        let requests = &self.loops[index];
        let mut map = requests.requests.lock();
        // kernel_took_enosys() turns tracking off before it empties every event loop's requests
        if self.off.load(Ordering::Relaxed) {
            return Begun::Untracked;
        }
        // interrupted() parks an interrupt while it holds every event loop's requests, so one
        // parked before this request was counted by now
        let interrupt = if self.parked_len.load(Ordering::Relaxed) > 0 {
            self.take_parked(unique)
        } else {
            None
        };
        let early = interrupt.is_some() && !self.unsupported.load(Ordering::Relaxed);
        if interrupt.is_some() {
            requests.interrupted.fetch_add(1, Ordering::Relaxed);
        }
        map.insert(unique, interrupt.map(Interrupt::new));
        if !early {
            return Begun::Tracked;
        }
        // Once its handler has had a moment to record the request: a handler that does not
        // return until the request is answered is still running then
        match self.again(index, &mut map, unique) {
            Again::Scheduled => Begun::Tracked,
            Again::StartThread => Begun::StartThread,
        }
    }

    /// The handler of the request `unique` of the event loop `index` returned. Returns the
    /// interrupt read for it before or while it ran, if the request is still unanswered:
    /// passed on then, the handler may not have recorded the request yet
    pub(crate) fn returned(&self, index: usize, unique: u64) -> Option<fuse_in_header> {
        let requests = &self.loops[index];
        // One read meanwhile, and not counted yet, is passed on by the thread that read it
        if requests.interrupted.load(Ordering::Relaxed) == 0
            || self.unsupported.load(Ordering::Relaxed)
            || self.off.load(Ordering::Relaxed)
        {
            return None;
        }
        let map = requests.requests.lock();
        Some(map.get(&unique)?.as_ref()?.header.clone())
    }

    /// The interrupt `interrupt` of the request `target` was read through `own`
    pub(crate) fn interrupted(
        &self,
        interrupt: &fuse_in_header,
        target: u64,
        own: &ChannelSender,
    ) -> Interrupted {
        // Every event loop's requests, in order, so that none begins the request while its
        // interrupt is being parked
        let mut maps: Vec<_> = self.loops.iter().map(|r| r.requests.lock()).collect();
        let found = maps.iter().position(|map| map.contains_key(&target));
        if self.unsupported.load(Ordering::Relaxed) || self.off.load(Ordering::Relaxed) {
            let sender = found.map_or(own, |index| &self.loops[index].sender);
            return Interrupted::Unsupported(sender.clone());
        }
        let Some(index) = found else {
            self.park(target, interrupt);
            return Interrupted::Held;
        };
        if let Some(recorded) = maps[index].get_mut(&target) {
            match recorded {
                Some(recorded) => recorded.header = interrupt.clone(),
                None => {
                    *recorded = Some(Interrupt::new(interrupt.clone()));
                    self.loops[index]
                        .interrupted
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Interrupted::PassOn(index)
    }

    /// The filesystem took the interrupt of `target`, or answered it with an error other than
    /// `EAGAIN` and `ENOSYS`: it is not passed on again
    pub(crate) fn taken(&self, index: usize, target: u64) {
        let mut map = self.loops[index].requests.lock();
        if let Some(Some(interrupt)) = map.get_mut(&target) {
            interrupt.again_at = None;
        }
    }

    /// The filesystem answered the interrupt of `target` `EAGAIN`: it is passed on again later,
    /// if the request is still unanswered then
    pub(crate) fn eagain(&self, index: usize, target: u64) -> Again {
        let mut map = self.loops[index].requests.lock();
        self.again(index, &mut map, target)
    }

    /// The filesystem answered an interrupt `ENOSYS`, and is not asked again. Returns where to
    /// answer the interrupt of `target`, while it is unanswered
    pub(crate) fn unsupported(&self, index: usize, target: u64) -> Option<ChannelSender> {
        self.unsupported.store(true, Ordering::Relaxed);
        let requests = &self.loops[index];
        let tracked = requests.requests.lock().contains_key(&target);
        tracked.then(|| requests.sender.clone())
    }

    /// The kernel took an `ENOSYS` answer, and sends no more interrupts: nothing is tracked
    pub(crate) fn kernel_took_enosys(&self) {
        self.off.store(true, Ordering::Relaxed);
        for requests in &self.loops {
            let mut map = requests.requests.lock();
            *map = RequestMap::default();
            requests.interrupted.store(0, Ordering::Relaxed);
        }
        {
            let mut parked = self.parked.lock();
            *parked = VecDeque::new();
            self.parked_len.store(0, Ordering::Relaxed);
        }
        self.retry.lock().due.clear();
        self.wake.notify_all();
    }

    /// The session's event loops have ended: no interrupt is passed on again. Returns once
    /// none is being passed on, so that the filesystem is let go of by the session alone
    pub(crate) fn end(&self) {
        let mut retry = self.retry.lock();
        retry.ended = true;
        retry.due.clear();
        self.wake.notify_all();
        while retry.passing_on {
            self.idle.wait(&mut retry);
        }
    }

    /// Schedules the interrupt of `target`, of the event loop `index`, to be passed on again,
    /// unless it is already, or the request is not tracked. Says whether a thread to do so has
    /// to be started
    fn again(&self, index: usize, map: &mut RequestMap, target: u64) -> Again {
        let mut retry = self.retry.lock();
        if retry.ended {
            return Again::Scheduled;
        }
        let Some(Some(interrupt)) = map.get_mut(&target) else {
            return Again::Scheduled;
        };
        if interrupt.again_at.is_none() {
            let at = Instant::now() + interrupt.again_after;
            interrupt.again_at = Some(at);
            interrupt.again_after = (interrupt.again_after * 2).min(AGAIN_MAX);
            retry.due.push(Reverse((at, index, target)));
        }
        // Even if it was scheduled already: a thread that stopped left what is due to the next
        if retry.retrying {
            self.wake.notify_one();
            return Again::Scheduled;
        }
        retry.retrying = true;
        Again::StartThread
    }

    /// Waits for the next interrupt that is due to be passed on again, which the caller then
    /// does. None once there has been none for a while, or the session has ended, when the
    /// thread that waits ends
    fn next_due(&self) -> Option<(usize, RequestId, fuse_in_header)> {
        let mut retry = self.retry.lock();
        retry.passing_on = false;
        self.idle.notify_all();
        loop {
            if retry.ended {
                retry.retrying = false;
                return None;
            }
            let Some(&Reverse((at, index, target))) = retry.due.peek() else {
                if self.wake.wait_for(&mut retry, LINGER).timed_out() && retry.due.is_empty() {
                    retry.retrying = false;
                    return None;
                }
                continue;
            };
            if at > Instant::now() {
                self.wake.wait_until(&mut retry, at);
                continue;
            }
            retry.due.pop();
            // Unless the filesystem said that it takes none
            if self.unsupported.load(Ordering::Relaxed) {
                continue;
            }
            // Before the lock is let go of, so that end() waits for it
            retry.passing_on = true;
            // Unless it was answered, or its interrupt taken, meanwhile
            let due = MutexGuard::unlocked(&mut retry, || self.loops[index].due(target, at));
            if let Some(interrupt) = due {
                return Some((index, RequestId(target), interrupt));
            }
            retry.passing_on = false;
            self.idle.notify_all();
        }
    }

    /// No thread passes interrupts on again, as none could be started, or it stopped. Those
    /// due stay due, for the thread that the next one to pass on again starts
    fn no_thread(&self) {
        let mut retry = self.retry.lock();
        retry.retrying = false;
        retry.passing_on = false;
        self.idle.notify_all();
    }

    /// Keeps the interrupt of a request that is not tracked, for when it is
    fn park(&self, target: u64, interrupt: &fuse_in_header) {
        let mut parked = self.parked.lock();
        self.expire(&mut parked);
        // The oldest of too many, unless its request is being dispatched. Each event loop
        // dispatches one at a time, so that few are
        if parked.len() >= PARKED_MAX {
            if let Some(index) = parked.iter().position(|p| !self.dispatched(p.target)) {
                parked.remove(index);
            }
        }
        parked.push_back(Parked {
            target,
            interrupt: interrupt.clone(),
            at: Instant::now(),
        });
        self.parked_len.store(parked.len(), Ordering::Relaxed);
    }

    /// The interrupt kept for `unique`, if any
    fn take_parked(&self, unique: u64) -> Option<fuse_in_header> {
        let mut parked = self.parked.lock();
        self.expire(&mut parked);
        let interrupt = parked
            .iter()
            .position(|p| p.target == unique)
            .and_then(|index| parked.remove(index))
            .map(|p| p.interrupt);
        self.parked_len.store(parked.len(), Ordering::Relaxed);
        interrupt
    }

    /// Lets go of the interrupts kept a while for requests that no event loop is dispatching:
    /// ones that were answered as they came
    fn expire(&self, parked: &mut VecDeque<Parked>) {
        let now = Instant::now();
        let mut index = 0;
        // Oldest first
        while let Some(p) = parked.get(index) {
            if now.duration_since(p.at) <= PARKED_FOR {
                break;
            }
            if self.dispatched(p.target) {
                index += 1;
            } else {
                parked.remove(index);
            }
        }
    }

    /// Whether an event loop is dispatching the request `unique`
    fn dispatched(&self, unique: u64) -> bool {
        // Which no request has: an answer to it would be a notification
        unique != 0
            && self
                .loops
                .iter()
                .any(|requests| requests.dispatching.load(Ordering::Relaxed) == unique)
    }
}

impl LoopRequests {
    /// The device through which the requests were read, and are answered
    pub(crate) fn sender(&self) -> &ChannelSender {
        &self.sender
    }

    /// `unique` is being answered. Before the answer is sent, after which the kernel may give
    /// a new request the same `unique`
    pub(crate) fn answered(&self, unique: u64) {
        let mut map = self.requests.lock();
        if let Some(Some(_)) = map.remove(&unique) {
            self.interrupted.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// The interrupt of `target`, if it is still the one to pass on again `at` then
    fn due(&self, target: u64, at: Instant) -> Option<fuse_in_header> {
        let mut map = self.requests.lock();
        let interrupt = map.get_mut(&target)?.as_mut()?;
        if interrupt.again_at != Some(at) {
            return None;
        }
        interrupt.again_at = None;
        Some(interrupt.header.clone())
    }
}

impl Drop for Dispatching<'_> {
    fn drop(&mut self) {
        self.0.dispatching.store(0, Ordering::Relaxed);
    }
}

impl Interrupt {
    fn new(header: fuse_in_header) -> Box<Self> {
        Box::new(Self {
            header,
            again_at: None,
            again_after: AGAIN_FIRST,
        })
    }
}

/// Whether a request is tracked, as `InFlight::begin` says
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Begun {
    Untracked,
    Tracked,
    /// Tracked, and a thread has to be started to pass its interrupt on again
    StartThread,
}

/// Whether a thread has to be started to pass an interrupt on again
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(crate) enum Again {
    Scheduled,
    StartThread,
}

/// Passes the interrupt `interrupt` of `target`, a request of the event loop `index`, to the
/// filesystem, and does as it says: an interrupt answered `EAGAIN` is passed on again later, and
/// `ENOSYS` is answered to the kernel
pub(crate) fn pass_on<FS: Filesystem>(
    in_flight: &Arc<InFlight>,
    filesystem: &Arc<FilesystemHolder<FS>>,
    index: usize,
    interrupt: &fuse_in_header,
    target: RequestId,
) {
    // Not once destroy() has been called; but while it waits for the requests being handled,
    // so that one waiting for its interrupt can return
    let Some(_interrupting) = filesystem.begin_interrupt() else {
        return;
    };
    let Some(fs) = &filesystem.fs else {
        return;
    };
    match fs.interrupt(Request::ref_cast(interrupt), target) {
        Ok(()) => in_flight.taken(index, target.0),
        Err(Errno::EAGAIN) => {
            if in_flight.eagain(index, target.0) == Again::StartThread {
                start_thread(in_flight, filesystem);
            }
        }
        Err(Errno::ENOSYS) => {
            // Answered meanwhile, the kernel takes no answer for it, and a later interrupt is
            // answered instead
            if let Some(sender) = in_flight.unsupported(index, target.0) {
                answer_enosys(in_flight, sender, interrupt.unique);
            }
        }
        Err(errno) => {
            // The kernel takes no other answer
            debug!("interrupt() of {target:?} answered {errno:?}");
            in_flight.taken(index, target.0);
        }
    }
}

/// Answers the interrupt `unique` `ENOSYS`, through `sender`, so that the kernel sends no more
pub(crate) fn answer_enosys(in_flight: &InFlight, sender: ChannelSender, unique: u64) {
    let reply = <ReplyRaw as Reply>::new(RequestId(unique), ReplySender::Channel(sender));
    match reply.try_send_ll(&ResponseErrno(Errno::ENOSYS)) {
        Ok(()) => in_flight.kernel_took_enosys(),
        // The request it interrupts was answered meanwhile
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
            debug!("Interrupt answer not taken by the kernel: {err}");
        }
        Err(err) => error!("Failed to send FUSE reply: {err}"),
    }
}

/// Starts the thread that passes interrupts on again when they are due, which ends once none
/// has been for a while
pub(crate) fn start_thread<FS: Filesystem>(
    in_flight: &Arc<InFlight>,
    filesystem: &Arc<FilesystemHolder<FS>>,
) {
    let in_flight = in_flight.clone();
    // The filesystem is not kept by this thread once the session has let go of it
    let filesystem = Arc::downgrade(filesystem);
    let session = crate::session::current_session();
    let spawned = std::thread::Builder::new()
        .name("fuser-interrupt".to_string())
        .spawn({
            let in_flight = in_flight.clone();
            move || {
                crate::session::set_current_session(session);
                pass_on_when_due(&in_flight, &filesystem);
            }
        });
    if let Err(err) = spawned {
        // The interrupts are then not passed on again: their requests run on
        error!("Failed to start a thread to pass interrupts on: {err}");
        in_flight.no_thread();
    }
}

fn pass_on_when_due<FS: Filesystem>(
    in_flight: &Arc<InFlight>,
    filesystem: &Weak<FilesystemHolder<FS>>,
) {
    /// Clears the way for another thread, should this one end unexpectedly
    struct Stopping<'a>(&'a InFlight);
    impl Drop for Stopping<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.no_thread();
            }
        }
    }
    let _stopping = Stopping(in_flight);
    while let Some((index, target, interrupt)) = in_flight.next_due() {
        let Some(filesystem) = filesystem.upgrade() else {
            in_flight.no_thread();
            return;
        };
        // One that the filesystem panics on leaves the others to pass on
        let passed = std::panic::catch_unwind(AssertUnwindSafe(|| {
            pass_on(in_flight, &filesystem, index, &interrupt, target);
        }));
        if passed.is_err() {
            error!("Filesystem::interrupt() panicked on {target:?}");
        }
    }
}

#[cfg(test)]
mod test {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use std::time::Instant;

    use parking_lot::Mutex;

    use super::AGAIN_FIRST;
    use super::AGAIN_MAX;
    use super::Again;
    use super::Begun;
    use super::InFlight;
    use super::Interrupted;
    use super::PARKED_FOR;
    use super::PARKED_MAX;
    use crate::Errno;
    use crate::Filesystem;
    use crate::Request;
    use crate::RequestId;
    use crate::channel::Channel;
    use crate::channel::ChannelSender;
    use crate::dev_fuse::DevFuse;
    use crate::ll::fuse_abi::fuse_in_header;
    use crate::session::FilesystemHolder;

    fn sender() -> ChannelSender {
        let (_, device) = UnixStream::pair().unwrap();
        Channel::new(Arc::new(DevFuse::new(File::from(OwnedFd::from(device))))).sender()
    }

    fn interrupt(target: u64) -> fuse_in_header {
        fuse_in_header {
            len: 48,
            opcode: crate::ll::fuse_abi::fuse_opcode::FUSE_INTERRUPT as u32,
            unique: target | 1,
            nodeid: 0,
            uid: 0,
            gid: 0,
            pid: 0,
            padding: 0,
        }
    }

    /// When the interrupt of `target`, of the event loop `index`, is to be passed on again
    fn again_at(in_flight: &InFlight, index: usize, target: u64) -> Option<Instant> {
        let map = in_flight.loops[index].requests.lock();
        map[&target].as_ref()?.again_at
    }

    #[test]
    fn an_interrupt_waits_for_its_request_but_not_for_long() {
        let sender = sender();
        let in_flight = InFlight::new([sender.clone(), sender.clone()]);
        assert!(matches!(
            in_flight.interrupted(&interrupt(6), 6, &sender),
            Interrupted::Held
        ));
        // Whichever event loop passes its request to its handler, the interrupt is to be passed
        // on then
        assert_eq!(in_flight.begin(1, 6), Begun::StartThread);
        assert!(in_flight.returned(0, 6).is_none());
        assert_eq!(in_flight.returned(1, 6).unwrap().unique, 7);
        assert!(matches!(
            in_flight.interrupted(&interrupt(6), 6, &sender),
            Interrupted::PassOn(1)
        ));

        // One kept too long goes, as do the oldest of too many
        in_flight.interrupted(&interrupt(8), 8, &sender);
        in_flight.parked.lock()[0].at -= PARKED_FOR * 2;
        for target in (10..).step_by(2).take(PARKED_MAX + 1) {
            in_flight.interrupted(&interrupt(target), target, &sender);
        }
        let parked = in_flight.parked.lock();
        assert_eq!(parked.len(), PARKED_MAX);
        assert_eq!(parked[0].target, 12);
    }

    /// An interrupt that comes before its request is tracked is kept for as long as the event
    /// loop that read the request is dispatching it, however long that takes, and however many
    /// more come meanwhile
    #[test]
    fn an_interrupt_waits_for_a_request_being_dispatched_for_as_long_as_it_takes() {
        let sender = sender();
        let in_flight = InFlight::new([sender.clone(), sender.clone()]);
        let dispatching = in_flight.dispatching(1, 6);
        assert!(matches!(
            in_flight.interrupted(&interrupt(6), 6, &sender),
            Interrupted::Held
        ));
        in_flight.parked.lock()[0].at -= PARKED_FOR * 2;
        for target in (8..).step_by(2).take(PARKED_MAX + 1) {
            in_flight.interrupted(&interrupt(target), target, &sender);
        }
        {
            let parked = in_flight.parked.lock();
            assert_eq!(parked.len(), PARKED_MAX);
            assert_eq!(parked[0].target, 6);
            assert_eq!(parked[1].target, 12);
        }
        assert_eq!(in_flight.begin(1, 6), Begun::StartThread);
        assert_eq!(in_flight.returned(1, 6).unwrap().unique, 7);
        drop(dispatching);

        // Once it is not being dispatched, one that is not tracked either is let go of in time:
        // it was answered as its interrupt came
        let dispatching = in_flight.dispatching(0, 2000);
        in_flight.interrupted(&interrupt(2000), 2000, &sender);
        drop(dispatching);
        for p in in_flight.parked.lock().iter_mut() {
            p.at -= PARKED_FOR * 2;
        }
        in_flight.interrupted(&interrupt(2002), 2002, &sender);
        let parked = in_flight.parked.lock();
        assert_eq!(parked.len(), 1);
        assert_eq!(parked[0].target, 2002);
    }

    #[test]
    fn eagain_waits_twice_as_long_each_time_up_to_a_limit() {
        let sender = sender();
        let in_flight = InFlight::new([sender.clone()]);
        assert_eq!(in_flight.begin(0, 6), Begun::Tracked);
        assert!(matches!(
            in_flight.interrupted(&interrupt(6), 6, &sender),
            Interrupted::PassOn(0)
        ));
        let mut waits = Vec::new();
        for i in 0..10 {
            let before = Instant::now();
            let again = in_flight.eagain(0, 6);
            assert_eq!(again == Again::StartThread, i == 0);
            // Only once while one is due
            assert_eq!(in_flight.eagain(0, 6), Again::Scheduled);
            waits.push(again_at(&in_flight, 0, 6).unwrap() - before);
            in_flight.taken(0, 6);
        }
        for (i, wait) in waits.iter().enumerate() {
            let expected = (AGAIN_FIRST * (1 << i)).min(AGAIN_MAX);
            assert!(*wait >= expected && *wait < expected + Duration::from_secs(1));
        }

        // Taken, it is not passed on again; answered, the request is no longer tracked
        let _ = in_flight.eagain(0, 6);
        in_flight.taken(0, 6);
        assert!(again_at(&in_flight, 0, 6).is_none());
        in_flight.requests(0).answered(6);
        assert!(in_flight.returned(0, 6).is_none());
        assert_eq!(in_flight.eagain(0, 6), Again::Scheduled);
        assert!(in_flight.loops[0].requests.lock().is_empty());
    }

    /// What a thread was to pass on again when it stopped, or could not be started, stays due
    /// for the next one
    #[test]
    fn what_a_stopped_thread_was_to_pass_on_again_stays_due() {
        let sender = sender();
        let in_flight = InFlight::new([sender.clone()]);
        for target in [6, 8] {
            in_flight.begin(0, target);
            in_flight.interrupted(&interrupt(target), target, &sender);
        }
        assert_eq!(in_flight.eagain(0, 6), Again::StartThread);
        in_flight.no_thread();
        assert_eq!(in_flight.eagain(0, 8), Again::StartThread);
        assert_eq!(in_flight.eagain(0, 6), Again::Scheduled);
        assert_eq!(in_flight.retry.lock().due.len(), 2);
    }

    /// The filesystem panicking on one interrupt leaves the others to be passed on again
    #[test]
    fn a_panic_on_one_interrupt_leaves_the_others_to_pass_on() {
        /// Answers `EAGAIN` the first time, then panics on 6 and takes the others
        #[derive(Default)]
        struct PanickingFs {
            calls: Mutex<Vec<u64>>,
        }
        impl Filesystem for PanickingFs {
            fn interrupt(&self, _req: &Request, unique: RequestId) -> Result<(), Errno> {
                let mut calls = self.calls.lock();
                calls.push(unique.0);
                if calls.iter().filter(|&&call| call == unique.0).count() == 1 {
                    return Err(Errno::EAGAIN);
                }
                drop(calls);
                assert_ne!(unique.0, 6, "a panic in Filesystem::interrupt()");
                Ok(())
            }
        }
        let filesystem = Arc::new(FilesystemHolder::new(PanickingFs::default()));
        let sender = sender();
        let in_flight = Arc::new(InFlight::new([sender.clone()]));
        // 6 is due to be passed on again first
        for target in [6, 8] {
            in_flight.begin(0, target);
            let header = interrupt(target);
            in_flight.interrupted(&header, target, &sender);
            super::pass_on(&in_flight, &filesystem, 0, &header, RequestId(target));
            std::thread::sleep(Duration::from_millis(1));
        }
        let fs = filesystem.fs.as_ref().unwrap();
        let start = Instant::now();
        while fs.calls.lock().iter().filter(|&&call| call == 8).count() < 2 {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{:?}",
                fs.calls.lock()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        in_flight.end();
    }

    #[test]
    fn nothing_is_passed_on_again_once_the_session_ended() {
        let sender = sender();
        let in_flight = InFlight::new([sender.clone()]);
        in_flight.begin(0, 6);
        in_flight.interrupted(&interrupt(6), 6, &sender);
        assert_eq!(in_flight.eagain(0, 6), Again::StartThread);
        in_flight.end();
        assert!(in_flight.next_due().is_none());
        assert_eq!(in_flight.eagain(0, 6), Again::Scheduled);
        assert!(in_flight.retry.lock().due.is_empty());
    }

    #[test]
    fn nothing_is_tracked_once_the_kernel_took_enosys() {
        let (read_request, read_interrupt) = (sender(), sender());
        let in_flight = InFlight::new([read_request.clone(), read_interrupt.clone()]);
        in_flight.begin(0, 6);
        assert!(in_flight.unsupported(0, 6).is_some());
        // Not asked again: answered through the device that read the request
        let Interrupted::Unsupported(through) =
            in_flight.interrupted(&interrupt(6), 6, &read_interrupt)
        else {
            panic!("not answered ENOSYS");
        };
        assert!(through.same_device(&read_request));
        assert!(in_flight.returned(0, 6).is_none());

        in_flight.kernel_took_enosys();
        assert_eq!(in_flight.begin(0, 8), Begun::Untracked);
        assert!(in_flight.loops[0].requests.lock().is_empty());
        assert!(matches!(
            in_flight.interrupted(&interrupt(8), 8, &read_interrupt),
            Interrupted::Unsupported(_)
        ));
    }

    /// An interrupt read while another event loop begins its request is kept for the request
    /// either way: never left among those of requests not begun yet
    #[test]
    fn no_interrupt_is_lost_to_a_request_begun_meanwhile() {
        let sender = sender();
        let in_flight = InFlight::new([sender.clone(), sender.clone()]);
        let uniques = || (2..).step_by(2).take(20_000);
        // Both threads at the same request at once, each time
        let arrived = AtomicU64::new(0);
        let meet = |unique: u64| {
            arrived.fetch_add(1, Ordering::SeqCst);
            while arrived.load(Ordering::SeqCst) < unique {
                std::hint::spin_loop();
            }
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for unique in uniques() {
                    meet(unique);
                    in_flight.begin(1, unique);
                }
            });
            for unique in uniques() {
                meet(unique);
                in_flight.interrupted(&interrupt(unique), unique, &sender);
            }
        });
        assert!(in_flight.parked.lock().is_empty());
        let map = in_flight.loops[1].requests.lock();
        let lost: Vec<_> = uniques().filter(|u| map[u].is_none()).collect();
        assert!(lost.is_empty(), "{} lost, as {:?}", lost.len(), &lost[..1]);
    }
}
