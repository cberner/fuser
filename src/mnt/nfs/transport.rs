//! An in-process stand-in for `/dev/fuse`.
//!
//! The NFS server plays the kernel's part: it queues FUSE requests here, which the session reads
//! as it would read the device, and the session's replies are routed back to whoever is waiting
//! for the request with the same `unique`. Notifications are kept for the NFS server, which
//! tells its client what they invalidate as it can: see `Transport::take_invalidated`.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::io;
use std::io::IoSlice;
use std::sync::mpsc;
use std::time::Duration;

use nix::errno::Errno;
use parking_lot::Condvar;
use parking_lot::Mutex;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

use crate::ll::fuse_abi::fuse_in_header;
use crate::ll::fuse_abi::fuse_interrupt_in;
use crate::ll::fuse_abi::fuse_notify_code;
use crate::ll::fuse_abi::fuse_notify_delete_out;
use crate::ll::fuse_abi::fuse_notify_inval_entry_out;
use crate::ll::fuse_abi::fuse_notify_inval_inode_out;
use crate::ll::fuse_abi::fuse_notify_store_out;
use crate::ll::fuse_abi::fuse_opcode;
use crate::ll::fuse_abi::fuse_out_header;

/// How many nodes are kept as invalidated before all of them are taken to be
const INVALIDATED_MAX: usize = 1 << 12;

/// How long an idle reader waits during shutdown for opens to fail or be
/// released, or for a flush reply to let a queued release proceed.
const DRAIN_WAIT: Duration = Duration::from_secs(10);

/// Who a request is made on behalf of
#[derive(Debug, Clone, Copy)]
pub(crate) struct Caller {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// A request to queue: what it asks, of which node, and its argument
pub(crate) type Request<'a> = (fuse_opcode, u64, &'a [u8]);

/// A request whose reply is waited for
#[derive(Debug)]
struct Pending {
    /// A successful reply transfers responsibility for a release to the caller.
    opening: bool,
    /// Open requests keep their reply channel while the connection drains.
    reply: Option<mpsc::SyncSender<Vec<u8>>>,
    /// The session has read it: the kernel's FR_SENT
    read: bool,
    /// Its caller was interrupted: the kernel's FR_INTERRUPTED. FUSE_INTERRUPT is queued for
    /// it once, when the session has read it
    interrupted: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
enum Connection {
    #[default]
    Open,
    /// Only releases and their preceding flushes are accepted.
    Draining,
    Ended,
    Failed,
}

#[derive(Debug, Default)]
struct State {
    /// Requests the session has yet to read, each with its `unique`
    requests: VecDeque<(u64, Vec<u8>)>,
    /// Requests that are queued once another has been answered, by that one's `unique`
    following: HashMap<u64, (u64, Vec<u8>)>,
    /// The requests whose replies are waited for, by their `unique`
    pending: HashMap<u64, Pending>,
    next_unique: u64,
    /// Requests submitted so far
    submitted: u64,
    connection: Connection,
    /// OPEN, CREATE and OPENDIR requests until they fail or their release is queued.
    /// The same fh may be returned by several independent opens.
    outstanding: usize,
    /// The session answered FUSE_INTERRUPT with ENOSYS, so none is sent again, as the kernel
    /// does
    no_interrupts: bool,
    interrupts_sent: u64,
    /// What notifications invalidated since `take_invalidated`
    invalidated: Invalidated,
}

impl State {
    /// Count each open until it fails or its release is queued. A mismatched
    /// release must not wrap the counter and stall shutdown.
    fn retire_open(&mut self) {
        self.outstanding = self.outstanding.checked_sub(1).unwrap_or_else(|| {
            log::error!("No outstanding FUSE open to retire");
            0
        });
    }

    /// A request as the session reads it, and the `unique` it is given
    fn request(
        &mut self,
        opcode: fuse_opcode,
        nodeid: u64,
        caller: Caller,
        args: &[&[u8]],
    ) -> Result<(u64, Vec<u8>), Errno> {
        let len = size_of::<fuse_in_header>() + args.iter().map(|arg| arg.len()).sum::<usize>();
        let len32 = u32::try_from(len).map_err(|_| Errno::E2BIG)?;
        // Even, as the kernel numbers requests: an interrupt of one is numbered one more
        self.next_unique += 2;
        self.submitted += 1;
        let unique = self.next_unique;
        let header = fuse_in_header {
            len: len32,
            opcode: opcode as u32,
            unique,
            nodeid,
            uid: caller.uid,
            gid: caller.gid,
            // No process to name: the NFS client does not say which one is asking
            pid: 0,
            padding: 0,
        };
        let mut request = Vec::with_capacity(len);
        request.extend_from_slice(header.as_bytes());
        for arg in args {
            request.extend_from_slice(arg);
        }
        Ok((unique, request))
    }

    /// Queues FUSE_INTERRUPT for the request `unique`, which the session has read, ahead of
    /// every other request
    fn queue_interrupt(&mut self, unique: u64) {
        let arg = fuse_interrupt_in { unique };
        let header = fuse_in_header {
            len: (size_of::<fuse_in_header>() + size_of::<fuse_interrupt_in>()) as u32,
            opcode: fuse_opcode::FUSE_INTERRUPT as u32,
            unique: unique | 1,
            nodeid: 0,
            // The kernel's own, as interrupts are
            uid: 0,
            gid: 0,
            pid: 0,
            padding: 0,
        };
        let request = [header.as_bytes(), arg.as_bytes()].concat();
        self.requests.push_front((unique | 1, request));
        self.interrupts_sent += 1;
    }
}

/// What the filesystem said, by notifications, that the kernel should no longer hold cached
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Invalidated {
    /// The nodes whose data, attributes or entries changed
    pub(crate) nodes: Vec<u64>,
    /// Everything cached: FUSE_NOTIFY_INC_EPOCH, or more nodes than are kept
    pub(crate) all: bool,
}

/// A FUSE connection within the process
#[derive(Debug)]
pub(crate) struct Transport {
    state: Mutex<State>,
    readable: Condvar,
    /// Tests can shorten the idle timeout for draining the connection.
    drain_wait: Duration,
}

impl Default for Transport {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            readable: Condvar::new(),
            drain_wait: DRAIN_WAIT,
        }
    }
}

impl Transport {
    /// Queues a request and returns its `unique`, and where its reply will arrive. Fails with
    /// `ENOTCONN` once the connection has been closed
    pub(crate) fn submit(
        &self,
        opcode: fuse_opcode,
        nodeid: u64,
        caller: Caller,
        args: &[&[u8]],
    ) -> Result<(u64, mpsc::Receiver<Vec<u8>>), Errno> {
        self.submit_interrupted(opcode, nodeid, caller, args, false)
    }

    /// `submit`, of a request interrupted already should `interrupted` be true, as the kernel
    /// interrupts one made while a signal is pending: FUSE_INTERRUPT follows it once the
    /// session has read it, as after `interrupt`
    pub(crate) fn submit_interrupted(
        &self,
        opcode: fuse_opcode,
        nodeid: u64,
        caller: Caller,
        args: &[&[u8]],
        interrupted: bool,
    ) -> Result<(u64, mpsc::Receiver<Vec<u8>>), Errno> {
        let mut state = self.state.lock();
        if state.connection != Connection::Open {
            return Err(Errno::ENOTCONN);
        }
        let opening = matches!(
            opcode,
            fuse_opcode::FUSE_OPEN | fuse_opcode::FUSE_CREATE | fuse_opcode::FUSE_OPENDIR
        );
        let (unique, request) = state.request(opcode, nodeid, caller, args)?;
        let (sender, receiver) = mpsc::sync_channel(1);
        state.outstanding += usize::from(opening);
        let pending = Pending {
            opening,
            reply: Some(sender),
            read: false,
            interrupted,
        };
        state.pending.insert(unique, pending);
        state.requests.push_back((unique, request));
        drop(state);
        self.readable.notify_one();
        Ok((unique, receiver))
    }

    /// Queue a release, optionally after a flush. Retiring the open and queueing its
    /// cleanup are atomic so the last reader cannot exit between them.
    pub(crate) fn submit_release(
        &self,
        caller: Caller,
        flush: Option<Request<'_>>,
        release: Request<'_>,
    ) -> Result<(), Errno> {
        let mut state = self.state.lock();
        if matches!(state.connection, Connection::Ended | Connection::Failed) {
            return Err(Errno::ENOTCONN);
        }
        if let Some((opcode, node, arg)) = flush {
            let first = state.request(opcode, node, caller, &[arg])?;
            let then = state.request(release.0, release.1, caller, &[release.2])?;
            state.following.insert(first.0, then);
            state.requests.push_back(first);
        } else {
            let request = state.request(release.0, release.1, caller, &[release.2])?;
            state.requests.push_back(request);
        }
        state.retire_open();
        drop(state);
        self.readable.notify_one();
        Ok(())
    }

    /// Asks the session to interrupt the request `unique`, as the kernel does for a request
    /// whose caller was interrupted: if it is still unanswered, and the session has not said
    /// that it does not take interrupts. As by the kernel, FUSE_INTERRUPT is queued only once
    /// the session has read the request, so that it never comes first, and then ahead of
    /// every other request. Only once, with no reply waited for, and it is dropped should the
    /// request be answered before it is read
    pub(crate) fn interrupt(&self, unique: u64) {
        let mut state = self.state.lock();
        if state.connection != Connection::Open || state.no_interrupts {
            return;
        }
        let Some(pending) = state.pending.get_mut(&unique) else {
            return;
        };
        if std::mem::replace(&mut pending.interrupted, true) || !pending.read {
            // Already interrupted, or `receive` queues it once the request is read
            return;
        }
        state.queue_interrupt(unique);
        drop(state);
        self.readable.notify_one();
    }

    /// Block until a request is queued, as a read of `/dev/fuse` would.
    /// After `close`, drain queued work and wait for outstanding opens and
    /// flushes to produce their releases, subject to the idle timeout.
    /// Return `ENODEV` when drained, or `EIO` after `fail`.
    pub(crate) fn receive(&self, buffer: &mut [u8]) -> nix::Result<usize> {
        let mut state = self.state.lock();
        loop {
            if let Some((unique, request)) = state.requests.pop_front() {
                let Some(destination) = buffer.get_mut(..request.len()) else {
                    // The session's buffer takes the largest write FUSE allows, and writes
                    // are split to the max_write it negotiated
                    log::error!(
                        "FUSE request of {} bytes does not fit the {} byte buffer",
                        request.len(),
                        buffer.len()
                    );
                    // Its caller then sees it fail, rather than wait for a reply
                    if state.pending.remove(&unique).is_some_and(|p| p.opening) {
                        state.retire_open();
                    }
                    return Err(Errno::EIO);
                };
                destination.copy_from_slice(&request);
                // The interrupt of a request read only now goes next, as the kernel queues it
                let interrupted = state.pending.get_mut(&unique).is_some_and(|pending| {
                    pending.read = true;
                    pending.interrupted
                });
                if interrupted && !state.no_interrupts {
                    state.queue_interrupt(unique);
                    // For another thread of the session, should this one's handler not return
                    self.readable.notify_one();
                }
                return Ok(request.len());
            }
            match state.connection {
                Connection::Open => {
                    self.readable.wait(&mut state);
                    continue;
                }
                Connection::Failed => return Err(Errno::EIO),
                Connection::Ended => return Err(Errno::ENODEV),
                Connection::Draining => {}
            }
            if state.following.is_empty() && state.outstanding == 0 {
                state.connection = Connection::Ended;
                self.readable.notify_all();
                return Err(Errno::ENODEV);
            }
            if self
                .readable
                .wait_for(&mut state, self.drain_wait)
                .timed_out()
            {
                // A missing open or flush reply must not hold the session forever.
                log::warn!(
                    "Ending FUSE session with {} opens and {} pending flushes",
                    state.outstanding,
                    state.following.len()
                );
                state.connection = Connection::Ended;
                state.pending.clear();
                let mut overdue: Vec<_> = state.following.drain().map(|(_, then)| then).collect();
                overdue.sort_unstable_by_key(|(unique, _)| *unique);
                state.requests.extend(overdue);
                self.readable.notify_all();
            }
        }
    }

    /// What writing `/dev/fuse` does: hands a reply to whoever waits for it. A notification,
    /// which has no request, is noted for `take_invalidated`, and the answer to an interrupt
    /// tells only whether to send more
    pub(crate) fn send(&self, bufs: &[IoSlice<'_>]) -> io::Result<()> {
        let mut reply = Vec::with_capacity(bufs.iter().map(|buf| buf.len()).sum());
        for buf in bufs {
            reply.extend_from_slice(buf);
        }
        let Ok((header, body)) = fuse_out_header::read_from_prefix(&reply) else {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        };
        if header.unique == 0 {
            // The code is where a reply's error is
            let nodes = invalidated_nodes(header.error, body)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
            let mut state = self.state.lock();
            let invalidated = &mut state.invalidated;
            match nodes {
                None => invalidated.all = true,
                Some(nodes) => invalidated.nodes.extend(nodes),
            }
            if invalidated.nodes.len() > INVALIDATED_MAX {
                invalidated.nodes.clear();
                invalidated.all = true;
            }
            return Ok(());
        }
        if header.unique & 1 == 1 {
            if header.error == -libc::ENOSYS {
                self.state.lock().no_interrupts = true;
            }
            return Ok(());
        }
        let mut state = self.state.lock();
        let pending = state.pending.remove(&header.unique);
        if pending.as_ref().is_some_and(|pending| pending.interrupted) {
            // Its interrupt, if still queued, is not read: the kernel drops it once the request
            // is answered
            let interrupt = header.unique | 1;
            state.requests.retain(|(unique, _)| *unique != interrupt);
        }
        if pending.as_ref().is_some_and(|p| p.opening) && header.error != 0 {
            state.retire_open();
            if state.connection == Connection::Draining {
                self.readable.notify_all();
            }
        }
        let sender = pending.and_then(|pending| pending.reply);
        if let Some(then) = state.following.remove(&header.unique) {
            state.requests.push_back(then);
            // Each reader of a closed connection waits for this, or to end once nothing follows
            if state.connection != Connection::Open {
                self.readable.notify_all();
            } else {
                self.readable.notify_one();
            }
        }
        drop(state);
        if let Some(sender) = sender {
            // Room for the one reply, so this does not block
            let _ = sender.send(reply);
        }
        Ok(())
    }

    /// Start draining and wake callers. Keep routing OPEN, CREATE and OPENDIR
    /// replies so their callers can still submit flushes and releases.
    pub(crate) fn close(&self) {
        let mut state = self.state.lock();
        if state.connection != Connection::Open {
            return;
        }
        state.connection = Connection::Draining;
        state.pending.retain(|_, pending| {
            if pending.opening {
                return true;
            }
            pending.reply = None;
            pending.interrupted
        });
        drop(state);
        self.readable.notify_all();
    }

    /// Once the last reader has left there is no one to drain releases or
    /// enforce the timeout for unanswered opens.
    pub(crate) fn readers_gone(&self) {
        let mut state = self.state.lock();
        if state.connection != Connection::Failed {
            state.connection = Connection::Ended;
        }
        state.pending.clear();
        drop(state);
        self.readable.notify_all();
    }

    /// An abort must wake even callers waiting for an open.
    pub(crate) fn fail(&self) {
        let mut state = self.state.lock();
        state.connection = Connection::Failed;
        state.pending.clear();
        drop(state);
        self.readable.notify_all();
    }

    /// How many requests have been submitted
    pub(crate) fn submitted(&self) -> u64 {
        self.state.lock().submitted
    }

    /// The `unique` of the request submitted last: one submitted later has a greater one
    pub(crate) fn last_unique(&self) -> u64 {
        self.state.lock().next_unique
    }

    /// How many interrupts have been sent
    #[cfg(test)]
    pub(crate) fn interrupts_sent(&self) -> u64 {
        self.state.lock().interrupts_sent
    }

    /// What notifications invalidated since this was last asked
    pub(crate) fn take_invalidated(&self) -> Invalidated {
        std::mem::take(&mut self.state.lock().invalidated)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state.lock().connection != Connection::Open
    }
}

/// The nodes a notification invalidates: what changed, and the directory whose entry did.
/// `Some(None)` for all of them, and `None` for a notification that is not one
fn invalidated_nodes(code: i32, body: &[u8]) -> Option<Option<Vec<u64>>> {
    const INVAL_INODE: i32 = fuse_notify_code::FUSE_NOTIFY_INVAL_INODE as i32;
    const INVAL_ENTRY: i32 = fuse_notify_code::FUSE_NOTIFY_INVAL_ENTRY as i32;
    const STORE: i32 = fuse_notify_code::FUSE_NOTIFY_STORE as i32;
    const DELETE: i32 = fuse_notify_code::FUSE_NOTIFY_DELETE as i32;
    const INC_EPOCH: i32 = fuse_notify_code::FUSE_NOTIFY_INC_EPOCH as i32;
    let nodes = match code {
        INVAL_INODE => vec![
            fuse_notify_inval_inode_out::read_from_prefix(body)
                .ok()?
                .0
                .ino,
        ],
        INVAL_ENTRY => vec![
            fuse_notify_inval_entry_out::read_from_prefix(body)
                .ok()?
                .0
                .parent,
        ],
        STORE => vec![fuse_notify_store_out::read_from_prefix(body).ok()?.0.nodeid],
        DELETE => {
            let delete = fuse_notify_delete_out::read_from_prefix(body).ok()?.0;
            vec![delete.parent, delete.child]
        }
        INC_EPOCH => return Some(None),
        // Poll, retrieve and resend: nothing a client has cached
        _ => vec![],
    };
    Some(Some(nodes))
}

#[cfg(test)]
mod test {
    use super::*;

    const CALLER: Caller = Caller { uid: 1, gid: 2 };

    #[test]
    fn replies_reach_the_request_with_the_same_unique() {
        let transport = Transport::default();
        let (_, first) = transport
            .submit(fuse_opcode::FUSE_GETATTR, 7, CALLER, &[b"ab"])
            .unwrap();
        let (_, second) = transport
            .submit(fuse_opcode::FUSE_LOOKUP, 1, CALLER, &[b"x", b"\0"])
            .unwrap();

        let mut buf = [0u8; 128];
        let len = transport.receive(&mut buf).unwrap();
        assert_eq!(len, 42);
        let header = &buf[..40];
        assert_eq!(u32::from_ne_bytes(header[0..4].try_into().unwrap()), 42);
        assert_eq!(
            u32::from_ne_bytes(header[4..8].try_into().unwrap()),
            fuse_opcode::FUSE_GETATTR as u32
        );
        let unique1 = u64::from_ne_bytes(header[8..16].try_into().unwrap());
        assert_eq!(u64::from_ne_bytes(header[16..24].try_into().unwrap()), 7);
        assert_eq!(u32::from_ne_bytes(header[24..28].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(header[28..32].try_into().unwrap()), 2);
        assert_eq!(&buf[40..42], b"ab");

        let len = transport.receive(&mut buf).unwrap();
        assert_eq!(&buf[40..len], b"x\0");
        let unique2 = u64::from_ne_bytes(buf[8..16].try_into().unwrap());
        assert_ne!(unique1, unique2);

        // Answer out of order
        let mut reply = [0u8; 16];
        reply[8..16].copy_from_slice(&unique2.to_ne_bytes());
        transport.send(&[IoSlice::new(&reply)]).unwrap();
        assert!(first.try_recv().is_err());
        assert_eq!(second.try_recv().unwrap(), reply);

        // Replies nobody waits for are dropped
        transport.send(&[IoSlice::new(&reply)]).unwrap();
    }

    /// A notification as the session writes it
    fn notification(code: fuse_notify_code, body: &[u8]) -> Vec<u8> {
        let header = fuse_out_header {
            len: (size_of::<fuse_out_header>() + body.len()) as u32,
            error: code as i32,
            unique: 0,
        };
        [header.as_bytes(), body].concat()
    }

    #[test]
    fn notifications_are_kept_as_what_they_invalidate() {
        let transport = Transport::default();
        let send = |code, body: &[u8]| transport.send(&[IoSlice::new(&notification(code, body))]);
        let inode = fuse_notify_inval_inode_out {
            ino: 7,
            off: 0,
            len: -1,
        };
        send(fuse_notify_code::FUSE_NOTIFY_INVAL_INODE, inode.as_bytes()).unwrap();
        let entry = fuse_notify_inval_entry_out {
            parent: 9,
            namelen: 1,
            flags: 0,
        };
        send(
            fuse_notify_code::FUSE_NOTIFY_INVAL_ENTRY,
            &[entry.as_bytes(), b"x\0"].concat(),
        )
        .unwrap();
        // One too short to be what it says is refused, as by the kernel
        assert!(send(fuse_notify_code::FUSE_NOTIFY_INVAL_INODE, &[0; 4]).is_err());
        let invalidated = transport.take_invalidated();
        assert_eq!(invalidated.nodes, [7, 9]);
        assert!(!invalidated.all);
        assert_eq!(transport.take_invalidated(), Invalidated::default());
        send(fuse_notify_code::FUSE_NOTIFY_INC_EPOCH, &[]).unwrap();
        assert!(transport.take_invalidated().all);
        // More than are kept: all of them
        for _ in 0..=INVALIDATED_MAX {
            send(fuse_notify_code::FUSE_NOTIFY_INVAL_INODE, inode.as_bytes()).unwrap();
        }
        let invalidated = transport.take_invalidated();
        assert!(invalidated.all);
        assert!(invalidated.nodes.is_empty());
    }

    /// Reads the next request, which is to be FUSE_INTERRUPT: the `unique` it interrupts
    fn next_interrupt(transport: &Transport) -> u64 {
        let mut buf = [0u8; 64];
        let len = transport.receive(&mut buf).unwrap();
        let (header, arg) = fuse_in_header::read_from_prefix(&buf[..len]).unwrap();
        assert_eq!(header.opcode, fuse_opcode::FUSE_INTERRUPT as u32);
        let interrupted = fuse_interrupt_in::read_from_bytes(arg).unwrap().unique;
        assert_eq!(header.unique, interrupted | 1);
        interrupted
    }

    /// As the kernel does: once the session has read the request, ahead of every other, and
    /// once only, until refused
    #[test]
    fn an_interrupt_follows_its_request_ahead_of_others_until_refused() {
        let transport = Transport::default();
        let submit = |opcode| transport.submit(opcode, 7, CALLER, &[]).unwrap();
        let (read, _reply) = submit(fuse_opcode::FUSE_READ);
        assert_eq!(next(&transport).unwrap().2, read);
        let (unread, _reply) = submit(fuse_opcode::FUSE_READ);
        let (other, _reply) = submit(fuse_opcode::FUSE_GETATTR);
        for unique in [read, unread, read, unread] {
            transport.interrupt(unique);
        }
        assert_eq!(next_interrupt(&transport), read);
        assert_eq!(next(&transport).unwrap().2, unread);
        assert_eq!(next_interrupt(&transport), unread);
        // ENOSYS: no more are sent
        let refused = fuse_out_header {
            len: 16,
            error: -libc::ENOSYS,
            unique: read | 1,
        };
        transport.send(&[IoSlice::new(refused.as_bytes())]).unwrap();
        assert_eq!(next(&transport).unwrap().2, other);
        transport.interrupt(other);
        assert_eq!(transport.interrupts_sent(), 2);
    }

    /// Closing the connection keeps the interrupt of a request still to be read, which its
    /// handler may wait for, and the session for that handler; an interrupt still queued once
    /// its request is answered is dropped, as the kernel drops it
    #[test]
    fn an_interrupt_follows_its_request_after_close_unless_answered() {
        let transport = Transport::default();
        let submit = || {
            transport
                .submit(fuse_opcode::FUSE_READ, 7, CALLER, &[])
                .unwrap()
        };
        let (answered, _reply) = submit();
        assert_eq!(next(&transport).unwrap().2, answered);
        let (unread, reply) = submit();
        transport.interrupt(answered);
        transport.interrupt(unread);
        transport.close();
        assert!(reply.recv().is_err());
        answer(&transport, answered);
        assert_eq!(next(&transport).unwrap().2, unread);
        assert_eq!(next_interrupt(&transport), unread);
        assert_eq!(next(&transport).unwrap_err(), Errno::ENODEV);
    }

    #[test]
    fn close_drains_then_ends_the_session() {
        let transport = Transport::default();
        let (_, waiting) = transport
            .submit(fuse_opcode::FUSE_RELEASE, 7, CALLER, &[])
            .unwrap();
        transport.close();
        assert_eq!(
            transport
                .submit(fuse_opcode::FUSE_GETATTR, 1, CALLER, &[])
                .unwrap_err(),
            Errno::ENOTCONN
        );
        // The waiter learns that no reply will come
        assert_eq!(
            waiting.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );
        let mut buf = [0u8; 64];
        assert_eq!(transport.receive(&mut buf).unwrap(), 40);
        assert_eq!(transport.receive(&mut buf).unwrap_err(), Errno::ENODEV);

        let transport = Transport::default();
        transport.fail();
        assert_eq!(transport.receive(&mut buf).unwrap_err(), Errno::EIO);
    }

    /// Reads the next request: its opcode, its node and its `unique`
    fn next(transport: &Transport) -> nix::Result<(u32, u64, u64)> {
        let mut buf = [0u8; 64];
        let len = transport.receive(&mut buf)?;
        let (header, _) = fuse_in_header::read_from_prefix(&buf[..len]).unwrap();
        Ok((header.opcode, header.nodeid, header.unique))
    }

    /// Answers a request as the session does one it has nothing to say to
    fn answer(transport: &Transport, unique: u64) {
        let header = fuse_out_header {
            len: size_of::<fuse_out_header>() as u32,
            error: 0,
            unique,
        };
        transport.send(&[IoSlice::new(header.as_bytes())]).unwrap();
    }

    const FLUSH: u32 = fuse_opcode::FUSE_FLUSH as u32;
    const RELEASE: u32 = fuse_opcode::FUSE_RELEASE as u32;

    /// A file's flush and its release, as a close that is not waited for queues them
    fn close_file(transport: &Transport, node: u64) {
        let flush = (fuse_opcode::FUSE_FLUSH, node, &[][..]);
        let release = (fuse_opcode::FUSE_RELEASE, node, &[][..]);
        // Stand in for a successful OPEN whose release has yet to be queued.
        transport.state.lock().outstanding += 1;
        transport
            .submit_release(CALLER, Some(flush), release)
            .unwrap();
    }

    #[test]
    fn an_unmatched_release_does_not_stall_shutdown() {
        let transport = Transport::default();
        transport
            .submit_release(CALLER, None, (fuse_opcode::FUSE_RELEASE, 7, &[]))
            .unwrap();
        assert_eq!(transport.state.lock().outstanding, 0);
        transport.close();
        assert_eq!(next(&transport).unwrap().0, RELEASE);
        assert_eq!(next(&transport), Err(Errno::ENODEV));
    }

    #[test]
    fn what_follows_a_request_is_read_once_that_is_answered() {
        let transport = Transport::default();
        close_file(&transport, 7);
        let (_, _later) = transport
            .submit(fuse_opcode::FUSE_GETATTR, 1, CALLER, &[])
            .unwrap();
        let (opcode, node, flush) = next(&transport).unwrap();
        assert_eq!((opcode, node), (FLUSH, 7));
        // Not the release, which a session that reads on would otherwise come to before the
        // filesystem has answered the flush
        assert_eq!(
            next(&transport).unwrap().0,
            fuse_opcode::FUSE_GETATTR as u32
        );
        answer(&transport, flush);
        let (opcode, node, _) = next(&transport).unwrap();
        assert_eq!((opcode, node), (RELEASE, 7));

        // The same once the connection has closed, which then ends
        close_file(&transport, 8);
        transport.close();
        let (opcode, _, flush) = next(&transport).unwrap();
        assert_eq!(opcode, FLUSH);
        answer(&transport, flush);
        assert_eq!(next(&transport).unwrap().0, RELEASE);
        assert_eq!(next(&transport).unwrap_err(), Errno::ENODEV);
        assert_eq!(
            transport
                .submit_release(
                    CALLER,
                    Some((fuse_opcode::FUSE_FLUSH, 9, &[])),
                    (fuse_opcode::FUSE_RELEASE, 9, &[])
                )
                .unwrap_err(),
            Errno::ENOTCONN
        );
    }

    /// As the event loops of a session with several threads read, each answering what it read
    #[test]
    fn requests_follow_in_turn_whichever_thread_reads_them() {
        const FILES: u64 = 32;
        let transport = std::sync::Arc::new(Transport::default());
        for node in 1..=FILES {
            close_file(&transport, node);
        }
        transport.close();
        let flushed = std::sync::Arc::new(Mutex::new(Vec::new()));
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let transport = transport.clone();
                let flushed = flushed.clone();
                std::thread::spawn(move || {
                    let mut released = 0;
                    loop {
                        match next(&transport) {
                            Ok((FLUSH, node, unique)) => {
                                // A filesystem takes its time over a flush
                                std::thread::sleep(Duration::from_millis(1));
                                flushed.lock().push(node);
                                answer(&transport, unique);
                            }
                            Ok((opcode, node, unique)) => {
                                assert_eq!(opcode, RELEASE);
                                assert!(flushed.lock().contains(&node));
                                released += 1;
                                answer(&transport, unique);
                            }
                            // Not before every file was released
                            Err(ended) => {
                                assert_eq!(ended, Errno::ENODEV);
                                return released;
                            }
                        }
                    }
                })
            })
            .collect();
        let released: u64 = readers
            .into_iter()
            .map(|reader| reader.join().unwrap())
            .sum();
        assert_eq!(released, FILES);
    }

    #[test]
    fn an_answer_that_does_not_come_does_not_keep_the_session_from_ending() {
        let transport = Transport {
            drain_wait: Duration::from_millis(50),
            ..Transport::default()
        };
        close_file(&transport, 7);
        transport.close();
        assert_eq!(next(&transport).unwrap().0, FLUSH);
        // The flush is not answered: its release is read all the same, in the end
        let waiting = std::time::Instant::now();
        assert_eq!(next(&transport).unwrap().0, RELEASE);
        assert!(waiting.elapsed() >= transport.drain_wait);
        assert_eq!(next(&transport).unwrap_err(), Errno::ENODEV);

        // A session that is to end with an error does not wait
        let transport = Transport::default();
        close_file(&transport, 7);
        transport.fail();
        assert_eq!(next(&transport).unwrap().0, FLUSH);
        assert_eq!(next(&transport).unwrap_err(), Errno::EIO);
    }

    #[test]
    fn an_unanswered_open_cannot_keep_the_session_alive() {
        for readers_gone in [false, true] {
            let transport = Transport {
                drain_wait: Duration::from_millis(20),
                ..Transport::default()
            };
            let (_, reply) = transport
                .submit(fuse_opcode::FUSE_OPEN, 7, CALLER, &[])
                .unwrap();
            next(&transport).unwrap();
            transport.close();
            if readers_gone {
                transport.readers_gone();
            }
            assert_eq!(next(&transport).unwrap_err(), Errno::ENODEV);
            assert_eq!(reply.try_recv(), Err(mpsc::TryRecvError::Disconnected));
        }
    }

    #[test]
    fn receive_waits_for_a_request() {
        let transport = std::sync::Arc::new(Transport::default());
        let reader = {
            let transport = transport.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                transport.receive(&mut buf)
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(20));
        let _reply = transport
            .submit(fuse_opcode::FUSE_GETATTR, 1, CALLER, &[])
            .unwrap();
        assert_eq!(reader.join().unwrap(), Ok(40));
    }
}
