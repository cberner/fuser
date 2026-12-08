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

/// Who a request is made on behalf of
#[derive(Debug, Clone, Copy)]
pub(crate) struct Caller {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

#[derive(Debug, Default)]
struct State {
    /// Requests the session has yet to read, each with its `unique`
    requests: VecDeque<(u64, Vec<u8>)>,
    /// Where the reply to each request goes, by its `unique`
    pending: HashMap<u64, mpsc::SyncSender<Vec<u8>>>,
    next_unique: u64,
    /// Requests submitted so far
    submitted: u64,
    closed: bool,
    /// Set by `fail`: the session then ends with an error rather than as an unmount would
    failed: bool,
    /// The session answered FUSE_INTERRUPT with ENOSYS, so none is sent again, as the kernel
    /// does
    no_interrupts: bool,
    interrupts_sent: u64,
    /// What notifications invalidated since `take_invalidated`
    invalidated: Invalidated,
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
#[derive(Debug, Default)]
pub(crate) struct Transport {
    state: Mutex<State>,
    readable: Condvar,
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
        let len = size_of::<fuse_in_header>() + args.iter().map(|arg| arg.len()).sum::<usize>();
        let mut state = self.state.lock();
        if state.closed {
            return Err(Errno::ENOTCONN);
        }
        // Even, as the kernel numbers requests: an interrupt of one is numbered one more
        state.next_unique += 2;
        state.submitted += 1;
        let unique = state.next_unique;
        let header = fuse_in_header {
            len: u32::try_from(len).map_err(|_| Errno::E2BIG)?,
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
        let (sender, receiver) = mpsc::sync_channel(1);
        state.pending.insert(unique, sender);
        state.requests.push_back((unique, request));
        drop(state);
        self.readable.notify_one();
        Ok((unique, receiver))
    }

    /// Asks the session to interrupt the request `unique`, as the kernel does for a request
    /// whose caller was interrupted: if it is still unanswered, and the session has not said
    /// that it does not take interrupts. Ahead of every other request, and with no reply
    /// waited for
    pub(crate) fn interrupt(&self, unique: u64) {
        let mut state = self.state.lock();
        if state.closed || state.no_interrupts || !state.pending.contains_key(&unique) {
            return;
        }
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
        state.requests.push_front((unique | 1, request));
        state.interrupts_sent += 1;
        drop(state);
        self.readable.notify_one();
    }

    /// What reading `/dev/fuse` does: blocks until a request is queued. Once the connection is
    /// closed, the requests still queued are delivered, then `ENODEV`, which ends the session
    /// as an unmount would, or `EIO` after `fail`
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
                    state.pending.remove(&unique);
                    return Err(Errno::EIO);
                };
                destination.copy_from_slice(&request);
                return Ok(request.len());
            }
            if state.closed {
                return Err(if state.failed {
                    Errno::EIO
                } else {
                    Errno::ENODEV
                });
            }
            self.readable.wait(&mut state);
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
        let sender = self.state.lock().pending.remove(&header.unique);
        if let Some(sender) = sender {
            // Room for the one reply, so this does not block
            let _ = sender.send(reply);
        }
        Ok(())
    }

    /// Ends the connection. Requests already queued are still delivered, but their replies go
    /// nowhere, and requests still waiting for one see it fail
    pub(crate) fn close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        state.pending.clear();
        drop(state);
        self.readable.notify_all();
    }

    /// Ends the connection as `close` does, but so that the session reports an error
    pub(crate) fn fail(&self) {
        self.state.lock().failed = true;
        self.close();
    }

    /// How many requests have been submitted
    pub(crate) fn submitted(&self) -> u64 {
        self.state.lock().submitted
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
        self.state.lock().closed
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

    #[test]
    fn an_interrupt_goes_ahead_of_other_requests_until_refused() {
        let transport = Transport::default();
        let (unique, _reply) = transport
            .submit(fuse_opcode::FUSE_READ, 7, CALLER, &[])
            .unwrap();
        let (_, _other) = transport
            .submit(fuse_opcode::FUSE_GETATTR, 7, CALLER, &[])
            .unwrap();
        transport.interrupt(unique);
        let mut buf = [0u8; 64];
        let len = transport.receive(&mut buf).unwrap();
        let (header, arg) = fuse_in_header::read_from_prefix(&buf[..len]).unwrap();
        assert_eq!(header.opcode, fuse_opcode::FUSE_INTERRUPT as u32);
        assert_eq!(header.unique, unique | 1);
        assert_eq!(
            fuse_interrupt_in::read_from_bytes(arg).unwrap().unique,
            unique
        );
        // ENOSYS: no more are sent
        let refused = fuse_out_header {
            len: 16,
            error: -libc::ENOSYS,
            unique: unique | 1,
        };
        transport.send(&[IoSlice::new(refused.as_bytes())]).unwrap();
        transport.interrupt(unique);
        assert_eq!(transport.interrupts_sent(), 1);
    }

    #[test]
    fn close_drains_then_ends_the_session() {
        let transport = Transport::default();
        let (_, waiting) = transport
            .submit(fuse_opcode::FUSE_DESTROY, 0, CALLER, &[])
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
