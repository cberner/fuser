//! ONC RPC (RFC 5531) over a Unix-domain socket: record marking, call headers and replies, for
//! one program and version.
//!
//! Whoever can reach the socket can connect, and is answered: where the socket is decides who
//! that is. Each connection's calls are answered on a few threads of its own, as answering one
//! may block, and those the program gives priority on others again, so that they are not
//! held up behind calls that block. So they are not answered in the order they came: the
//! program is told of each as it is read, for what goes by that order, and names those it
//! replaces then: they are dropped, unanswered, should they still be queued.
//!
//! A procedure that panics fails its own call, which is answered with SYSTEM_ERR, and no
//! other: the server goes on.

use std::collections::VecDeque;
use std::io;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;

use log::debug;
use log::error;
use log::trace;
use log::warn;
use nix::errno::Errno;
use nix::poll::PollFd;
use nix::poll::PollFlags;
use nix::poll::PollTimeout;
use nix::poll::poll;
use parking_lot::Condvar;
use parking_lot::Mutex;

use super::xdr::Reader;
use super::xdr::Writer;

/// The version of RPC itself
const RPC_VERSION: u32 = 2;
// msg_type
const CALL: u32 = 0;
const REPLY: u32 = 1;
// reply_stat
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;
// accept_stat
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;
const PROG_MISMATCH: u32 = 2;
const PROC_UNAVAIL: u32 = 3;
const GARBAGE_ARGS: u32 = 4;
const SYSTEM_ERR: u32 = 5;
// reject_stat
const RPC_MISMATCH: u32 = 0;
// auth_flavor
const AUTH_NONE: u32 = 0;
const AUTH_SYS: u32 = 1;

/// The flag, in a fragment's header, of a record's last one
const LAST_FRAGMENT: u32 = 1 << 31;
/// The largest record taken: a call carrying 1 MiB of data, with room for its headers
pub(crate) const MAX_RECORD: usize = 1024 * 1024 + 64 * 1024;
/// Threads answering a connection's calls that may block
pub(crate) const WORKERS: usize = 16;
/// Calls that may block read from a connection, beyond those being answered, before reading
/// waits for them to be answered, those that a call read since replaces aside: see
/// `Program::arrived`. A client with more outstanding has the calls it sends next wait to be
/// read, priority ones too
pub(crate) const QUEUE_DEPTH: usize = 2 * WORKERS;
/// Threads answering a connection's priority calls, and the calls queued for them
const PRIORITY_WORKERS: usize = 2;
const PRIORITY_QUEUE_DEPTH: usize = 2 * PRIORITY_WORKERS;
/// Connections served at once: a client needs one, and another while it replaces that
const MAX_CONNECTIONS: usize = 16;
/// A call that takes longer than this is logged as a warning: its caller waits for it
pub(crate) const SLOW_CALL: Duration = Duration::from_secs(1);

/// Why a call is answered with an RPC error rather than procedure results
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallError {
    NoProcedure,
    GarbageArgs,
}

/// The program a server answers: one version of it
pub(crate) trait Program: Send + Sync + 'static {
    const PROGRAM: u32;
    const VERSION: u32;

    /// Runs `procedure`, for the caller its AUTH_SYS credentials name, or None for a call
    /// without them, with what `arrived` said of it. Returns its results
    fn call(
        &self,
        procedure: u32,
        args: &[u8],
        caller: Option<AuthSys>,
        arrival: u64,
    ) -> Result<Vec<u8>, CallError>;

    /// Told of a call to `procedure` with `args` as its connection reads it, before any thread
    /// takes it up: so in the order its client sent them, which the threads need not keep.
    /// Returns what is passed to `call`, and the key of the calls that this one replaces, if
    /// any: one read before it with that key, which still waits for a thread in the queue this
    /// one joins, is dropped unanswered, as its client no longer waits for it
    fn arrived(&self, _procedure: u32, _args: &[u8]) -> (u64, Option<CallKey>) {
        (0, None)
    }

    /// Whether a call to `procedure` with `args` has priority: it is answered without waiting
    /// on anything slow, so it has threads of its own, and calls that block do not hold it up
    fn is_priority(&self, _procedure: u32, _args: &[u8]) -> bool {
        false
    }
}

/// What names calls of which a client waits for the last only, as it does for those of one
/// slot of an NFS session: the session's id and the slot's
pub(crate) type CallKey = ([u8; 16], u32);

/// Who AUTH_SYS credentials (RFC 5531, appendix A) say made a call. Their supplementary
/// groups are left out
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthSys {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// Decode once on arrival. The argument offset stays valid while the owned
/// record moves from the connection reader to the worker.
struct Header {
    xid: u32,
    target: Target,
}

enum Target {
    RpcMismatch,
    ProgramUnavailable,
    VersionMismatch,
    Procedure {
        number: u32,
        caller: Option<AuthSys>,
        offset: usize,
    },
}

impl Header {
    fn decode<P: Program>(record: &[u8]) -> Option<Self> {
        let mut message = Reader::new(record);
        let xid = message.u32().ok()?;
        if message.u32().ok()? != CALL {
            return None;
        }
        if message.u32().ok()? != RPC_VERSION {
            return Some(Self {
                xid,
                target: Target::RpcMismatch,
            });
        }
        let program = message.u32().ok()?;
        let version = message.u32().ok()?;
        let number = message.u32().ok()?;
        let caller = auth_sys(message.u32().ok()?, message.opaque().ok()?);
        // Skip the verifier.
        message.u32().ok()?;
        message.opaque().ok()?;
        let target = if program != P::PROGRAM {
            Target::ProgramUnavailable
        } else if version != P::VERSION {
            Target::VersionMismatch
        } else {
            Target::Procedure {
                number,
                caller,
                offset: record.len() - message.rest().len(),
            }
        };
        Some(Self { xid, target })
    }

    fn procedure<'a>(&self, record: &'a [u8]) -> Option<(u32, &'a [u8])> {
        match self.target {
            Target::Procedure { number, offset, .. } => Some((number, &record[offset..])),
            _ => None,
        }
    }

    fn answer<P: Program>(&self, program: &P, record: &[u8], arrival: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.put_u32(self.xid);
        out.put_u32(REPLY);
        if !matches!(self.target, Target::RpcMismatch) {
            out.put_u32(MSG_ACCEPTED);
            out.put_u32(AUTH_NONE);
            out.put_opaque(&[]);
        }
        match self.target {
            Target::RpcMismatch => {
                out.put_u32(MSG_DENIED);
                out.put_u32(RPC_MISMATCH);
                out.put_u32(RPC_VERSION);
                out.put_u32(RPC_VERSION);
            }
            Target::ProgramUnavailable => out.put_u32(PROG_UNAVAIL),
            Target::VersionMismatch => {
                out.put_u32(PROG_MISMATCH);
                out.put_u32(P::VERSION);
                out.put_u32(P::VERSION);
            }
            Target::Procedure {
                number: procedure,
                caller,
                offset,
            } => {
                let args = &record[offset..];
                // A panic fails only this call. The worker serves the next one.
                match catch_unwind(AssertUnwindSafe(|| {
                    program.call(procedure, args, caller, arrival)
                })) {
                    Ok(Ok(results)) => {
                        out.put_u32(SUCCESS);
                        out.extend_from_slice(&results);
                    }
                    Ok(Err(CallError::NoProcedure)) => out.put_u32(PROC_UNAVAIL),
                    Ok(Err(CallError::GarbageArgs)) => out.put_u32(GARBAGE_ARGS),
                    Err(_) => {
                        error!("RPC server: procedure {procedure} panicked");
                        out.put_u32(SYSTEM_ERR);
                    }
                }
            }
        }
        out
    }
}

/// Whom credentials name: no one unless they are AUTH_SYS ones that parse
fn auth_sys(flavor: u32, body: &[u8]) -> Option<AuthSys> {
    if flavor != AUTH_SYS {
        return None;
    }
    let mut credentials = Reader::new(body);
    // stamp, machinename
    credentials.u32().ok()?;
    credentials.opaque().ok()?;
    Some(AuthSys {
        uid: credentials.u32().ok()?,
        gid: credentials.u32().ok()?,
    })
}

/// Reads one record, joining its fragments
pub(crate) fn read_record(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut record = Vec::new();
    loop {
        let mut header = [0; 4];
        input.read_exact(&mut header)?;
        let header = u32::from_be_bytes(header);
        let len = (header & !LAST_FRAGMENT) as usize;
        if record.len() + len > MAX_RECORD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "RPC record too large",
            ));
        }
        // Grown as the data comes, rather than for what the header claims
        let read_len = input.take(len as u64).read_to_end(&mut record)?;
        if read_len < len {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if header & LAST_FRAGMENT != 0 {
            return Ok(record);
        }
    }
}

pub(crate) fn write_record(output: &mut impl Write, record: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4 + record.len());
    // Replies are far below 2 GiB
    buf.extend_from_slice(&(record.len() as u32 | LAST_FRAGMENT).to_be_bytes());
    buf.extend_from_slice(record);
    output.write_all(&buf)
}

/// A connection
#[derive(Debug)]
struct Connection {
    stream: UnixStream,
    /// Held while a reply is written, so that replies do not mix
    writing: Mutex<()>,
}

/// A call, when it was read, and what the program said of it then: see `Program::arrived`
struct QueuedCall {
    read_at: Instant,
    arrival: u64,
    key: Option<CallKey>,
    header: Header,
    record: Vec<u8>,
}

/// Threads that answer a connection's calls
struct Workers {
    /// Where the calls read are queued for them
    calls: Feeding,
    threads: Vec<JoinHandle<()>>,
}

/// Calls queued for the threads that answer them, `depth` at most
struct Lane {
    queue: Mutex<Queue>,
    /// Notified as a call is queued, and once no more will be
    queued: Condvar,
    /// Notified as a call is taken up, and once the threads have all gone
    taken: Condvar,
    depth: usize,
}

#[derive(Default)]
struct Queue {
    calls: VecDeque<QueuedCall>,
    /// No more calls will be queued
    closed: bool,
    /// The threads have all gone, so that none will be taken up
    deserted: bool,
}

impl Lane {
    fn new(depth: usize) -> Self {
        Self {
            queue: Mutex::default(),
            queued: Condvar::new(),
            taken: Condvar::new(),
            depth,
        }
    }

    /// Queues a call once there is room for it: false should the threads have all gone. The
    /// calls it replaces are dropped first (see `Program::arrived`), so that one of each key
    /// at most is queued
    fn push(&self, call: QueuedCall) -> bool {
        let mut queue = self.queue.lock();
        if call.key.is_some() {
            let queued = queue.calls.len();
            queue.calls.retain(|other| other.key != call.key);
            let dropped = queued - queue.calls.len();
            if dropped > 0 {
                debug!("RPC server: {dropped} calls replaced before they were taken up");
            }
        }
        while queue.calls.len() >= self.depth && !queue.deserted {
            self.taken.wait(&mut queue);
        }
        if queue.deserted {
            return false;
        }
        queue.calls.push_back(call);
        self.queued.notify_one();
        true
    }

    /// Takes the next call up, once there is one: None once no more will be queued
    fn pop(&self) -> Option<QueuedCall> {
        let mut queue = self.queue.lock();
        loop {
            if let Some(call) = queue.calls.pop_front() {
                self.taken.notify_one();
                return Some(call);
            }
            if queue.closed {
                return None;
            }
            self.queued.wait(&mut queue);
        }
    }

    /// Queues no more calls: the threads end once they have answered those queued
    fn close(&self) {
        self.queue.lock().closed = true;
        self.queued.notify_all();
    }
}

/// What the threads that answer a lane's calls hold it by: once they have all gone, as those
/// that panic do, no more calls are queued
struct Answering(Arc<Lane>);

impl Drop for Answering {
    fn drop(&mut self) {
        self.0.queue.lock().deserted = true;
        self.0.taken.notify_all();
    }
}

/// What the connection's reader queues a lane's calls by: once it has gone, however reading
/// ended, as on a panic, the threads end once they have answered the calls queued
struct Feeding(Arc<Lane>);

impl Drop for Feeding {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Connection {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            writing: Mutex::new(()),
        }
    }

    fn close(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// Reads calls and queues them for the threads that answer them, priority ones apart,
    /// until the connection closes and what it sent is answered
    fn serve<P: Program>(self: &Arc<Self>, program: &Arc<P>) {
        let workers = self.start_workers(program, WORKERS, QUEUE_DEPTH);
        let priority_workers = self.start_workers(program, PRIORITY_WORKERS, PRIORITY_QUEUE_DEPTH);
        let (Some(workers), Some(priority_workers)) = (workers, priority_workers) else {
            warn!("RPC server: no threads to answer a connection's calls");
            self.close();
            return;
        };
        let mut input = BufReader::new(&self.stream);
        loop {
            match read_record(&mut input) {
                Ok(call) => {
                    // Here, in the order the client sent them: the threads take calls up as
                    // they come free, and priority ones overtake those queued
                    let Some(header) = Header::decode::<P>(&call) else {
                        continue;
                    };
                    let (arrival, key, priority) = match header.procedure(&call) {
                        Some((procedure, args)) => {
                            let (arrival, key) = program.arrived(procedure, args);
                            (arrival, key, program.is_priority(procedure, args))
                        }
                        None => (0, None, true),
                    };
                    let lane = if priority {
                        &priority_workers.calls.0
                    } else {
                        &workers.calls.0
                    };
                    if !lane.push(QueuedCall {
                        read_at: Instant::now(),
                        arrival,
                        key,
                        header,
                        record: call,
                    }) {
                        break;
                    }
                }
                Err(err) => {
                    if err.kind() != io::ErrorKind::UnexpectedEof {
                        debug!("RPC server: connection ended: {err}");
                    }
                    break;
                }
            }
        }
        // The workers end once they have answered what was read
        for Workers { calls, threads } in [workers, priority_workers] {
            drop(calls);
            for thread in threads {
                let _ = thread.join();
            }
        }
    }

    /// Starts up to `count` threads that answer calls queued for them, `depth` of which may
    /// wait. None if there is none to be had
    fn start_workers<P: Program>(
        self: &Arc<Self>,
        program: &Arc<P>,
        count: usize,
        depth: usize,
    ) -> Option<Workers> {
        let calls = Arc::new(Lane::new(depth));
        let answering = Arc::new(Answering(calls.clone()));
        let threads: Vec<_> = (0..count)
            .filter_map(|_| {
                let (program, connection, answering) =
                    (program.clone(), self.clone(), answering.clone());
                std::thread::Builder::new()
                    .name("fuser-rpc".to_string())
                    .spawn(move || connection.run_worker(&*program, &answering.0))
                    .ok()
            })
            .collect();
        // The workers hold the queue: were they all to go, reading would stop
        (!threads.is_empty()).then_some(Workers {
            calls: Feeding(calls),
            threads,
        })
    }

    /// What each worker thread does: answers queued calls, until the reader has gone and the
    /// queue is empty
    fn run_worker<P: Program>(&self, program: &P, queue: &Lane) {
        while let Some(call) = queue.pop() {
            self.answer_call(program, &call);
        }
    }

    /// Answers one call, if it is one, and writes the reply. A connection that cannot be
    /// written to is ended
    fn answer_call<P: Program>(&self, program: &P, call: &QueuedCall) {
        let queued = call.read_at.elapsed();
        let reply = call.header.answer(program, &call.record, call.arrival);
        let write_result = {
            let _writing = self.writing.lock();
            write_record(&mut &self.stream, &reply)
        };
        if let Err(err) = write_result {
            debug!("RPC server: replying failed: {err}");
            self.close();
        }
        let elapsed = call.read_at.elapsed();
        if elapsed > SLOW_CALL {
            warn!("RPC call took {elapsed:?}, of which {queued:?} queued");
        } else {
            trace!("RPC call answered in {elapsed:?}, of which {queued:?} queued");
        }
    }
}

/// The connections being served, which stopping the server ends
#[derive(Debug, Default)]
struct Connections {
    stopped: AtomicBool,
    open: Mutex<Vec<Arc<Connection>>>,
}

impl Connections {
    /// Takes a connection, unless the server has stopped or serves as many as it may
    fn try_add(&self, connection: &Arc<Connection>) -> bool {
        let mut open = self.open.lock();
        // Checked under the lock: a connection taken while `stop` runs would be missed by it
        if self.stopped.load(Ordering::SeqCst) {
            return false;
        }
        if open.len() >= MAX_CONNECTIONS {
            warn!("RPC server: refusing a connection, {MAX_CONNECTIONS} are open");
            return false;
        }
        open.push(connection.clone());
        true
    }

    fn remove(&self, connection: &Arc<Connection>) {
        self.open
            .lock()
            .retain(|open| !Arc::ptr_eq(open, connection));
    }

    /// Ends every connection and takes no more. False if already stopped
    fn stop(&self) -> bool {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return false;
        }
        for connection in self.open.lock().drain(..) {
            connection.close();
        }
        true
    }
}

/// Stops a running `Server`
#[derive(Debug, Clone)]
pub(crate) struct StopHandle {
    connections: Arc<Connections>,
    /// Written to wake the server's thread, which waits on the other end
    stop_sender: Arc<UnixStream>,
}

impl StopHandle {
    /// Stops taking connections and ends those open. A call being answered is finished,
    /// though its reply has nowhere to go
    pub(crate) fn stop(&self) {
        if self.connections.stop() {
            let _ = (&*self.stop_sender).write(&[0]);
        }
    }
}

/// A server of `P` on a Unix-domain socket
#[derive(Debug)]
pub(crate) struct Server<P> {
    listener: UnixListener,
    program: Arc<P>,
    connections: Arc<Connections>,
    stop_sender: Arc<UnixStream>,
    /// Readable once a `StopHandle` has stopped the server
    stop_receiver: UnixStream,
}

impl<P: Program> Server<P> {
    /// Listens on a socket it makes at `socket`, answering only once `run`
    pub(crate) fn bind(program: P, socket: &Path) -> io::Result<Self> {
        let listener = UnixListener::bind(socket)?;
        // Taking a connection does not wait: `run` does, for one to come or for a stop
        listener.set_nonblocking(true)?;
        let (stop_sender, stop_receiver) = UnixStream::pair()?;
        Ok(Self {
            listener,
            program: Arc::new(program),
            connections: Arc::default(),
            stop_sender: Arc::new(stop_sender),
            stop_receiver,
        })
    }

    pub(crate) fn program(&self) -> Arc<P> {
        self.program.clone()
    }

    pub(crate) fn stop_handle(&self) -> StopHandle {
        StopHandle {
            connections: self.connections.clone(),
            stop_sender: self.stop_sender.clone(),
        }
    }

    /// Serves until stopped, each connection on a thread of its own
    pub(crate) fn run(&self) {
        while !self.connections.stopped.load(Ordering::SeqCst) {
            match self.listener.accept() {
                Ok((stream, _)) => self.take_connection(stream),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => self.wait(),
                Err(err) => {
                    // Such as running out of descriptors, which would otherwise spin
                    warn!("RPC server: accepting a connection failed: {err}");
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        debug!("RPC server stopped");
    }

    /// Waits for a connection to take, or for the server to be stopped
    fn wait(&self) {
        let mut waited_for = [
            PollFd::new(self.listener.as_fd(), PollFlags::POLLIN),
            PollFd::new(self.stop_receiver.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut waited_for, PollTimeout::NONE) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(err) => {
                warn!("RPC server: waiting for a connection failed: {err}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Starts serving a connection, on a thread of its own, if it may be taken
    fn take_connection(&self, stream: UnixStream) {
        // On some systems it would be as the listener is
        if let Err(err) = stream.set_nonblocking(false) {
            warn!("RPC server: a connection could not be set up: {err}");
            return;
        }
        let connection = Arc::new(Connection::new(stream));
        if !self.connections.try_add(&connection) {
            connection.close();
            return;
        }
        // Registered until its calls are answered, so that stopping the server ends it, and
        // it counts against the limit
        let (program, connections) = (self.program.clone(), self.connections.clone());
        let thread_connection = connection.clone();
        let spawned = std::thread::Builder::new()
            .name("fuser-rpc-conn".to_string())
            .spawn(move || {
                // No longer registered once served, even should serving it panic
                let served = catch_unwind(AssertUnwindSafe(|| thread_connection.serve(&program)));
                connections.remove(&thread_connection);
                if served.is_err() {
                    error!("RPC server: serving a connection panicked");
                    thread_connection.close();
                }
            });
        if let Err(err) = spawned {
            warn!("RPC server: no thread for a connection: {err}");
            self.connections.remove(&connection);
            connection.close();
        }
    }
}

#[cfg(test)]
pub(super) mod test {
    use super::super::socket_dir::SocketDir;
    use super::*;

    pub(crate) fn answer<P: Program>(program: &P, call: &[u8], arrival: u64) -> Option<Vec<u8>> {
        Some(Header::decode::<P>(call)?.answer(program, call, arrival))
    }

    pub(crate) fn arrived<P: Program>(program: &P, call: &[u8]) -> (u64, Option<CallKey>) {
        Header::decode::<P>(call)
            .and_then(|h| h.procedure(call))
            .map_or((0, None), |(procedure, args)| {
                program.arrived(procedure, args)
            })
    }

    pub(crate) fn is_priority<P: Program>(program: &P, call: &[u8]) -> bool {
        Header::decode::<P>(call)
            .and_then(|h| h.procedure(call))
            .is_none_or(|(procedure, args)| program.is_priority(procedure, args))
    }

    #[test]
    fn records_are_joined_from_fragments() {
        let mut input = Vec::new();
        input.extend_from_slice(&3u32.to_be_bytes());
        input.extend_from_slice(b"abc");
        input.extend_from_slice(&(2 | LAST_FRAGMENT).to_be_bytes());
        input.extend_from_slice(b"de");
        let mut output = Vec::new();
        write_record(&mut output, b"xy").unwrap();
        input.extend_from_slice(&output);
        let mut input = &input[..];
        assert_eq!(read_record(&mut input).unwrap(), b"abcde");
        assert_eq!(read_record(&mut input).unwrap(), b"xy");
        assert!(read_record(&mut input).is_err());
    }

    /// How many calls the test program waits to be answering at once
    const TOGETHER: usize = 3;

    /// The calls being answered that wait to be `TOGETHER`
    #[derive(Default)]
    struct Waiting {
        count: usize,
        /// There were that many at once
        together: bool,
    }

    /// A program to test with
    #[derive(Default)]
    struct Echo {
        waiting: Mutex<Waiting>,
        changed: parking_lot::Condvar,
        /// Whether calls that wait to be let go may go
        let_go: Mutex<bool>,
        go: parking_lot::Condvar,
    }

    impl Echo {
        /// Waits up to `patience` for `TOGETHER` calls to be here at once. Returns whether
        /// they were
        fn wait_together(&self, patience: Duration) -> bool {
            let deadline = Instant::now() + patience;
            let mut waiting = self.waiting.lock();
            waiting.count += 1;
            if waiting.count >= TOGETHER {
                waiting.together = true;
                self.changed.notify_all();
            }
            while !waiting.together && !self.changed.wait_until(&mut waiting, deadline).timed_out()
            {
            }
            let together = waiting.together;
            waiting.count -= 1;
            if waiting.count == 0 {
                waiting.together = false;
            }
            together
        }

        /// Waits up to `patience` to be let go. Returns whether it was
        fn wait_to_go(&self, patience: Duration) -> bool {
            let deadline = Instant::now() + patience;
            let mut let_go = self.let_go.lock();
            while !*let_go && !self.go.wait_until(&mut let_go, deadline).timed_out() {}
            *let_go
        }

        fn let_go(&self) {
            *self.let_go.lock() = true;
            self.go.notify_all();
        }
    }

    impl Program for Echo {
        const PROGRAM: u32 = 400_000;
        const VERSION: u32 = 7;

        fn call(
            &self,
            procedure: u32,
            args: &[u8],
            caller: Option<AuthSys>,
            _arrival: u64,
        ) -> Result<Vec<u8>, CallError> {
            Ok(match procedure {
                0 => Vec::new(),
                // Echoes its arguments, and the caller's uid
                1 if args.is_empty() => return Err(CallError::GarbageArgs),
                1 => {
                    let mut out = Vec::new();
                    out.put_u32(caller.map_or(u32::MAX, |caller| caller.uid));
                    out.extend_from_slice(args);
                    out
                }
                // Whether it was answered together with others, however long they take to come
                2 => vec![self.wait_together(Duration::from_secs(30)).into()],
                3 => panic!("a procedure gone wrong"),
                // Whether it was let go, however long that takes
                4 => vec![self.wait_to_go(Duration::from_secs(30)).into()],
                _ => return Err(CallError::NoProcedure),
            })
        }

        fn is_priority(&self, procedure: u32, _args: &[u8]) -> bool {
            // One whose reading goes wrong, as a bug in a program might have it
            assert_ne!(procedure, 5, "a call read wrong");
            procedure == 0
        }
    }

    /// A call, with AUTH_SYS credentials for `uid` or with AUTH_NONE
    fn call(xid: u32, program: u32, version: u32, procedure: u32, uid: Option<u32>) -> Vec<u8> {
        let mut call = Vec::new();
        call.put_u32(xid);
        call.put_u32(CALL);
        call.put_u32(RPC_VERSION);
        call.put_u32(program);
        call.put_u32(version);
        call.put_u32(procedure);
        match uid {
            Some(uid) => {
                let mut credentials = Vec::new();
                // stamp, machinename, uid, gid, no supplementary groups
                credentials.put_u32(0);
                credentials.put_opaque(b"localhost");
                credentials.put_u32(uid);
                credentials.put_u32(20);
                credentials.put_u32(0);
                call.put_u32(AUTH_SYS);
                call.put_opaque(&credentials);
            }
            None => {
                call.put_u32(AUTH_NONE);
                call.put_opaque(&[]);
            }
        }
        // The verifier
        call.put_u32(AUTH_NONE);
        call.put_opaque(&[]);
        call.extend_from_slice(b"args");
        call
    }

    /// The accept_stat of a reply to `xid`, and what follows it
    fn accepted(reply: &[u8], xid: u32) -> (u32, Vec<u8>) {
        let mut reader = Reader::new(reply);
        assert_eq!(reader.u32(), Ok(xid));
        // REPLY, MSG_ACCEPTED, AUTH_NONE verifier
        assert_eq!((reader.u32(), reader.u32()), (Ok(REPLY), Ok(MSG_ACCEPTED)));
        assert_eq!((reader.u32(), reader.opaque()), (Ok(0), Ok(&[][..])));
        let stat = reader.u32().unwrap();
        (stat, reader.rest().to_vec())
    }

    #[test]
    fn calls_are_answered_or_refused() {
        let echo = Echo::default();
        let answer = |call: &[u8]| self::answer(&echo, call, 0).unwrap();
        // The caller AUTH_SYS names, or none
        let (stat, rest) = accepted(&answer(&call(1, 400_000, 7, 1, Some(501))), 1);
        assert_eq!(
            (stat, &rest[..]),
            (SUCCESS, &[0, 0, 1, 0xf5, b'a', b'r', b'g', b's'][..])
        );
        let (_, rest) = accepted(&answer(&call(2, 400_000, 7, 1, None)), 2);
        assert_eq!(&rest[..4], [0xff; 4]);
        // Another program, another version, another procedure, or arguments that do not decode
        let (stat, rest) = accepted(&answer(&call(3, 100_000, 7, 0, None)), 3);
        assert_eq!((stat, rest.len()), (PROG_UNAVAIL, 0));
        let (stat, rest) = accepted(&answer(&call(4, 400_000, 8, 0, None)), 4);
        assert_eq!(
            (stat, &rest[..]),
            (PROG_MISMATCH, &[0, 0, 0, 7, 0, 0, 0, 7][..])
        );
        let (stat, _) = accepted(&answer(&call(5, 400_000, 7, 9, None)), 5);
        assert_eq!(stat, PROC_UNAVAIL);
        let mut garbage = call(6, 400_000, 7, 1, None);
        garbage.truncate(garbage.len() - 4);
        let (stat, _) = accepted(&answer(&garbage), 6);
        assert_eq!(stat, GARBAGE_ARGS);
        // RPC version 3: MSG_DENIED, RPC_MISMATCH 2 to 2
        let mut call = call(7, 400_000, 7, 0, None);
        call[8..12].copy_from_slice(&3u32.to_be_bytes());
        assert_eq!(
            &answer(&call)[4..],
            [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2]
        );
        // A reply is not answered
        call[4..8].copy_from_slice(&REPLY.to_be_bytes());
        assert!(self::answer(&echo, &call, 0).is_none());
    }

    /// A server of the test program, running. Returns where its socket is, what stops it, and
    /// its thread
    fn serve() -> (SocketDir, StopHandle, JoinHandle<()>) {
        let (socket_dir, stop_handle, running, _) = serve_echo();
        (socket_dir, stop_handle, running)
    }

    /// As `serve`, and the program it serves
    fn serve_echo() -> (SocketDir, StopHandle, JoinHandle<()>, Arc<Echo>) {
        let socket_dir = SocketDir::create().unwrap();
        let server = Server::bind(Echo::default(), socket_dir.socket()).unwrap();
        let (stop_handle, echo) = (server.stop_handle(), server.program());
        let running = std::thread::spawn(move || server.run());
        (socket_dir, stop_handle, running, echo)
    }

    /// Calls `procedure` over `stream`, without credentials. Returns what it answered
    fn call_over(stream: &mut UnixStream, procedure: u32) -> io::Result<Vec<u8>> {
        write_record(stream, &call(9, 400_000, 7, procedure, None))?;
        let (stat, results) = accepted(&read_record(stream)?, 9);
        assert_eq!(stat, SUCCESS);
        Ok(results)
    }

    #[test]
    fn a_procedure_that_panics_fails_only_its_call() {
        let (socket_dir, stop_handle, running) = serve();
        let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
        // More often than there are threads to answer the connection's calls
        for _ in 0..=WORKERS {
            write_record(&mut stream, &call(5, 400_000, 7, 3, None)).unwrap();
            let (stat, results) = accepted(&read_record(&mut stream).unwrap(), 5);
            assert_eq!((stat, results.len()), (SYSTEM_ERR, 0));
        }
        // The connection is served still
        assert_eq!(call_over(&mut stream, 1).unwrap()[4..], *b"args");
        stop_handle.stop();
        running.join().unwrap();
    }

    /// Should reading a connection end otherwise than at its end, as on a panic, the threads
    /// that answer its calls end all the same: none is left waiting, and holding the program
    #[test]
    fn the_threads_of_a_connection_end_however_reading_it_ends() {
        let (socket_dir, stop_handle, running, echo) = serve_echo();
        let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(call_over(&mut stream, 1).unwrap()[4..], *b"args");
        write_record(&mut stream, &call(9, 400_000, 7, 5, None)).unwrap();
        // The connection is ended
        assert!(read_record(&mut stream).is_err());
        stop_handle.stop();
        running.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&echo) > 1 {
            assert!(Instant::now() < deadline, "threads hold the program still");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn priority_calls_are_answered_while_the_others_wait() {
        let (socket_dir, stop_handle, running, echo) = serve_echo();
        let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
        // As many calls that wait as are answered and queued at once
        let waiting = (WORKERS + QUEUE_DEPTH) as u32;
        for xid in 0..waiting {
            write_record(&mut stream, &call(xid, 400_000, 7, 4, None)).unwrap();
        }
        // A priority one is answered all the same, and before any of them
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write_record(&mut stream, &call(waiting, 400_000, 7, 0, None)).unwrap();
        let (stat, results) = accepted(&read_record(&mut stream).unwrap(), waiting);
        assert_eq!((stat, results.len()), (SUCCESS, 0));
        echo.let_go();
        let mut xids: Vec<u32> = (0..waiting)
            .map(|_| {
                let reply = read_record(&mut stream).unwrap();
                assert!(reply.ends_with(&[1]));
                u32::from_be_bytes(reply[..4].try_into().unwrap())
            })
            .collect();
        xids.sort_unstable();
        assert!(xids.into_iter().eq(0..waiting));
        stop_handle.stop();
        running.join().unwrap();
    }

    #[test]
    fn the_server_answers_until_stopped() {
        let (socket_dir, stop_handle, running) = serve();
        let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
        for xid in 1..=3 {
            write_record(&mut stream, &call(xid, 400_000, 7, 1, Some(0))).unwrap();
        }
        let mut xids: Vec<u32> = (0..3)
            .map(|_| {
                let reply = read_record(&mut stream).unwrap();
                u32::from_be_bytes(reply[..4].try_into().unwrap())
            })
            .collect();
        // In whatever order they were answered
        xids.sort_unstable();
        assert_eq!(xids, [1, 2, 3]);
        stop_handle.stop();
        // Which does not take another connection to be noticed
        running.join().unwrap();
        // The connection was ended too
        assert!(read_record(&mut stream).is_err());
    }

    #[test]
    fn the_calls_of_a_connection_are_answered_together() {
        let (socket_dir, stop_handle, running) = serve();
        let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
        // As many calls at once as wait to be answered together, which none is before all came
        for xid in 0..TOGETHER as u32 {
            write_record(&mut stream, &call(xid, 400_000, 7, 2, None)).unwrap();
        }
        for _ in 0..TOGETHER {
            assert!(read_record(&mut stream).unwrap().ends_with(&[1]));
        }
        stop_handle.stop();
        running.join().unwrap();
    }

    #[test]
    fn no_more_connections_are_served_than_the_limit() {
        let (socket_dir, stop_handle, running) = serve();
        // A connection the server has taken, as its answer shows
        let connect = || {
            let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
            call_over(&mut stream, 0).map(|_| stream)
        };
        let mut served: Vec<UnixStream> =
            (0..MAX_CONNECTIONS).map(|_| connect().unwrap()).collect();
        // One more is ended at once, and the others are served still
        assert!(connect().is_err());
        for stream in &mut served {
            call_over(stream, 0).unwrap();
        }
        // Once one has gone, there is room for another
        served.pop();
        let deadline = Instant::now() + Duration::from_secs(10);
        while connect().is_err() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        stop_handle.stop();
        running.join().unwrap();
    }

    #[test]
    fn oversized_records_are_refused() {
        let header = ((MAX_RECORD as u32 + 1) | LAST_FRAGMENT).to_be_bytes();
        assert!(read_record(&mut &header[..]).is_err());
    }
}
