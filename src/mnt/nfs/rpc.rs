//! ONC RPC (RFC 5531) over TCP: record marking, call headers and replies, for one program
//! and version. Each connection's calls run on a few threads, as answering one may block.

use std::io;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::net::SocketAddr;
use std::net::TcpListener;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use std::time::Instant;

use log::debug;
use log::trace;
use log::warn;
use parking_lot::Mutex;

use super::xdr::Reader;
use super::xdr::Writer;

const CALL: u32 = 0;
const REPLY: u32 = 1;
const MSG_ACCEPTED: u32 = 0;
const MSG_DENIED: u32 = 1;
// accept_stat
const SUCCESS: u32 = 0;
const PROG_UNAVAIL: u32 = 1;
const PROG_MISMATCH: u32 = 2;
const PROC_UNAVAIL: u32 = 3;
const GARBAGE_ARGS: u32 = 4;
/// reject_stat
const RPC_MISMATCH: u32 = 0;
/// The last fragment of a record
const LAST_FRAGMENT: u32 = 1 << 31;
/// The largest record taken: a call carrying 1 MiB of data, with room for its headers
pub(crate) const MAX_RECORD: usize = 1024 * 1024 + 64 * 1024;
/// Threads answering the calls of one connection
const WORKERS: usize = 8;
/// Calls read from a connection before reading waits for them to be answered
const QUEUED: usize = 4 * WORKERS;
/// Connections served at once: a client needs one or two, and each takes `WORKERS` threads
const MAX_CONNECTIONS: usize = 16;
/// A call that takes longer than this is logged as a warning: a client may give up on it
pub(crate) const SLOW_CALL: Duration = Duration::from_secs(1);

/// Why a call is answered with an RPC error rather than procedure results
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    NoProcedure,
    Garbage,
}

/// The program a server answers: one version of it
pub(crate) trait Program: Send + Sync + 'static {
    const PROGRAM: u32;
    const VERSION: u32;

    /// Runs `procedure`, for the caller its AUTH_SYS credentials name, or None for a call
    /// without them
    fn call(
        &self,
        procedure: u32,
        args: &[u8],
        caller: Option<AuthSys>,
    ) -> Result<Vec<u8>, Refused>;
}

/// Who AUTH_SYS credentials (RFC 5531, appendix A) say made a call. Their supplementary
/// groups are left out
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthSys {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// Answers one RPC call message, returning the reply message. None for what is not a call
pub(crate) fn answer<P: Program>(program: &P, call: &[u8]) -> Option<Vec<u8>> {
    let a = &mut Reader::new(call);
    let xid = a.u32().ok()?;
    if a.u32().ok()? != CALL {
        return None;
    }
    let mut out = Vec::new();
    out.put_u32(xid);
    out.put_u32(REPLY);
    if a.u32().ok()? != 2 {
        out.put_u32(MSG_DENIED);
        out.put_u32(RPC_MISMATCH);
        out.put_u32(2);
        out.put_u32(2);
        return Some(out);
    }
    let (prog, version, procedure) = (a.u32().ok()?, a.u32().ok()?, a.u32().ok()?);
    // The caller, from AUTH_SYS credentials: None for AUTH_NONE, or credentials that do not
    // parse. Then the verifier, which is not checked
    let flavor = a.u32().ok()?;
    let caller = auth_sys(flavor, a.opaque().ok()?);
    a.u32().ok()?;
    a.opaque().ok()?;
    out.put_u32(MSG_ACCEPTED);
    // AUTH_NONE verifier
    out.put_u32(0);
    out.put_u32(0);
    if prog != P::PROGRAM {
        out.put_u32(PROG_UNAVAIL);
        return Some(out);
    }
    if version != P::VERSION {
        // The lowest and highest versions served
        out.put_u32(PROG_MISMATCH);
        out.put_u32(P::VERSION);
        out.put_u32(P::VERSION);
        return Some(out);
    }
    let result = program.call(procedure, a.rest(), caller);
    match result {
        Ok(results) => {
            out.put_u32(SUCCESS);
            out.extend_from_slice(&results);
        }
        Err(Refused::NoProcedure) => out.put_u32(PROC_UNAVAIL),
        Err(Refused::Garbage) => out.put_u32(GARBAGE_ARGS),
    }
    Some(out)
}

/// Whom AUTH_SYS credentials name
fn auth_sys(flavor: u32, body: &[u8]) -> Option<AuthSys> {
    const AUTH_SYS: u32 = 1;
    if flavor != AUTH_SYS {
        return None;
    }
    let mut a = Reader::new(body);
    // stamp, machinename
    a.u32().ok()?;
    a.opaque().ok()?;
    Some(AuthSys {
        uid: a.u32().ok()?,
        gid: a.u32().ok()?,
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
        let read = input.take(len as u64).read_to_end(&mut record)?;
        if read < len {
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

#[derive(Debug)]
struct Connection {
    stream: TcpStream,
    /// Held while a reply is written
    writing: Mutex<()>,
}

#[derive(Debug, Default)]
struct Stop {
    stopped: AtomicBool,
    connections: Mutex<Vec<Arc<Connection>>>,
}

/// Stops a running `Server`
#[derive(Debug, Clone)]
pub(crate) struct Stopper {
    stop: Arc<Stop>,
    addr: SocketAddr,
}

impl Stopper {
    /// Stops accepting connections and ends those open. Calls being answered are finished
    pub(crate) fn stop(&self) {
        if self.stop.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        for connection in self.stop.connections.lock().drain(..) {
            let _ = connection.stream.shutdown(std::net::Shutdown::Both);
        }
        // Wakes the accept
        let _ = TcpStream::connect(self.addr);
    }
}

/// A server of `P` on 127.0.0.1
#[derive(Debug)]
pub(crate) struct Server<P> {
    listener: TcpListener,
    program: Arc<P>,
    stop: Arc<Stop>,
}

impl<P: Program> Server<P> {
    /// Listens on `port` of 127.0.0.1, or an ephemeral one for 0, answering only once `run`
    pub(crate) fn bind(program: P, port: u16) -> io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(("127.0.0.1", port))?,
            program: Arc::new(program),
            stop: Arc::default(),
        })
    }

    #[cfg_attr(
        any(not(fuser_mount_impl = "nfs"), fuser_nfs_serve_only),
        allow(dead_code)
    )]
    pub(crate) fn port(&self) -> io::Result<u16> {
        Ok(self.listener.local_addr()?.port())
    }

    #[cfg_attr(
        any(not(fuser_mount_impl = "nfs"), fuser_nfs_serve_only),
        allow(dead_code)
    )]
    pub(crate) fn program(&self) -> Arc<P> {
        self.program.clone()
    }

    pub(crate) fn stopper(&self) -> io::Result<Stopper> {
        Ok(Stopper {
            stop: self.stop.clone(),
            addr: self.listener.local_addr()?,
        })
    }

    /// Serves until stopped
    pub(crate) fn run(&self) {
        for stream in self.listener.incoming() {
            if self.stop.stopped.load(Ordering::SeqCst) {
                break;
            }
            let stream = match stream {
                Ok(stream) => stream,
                Err(err) => {
                    // Such as running out of descriptors, which would otherwise spin
                    warn!("RPC server: accepting a connection failed: {err}");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let connection = Arc::new(Connection {
                stream,
                writing: Mutex::new(()),
            });
            {
                let mut connections = self.stop.connections.lock();
                // Taken while stop() ran, it would be missed by it: ended here instead
                if self.stop.stopped.load(Ordering::SeqCst) {
                    let _ = connection.stream.shutdown(std::net::Shutdown::Both);
                    break;
                }
                if connections.len() >= MAX_CONNECTIONS {
                    warn!("RPC server: refusing a connection, {MAX_CONNECTIONS} are open");
                    let _ = connection.stream.shutdown(std::net::Shutdown::Both);
                    continue;
                }
                connections.push(connection.clone());
            }
            let program = self.program.clone();
            let stop = self.stop.clone();
            let registered = connection.clone();
            let spawned = std::thread::Builder::new()
                .name("fuser-rpc-conn".to_string())
                .spawn(move || {
                    serve(&program, &connection);
                    stop.connections
                        .lock()
                        .retain(|c| !Arc::ptr_eq(c, &connection));
                });
            if let Err(err) = spawned {
                warn!("RPC server: no thread for a connection: {err}");
                self.stop
                    .connections
                    .lock()
                    .retain(|c| !Arc::ptr_eq(c, &registered));
                let _ = registered.stream.shutdown(std::net::Shutdown::Both);
            }
        }
        debug!("RPC server stopped");
    }
}

/// Reads one connection's calls, answering them on worker threads, until it closes and they
/// have answered what it sent
fn serve<P: Program>(program: &Arc<P>, connection: &Arc<Connection>) {
    // Each call with when it was read, so that its time here can be logged
    let (calls, queue) = mpsc::sync_channel::<(Instant, Vec<u8>)>(QUEUED);
    let queue = Arc::new(Mutex::new(queue));
    let mut workers = Vec::new();
    for _ in 0..WORKERS {
        let (program, connection, queue) = (program.clone(), connection.clone(), queue.clone());
        let worker = std::thread::Builder::new()
            .name("fuser-rpc".to_string())
            .spawn(move || {
                loop {
                    // Not held while answering
                    let call = queue.lock().recv();
                    // Ends once the reader has gone and the queue is empty
                    let Ok((read, call)) = call else {
                        return;
                    };
                    let started = read.elapsed();
                    let Some(reply) = answer(&*program, &call) else {
                        continue;
                    };
                    let _writing = connection.writing.lock();
                    if let Err(err) = write_record(&mut &connection.stream, &reply) {
                        debug!("RPC server: replying failed: {err}");
                    }
                    // Program, version and procedure follow the xid, type and RPC version
                    let word = |i: usize| {
                        call.get(i * 4..i * 4 + 4)
                            .map_or(0, |w| u32::from_be_bytes(w.try_into().expect("4 bytes")))
                    };
                    let took = read.elapsed();
                    let (prog, version, procedure) = (word(3), word(4), word(5));
                    if took > SLOW_CALL {
                        warn!(
                            "RPC call {prog}.{version}.{procedure} took {took:?}, after \
                             {started:?} queued"
                        );
                    } else {
                        trace!(
                            "RPC call {prog}.{version}.{procedure} answered in {took:?}, \
                             after {started:?} queued"
                        );
                    }
                }
            });
        if let Ok(worker) = worker {
            workers.push(worker);
        }
    }
    // The workers hold the queue: once they have all gone, reading stops
    drop(queue);
    if workers.is_empty() {
        warn!("RPC server: no threads to answer a connection's calls");
        let _ = connection.stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    let mut input = BufReader::new(&connection.stream);
    loop {
        match read_record(&mut input) {
            Ok(call) => {
                if calls.send((Instant::now(), call)).is_err() {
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
    // The workers end once they have answered what was read: until then the connection stays
    // registered, so that stopping the server ends it, and it counts against the limit
    drop(calls);
    for worker in workers {
        let _ = worker.join();
    }
}

#[cfg(test)]
mod test {
    use super::*;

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

    /// Echoes its arguments, and the caller's uid, for procedure 1
    struct Echo;

    impl Program for Echo {
        const PROGRAM: u32 = 400_000;
        const VERSION: u32 = 7;

        fn call(
            &self,
            procedure: u32,
            args: &[u8],
            caller: Option<AuthSys>,
        ) -> Result<Vec<u8>, Refused> {
            match procedure {
                0 => Ok(Vec::new()),
                1 if args.is_empty() => Err(Refused::Garbage),
                1 => {
                    let mut out = Vec::new();
                    out.put_u32(caller.map_or(u32::MAX, |c| c.uid));
                    out.extend_from_slice(args);
                    Ok(out)
                }
                _ => Err(Refused::NoProcedure),
            }
        }
    }

    /// A call, with AUTH_SYS credentials for `uid` or with AUTH_NONE
    fn call(xid: u32, program: u32, version: u32, procedure: u32, uid: Option<u32>) -> Vec<u8> {
        let mut call = Vec::new();
        call.put_u32(xid);
        // CALL, RPC version 2
        call.put_u32(CALL);
        call.put_u32(2);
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
                call.put_u32(1);
                call.put_opaque(&credentials);
            }
            None => {
                call.put_u32(0);
                call.put_opaque(&[]);
            }
        }
        call.put_u32(0);
        call.put_opaque(&[]);
        call.extend_from_slice(b"args");
        call
    }

    /// The accept_stat of a reply to `xid`, and what follows it
    fn accepted(reply: &[u8], xid: u32) -> (u32, Vec<u8>) {
        let mut r = Reader::new(reply);
        assert_eq!(r.u32(), Ok(xid));
        // REPLY, MSG_ACCEPTED, AUTH_NONE verifier
        assert_eq!((r.u32(), r.u32()), (Ok(REPLY), Ok(MSG_ACCEPTED)));
        assert_eq!((r.u32(), r.opaque()), (Ok(0), Ok(&[][..])));
        let stat = r.u32().unwrap();
        (stat, r.rest().to_vec())
    }

    #[test]
    fn calls_are_answered_or_refused() {
        let answer = |call: &[u8]| super::answer(&Echo, call).unwrap();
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
        assert!(super::answer(&Echo, &call).is_none());
    }

    #[test]
    fn the_server_answers_until_stopped() {
        let server = Server::bind(Echo, 0).unwrap();
        let port = server.port().unwrap();
        let stopper = server.stopper().unwrap();
        let running = std::thread::spawn(move || server.run());
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        for xid in 1..=3 {
            write_record(&mut stream, &call(xid, 400_000, 7, 1, Some(0))).unwrap();
        }
        let mut xids: Vec<u32> = (0..3)
            .map(|_| {
                let reply = read_record(&mut stream).unwrap();
                u32::from_be_bytes(reply[..4].try_into().unwrap())
            })
            .collect();
        xids.sort_unstable();
        assert_eq!(xids, [1, 2, 3]);
        stopper.stop();
        running.join().unwrap();
        // The connection was ended too
        assert!(read_record(&mut stream).is_err());
    }

    #[test]
    fn oversized_records_are_refused() {
        let header = ((MAX_RECORD as u32 + 1) | LAST_FRAGMENT).to_be_bytes();
        assert!(read_record(&mut &header[..]).is_err());
    }
}
