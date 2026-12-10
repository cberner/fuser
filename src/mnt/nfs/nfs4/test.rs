//! The NFSv4.1 server, called with RPC messages as a client would send them, against a real
//! session over the in-process transport, with an in-memory filesystem behind it.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;

use super::super::fuse::CASE_INSENSITIVE;
use super::super::fuse::Fuse;
use super::super::fuse::ROOT;
use super::super::fuse::S_IFDIR;
use super::super::fuse::S_IFIFO;
use super::super::fuse::S_IFREG;
use super::super::rpc;
use super::super::socket_dir::SocketDir;
use super::super::test::Counters;
use super::super::test::NAME_MAX;
use super::super::test::TestMount;
use super::super::test::await_releases;
use super::super::test::handle_by_access;
use super::super::test::mount_with;
use super::super::test::test_user;
use super::super::test::wait_until;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Error;
use super::NOBODY;
use super::Nfs4;
use super::lock::ByteRange;
use super::lock::LockType;
use super::session::MAX_CLIENTS;
use super::session::MAX_SESSIONS;
use crate::Errno;
use crate::FileType;
use crate::INodeNo;
use crate::InitFlags;
use crate::SessionACL;

const NFS: u32 = 100003;

// NFSv4.1 operations
const OP_ACCESS: u32 = 3;
const OP_COMMIT: u32 = 5;
const OP_CREATE: u32 = 6;
const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_LOOKUPP: u32 = 16;
const OP_OPEN: u32 = 18;
const OP_OPENATTR: u32 = 19;
const OP_OPEN_DOWNGRADE: u32 = 21;
const OP_PUTFH: u32 = 22;
const OP_PUTROOTFH: u32 = 24;
const OP_READ: u32 = 25;
const OP_READDIR: u32 = 26;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_RENEW: u32 = 30;
const OP_RESTOREFH: u32 = 31;
const OP_SAVEFH: u32 = 32;
const OP_SETATTR: u32 = 34;
const OP_WRITE: u32 = 38;
const OP_BIND_CONN_TO_SESSION: u32 = 41;
const OP_EXCHANGE_ID: u32 = 42;
const OP_CREATE_SESSION: u32 = 43;
const OP_DESTROY_SESSION: u32 = 44;
const OP_SECINFO_NO_NAME: u32 = 52;
const OP_SEQUENCE: u32 = 53;
const OP_DESTROY_CLIENTID: u32 = 57;
const OP_RECLAIM_COMPLETE: u32 = 58;

// nfsstat4
const PERM: u32 = 1;
const NOENT: u32 = 2;
const IO: u32 = 5;
const DELAY: u32 = 10008;
const ACCESS: u32 = 13;
const EXIST: u32 = 17;
const NOTDIR: u32 = 20;
const ISDIR: u32 = 21;
const INVAL: u32 = 22;
const FBIG: u32 = 27;
const NOSPC: u32 = 28;
const ROFS: u32 = 30;
const NAMETOOLONG: u32 = 63;
const NOTEMPTY: u32 = 66;
const STALE: u32 = 70;
const BADHANDLE: u32 = 10001;
const NOTSUPP: u32 = 10004;
const TOOSMALL: u32 = 10005;
const BADTYPE: u32 = 10007;
const DENIED: u32 = 10010;
const STALE_CLIENTID: u32 = 10022;
const BAD_STATEID: u32 = 10025;
const NOT_SAME: u32 = 10027;
const SYMLINK: u32 = 10029;
const LOCKS_HELD: u32 = 10037;
const NOFILEHANDLE: u32 = 10020;
const BADXDR: u32 = 10036;
const BADOWNER: u32 = 10039;
const BADNAME: u32 = 10041;
const BAD_RANGE: u32 = 10042;
const BADSESSION: u32 = 10052;
const SEQ_MISORDERED: u32 = 10063;
const REP_TOO_BIG_TO_CACHE: u32 = 10067;
const RETRY_UNCACHED_REP: u32 = 10068;
const ENCR_ALG_UNSUPP: u32 = 10079;
const WRONG_TYPE: u32 = 10083;

// nfs_ftype4
const NF4DIR: u32 = 2;
const NF4LNK: u32 = 5;
const NF4CHR: u32 = 4;
const NF4FIFO: u32 = 7;
const NF4REG: u32 = 1;

// Attributes
const FATTR4_TYPE: u32 = 1;
const FATTR4_CHANGE: u32 = 3;
const FATTR4_SIZE: u32 = 4;
const FATTR4_RDATTR_ERROR: u32 = 11;
const FATTR4_CASE_INSENSITIVE: u32 = 16;
const FATTR4_CASE_PRESERVING: u32 = 17;
const FATTR4_FILEHANDLE: u32 = 19;
const FATTR4_FILEID: u32 = 20;
const FATTR4_FILES_TOTAL: u32 = 23;
const FATTR4_MAXNAME: u32 = 29;
const FATTR4_MODE: u32 = 33;
const FATTR4_NUMLINKS: u32 = 35;
const FATTR4_OWNER: u32 = 36;
const FATTR4_RAWDEV: u32 = 41;
const FATTR4_SPACE_AVAIL: u32 = 42;
const FATTR4_SPACE_FREE: u32 = 43;
const FATTR4_SPACE_TOTAL: u32 = 44;
const FATTR4_TIME_ACCESS: u32 = 47;
const FATTR4_TIME_ACCESS_SET: u32 = 48;
const FATTR4_TIME_MODIFY: u32 = 53;
const FATTR4_TIME_MODIFY_SET: u32 = 54;

/// The anonymous stateid, for I/O without an open
const ANONYMOUS_STATEID: [u8; 16] = [0; 16];

type Ops = Vec<(u32, Vec<u8>)>;

/// A session on a `MemFs`, and an NFS server for it
struct Harness {
    mounted: TestMount,
    fuse: Fuse,
    nfs: Arc<Nfs4>,
    counters: Arc<Counters>,
    xid: u32,
    /// The session COMPOUNDs are sent in, and the sequence id of its slot 0
    session: Option<[u8; 16]>,
    sequence: u32,
}

fn start(read_only: bool) -> Harness {
    // Owner: the requests carry the mounting user's ids, which this checks
    start_with_acl(read_only, SessionACL::Owner)
}

/// A server for a session that answers the users `acl` admits
fn start_with_acl(read_only: bool, acl: SessionACL) -> Harness {
    start_with(InitFlags::empty(), read_only, acl)
}

/// A server for a session whose filesystem asks INIT for `capabilities`
fn start_with(capabilities: InitFlags, read_only: bool, acl: SessionACL) -> Harness {
    let mounted = mount_with(capabilities, acl);
    let nfs = Arc::new(Nfs4::new(mounted.fuse.clone(), read_only, "export"));
    Harness {
        fuse: mounted.fuse.clone(),
        counters: mounted.counters.clone(),
        mounted,
        nfs,
        xid: 0,
        session: None,
        sequence: 0,
    }
}

/// A call as the user running the tests
fn call_message(xid: u32, program: u32, version: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
    call_message_as(
        xid,
        program,
        version,
        procedure,
        args,
        Some((test_user().uid, test_user().gid)),
    )
}

/// A call with AUTH_SYS credentials for a uid and gid, or with AUTH_NONE
fn call_message_as(
    xid: u32,
    program: u32,
    version: u32,
    procedure: u32,
    args: &[u8],
    ids: Option<(u32, u32)>,
) -> Vec<u8> {
    let mut call = Vec::new();
    call.put_u32(xid);
    // CALL, RPC version 2
    call.put_u32(0);
    call.put_u32(2);
    call.put_u32(program);
    call.put_u32(version);
    call.put_u32(procedure);
    match ids {
        Some((uid, gid)) => {
            let mut credentials = Vec::new();
            // stamp, machinename, uid, gid, no supplementary groups
            credentials.put_u32(0);
            credentials.put_opaque(b"localhost");
            credentials.put_u32(uid);
            credentials.put_u32(gid);
            credentials.put_u32(0);
            call.put_u32(1);
            call.put_opaque(&credentials);
        }
        None => {
            call.put_u32(0);
            call.put_opaque(&[]);
        }
    }
    // AUTH_NONE verifier
    call.put_u32(0);
    call.put_opaque(&[]);
    call.extend_from_slice(args);
    call
}

/// Checks the header of a reply to `xid`, returning its accept_stat and what follows
fn accepted(reply: &[u8], xid: u32) -> (u32, Vec<u8>) {
    let mut reader = Reader::new(reply);
    assert_eq!(reader.u32(), Ok(xid));
    // REPLY, MSG_ACCEPTED, AUTH_NONE verifier
    assert_eq!(reader.u32(), Ok(1));
    assert_eq!(reader.u32(), Ok(0));
    assert_eq!(reader.u32(), Ok(0));
    assert_eq!(reader.opaque(), Ok(&[][..]));
    let stat = reader.u32().unwrap();
    (stat, reader.rest().to_vec())
}

fn args(fill: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    fill(&mut out);
    out
}

/// The file handle of a node: its id
fn handle_of(node: u64) -> Vec<u8> {
    node.to_be_bytes().to_vec()
}

/// The node id a file handle names
fn node_of(handle: &[u8]) -> u64 {
    u64::from_be_bytes(handle.try_into().unwrap())
}

fn opaque_args(data: &[u8]) -> Vec<u8> {
    args(|out| out.put_opaque(data))
}

/// A bitmap4 of `bits`
fn bitmap_of(bits: &[u32]) -> Vec<u8> {
    let mut mask = [0u32; 2];
    for bit in bits {
        mask[(bit / 32) as usize] |= 1 << (bit % 32);
    }
    args(|out| {
        out.put_u32(2);
        out.put_u32(mask[0]);
        out.put_u32(mask[1]);
    })
}

/// An fattr4 setting the mode, or nothing
fn mode_fattr(mode: Option<u32>) -> Vec<u8> {
    match mode {
        Some(mode) => [bitmap_of(&[FATTR4_MODE]), opaque_args(&mode.to_be_bytes())].concat(),
        None => [bitmap_of(&[]), opaque_args(&[])].concat(),
    }
}

/// CREATE's arguments: the type, what it takes (a symlink's target, a device's numbers), the
/// name and the mode
fn create_args(kind: u32, extra: &[u8], name: &[u8], mode: Option<u32>) -> Vec<u8> {
    args(|out| {
        out.put_u32(kind);
        out.extend_from_slice(extra);
        out.put_opaque(name);
        out.extend_from_slice(&mode_fattr(mode));
    })
}

/// I/O arguments: a stateid, an offset, then `rest`
fn io_args(stateid: &[u8], offset: u64, rest: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    args(|out| {
        out.put_fixed(stateid);
        out.put_u64(offset);
        rest(out);
    })
}

/// READDIR's arguments, from `cookie`, for replies of up to `maxcount` bytes
fn readdir_args(cookie: u64, maxcount: u32, attrs: &[u32]) -> Vec<u8> {
    listing_args(cookie, 0, maxcount, attrs)
}

/// READDIR's arguments, from `cookie` of the listing that `verifier` names
fn listing_args(cookie: u64, verifier: u64, maxcount: u32, attrs: &[u32]) -> Vec<u8> {
    args(|out| {
        out.put_u64(cookie);
        out.put_u64(verifier);
        out.put_u32(maxcount);
        out.put_u32(maxcount);
        out.extend_from_slice(&bitmap_of(attrs));
    })
}

/// SAVEFH of `from`, then `to` as the current handle: what RENAME and LINK work on
fn saved_and_current(from: &[u8], to: &[u8]) -> Ops {
    vec![
        (OP_PUTFH, opaque_args(from)),
        (OP_SAVEFH, Vec::new()),
        (OP_PUTFH, opaque_args(to)),
    ]
}

/// A RENAME of `from` in the directory `from_dir` to `to` in the directory `to_dir`
fn rename_ops(from_dir: &[u8], from: &[u8], to_dir: &[u8], to: &[u8]) -> Ops {
    let mut ops = saved_and_current(from_dir, to_dir);
    let rename = args(|out| {
        out.put_opaque(from);
        out.put_opaque(to);
    });
    ops.push((OP_RENAME, rename));
    ops
}

/// A REMOVE of `name` from the directory `dir`
fn remove_ops(dir: &[u8], name: &[u8]) -> Ops {
    vec![(OP_PUTFH, opaque_args(dir)), (OP_REMOVE, opaque_args(name))]
}

/// SETATTR's arguments to set one attribute to `value`, without an open
fn setattr_args(attribute: u32, value: &[u8]) -> Vec<u8> {
    args(|out| {
        out.put_fixed(&ANONYMOUS_STATEID);
        out.extend_from_slice(&bitmap_of(&[attribute]));
        out.put_opaque(value);
    })
}

/// SETATTR's arguments to give a file to the user `uid`
fn chown_args(uid: u32) -> Vec<u8> {
    setattr_args(FATTR4_OWNER, &opaque_args(uid.to_string().as_bytes()))
}

/// COMMIT's arguments, for the whole of a file
fn commit_args() -> Vec<u8> {
    args(|out| {
        out.put_u64(0);
        out.put_u32(0);
    })
}

/// Sends a COMPOUND's call message, returning the whole of its reply
fn send_compound(nfs: &Nfs4, call: &[u8]) -> Vec<u8> {
    answer_read(nfs, call, rpc::arrived(nfs, call).0)
}

/// Answers a COMPOUND's call message, of which the server said `arrival` as it read it,
/// returning the whole of its reply
fn answer_read(nfs: &Nfs4, call: &[u8], arrival: u64) -> Vec<u8> {
    let xid = u32::from_be_bytes(call[..4].try_into().unwrap());
    let reply = rpc::answer(nfs, call, arrival).unwrap();
    let (stat, results) = accepted(&reply, xid);
    assert_eq!(stat, 0);
    results
}

impl Harness {
    /// The call message of a COMPOUND of `ops`, with credentials for `ids`
    fn compound_call(
        &mut self,
        minor: u32,
        ops: &[(u32, Vec<u8>)],
        ids: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let mut compound = Vec::new();
        compound.put_opaque(b"tag");
        compound.put_u32(minor);
        compound.put_u32(ops.len() as u32);
        for (op, args) in ops {
            compound.put_u32(*op);
            compound.extend_from_slice(args);
        }
        self.xid += 1;
        call_message_as(self.xid, NFS, 4, 1, &compound, ids)
    }

    /// Sends a COMPOUND with credentials for `ids`, returning the whole of its reply
    fn compound_as(
        &mut self,
        minor: u32,
        ops: &[(u32, Vec<u8>)],
        ids: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let call = self.compound_call(minor, ops, ids);
        send_compound(&self.nfs, &call)
    }

    /// Sends, from a thread of its own, a COMPOUND of `ops` in the session: one that is not
    /// answered until the test has the filesystem answer
    fn send_from_thread(&mut self, ops: &[(u32, Vec<u8>)]) -> std::thread::JoinHandle<Vec<u8>> {
        let ids = Some((test_user().uid, test_user().gid));
        let call = self.compound_call(1, ops, ids);
        let nfs = self.nfs.clone();
        std::thread::spawn(move || send_compound(&nfs, &call))
    }

    /// Has the server read a COMPOUND of `ops` in the session, as a connection reads one that
    /// waits for a thread: its call message, and what the server said of it, which
    /// `answer_read` answers it with
    fn read_now(&mut self, ops: &[(u32, Vec<u8>)]) -> (Vec<u8>, u64) {
        let call = self.compound_call(1, ops, Some((test_user().uid, test_user().gid)));
        let arrival = rpc::arrived(&*self.nfs, &call).0;
        (call, arrival)
    }

    /// Sends a COMPOUND, the whole of whose reply is returned
    fn compound_raw(&mut self, minor: u32, ops: &[(u32, Vec<u8>)]) -> Vec<u8> {
        self.compound_as(minor, ops, Some((test_user().uid, test_user().gid)))
    }

    /// The SEQUENCE that starts the next COMPOUND of the session, on slot 0
    fn next_sequence(&mut self, cache: bool) -> (u32, Vec<u8>) {
        let session = self.session.expect("a session");
        self.sequence += 1;
        let sequence = self.sequence;
        (OP_SEQUENCE, sequence_args(&session, sequence, cache))
    }

    /// Sends a COMPOUND of `ops`, after SEQUENCE once there is a session. Returns the
    /// COMPOUND's status and what the last operation answered after its status
    fn compound(&mut self, ops: &[(u32, Vec<u8>)]) -> (u32, Vec<u8>) {
        let mut all = Vec::new();
        if self.session.is_some() {
            all.push(self.next_sequence(false));
        }
        all.extend_from_slice(ops);
        let results = self.compound_raw(1, &all);
        compound_result(&all, &results)
    }

    /// The status of a COMPOUND of `ops`
    fn status(&mut self, ops: &[(u32, Vec<u8>)]) -> u32 {
        self.compound(ops).0
    }

    /// The status of a COMPOUND of `ops`, the session's next, sent by the user `uid`
    fn status_as(&mut self, uid: u32, ops: &[(u32, Vec<u8>)]) -> u32 {
        let mut all = vec![self.next_sequence(false)];
        all.extend_from_slice(ops);
        let results = self.compound_as(1, &all, Some((uid, test_user().gid)));
        compound_result(&all, &results).0
    }

    /// What the last of `ops` answered, which must succeed
    fn ok(&mut self, ops: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let (status, body) = self.compound(ops);
        assert_eq!(status, 0, "{ops:?}");
        body
    }

    /// The handle the last of `ops` leaves current
    fn current_handle(&mut self, ops: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut ops = ops.to_vec();
        ops.push((OP_GETFH, Vec::new()));
        let body = self.ok(&ops);
        Reader::new(&body).opaque().unwrap().to_vec()
    }

    /// The handle of `name` in `dir`
    fn lookup(&mut self, dir: &[u8], name: &str) -> Vec<u8> {
        self.current_handle(&[
            (OP_PUTFH, opaque_args(dir)),
            (OP_LOOKUP, opaque_args(name.as_bytes())),
        ])
    }

    /// The values of the attributes `bits` of `file`, after checking all were answered
    fn attrs(&mut self, file: &[u8], bits: &[u32]) -> Vec<u8> {
        let body = self.ok(&[(OP_PUTFH, opaque_args(file)), (OP_GETATTR, bitmap_of(bits))]);
        let mut reader = Reader::new(&body);
        let mut mask: Vec<u32> = (0..reader.u32().unwrap())
            .map(|_| reader.u32().unwrap())
            .collect();
        mask.resize(mask.len().max(2), 0);
        let asked = Reader::new(&bitmap_of(bits)[4..]).rest().to_vec();
        assert_eq!(
            args(|out| mask[..2].iter().for_each(|word| out.put_u32(*word))),
            asked
        );
        assert!(mask[2..].iter().all(|word| *word == 0));
        reader.opaque().unwrap().to_vec()
    }

    /// Makes a directory `name` in `dir`, with a mode: its handle
    fn make_dir(&mut self, dir: &[u8], name: &str, mode: u32) -> Vec<u8> {
        self.current_handle(&[
            (OP_PUTFH, opaque_args(dir)),
            (
                OP_CREATE,
                create_args(NF4DIR, &[], name.as_bytes(), Some(mode)),
            ),
        ])
    }

    /// The directory that LOOKUPP finds a directory in
    fn parent(&mut self, dir: &[u8]) -> Vec<u8> {
        self.current_handle(&[(OP_PUTFH, opaque_args(dir)), (OP_LOOKUPP, Vec::new())])
    }

    /// A regular file, made by the filesystem as another client's OPEN would: its handle
    fn make_file(&mut self, name: &str, mode: u32) -> Vec<u8> {
        let (entry, opened) = self
            .fuse
            .create_open(ROOT, name.as_bytes(), mode, true)
            .unwrap();
        self.fuse.close_file(entry.nodeid, opened.unwrap()).unwrap();
        self.lookup(&handle_of(ROOT), name)
    }

    /// What the one operation of a COMPOUND outside any session answers, with its status
    fn sessionless(&mut self, op: u32, args: Vec<u8>) -> (u32, Vec<u8>) {
        let ops = [(op, args)];
        compound_result(&ops, &self.compound_raw(1, &ops))
    }

    /// EXCHANGE_ID for `owner`, outside any session. Returns the client id, and the sequence id
    /// its CREATE_SESSION is to carry
    fn new_client(&mut self, owner: &[u8]) -> (u64, u32) {
        let (status, body) = self.sessionless(OP_EXCHANGE_ID, exchange_id_args(owner, [1; 8]));
        assert_eq!(status, 0);
        let mut reader = Reader::new(&body);
        let clientid = reader.u64().unwrap();
        let sequence = reader.u32().unwrap();
        // Not pNFS, and not yet confirmed
        assert_eq!(reader.u32(), Ok(0x0001_0000));
        (clientid, sequence)
    }

    /// EXCHANGE_ID and CREATE_SESSION for `owner`, outside any session. Returns the client and
    /// session ids
    fn new_session(&mut self, owner: &[u8]) -> (u64, [u8; 16]) {
        let (clientid, sequence) = self.new_client(owner);
        let sessionless = |harness: &mut Harness, ops: &[(u32, Vec<u8>)]| {
            let (status, body) = compound_result(ops, &harness.compound_raw(1, ops));
            assert_eq!(status, 0);
            body
        };
        let out = create_session_args(clientid, sequence, [0, 1 << 20, 1 << 20, 1 << 16, 32, 64]);
        let body = sessionless(self, &[(OP_CREATE_SESSION, out.clone())]);
        let mut reader = Reader::new(&body);
        let session: [u8; 16] = reader.fixed(16).unwrap().try_into().unwrap();
        assert_eq!(reader.u32(), Ok(sequence));
        // Not persistent; the backchannel taken
        assert_eq!(reader.u32(), Ok(2));
        // The fore channel: no padding, the sizes asked for, no more operations than 128 and
        // slots than 32
        let fore: Vec<u32> = (0..6).map(|_| reader.u32().unwrap()).collect();
        assert_eq!(fore, [0, 1 << 20, 1 << 20, 1 << 16, 32, 32]);
        // A retransmitted CREATE_SESSION gets the same reply
        let again = sessionless(self, &[(OP_CREATE_SESSION, out)]);
        assert_eq!(again, body);
        (clientid, session)
    }

    /// A client and a session of its own, which COMPOUNDs go in from here on. Returns the
    /// client id
    fn start_session(&mut self) -> u64 {
        let (clientid, session) = self.new_session(b"test client");
        self.session = Some(session);
        self.sequence = 0;
        self.ok(&[(OP_RECLAIM_COMPLETE, args(|out| out.put_bool(false)))]);
        clientid
    }

    /// Ends the session, checking that every file handle was released
    fn finish(self) {
        self.mounted.finish();
    }
}

/// EXCHANGE_ID's arguments for a client `owner`, with SP4_NONE and an implementation id
fn exchange_id_args(owner: &[u8], verifier: [u8; 8]) -> Vec<u8> {
    exchange_id_flagged(owner, verifier, 0)
}

/// EXCHANGE_ID's arguments as `exchange_id_args` makes them, with `flags`
fn exchange_id_flagged(owner: &[u8], verifier: [u8; 8], flags: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.put_fixed(&verifier);
    out.put_opaque(owner);
    out.put_u32(flags);
    out.put_u32(0);
    out.put_u32(1);
    out.put_opaque(b"example.com");
    out.put_opaque(b"test");
    out.put_u64(0);
    out.put_u32(0);
    out
}

/// CREATE_SESSION's arguments, for a fore channel of `fore_channel`: its header padding, the
/// largest request, reply and reply kept, and how many operations and slots
fn create_session_args(clientid: u64, sequence: u32, fore_channel: [u32; 6]) -> Vec<u8> {
    let mut out = Vec::new();
    out.put_u64(clientid);
    out.put_u32(sequence);
    // CONN_BACK_CHAN and PERSIST
    out.put_u32(3);
    for attrs in [fore_channel, [0, 4096, 4096, 0, 2, 1]] {
        for value in attrs {
            out.put_u32(value);
        }
        out.put_u32(0);
    }
    out.put_u32(0x4000_0000);
    // AUTH_NONE for callbacks
    out.put_u32(1);
    out.put_u32(0);
    out
}

fn sequence_args(session: &[u8; 16], sequence: u32, cache: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.put_fixed(session);
    out.put_u32(sequence);
    // Slot 0, the highest in use
    out.put_u32(0);
    out.put_u32(0);
    out.put_bool(cache);
    out
}

/// SEQUENCE on `slot` of `session`, with `sequence`
fn sequence_on(session: &[u8; 16], slot: u32, sequence: u32) -> (u32, Vec<u8>) {
    let mut args = sequence_args(session, sequence, false);
    args[20..24].copy_from_slice(&slot.to_be_bytes());
    (OP_SEQUENCE, args)
}

/// A COMPOUND on `slot` of `session`, with `sequence`, that writes `data` at the start of
/// `file`
fn write_on(session: &[u8; 16], slot: u32, sequence: u32, file: &[u8], data: &[u8]) -> Ops {
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        // FILE_SYNC4
        out.put_u32(2);
        out.put_opaque(data);
    });
    vec![
        sequence_on(session, slot, sequence),
        (OP_PUTFH, opaque_args(file)),
        (OP_WRITE, write),
    ]
}

/// The status of a COMPOUND's reply to `ops`, and what its last operation answered after its
/// status, checking that the others succeeded
fn compound_result(ops: &[(u32, Vec<u8>)], results: &[u8]) -> (u32, Vec<u8>) {
    let mut reader = Reader::new(results);
    let status = reader.u32().unwrap();
    assert_eq!(reader.opaque(), Ok(&b"tag"[..]));
    let count = reader.u32().unwrap();
    for index in 0..count {
        let op = reader.u32().unwrap();
        let op_status = reader.u32().unwrap();
        assert_eq!(op, ops[index as usize].0, "results of {ops:?}");
        if index + 1 == count {
            return (status, reader.rest().to_vec());
        }
        assert_eq!(op_status, 0, "operation {op} failed");
        // The bodies of those that have one
        match op {
            OP_SEQUENCE => {
                reader.fixed(16 + 20).unwrap();
            }
            OP_OPEN => {
                // stateid, change_info4, rflags, attrset and no delegation
                reader.fixed(16 + 20 + 4).unwrap();
                for _ in 0..reader.u32().unwrap() {
                    reader.u32().unwrap();
                }
                reader.u32().unwrap();
            }
            OP_READ => {
                reader.bool().unwrap();
                reader.opaque().unwrap();
            }
            OP_CREATE => {
                // change_info4 and attrset
                reader.fixed(20).unwrap();
                for _ in 0..reader.u32().unwrap() {
                    reader.u32().unwrap();
                }
            }
            _ => {}
        }
    }
    (status, Vec::new())
}

#[test]
fn mount_and_the_pseudo_root() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    // The export is the pseudo-root's one entry, which a client mounts by its name
    assert_eq!(harness.nfs.export_path(), "/export");
    let root = harness.current_handle(&[
        (OP_PUTROOTFH, Vec::new()),
        (OP_LOOKUP, opaque_args(b"export")),
    ]);
    assert_eq!(node_of(&root), ROOT);
    let ops = [
        (OP_PUTROOTFH, Vec::new()),
        (OP_LOOKUP, opaque_args(b"another")),
    ];
    assert_eq!(harness.status(&ops), NOENT);
    // It is not listed
    let ops = [
        (OP_PUTROOTFH, Vec::new()),
        (OP_READDIR, readdir_args(0, 4096, &[FATTR4_TYPE])),
    ];
    assert_eq!(harness.ok(&ops)[8..], [0, 0, 0, 0, 0, 0, 0, 1]);
    let body = harness.ok(&[
        (OP_PUTFH, opaque_args(&root)),
        (
            OP_GETATTR,
            bitmap_of(&[FATTR4_TYPE, FATTR4_FILEID, FATTR4_MODE]),
        ),
    ]);
    let mut reader = Reader::new(&body);
    // The attributes asked for come back, in order: type, fileid, mode
    assert_eq!(
        (reader.u32(), reader.u32(), reader.u32()),
        (Ok(2), Ok((1 << 1) | (1 << 20)), Ok(1 << 1))
    );
    let values = reader.opaque().unwrap().to_vec();
    let mut fields = Reader::new(&values);
    assert_eq!(fields.u32(), Ok(NF4DIR));
    assert_eq!(fields.u64(), Ok(1));
    assert_eq!(fields.u32(), Ok(0o755));
    // Among the attributes supported, NFSv4.1's suppattr_exclcreat, in the third word
    let body = harness.ok(&[
        (OP_PUTFH, opaque_args(&root)),
        (OP_GETATTR, bitmap_of(&[0])),
    ]);
    let mut reader = Reader::new(&body);
    assert_eq!(
        (reader.u32(), reader.u32(), reader.u32()),
        (Ok(1), Ok(1), Ok(4 + 3 * 4))
    );
    assert_eq!(reader.u32(), Ok(3));
    reader.u32().unwrap();
    reader.u32().unwrap();
    assert_eq!(reader.u32(), Ok(1 << (75 - 64)));
    // LOOKUPP from the root leads back to the pseudo-root, which may be read and searched,
    // not changed
    let pseudo_root =
        harness.current_handle(&[(OP_PUTFH, opaque_args(&root)), (OP_LOOKUPP, Vec::new())]);
    assert_eq!(pseudo_root, [0; 8]);
    // Which has no parent
    let ops = [
        (OP_PUTFH, opaque_args(&pseudo_root)),
        (OP_LOOKUPP, Vec::new()),
    ];
    assert_eq!(harness.status(&ops), NOENT);
    // Of the rights asked about, those that are rights are answered
    let body = harness.ok(&[
        (OP_PUTROOTFH, Vec::new()),
        (OP_ACCESS, args(|out| out.put_u32(u32::MAX))),
    ]);
    assert_eq!(body, [0, 0, 0, 0x3f, 0, 0, 0, 0x23]);
    // Its attributes are made up, with nothing of the filesystem's in them: not the root's
    // owner, times or sizes
    let touch = args(|out| {
        out.put_fixed(&ANONYMOUS_STATEID);
        out.extend_from_slice(&bitmap_of(&[FATTR4_TIME_MODIFY_SET]));
        out.put_opaque(&args(|out| {
            // SET_TO_CLIENT_TIME4
            out.put_u32(1);
            out.put_u64(1_000_000);
            out.put_u32(0);
        }));
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&root)), (OP_SETATTR, touch)]);
    let asked = [
        FATTR4_FILES_TOTAL,
        FATTR4_MAXNAME,
        FATTR4_MODE,
        FATTR4_OWNER,
        FATTR4_SPACE_TOTAL,
        FATTR4_TIME_MODIFY,
    ];
    let attributes = |files: u64, name_max: u32, mode: u32, owner: u32, space: u64, time: u64| {
        args(|out| {
            out.put_u64(files);
            out.put_u32(name_max);
            out.put_u32(mode);
            out.put_opaque(owner.to_string().as_bytes());
            out.put_u64(space);
            out.put_u64(time);
            out.put_u32(0);
        })
    };
    assert_eq!(
        harness.attrs(&root, &asked),
        attributes(10, NAME_MAX, 0o755, test_user().uid, 409_600, 1_000_000)
    );
    assert_eq!(
        harness.attrs(&pseudo_root, &asked),
        attributes(0, 255, 0o555, 0, 0, 0)
    );
    // NFSv4.0's RENEW is gone, and there are no named attributes, which the macOS client asks
    // for as it mounts
    assert_eq!(
        harness.status(&[(OP_RENEW, args(|out| out.put_u64(clientid)))]),
        NOTSUPP
    );
    let named_attributes = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_OPENATTR, args(|out| out.put_bool(false))),
    ];
    assert_eq!(harness.status(&named_attributes), NOTSUPP);
    harness.finish();
}

#[test]
fn namespace_operations_reach_the_filesystem() {
    let mut harness = start(false);
    harness.start_session();
    let root = handle_of(ROOT);

    // Directories, created with the mode asked for, then the current handle
    let ops = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_CREATE, create_args(NF4DIR, &[], b"dir", Some(0o750))),
        (OP_GETATTR, bitmap_of(&[FATTR4_TYPE, FATTR4_MODE])),
    ];
    let body = harness.ok(&ops);
    assert_eq!(
        body[body.len() - 8..],
        [&NF4DIR.to_be_bytes()[..], &0o750u32.to_be_bytes()].concat()
    );
    let create_dir = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_CREATE, create_args(NF4DIR, &[], b"dir", None)),
    ];
    assert_eq!(harness.status(&create_dir), EXIST);
    let dir = harness.lookup(&root, "dir");
    assert_eq!(
        harness.current_handle(&[(OP_PUTFH, opaque_args(&dir)), (OP_LOOKUPP, Vec::new())]),
        root
    );
    assert_eq!(
        harness.status(&[
            (OP_PUTFH, opaque_args(&root)),
            (OP_LOOKUP, opaque_args(b"missing"))
        ]),
        NOENT
    );

    // Symlinks, hard links and special files
    let ops = [
        (OP_PUTFH, opaque_args(&dir)),
        (
            OP_CREATE,
            create_args(NF4LNK, &opaque_args(b"target"), b"link", None),
        ),
        (OP_READLINK, Vec::new()),
    ];
    assert_eq!(harness.ok(&ops), opaque_args(b"target"));
    let link = harness.lookup(&dir, "link");
    assert_eq!(harness.attrs(&link, &[FATTR4_TYPE]), NF4LNK.to_be_bytes());
    // A link made with a modification time has it, though the mode it comes with is not set
    let mut create = Vec::new();
    create.put_u32(NF4LNK);
    create.put_opaque(b"target");
    create.put_opaque(b"dated");
    create.extend_from_slice(&bitmap_of(&[FATTR4_MODE, FATTR4_TIME_MODIFY_SET]));
    create.put_opaque(&args(|out| {
        out.put_u32(0o600);
        // SET_TO_CLIENT_TIME4
        out.put_u32(1);
        out.put_u64(1_000_000);
        out.put_u32(7);
    }));
    harness.ok(&[(OP_PUTFH, opaque_args(&dir)), (OP_CREATE, create)]);
    let dated = harness.lookup(&dir, "dated");
    assert_eq!(
        harness.attrs(&dated, &[FATTR4_MODE, FATTR4_TIME_MODIFY]),
        args(|out| {
            out.put_u32(0o777);
            out.put_u64(1_000_000);
            out.put_u32(7);
        })
    );
    harness.ok(&[
        (OP_PUTFH, opaque_args(&dir)),
        (OP_REMOVE, opaque_args(b"dated")),
    ]);
    let ops = [
        (OP_PUTFH, opaque_args(&dir)),
        (OP_CREATE, create_args(NF4FIFO, &[], b"fifo", Some(0o600))),
        (OP_GETATTR, bitmap_of(&[FATTR4_TYPE, FATTR4_MODE])),
    ];
    let body = harness.ok(&ops);
    assert_eq!(
        body[body.len() - 8..],
        [&NF4FIFO.to_be_bytes()[..], &0o600u32.to_be_bytes()].concat()
    );
    let devices = args(|out| {
        out.put_u32(1);
        out.put_u32(2);
    });
    harness.ok(&[
        (OP_PUTFH, opaque_args(&dir)),
        (
            OP_CREATE,
            create_args(NF4CHR, &devices, b"chr", Some(0o600)),
        ),
    ]);
    let char_device = harness.lookup(&dir, "chr");
    assert_eq!(
        harness.attrs(&char_device, &[FATTR4_TYPE, FATTR4_RAWDEV]),
        [NF4CHR, 1, 2].map(u32::to_be_bytes).concat()
    );
    // Only a directory has a parent to look up
    let ops = [
        (OP_PUTFH, opaque_args(&char_device)),
        (OP_LOOKUPP, Vec::new()),
    ];
    assert_eq!(harness.status(&ops), NOTDIR);
    // Regular files are made by OPEN
    let ops = [
        (OP_PUTFH, opaque_args(&dir)),
        (OP_CREATE, create_args(NF4REG, &[], b"reg", None)),
    ];
    assert_eq!(harness.status(&ops), BADTYPE);
    let mut ops = saved_and_current(&char_device, &dir);
    ops.push((OP_LINK, opaque_args(b"hard")));
    harness.ok(&ops);
    assert_eq!(
        harness.attrs(&char_device, &[FATTR4_NUMLINKS]),
        2u32.to_be_bytes()
    );

    // Listing a directory a page at a time, resuming at each page's last cookie. Neither "."
    // nor ".." is listed
    for index in 0..20 {
        let name = format!("d{index:02}");
        harness.ok(&[
            (OP_PUTFH, opaque_args(&root)),
            (OP_CREATE, create_args(NF4DIR, &[], name.as_bytes(), None)),
        ]);
    }
    let mut names = Vec::new();
    let mut cookie = 0;
    let mut pages = 0;
    loop {
        let ops = [
            (OP_PUTFH, opaque_args(&root)),
            (OP_READDIR, readdir_args(cookie, 1000, &[FATTR4_FILEHANDLE])),
        ];
        let body = harness.ok(&ops);
        pages += 1;
        let mut reader = Reader::new(&body[8..]);
        let before = names.len();
        while reader.bool().unwrap() {
            cookie = reader.u64().unwrap();
            let name = String::from_utf8(reader.opaque().unwrap().to_vec()).unwrap();
            // The handle asked for, which is the one LOOKUP gives
            assert_eq!(reader.u32(), Ok(1));
            assert_eq!(reader.u32(), Ok(1 << FATTR4_FILEHANDLE));
            let values = reader.opaque().unwrap().to_vec();
            assert_eq!(
                Reader::new(&values).opaque().unwrap(),
                harness.lookup(&root, &name)
            );
            names.push(name);
        }
        assert!(names.len() > before);
        if reader.bool().unwrap() {
            break;
        }
    }
    assert!(pages > 1);
    let mut expected: Vec<String> = (0..20).map(|index| format!("d{index:02}")).collect();
    expected.push("dir".to_string());
    assert_eq!(names, expected);
    // Too small for one entry: NFS4ERR_TOOSMALL
    let ops = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_READDIR, readdir_args(0, 30, &[FATTR4_TYPE])),
    ];
    assert_eq!(harness.status(&ops), TOOSMALL);
    // Room for an entry, though for less than is guessed that one takes: it is listed
    let ops = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_READDIR, readdir_args(0, 128, &[FATTR4_TYPE])),
    ];
    let body = harness.ok(&ops);
    assert_eq!(Reader::new(&body[8..]).bool(), Ok(true));

    // Renaming into another directory, which LOOKUPP then leads back to
    let mut ops = saved_and_current(&root, &dir);
    ops.push((
        OP_RENAME,
        args(|out| {
            out.put_opaque(b"d00");
            out.put_opaque(b"moved");
        }),
    ));
    harness.ok(&ops);
    let moved = harness.lookup(&dir, "moved");
    assert_eq!(
        harness.current_handle(&[(OP_PUTFH, opaque_args(&moved)), (OP_LOOKUPP, Vec::new())]),
        dir
    );
    // REMOVE takes files and empty directories
    let remove = |name: &str| {
        vec![
            (OP_PUTFH, opaque_args(&dir)),
            (OP_REMOVE, opaque_args(name.as_bytes())),
        ]
    };
    let not_empty = vec![
        (OP_PUTFH, opaque_args(&root)),
        (OP_REMOVE, opaque_args(b"dir")),
    ];
    assert_eq!(harness.status(&not_empty), NOTEMPTY);
    for name in ["link", "fifo", "chr", "hard", "moved"] {
        harness.ok(&remove(name));
    }
    harness.ok(&not_empty);
    assert_eq!(
        harness.status(&[
            (OP_PUTFH, opaque_args(&root)),
            (OP_LOOKUP, opaque_args(b"dir"))
        ]),
        NOENT
    );

    // What the filesystem is: its statfs, and the name limit clients size their names by
    let values = harness.attrs(
        &root,
        &[
            FATTR4_FILES_TOTAL,
            FATTR4_MAXNAME,
            FATTR4_SPACE_AVAIL,
            FATTR4_SPACE_FREE,
            FATTR4_SPACE_TOTAL,
        ],
    );
    let mut fields = Reader::new(&values);
    assert_eq!((fields.u64(), fields.u32()), (Ok(10), Ok(NAME_MAX)));
    assert_eq!(
        (fields.u64(), fields.u64(), fields.u64()),
        (Ok(163_840), Ok(204_800), Ok(409_600))
    );
    harness.finish();
}

#[test]
fn data_and_attributes_reach_the_filesystem() {
    let mut harness = start(false);
    harness.start_session();
    let file = harness.make_file("file", 0o644);
    // Written and read without an open, through the anonymous stateid
    let data: Vec<u8> = (0..10_000u32).map(|index| index as u8).collect();
    let write = |stable: u32, data: &[u8]| {
        io_args(&ANONYMOUS_STATEID, 0, |out| {
            out.put_u32(stable);
            out.put_opaque(data);
        })
    };
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write(0, &data))]);
    let mut reader = Reader::new(&body);
    // count, UNSTABLE4, the verifier
    assert_eq!((reader.u32(), reader.u32()), (Ok(10_000), Ok(0)));
    let verifier = reader.fixed(8).unwrap().to_vec();
    // Split at the session's max_write
    assert_eq!(harness.counters.largest_write.load(Ordering::SeqCst), 4096);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 0);
    for (offset, eof) in [(0, false), (9000, true)] {
        let read = io_args(&ANONYMOUS_STATEID, offset, |out| out.put_u32(5000));
        let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]);
        let mut reader = Reader::new(&body);
        assert_eq!(reader.bool(), Ok(eof));
        let end = (offset as usize + 5000).min(data.len());
        assert_eq!(reader.opaque(), Ok(&data[offset as usize..end]));
    }
    // COMMIT reaches the filesystem's fsync, as does a stable write
    let commit = args(|out| {
        out.put_u64(0);
        out.put_u32(0);
    });
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_COMMIT, commit)]);
    assert_eq!(body, verifier);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 1);
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write(2, &[8]))]);
    assert_eq!(body[..8], [0, 0, 0, 1, 0, 0, 0, 2]);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 2);
    // ACCESS is the filesystem's own answer: no MODIFY or EXTEND without write bits. DELETE is
    // the directory's to decide, at REMOVE. EXECUTE takes a file that someone may execute,
    // whatever the filesystem says: this one grants it of any
    for (name, mode, granted) in [("readonly", 0o444, 0x13), ("tool", 0o755, 0x3f)] {
        let file = harness.make_file(name, mode);
        let body = harness.ok(&[
            (OP_PUTFH, opaque_args(&file)),
            (OP_ACCESS, args(|out| out.put_u32(0x3f))),
        ]);
        assert_eq!(
            body,
            [0x3f, granted].map(u32::to_be_bytes).concat(),
            "{name}"
        );
    }

    // Attributes, times before 1970 included
    let mut values = Vec::new();
    values.put_u64(5);
    values.put_u32(0o640);
    // SET_TO_CLIENT_TIME4
    values.put_u32(1);
    values.put_u64(1000);
    values.put_u32(7);
    values.put_u32(1);
    values.put_u64(-1000i64 as u64);
    values.put_u32(9);
    let mut out = Vec::new();
    out.put_fixed(&ANONYMOUS_STATEID);
    out.extend_from_slice(&bitmap_of(&[
        FATTR4_SIZE,
        FATTR4_MODE,
        FATTR4_TIME_ACCESS_SET,
        FATTR4_TIME_MODIFY_SET,
    ]));
    out.put_opaque(&values);
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, out.clone())]);
    // The attributes set
    assert_eq!(
        body,
        bitmap_of(&[
            FATTR4_SIZE,
            FATTR4_MODE,
            FATTR4_TIME_ACCESS_SET,
            FATTR4_TIME_MODIFY_SET
        ])
    );
    // A size set without an open is a truncate, without a handle
    assert_eq!(
        harness
            .counters
            .truncates_with_handle
            .load(Ordering::SeqCst),
        0
    );
    let values = harness.attrs(
        &file,
        &[
            FATTR4_SIZE,
            FATTR4_MODE,
            FATTR4_TIME_ACCESS,
            FATTR4_TIME_MODIFY,
        ],
    );
    let mut fields = Reader::new(&values);
    assert_eq!((fields.u64(), fields.u32()), (Ok(5), Ok(0o640)));
    assert_eq!((fields.u64(), fields.u32()), (Ok(1000), Ok(7)));
    assert_eq!(
        (fields.u64().map(|seconds| seconds as i64), fields.u32()),
        (Ok(-1000), Ok(9))
    );
    // Nanoseconds beyond a second are not a time
    let last_word = out.len() - 4;
    out[last_word..].copy_from_slice(&1_000_000_000u32.to_be_bytes());
    assert_eq!(
        harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, out)]),
        INVAL
    );
    harness.finish();
}

#[test]
fn a_files_writes_size_changes_and_commits_reach_the_filesystem_one_at_a_time() {
    let mut harness = start(false);
    harness.start_session();
    let session = harness.session.unwrap();
    let file = harness.make_file("file", 0o644);
    let counters = harness.counters.clone();
    let done = || {
        let count = |counter: &AtomicU64| counter.load(Ordering::SeqCst);
        (
            count(&counters.writes),
            count(&counters.setattrs),
            count(&counters.fsyncs),
        )
    };
    let write = |offset: u64| {
        io_args(&ANONYMOUS_STATEID, offset, |out| {
            // UNSTABLE4
            out.put_u32(0);
            out.put_opaque(&[7; 100]);
        })
    };
    // A write that the filesystem takes its time over
    counters.hold_writes.store(true, Ordering::SeqCst);
    let first = vec![
        harness.next_sequence(false),
        (OP_PUTFH, opaque_args(&file)),
        (OP_WRITE, write(0)),
    ];
    let writing = harness.send_from_thread(&first);
    counters.wait_for_held_writes(1);
    // Another, a change of size and a COMMIT, each sent meanwhile on a slot of its own, as the
    // macOS client sends a file's writes without waiting for those before: they wait for it,
    // as for the kernel's lock of the file's inode
    let on_slot = |slot: u32, op: (u32, Vec<u8>)| {
        let mut sequence = sequence_args(&session, 1, false);
        sequence[20..24].copy_from_slice(&slot.to_be_bytes());
        vec![(OP_SEQUENCE, sequence), (OP_PUTFH, opaque_args(&file)), op]
    };
    let size = setattr_args(FATTR4_SIZE, &50u64.to_be_bytes());
    let later = [
        on_slot(1, (OP_WRITE, write(100))),
        on_slot(2, (OP_SETATTR, size)),
        on_slot(3, (OP_COMMIT, commit_args())),
    ];
    let sent: Vec<_> = later
        .iter()
        .map(|ops| harness.send_from_thread(ops))
        .collect();
    wait_until("the others waiting for the file's lock", || {
        harness.fuse.lock_waiters() == later.len()
    });
    let meanwhile = done();
    counters.hold_writes.store(false, Ordering::SeqCst);
    counters.answer_held_writes();
    assert_eq!(meanwhile, (1, 0, 0));
    assert_eq!(compound_result(&first, &writing.join().unwrap()).0, 0);
    for (ops, sent) in later.iter().zip(sent) {
        assert_eq!(compound_result(ops, &sent.join().unwrap()).0, 0);
    }
    assert_eq!(done(), (2, 1, 1));
    harness.finish();
}

#[test]
fn a_file_is_renamed_linked_or_removed_once_its_writes_and_size_changes_are_done() {
    let root = handle_of(ROOT);
    for size_change in [false, true] {
        for change in ["RENAME of it", "RENAME over it", "LINK", "REMOVE"] {
            let mut harness = start(false);
            harness.start_session();
            let session = harness.session.unwrap();
            let file = harness.make_file("file", 0o644);
            harness.make_file("other", 0o644);
            let counters = harness.counters.clone();
            // A write, or a change of size, that the filesystem takes its time over
            let (held, hold) = if size_change {
                let size = setattr_args(FATTR4_SIZE, &50u64.to_be_bytes());
                ((OP_SETATTR, size), &counters.hold_setattrs)
            } else {
                let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
                    // UNSTABLE4
                    out.put_u32(0);
                    out.put_opaque(&[7; 100]);
                });
                ((OP_WRITE, write), &counters.hold_writes)
            };
            hold.store(true, Ordering::SeqCst);
            let first = vec![
                harness.next_sequence(false),
                (OP_PUTFH, opaque_args(&file)),
                held,
            ];
            let holding = harness.send_from_thread(&first);
            if size_change {
                counters.wait_for_held_setattrs(1);
            } else {
                counters.wait_for_held_writes(1);
            }
            // The rename, link or removal, sent meanwhile on a slot of its own, as the macOS
            // client may send it while the file's writes are in flight: it waits for the write,
            // or the change of size, as for the kernel's lock of the file's inode
            let mut sequence = sequence_args(&session, 1, false);
            sequence[20..24].copy_from_slice(&1u32.to_be_bytes());
            let mut ops = vec![(OP_SEQUENCE, sequence)];
            ops.extend(match change {
                "RENAME of it" => rename_ops(&root, b"file", &root, b"moved"),
                "RENAME over it" => rename_ops(&root, b"other", &root, b"file"),
                "LINK" => {
                    let link = (OP_LINK, opaque_args(b"link"));
                    [saved_and_current(&file, &root), vec![link]].concat()
                }
                _ => remove_ops(&root, b"file"),
            });
            let changing = harness.send_from_thread(&ops);
            wait_until(&format!("the {change} waiting for the file's lock"), || {
                harness.fuse.lock_waiters() == 1
            });
            let meanwhile = counters.name_changes.load(Ordering::SeqCst);
            hold.store(false, Ordering::SeqCst);
            counters.answer_held_writes();
            counters.answer_held_setattrs();
            let during = if size_change { "SETATTR" } else { "WRITE" };
            assert_eq!(meanwhile, 0, "{change} during a {during}");
            assert_eq!(compound_result(&first, &holding.join().unwrap()).0, 0);
            let (status, _) = compound_result(&ops, &changing.join().unwrap());
            assert_eq!(status, 0, "{change} after a {during}");
            assert_eq!(counters.name_changes.load(Ordering::SeqCst), 1);
            harness.finish();
        }
    }
}

#[test]
fn compound_errors() {
    let mut harness = start(false);
    // Outside a session, only what sets one up, and alone
    assert_eq!(harness.status(&[(OP_PUTROOTFH, Vec::new())]), 10071);
    let ops = [
        (OP_DESTROY_SESSION, vec![0; 16]),
        (OP_PUTROOTFH, Vec::new()),
    ];
    assert_eq!(harness.status(&ops), 10081);
    // An operation that is not one: NFS4ERR_OP_ILLEGAL, with OP_ILLEGAL as its result
    let mut out = Vec::new();
    out.put_opaque(b"tag");
    out.put_u32(1);
    out.put_u32(1);
    out.put_u32(99);
    harness.xid += 1;
    let call = call_message(harness.xid, NFS, 4, 1, &out);
    let results = send_compound(&harness.nfs, &call);
    let illegal = 10044u32.to_be_bytes();
    assert_eq!(&results[..4], illegal);
    assert_eq!(&results[results.len() - 8..], [illegal, illegal].concat());
    // Minor versions other than 1, NFSv4.0 included
    let results = harness.compound_raw(0, &[]);
    assert_eq!(&results[..4], 10021u32.to_be_bytes());

    let clientid = harness.start_session();
    // No current handle: NFS4ERR_NOFILEHANDLE
    assert_eq!(harness.status(&[(OP_GETFH, Vec::new())]), 10020);
    // SEQUENCE only first
    let session = harness.session.unwrap();
    let ops = [(OP_SEQUENCE, sequence_args(&session, 1, false))];
    assert_eq!(harness.status(&ops), 10064);
    // Handles that are not a node's id: too short, or too long
    for handle in [
        &b"abc"[..],
        &[0, 0, 0, 0, 0, 0, 0, 1, 9, 9, 9, 9, 9, 9, 9, 9],
    ] {
        assert_eq!(
            harness.status(&[(OP_PUTFH, opaque_args(handle))]),
            BADHANDLE
        );
    }

    // A retransmission is answered from the slot, without running again
    let sequence = harness.next_sequence(true);
    let ops = [
        sequence,
        (OP_PUTROOTFH, Vec::new()),
        (OP_CREATE, create_args(NF4DIR, &[], b"dir", None)),
    ];
    // The pseudo-root takes no directory
    let first = harness.compound_raw(1, &ops);
    assert_eq!(compound_result(&ops, &first).0, ACCESS);
    let again = harness.compound_raw(1, &ops);
    assert_eq!(again, first);
    // A large reply not asked to be cached is not, and its retransmission is not run again
    let big = harness.make_file("big", 0o644);
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(2);
        out.put_opaque(&[7; 8192]);
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&big)), (OP_WRITE, write)]);
    let sequence = harness.next_sequence(false);
    let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(8192));
    let ops = [sequence, (OP_PUTFH, opaque_args(&big)), (OP_READ, read)];
    let (status, body) = compound_result(&ops, &harness.compound_raw(1, &ops));
    assert_eq!((status, body.len()), (0, 8 + 8192));
    let results = harness.compound_raw(1, &ops);
    assert_eq!(compound_result(&ops, &results).0, 10068);
    // Sequence ids out of order, slots and sessions that are not
    let ops = [(
        OP_SEQUENCE,
        sequence_args(&session, harness.sequence + 5, false),
    )];
    assert_eq!(
        compound_result(&ops, &harness.compound_raw(1, &ops)).0,
        SEQ_MISORDERED
    );
    let ops = [(OP_SEQUENCE, sequence_args(&[7; 16], 1, false))];
    assert_eq!(
        compound_result(&ops, &harness.compound_raw(1, &ops)).0,
        10052
    );
    let mut slot = sequence_args(&session, 1, false);
    slot[20..24].copy_from_slice(&99u32.to_be_bytes());
    let ops = [(OP_SEQUENCE, slot)];
    assert_eq!(
        compound_result(&ops, &harness.compound_raw(1, &ops)).0,
        10053
    );

    // The client cannot go while its session is there; after DESTROY_SESSION it can
    let destroy = (OP_DESTROY_CLIENTID, args(|out| out.put_u64(clientid)));
    assert_eq!(harness.status(&[destroy.clone()]), 10074);
    harness.session = None;
    harness.ok(&[(OP_DESTROY_SESSION, session.to_vec())]);
    let ops = [(
        OP_SEQUENCE,
        sequence_args(&session, harness.sequence + 1, false),
    )];
    assert_eq!(
        compound_result(&ops, &harness.compound_raw(1, &ops)).0,
        10052
    );
    harness.ok(&[destroy.clone()]);
    assert_eq!(harness.status(&[destroy]), 10022);
    harness.finish();
}

#[test]
fn every_client_is_served() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o644);
    // Another client, with a session of its own, in which the handles are the same
    let (other_client, other_session) = harness.new_session(b"another client");
    assert_ne!(other_client, clientid);
    let ops = [
        (OP_SEQUENCE, sequence_args(&other_session, 1, false)),
        (OP_PUTROOTFH, Vec::new()),
        (OP_LOOKUP, opaque_args(b"export")),
        (OP_LOOKUP, opaque_args(b"file")),
        (OP_GETFH, Vec::new()),
    ];
    let (status, body) = compound_result(&ops, &harness.compound_raw(1, &ops));
    assert_eq!((status, &body[4..]), (0, &file[..]));
    // The first is served as before
    harness.attrs(&file, &[FATTR4_TYPE]);
    harness.finish();
}

/// What the filesystem has no part in is answered apart from what waits on it: so a client
/// whose other calls all wait can still renew its lease
#[test]
fn calls_without_the_filesystem_have_priority() {
    let mut harness = start(false);
    harness.start_session();
    let ids = Some((test_user().uid, test_user().gid));
    let nfs = harness.nfs.clone();
    let is_priority = |call: &[u8]| rpc::is_priority(&*nfs, call);
    assert!(is_priority(&call_message_as(1, NFS, 4, 0, &[], None)));
    // SEQUENCE alone, which a client renews its lease with, and what sets sessions up
    let sequence = harness.next_sequence(false);
    let alone = [
        sequence.clone(),
        (OP_EXCHANGE_ID, exchange_id_args(b"another", [1; 8])),
    ];
    for op in alone {
        assert!(is_priority(&harness.compound_call(1, &[op], ids)));
    }
    // Not with another operation, nor what does not decode
    let more = [sequence, (OP_PUTROOTFH, Vec::new())];
    assert!(!is_priority(&harness.compound_call(1, &more, ids)));
    assert!(!is_priority(&harness.compound_call(1, &[], ids)));
    let mut cut_short = harness.compound_call(1, &more[..1], ids);
    cut_short.truncate(cut_short.len() - more[0].1.len() - 4);
    assert!(!is_priority(&cut_short));
    // What is not a COMPOUND of this program is answered without it
    assert!(is_priority(&call_message_as(2, NFS, 3, 1, &[], ids)));
    harness.finish();
}

#[test]
fn clients_are_known_by_their_owner() {
    let mut harness = start(false);
    let (clientid, session) = harness.new_session(b"test client");
    // Its owner and verifier once more, as from a client that lost its session or the reply:
    // the client as it was, confirmed, told the sequence id of its next CREATE_SESSION
    let again = [(OP_EXCHANGE_ID, exchange_id_args(b"test client", [1; 8]))];
    let (status, body) = compound_result(&again, &harness.compound_raw(1, &again));
    assert_eq!(status, 0);
    let confirmed = [clientid.to_be_bytes(), [0, 0, 0, 2, 0x80, 1, 0, 0]].concat();
    assert_eq!(body[..16], confirmed);
    // With which it makes a session, as the macOS client does
    let create = create_session_args(clientid, 2, [0, 1 << 20, 1 << 20, 0, 32, 4]);
    assert_eq!(harness.sessionless(OP_CREATE_SESSION, create).0, 0);
    // And so in a session of its own, for its next CREATE_SESSION
    harness.session = Some(session);
    let body = harness.ok(&again);
    assert_eq!(
        body[..16],
        [clientid.to_be_bytes(), [0, 0, 0, 3, 0x80, 1, 0, 0]].concat()
    );
    // An update of its record leaves it as it was. Not so one of another verifier, as from
    // what the client was before it started over, or one of an owner not confirmed
    let update = |owner: &[u8], verifier| {
        [(
            OP_EXCHANGE_ID,
            exchange_id_flagged(owner, verifier, 0x4000_0000),
        )]
    };
    let body = harness.ok(&update(b"test client", [1; 8]));
    assert_eq!(body[..8], clientid.to_be_bytes());
    assert_eq!(harness.status(&update(b"test client", [2; 8])), NOT_SAME);
    assert_eq!(harness.status(&update(b"another", [1; 8])), NOENT);
    // A client sets none of the flags but those it may: not CONFIRMED_R, which is the
    // server's, nor one not defined
    for flags in [0x8000_0000, 4] {
        let flagged = [(
            OP_EXCHANGE_ID,
            exchange_id_flagged(b"another", [1; 8], flags),
        )];
        assert_eq!(harness.status(&flagged), INVAL);
    }
    // A client not yet confirmed that asks again gets a new id, in place of the one it had
    let (first, sequence) = harness.new_client(b"another");
    let (second, _) = harness.new_client(b"another");
    assert_ne!(first, second);
    let create = create_session_args(first, sequence, [0, 1 << 20, 1 << 20, 0, 32, 4]);
    assert_eq!(
        harness.sessionless(OP_CREATE_SESSION, create).0,
        STALE_CLIENTID
    );
    // A client names itself in no more than NFS4_OPAQUE_LIMIT bytes
    let long = [(OP_EXCHANGE_ID, exchange_id_args(&[b'a'; 1025], [1; 8]))];
    assert_eq!(
        compound_result(&long, &harness.compound_raw(1, &long)).0,
        BADXDR
    );
    harness.finish();
}

#[test]
fn a_client_that_started_over_replaces_what_it_was() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o644);
    let open_handles = |harness: &Harness| harness.counters.open.load(Ordering::SeqCst);
    let (status, _) = harness.open(&file, open_args(clientid, b"owner", 1, None, None));
    assert_eq!((status, open_handles(&harness)), (0, 1));
    // Its owner with another verifier: a new client, not yet confirmed
    let restarted = [(OP_EXCHANGE_ID, exchange_id_args(b"test client", [2; 8]))];
    let (status, body) = compound_result(&restarted, &harness.compound_raw(1, &restarted));
    assert_eq!(status, 0);
    let new_client = u64::from_be_bytes(body[..8].try_into().unwrap());
    assert_ne!(new_client, clientid);
    assert_eq!(body[8..16], [0, 0, 0, 1, 0, 1, 0, 0]);
    // What it was is there until the new one is confirmed
    harness.ok(&[(OP_PUTROOTFH, Vec::new())]);
    let create = create_session_args(new_client, 1, [0, 1 << 20, 1 << 20, 0, 32, 4]);
    let (status, body) = harness.sessionless(OP_CREATE_SESSION, create);
    assert_eq!(status, 0);
    // And then goes, with its session and its opens
    assert_eq!(harness.status(&[(OP_PUTROOTFH, Vec::new())]), BADSESSION);
    await_releases(&harness.fuse);
    assert_eq!(open_handles(&harness), 0);
    harness.session = Some(body[..16].try_into().unwrap());
    harness.sequence = 0;
    harness.ok(&[(OP_PUTROOTFH, Vec::new())]);
    harness.finish();
}

#[test]
fn a_client_whose_lease_ran_out_makes_room_for_another() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o644);
    let open_handles = |harness: &Harness| harness.counters.open.load(Ordering::SeqCst);
    let (status, _) = harness.open(&file, open_args(clientid, b"owner", 1, None, None));
    assert_eq!((status, open_handles(&harness)), (0, 1));
    // As many clients as are kept, each heard from within its lease: the next is told to ask
    // again
    let owners: Vec<Vec<u8>> = (1..MAX_CLIENTS)
        .map(|i| format!("client {i}").into_bytes())
        .collect();
    for owner in &owners {
        harness.new_client(owner);
    }
    let one_more = [(OP_EXCHANGE_ID, exchange_id_args(b"one more", [1; 8]))];
    let status =
        |harness: &mut Harness| compound_result(&one_more, &harness.compound_raw(1, &one_more)).0;
    assert_eq!(status(&mut harness), DELAY);
    // Once the leases have run out, and all but the session's client asked again, that one
    // makes room: it goes, with its session and its opens
    harness.nfs.lapse_leases();
    let others: Vec<(u64, u32)> = owners
        .iter()
        .map(|owner| harness.new_client(owner))
        .collect();
    assert_eq!(status(&mut harness), 0);
    assert_eq!(harness.status(&[(OP_PUTROOTFH, Vec::new())]), BADSESSION);
    await_releases(&harness.fuse);
    assert_eq!(open_handles(&harness), 0);
    // A record not confirmed within a lease is forgotten, rather than confirmed
    harness.nfs.lapse_leases();
    let (first, sequence) = others[0];
    let create = create_session_args(first, sequence, [0, 1 << 20, 1 << 20, 0, 32, 4]);
    assert_eq!(
        harness.sessionless(OP_CREATE_SESSION, create).0,
        STALE_CLIENTID
    );
    harness.finish();
}

#[test]
fn edge_cases() {
    let mut harness = start(false);
    harness.start_session();
    let file = harness.make_file("file", 0o644);
    // Reading beyond where offsets reach: the end
    let read = io_args(&ANONYMOUS_STATEID, u64::MAX - 10, |out| out.put_u32(100));
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]);
    assert_eq!(body, [0, 0, 0, 1, 0, 0, 0, 0]);
    // The invalid special stateid is not the anonymous one, nor is a stateid of no open
    let invalid = [&u32::MAX.to_be_bytes()[..], &[0; 12]].concat();
    for stateid in [
        invalid,
        [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0].to_vec(),
    ] {
        let read = io_args(&stateid, 0, |out| out.put_u32(1));
        assert_eq!(
            harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]),
            BAD_STATEID
        );
    }

    // A reply asked to be kept that is larger than the session keeps: so the client knows
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(0);
        out.put_opaque(&[1; 70_000]);
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    let sequence = harness.next_sequence(true);
    let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(70_000));
    let ops = [sequence, (OP_PUTFH, opaque_args(&file)), (OP_READ, read)];
    assert_eq!(
        compound_result(&ops, &harness.compound_raw(1, &ops)).0,
        10067
    );
    // A slot not yet used has no request to retransmit
    let session = harness.session.unwrap();
    let mut first = sequence_args(&session, 0, false);
    first[20..28].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1]);
    let ops = [(OP_SEQUENCE, first)];
    assert_eq!(
        compound_result(&ops, &harness.compound_raw(1, &ops)).0,
        SEQ_MISORDERED
    );
    harness.finish();
}

#[test]
fn requests_carry_the_callers_ids() {
    let mut harness = start(false);
    harness.start_session();
    let test_user = (test_user().uid, test_user().gid);
    let getattr = |harness: &mut Harness, ids: Option<(u32, u32)>| {
        let mut ops = vec![harness.next_sequence(false)];
        ops.push((OP_PUTFH, opaque_args(&handle_of(ROOT))));
        ops.push((OP_GETATTR, bitmap_of(&[FATTR4_TYPE])));
        let results = harness.compound_as(1, &ops, ids);
        compound_result(&ops, &results).0
    };
    // The session admits only the mounting user, as FUSE mounts do without allow_other: so
    // the caller's uid reached it
    assert_eq!(getattr(&mut harness, Some(test_user)), 0);
    assert_eq!(
        getattr(
            &mut harness,
            Some((test_user.0.wrapping_add(4242), test_user.1))
        ),
        ACCESS
    );
    // A call without credentials is nobody's
    assert_eq!(getattr(&mut harness, None), ACCESS);
    harness.finish();
}

#[test]
fn names_are_checked() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let mut status =
        |op: u32, args: Vec<u8>| harness.status(&[(OP_PUTFH, opaque_args(&root)), (op, args)]);
    let mkdir = |name: &[u8]| create_args(NF4DIR, &[], name, None);
    // As the kernel never would: '/', NUL or nothing
    assert_eq!(status(OP_CREATE, mkdir(b"a/b")), BADNAME);
    assert_eq!(status(OP_CREATE, mkdir(b"a\0b")), BADNAME);
    assert_eq!(status(OP_CREATE, mkdir(b"")), INVAL);
    // NFSv4 has no "." or ".." to look up. As targets they get what POSIX says, not the
    // filesystem's say: they exist, and are not empty
    for name in [&b"."[..], b".."] {
        assert_eq!(status(OP_LOOKUP, opaque_args(name)), BADNAME, "{name:?}");
        assert_eq!(status(OP_CREATE, mkdir(name)), EXIST, "{name:?}");
    }
    assert_eq!(status(OP_REMOVE, opaque_args(b".")), INVAL);
    assert_eq!(status(OP_REMOVE, opaque_args(b"..")), NOTEMPTY);
    // To an OPEN they are directories, unless it is one that takes no file that is there:
    // GUARDED4, where UNCHECKED4 opens what it finds
    let open = |name: &[u8], create: Option<(u32, u32)>| {
        open_args(clientid, b"owner", 1, create, Some(name))
    };
    for name in [&b"."[..], b".."] {
        assert_eq!(status(OP_OPEN, open(name, None)), ISDIR, "{name:?}");
        assert_eq!(status(OP_OPEN, open(name, Some((0, 0o644)))), ISDIR);
        assert_eq!(status(OP_OPEN, open(name, Some((1, 0o644)))), EXIST);
    }
    // Longer than NAME_MAX
    assert_eq!(status(OP_CREATE, mkdir(&[b'x'; 256])), NAMETOOLONG);
    assert_eq!(status(OP_CREATE, mkdir(&[b'x'; 255])), 0);
    // A link's target, as symlink(2) would have it: not empty, without NUL, which would end
    // it early, and shorter than PATH_MAX
    let symlink = |target: &[u8]| create_args(NF4LNK, &opaque_args(target), b"link", None);
    let path_max = libc::PATH_MAX as usize;
    assert_eq!(status(OP_CREATE, symlink(b"")), INVAL);
    assert_eq!(status(OP_CREATE, symlink(b"a\0b")), INVAL);
    assert_eq!(
        status(OP_CREATE, symlink(&vec![b'x'; path_max])),
        NAMETOOLONG
    );
    assert_eq!(status(OP_CREATE, symlink(&vec![b'x'; path_max - 1])), 0);
    let rename = |from: &[u8], to: &[u8]| {
        args(|out| {
            out.put_opaque(from);
            out.put_opaque(to);
        })
    };
    let mut ops = saved_and_current(&root, &root);
    ops.push((OP_RENAME, rename(b".", b"x")));
    assert_eq!(harness.status(&ops), INVAL);
    // The pseudo-root is no directory of the filesystem's to rename out of, nor a file of
    // its to link
    let pseudo_root = [0; 8];
    let mut ops = saved_and_current(&pseudo_root, &root);
    ops.push((OP_RENAME, rename(b"link", b"moved")));
    assert_eq!(harness.status(&ops), ACCESS);
    let mut ops = saved_and_current(&pseudo_root, &root);
    ops.push((OP_LINK, opaque_args(b"linked")));
    assert_eq!(harness.status(&ops), ACCESS);
    harness.finish();
}

#[test]
fn entries_are_asked_of_directories_only() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let dir = harness.make_dir(&root, "dir", 0o755);
    let file = harness.make_file("file", 0o644);
    // As the kernel asks the filesystem, which may count on it
    let in_file = |op, args| [(OP_PUTFH, opaque_args(&file)), (op, args)];
    let mkdir = create_args(NF4DIR, &[], b"x", None);
    let readdir = readdir_args(0, 4096, &[FATTR4_TYPE]);
    assert_eq!(
        harness.status(&in_file(OP_LOOKUP, opaque_args(b"x"))),
        NOTDIR
    );
    assert_eq!(harness.status(&in_file(OP_CREATE, mkdir)), NOTDIR);
    assert_eq!(harness.status(&in_file(OP_READDIR, readdir)), NOTDIR);
    assert_eq!(harness.status(&remove_ops(&file, b"x")), NOTDIR);
    assert_eq!(
        harness.status(&rename_ops(&file, b"x", &root, b"y")),
        NOTDIR
    );
    assert_eq!(
        harness.status(&rename_ops(&root, b"dir", &file, b"y")),
        NOTDIR
    );
    let mut link = saved_and_current(&file, &file);
    link.push((OP_LINK, opaque_args(b"x")));
    assert_eq!(harness.status(&link), NOTDIR);
    for create in [None, Some((0, 0o644))] {
        let open = open_args(clientid, b"owner", 1, create, Some(b"x"));
        assert_eq!(harness.status(&in_file(OP_OPEN, open)), NOTDIR);
    }
    // Nor is a directory given a second name
    let mut link = saved_and_current(&dir, &root);
    link.push((OP_LINK, opaque_args(b"x")));
    assert_eq!(harness.status(&link), PERM);
    harness.finish();
}

#[test]
fn data_locks_and_targets_are_asked_of_their_kind_only() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let dir = harness.make_dir(&root, "dir", 0o755);
    let file = harness.make_file("file", 0o644);
    let symlink = create_args(NF4LNK, &opaque_args(b"target"), b"link", None);
    let fifo = create_args(NF4FIFO, &[], b"fifo", Some(0o600));
    for create in [symlink, fifo] {
        harness.ok(&[(OP_PUTFH, opaque_args(&root)), (OP_CREATE, create)]);
    }
    let link = harness.lookup(&root, "link");
    let fifo = harness.lookup(&root, "fifo");
    let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(10));
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(0);
        out.put_opaque(b"data");
    });
    let lock = lock_args(&ANONYMOUS_STATEID, clientid, b"owner", 0, 1);
    let truncate = setattr_args(FATTR4_SIZE, &0u64.to_be_bytes());
    // Data, locks and sizes are of regular files alone, as the kernel asks the filesystem for
    // them, and only a symlink has a target
    for (node, refused, resized) in [
        (&dir, ISDIR, ISDIR),
        (&link, SYMLINK, INVAL),
        (&fifo, WRONG_TYPE, INVAL),
    ] {
        let on = |op, args| [(OP_PUTFH, opaque_args(node)), (op, args)];
        assert_eq!(harness.status(&on(OP_READ, read.clone())), refused);
        assert_eq!(harness.status(&on(OP_WRITE, write.clone())), refused);
        assert_eq!(harness.status(&on(OP_COMMIT, commit_args())), refused);
        assert_eq!(harness.status(&on(OP_LOCK, lock.clone())), refused);
        assert_eq!(
            harness.status(&lockt_ops(node, clientid, b"owner")),
            refused
        );
        assert_eq!(harness.status(&on(OP_SETATTR, truncate.clone())), resized);
    }
    for node in [&dir, &file, &fifo] {
        let readlink = [(OP_PUTFH, opaque_args(node)), (OP_READLINK, Vec::new())];
        assert_eq!(harness.status(&readlink), WRONG_TYPE);
    }
    assert_eq!(harness.counters.reads.load(Ordering::SeqCst), 0);
    assert_eq!(harness.counters.largest_write.load(Ordering::SeqCst), 0);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 0);
    // While the regular file is asked
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, truncate)]);
    harness.ok(&lockt_ops(&file, clientid, b"owner"));
    harness.finish();
}

/// A filesystem may give a removed node's id to a new node of another type: the id is then
/// served as the new node, of the type the filesystem answered to the request sent last
#[test]
fn a_reused_node_id_is_served_as_its_new_type() {
    let mut harness = start(false);
    harness.counters.reuse_ids.store(true, Ordering::SeqCst);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    // A directory's, given to a regular file: one with data, locks, a size and other names,
    // and no entries
    let dir = harness.make_dir(&root, "dir", 0o755);
    harness.ok(&remove_ops(&root, b"dir"));
    let create = open_args(clientid, b"owner", 3, Some((0, 0o644)), Some(b"file"));
    let (status, stateid) = harness.open(&root, create);
    assert_eq!(status, 0);
    let file = harness.lookup(&root, "file");
    assert_eq!(file, dir);
    let on = |op, args| [(OP_PUTFH, opaque_args(&file)), (op, args)];
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(0);
        out.put_opaque(b"data");
    });
    let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(10));
    let lock = lock_args(&stateid, clientid, b"locker", 0, 1);
    let truncate = setattr_args(FATTR4_SIZE, &0u64.to_be_bytes());
    for (op, args) in [
        (OP_WRITE, write),
        (OP_READ, read),
        (OP_COMMIT, commit_args()),
        (OP_LOCK, lock),
        (OP_SETATTR, truncate),
    ] {
        assert_eq!(harness.status(&on(op, args)), 0, "operation {op}");
    }
    let mut link = saved_and_current(&file, &root);
    link.push((OP_LINK, opaque_args(b"other")));
    harness.ok(&link);
    let list = readdir_args(0, 4096, &[FATTR4_TYPE]);
    assert_eq!(harness.status(&on(OP_LOOKUP, opaque_args(b"x"))), NOTDIR);
    assert_eq!(harness.status(&on(OP_READDIR, list)), NOTDIR);
    harness.ok(&on(OP_CLOSE, close_args(&stateid)));
    // Then, once every handle of the file is released, those kept for I/O without an open too,
    // to a symlink, whose target is read: the id of a file removed while open is to go to no
    // other node before, and then to a regular file alone
    harness.fuse.release_idle(Duration::ZERO);
    await_releases(&harness.fuse);
    assert_eq!(harness.counters.open.load(Ordering::SeqCst), 0);
    for name in [&b"file"[..], b"other"] {
        harness.ok(&remove_ops(&root, name));
    }
    let symlink = create_args(NF4LNK, &opaque_args(b"target"), b"link", None);
    let link = harness.current_handle(&[(OP_PUTFH, opaque_args(&root)), (OP_CREATE, symlink)]);
    assert_eq!(link, dir);
    let target = harness.ok(&[(OP_PUTFH, opaque_args(&link)), (OP_READLINK, Vec::new())]);
    assert_eq!(Reader::new(&target).opaque(), Ok(&b"target"[..]));
    harness.finish();
}

/// What the filesystem answered of a file before another client removed it, read only once
/// that client made a directory that the filesystem gave the file's id, is not taken over the
/// directory: the directory stays one, in the directory it was made in. So is it with a
/// GETATTR, which macOS's client does not hold back for REMOVE and CREATE in the directory, as
/// with a LOOKUP, whose COMPOUND asks for the attributes found, as macOS's does
#[test]
fn a_late_answer_does_not_undo_a_directory_given_the_id() {
    for by_lookup in [false, true] {
        let mut harness = start(false);
        harness.counters.reuse_ids.store(true, Ordering::SeqCst);
        harness.start_session();
        let session = harness.session.unwrap();
        let root = handle_of(ROOT);
        let a = harness.make_dir(&root, "a", 0o755);
        let made = harness.fuse.mknod(node_of(&a), b"file", S_IFREG | 0o644, 0);
        let file = handle_of(made.unwrap().nodeid);
        let mut asked = vec![sequence_on(&session, 1, 1)];
        if by_lookup {
            *harness.counters.held_name.lock() = Some("file".into());
            asked.push((OP_PUTFH, opaque_args(&a)));
            asked.push((OP_LOOKUP, opaque_args(b"file")));
        } else {
            *harness.counters.held_getattr_node.lock() = Some(node_of(&file));
            asked.push((OP_PUTFH, opaque_args(&file)));
        }
        asked.push((OP_GETATTR, bitmap_of(&[FATTR4_TYPE])));
        let asking = harness.send_from_thread(&asked);
        if by_lookup {
            harness.counters.wait_for_held_lookup();
        } else {
            harness.counters.wait_for_held_getattr();
        }
        harness.ok(&remove_ops(&a, b"file"));
        let dir = harness.make_dir(&a, "dir", 0o755);
        assert_eq!(dir, file);
        if by_lookup {
            harness.counters.answer_held_lookup();
        } else {
            harness.counters.answer_held_getattr();
        }
        assert_eq!(compound_result(&asked, &asking.join().unwrap()).0, 0);
        let below = harness.make_dir(&dir, "below", 0o755);
        assert_eq!(harness.parent(&dir), a);
        let moved = harness.status(&rename_ops(&root, b"a", &below, b"a"));
        assert_eq!(moved, INVAL, "by lookup: {by_lookup}");
        harness.finish();
    }
}

#[test]
fn renames_are_checked_as_the_kernel_checks() {
    let mut harness = start(false);
    harness.start_session();
    let root = handle_of(ROOT);
    harness.make_dir(&root, "dir", 0o755);
    harness.make_dir(&root, "empty", 0o755);
    harness.make_file("file", 0o644);
    harness.make_file("replaced", 0o644);
    let other = harness.make_file("other", 0o644);
    // What is renamed replaces only its like
    let rename = |from: &[u8], to: &[u8]| rename_ops(&root, from, &root, to);
    assert_eq!(harness.status(&rename(b"dir", b"file")), NOTDIR);
    assert_eq!(harness.status(&rename(b"file", b"dir")), ISDIR);
    harness.ok(&rename(b"dir", b"empty"));
    harness.ok(&rename(b"file", b"replaced"));
    // A file renamed to another of its names keeps both
    let mut link = saved_and_current(&other, &root);
    link.push((OP_LINK, opaque_args(b"link")));
    harness.ok(&link);
    harness.ok(&rename(b"other", b"link"));
    assert_eq!(harness.lookup(&root, "other"), other);
    assert_eq!(harness.lookup(&root, "link"), other);
    harness.finish();
}

/// The client is told that the filesystem is case-insensitive if it asked to be at INIT. Only
/// then does macOS ask to rename a name to another case of it, which reaches the filesystem
#[test]
fn a_case_insensitive_filesystem_is_presented_as_one() {
    for capabilities in [InitFlags::empty(), CASE_INSENSITIVE] {
        let insensitive = capabilities == CASE_INSENSITIVE;
        let mut harness = start_with(capabilities, false, SessionACL::Owner);
        harness.start_session();
        let root = handle_of(ROOT);
        // As the client asks them, of the whole filesystem, for pathconf(2) and getattrlist(2)
        let values = harness.attrs(&root, &[FATTR4_CASE_INSENSITIVE, FATTR4_CASE_PRESERVING]);
        let expected = [u32::from(insensitive), 1].map(u32::to_be_bytes).concat();
        assert_eq!(values, expected);
        let file = harness.make_file("readme", 0o644);
        if insensitive {
            assert_eq!(harness.lookup(&root, "README"), file);
        }
        harness.ok(&rename_ops(&root, b"readme", &root, b"README"));
        assert_eq!(harness.counters.name_changes.load(Ordering::SeqCst), 1);
        assert_eq!(harness.lookup(&root, "README"), file);
        harness.finish();
    }
}

#[test]
fn read_only_refuses_changes() {
    let mut harness = start(true);
    harness.start_session();
    let root = handle_of(ROOT);
    let ops = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_CREATE, create_args(NF4DIR, &[], b"dir", None)),
    ];
    assert_eq!(harness.status(&ops), ROFS);
    assert_eq!(
        harness.status(&[
            (OP_PUTFH, opaque_args(&root)),
            (OP_REMOVE, opaque_args(b"dir"))
        ]),
        ROFS
    );
    harness.attrs(&root, &[FATTR4_TYPE]);
    // Nothing was written that a COMMIT could be of
    let commit = [(OP_PUTFH, opaque_args(&root)), (OP_COMMIT, commit_args())];
    assert_eq!(harness.status(&commit), ROFS);
    // Nor is a client told that it could make them
    let body = harness.ok(&[
        (OP_PUTFH, opaque_args(&root)),
        (OP_ACCESS, args(|out| out.put_u32(0x3f))),
    ]);
    assert_eq!(body, [0x3f, 0x23].map(u32::to_be_bytes).concat());
    harness.finish();
}

#[test]
fn idle_handles_are_released() {
    let mut harness = start(false);
    harness.start_session();
    let file = harness.make_file("f", 0o644);
    // The handle CREATE opened, released: answered before this later request is
    harness.attrs(&file, &[FATTR4_TYPE]);
    assert_eq!(harness.counters.open.load(Ordering::SeqCst), 0);
    // I/O without an open, by the anonymous stateid, uses a handle kept here
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(2);
        out.put_opaque(b"x");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(1));
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]);
    // One to read and one to write, kept for further use
    harness.fuse.release_idle(Duration::from_secs(60));
    harness.attrs(&file, &[FATTR4_TYPE]);
    assert_eq!(harness.counters.open.load(Ordering::SeqCst), 2);
    // Released once idle
    harness.fuse.release_idle(Duration::ZERO);
    await_releases(&harness.fuse);
    assert_eq!(harness.counters.open.load(Ordering::SeqCst), 0);
    harness.finish();
}

#[test]
fn rpc_errors() {
    let harness = start(false);
    let nfs = &*harness.nfs;
    let answer = |call: &[u8]| rpc::answer(nfs, call, rpc::arrived(nfs, call).0).unwrap();
    // NFS version 4 only, and not the MOUNT program
    for version in [3, 5] {
        let (stat, rest) = accepted(&answer(&call_message(1, NFS, version, 0, &[])), 1);
        assert_eq!((stat, &rest[..]), (2, &[0, 0, 0, 4, 0, 0, 0, 4][..]));
    }
    let (stat, _) = accepted(&answer(&call_message(2, 100_005, 3, 0, &[])), 2);
    assert_eq!(stat, 1);
    // NULL, COMPOUND, and nothing beyond: PROC_UNAVAIL
    let (stat, rest) = accepted(&answer(&call_message(3, NFS, 4, 0, &[])), 3);
    assert_eq!((stat, rest.len()), (0, 0));
    let (stat, _) = accepted(&answer(&call_message(4, NFS, 4, 2, &[])), 4);
    assert_eq!(stat, 3);
    // GARBAGE_ARGS for a COMPOUND that does not decode
    let (stat, _) = accepted(&answer(&call_message(5, NFS, 4, 1, &[0, 0])), 5);
    assert_eq!(stat, 4);
    harness.finish();
}

#[test]
fn a_listing_reads_on_past_names_that_have_gone() {
    let mut harness = start(false);
    harness.start_session();
    for index in 0..10 {
        let name = format!("d{index}");
        harness.fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap();
    }
    // As many names are read as the reply is guessed to have room for, and each is looked up
    // for its attributes. These are gone by then, every one: a reply without names would say
    // that the directory ends there, so those after them are read
    harness.counters.missing_lookups.store(4, Ordering::SeqCst);
    let list = [
        (OP_PUTFH, opaque_args(&handle_of(ROOT))),
        (OP_READDIR, readdir_args(0, 1000, &[FATTR4_TYPE])),
    ];
    let body = harness.ok(&list);
    assert_eq!(harness.counters.missing_lookups.load(Ordering::SeqCst), 0);
    let mut reader = Reader::new(&body[8..]);
    assert_eq!(reader.bool(), Ok(true));
    reader.u64().unwrap();
    assert_eq!(reader.opaque(), Ok(&b"d4"[..]));
    harness.finish();
}

#[test]
fn files_end_where_the_offsets_of_fuse_do() {
    let mut harness = start(false);
    harness.start_session();
    let file = harness.make_file("file", 0o644);
    let last = i64::MAX as u64;
    // A write that would go beyond them is NFS4ERR_FBIG, and none for the filesystem
    for (offset, data) in [(last, &b"x"[..]), (last - 1, b"xy"), (u64::MAX, b"x")] {
        let write = io_args(&ANONYMOUS_STATEID, offset, |out| {
            out.put_u32(0);
            out.put_opaque(data);
        });
        assert_eq!(
            harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]),
            FBIG
        );
    }
    assert_eq!(harness.counters.largest_write.load(Ordering::SeqCst), 0);
    // So is a size beyond them
    let truncate = args(|out| {
        out.put_fixed(&ANONYMOUS_STATEID);
        out.extend_from_slice(&bitmap_of(&[FATTR4_SIZE]));
        out.put_opaque(&(last + 1).to_be_bytes());
    });
    assert_eq!(
        harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, truncate)]),
        FBIG
    );
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 0u64.to_be_bytes());
    // A read is of no more than what lies before them, and at them is the end
    for offset in [last - 1, last, last + 1] {
        let read = io_args(&ANONYMOUS_STATEID, offset, |out| out.put_u32(100));
        let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]);
        assert_eq!(body, [0, 0, 0, 1, 0, 0, 0, 0]);
    }
    harness.finish();
}

#[test]
fn arguments_that_are_none_are_refused() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o644);
    let mut status =
        |op: u32, args: Vec<u8>| harness.status(&[(OP_PUTFH, opaque_args(&file)), (op, args)]);
    let setattr = |attribute: u32, value: Vec<u8>| setattr_args(attribute, &value);
    // How a time is set: to the server's, or to the client's
    let set_time = |how: u32| setattr(FATTR4_TIME_MODIFY_SET, how.to_be_bytes().to_vec());
    assert_eq!(status(OP_SETATTR, set_time(0)), 0);
    assert_eq!(status(OP_SETATTR, set_time(2)), BADXDR);
    // An owner is an id, but not chown's "leave it as it is"
    let set_owner = |owner: &[u8]| setattr(FATTR4_OWNER, opaque_args(owner));
    let uid = test_user().uid.to_string();
    assert_eq!(status(OP_SETATTR, set_owner(uid.as_bytes())), 0);
    assert_eq!(status(OP_SETATTR, set_owner(b"4294967295")), BADOWNER);
    // The four kinds of lock
    let lockt = |lock_type: u32| {
        args(|out| {
            out.put_u32(lock_type);
            out.put_u64(0);
            out.put_u64(1);
            out.put_u64(clientid);
            out.put_opaque(b"locker");
        })
    };
    for lock_type in 1..=4 {
        assert_eq!(status(OP_LOCKT, lockt(lock_type)), 0);
    }
    for lock_type in [0, 5] {
        assert_eq!(status(OP_LOCKT, lockt(lock_type)), INVAL);
    }
    // Whose security is asked about: the current file's, or its parent's
    let secinfo = |style: u32| style.to_be_bytes().to_vec();
    assert_eq!(status(OP_SECINFO_NO_NAME, secinfo(1)), 0);
    assert_eq!(status(OP_SECINFO_NO_NAME, secinfo(2)), BADXDR);
    // Who opens or locks names itself in no more than NFS4_OPAQUE_LIMIT bytes
    let open = |owner: &[u8]| open_args(clientid, owner, 1, None, None);
    assert_eq!(status(OP_OPEN, open(&[b'o'; 1025])), BADXDR);
    let (opened, stateid) = harness.open(&file, open(&[b'o'; 1024]));
    assert_eq!(opened, 0);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn a_sticky_directory_keeps_its_entries_from_other_users() {
    // A session that answers every user, with a filesystem that checks nothing itself
    let mut harness = start_with_acl(false, SessionACL::All);
    harness.start_session();
    let root = handle_of(ROOT);
    let (dir_owner, entry_owner, stranger) = (1001, 1002, 1003);
    // A directory with the sticky bit, as /tmp has, and one without. Each has entries that
    // are `entry_owner`'s
    let sticky = harness.make_dir(&root, "sticky", 0o1777);
    let plain = harness.make_dir(&root, "plain", 0o777);
    let chown = |harness: &mut Harness, node: &[u8], uid: u32| {
        harness.ok(&[(OP_PUTFH, opaque_args(node)), (OP_SETATTR, chown_args(uid))]);
    };
    chown(&mut harness, &sticky, dir_owner);
    let entries = [
        (&sticky, &["a", "b", "c", "d", "e", "f", "target"][..]),
        (&plain, &["source", "other"][..]),
    ];
    for (dir, names) in entries {
        for name in names {
            let entry = harness.make_dir(dir, name, 0o777);
            chown(&mut harness, &entry, entry_owner);
        }
    }
    // An entry is removed by its owner, by the directory's and by root: no one else
    assert_eq!(
        harness.status_as(stranger, &remove_ops(&sticky, b"a")),
        PERM
    );
    assert_eq!(
        harness.status_as(entry_owner, &remove_ops(&sticky, b"a")),
        0
    );
    assert_eq!(harness.status_as(dir_owner, &remove_ops(&sticky, b"b")), 0);
    assert_eq!(harness.status_as(0, &remove_ops(&sticky, b"c")), 0);
    // Nor renamed, within the directory or out of it
    let renamed = rename_ops(&sticky, b"d", &sticky, b"renamed");
    assert_eq!(harness.status_as(stranger, &renamed), PERM);
    assert_eq!(harness.status_as(entry_owner, &renamed), 0);
    let moved_out = rename_ops(&sticky, b"e", &plain, b"moved");
    assert_eq!(harness.status_as(stranger, &moved_out), PERM);
    // Nor replaced by a rename, which removes it
    let replaced = rename_ops(&plain, b"source", &sticky, b"target");
    assert_eq!(harness.status_as(stranger, &replaced), PERM);
    assert_eq!(harness.status_as(entry_owner, &replaced), 0);
    // Without the bit, the filesystem alone decides: this one lets anyone
    assert_eq!(
        harness.status_as(stranger, &remove_ops(&plain, b"other")),
        0
    );
    let chmod = setattr_args(FATTR4_MODE, &0o777u32.to_be_bytes());
    harness.ok(&[(OP_PUTFH, opaque_args(&sticky)), (OP_SETATTR, chmod)]);
    assert_eq!(harness.status_as(stranger, &remove_ops(&sticky, b"f")), 0);
    harness.finish();
}

#[test]
fn a_directory_is_not_moved_below_itself() {
    let mut harness = start(false);
    harness.start_session();
    let root = handle_of(ROOT);
    // top/middle/bottom
    let top = harness.make_dir(&root, "top", 0o755);
    let middle = harness.make_dir(&top, "middle", 0o755);
    let bottom = harness.make_dir(&middle, "bottom", 0o755);
    // Into itself, or into a directory below it: the kernel refuses these before it asks, so
    // a filesystem need not expect them
    for to_dir in [&top, &middle, &bottom] {
        let ops = rename_ops(&root, b"top", to_dir, b"moved");
        assert_eq!(harness.status(&ops), INVAL);
    }
    let ops = rename_ops(&top, b"middle", &bottom, b"moved");
    assert_eq!(harness.status(&ops), INVAL);
    // Out from below it is no such move. Where each directory is now is recorded: the one
    // moved out is no longer below, and takes what it was below
    harness.ok(&rename_ops(&middle, b"bottom", &root, b"bottom"));
    assert_eq!(harness.parent(&bottom), root);
    harness.ok(&rename_ops(&root, b"top", &bottom, b"top"));
    assert_eq!(harness.parent(&top), bottom);
    let ops = rename_ops(&root, b"bottom", &middle, b"moved");
    assert_eq!(harness.status(&ops), INVAL);
    harness.finish();
}

#[test]
fn the_change_attribute_tells_a_client_to_drop_what_it_cached() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o644);
    let change = |harness: &mut Harness, file: &[u8]| harness.attrs(file, &[FATTR4_CHANGE]);
    let open = |harness: &mut Harness, file: &[u8], owner: &[u8]| {
        let (status, stateid) = harness.open(file, open_args(clientid, owner, 1, None, None));
        assert_eq!(status, 0);
        stateid
    };
    let close = |harness: &mut Harness, file: &[u8], stateid: &[u8]| {
        harness.ok(&[
            (OP_PUTFH, opaque_args(file)),
            (OP_CLOSE, close_args(stateid)),
        ]);
    };
    let unopened = change(&mut harness, &file);
    assert_eq!(change(&mut harness, &file), unopened);
    // The kernel drops what it cached of a file's data when the file is opened: so is a
    // client to, which the attribute tells it by changing
    let stateid = open(&mut harness, &file, b"owner");
    let opened = change(&mut harness, &file);
    assert_ne!(opened, unopened);
    assert_eq!(change(&mut harness, &file), opened);
    // At each open(2): the owner's second, which gets it no new handle, and another owner's
    open(&mut harness, &file, b"owner");
    let opened_again = change(&mut harness, &file);
    assert_ne!(opened_again, opened);
    let other = open(&mut harness, &file, b"other");
    let opened_by_other = change(&mut harness, &file);
    assert_ne!(opened_by_other, opened_again);
    // Not when it is closed
    close(&mut harness, &file, &stateid);
    close(&mut harness, &file, &other);
    assert_eq!(change(&mut harness, &file), opened_by_other);
    // A file that the filesystem opens with FOPEN_KEEP_CACHE keeps what was cached of it
    let cached = harness.make_file("cached", 0o644);
    let unopened = change(&mut harness, &cached);
    let stateid = open(&mut harness, &cached, b"owner");
    assert_eq!(change(&mut harness, &cached), unopened);
    close(&mut harness, &cached, &stateid);

    // A modification time changes it, and one set in the future does not hold it still: a new
    // size, which leaves this filesystem's times as they are, changes it too
    let future = args(|out| {
        // SET_TO_CLIENT_TIME4
        out.put_u32(1);
        out.put_u64(4_000_000_000);
        out.put_u32(0);
    });
    let touch = setattr_args(FATTR4_TIME_MODIFY_SET, &future);
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, touch)]);
    let touched = change(&mut harness, &file);
    assert_ne!(touched, opened_by_other);
    let truncate = setattr_args(FATTR4_SIZE, &5u64.to_be_bytes());
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, truncate)]);
    assert_ne!(change(&mut harness, &file), touched);
    harness.finish();
}

#[test]
fn a_handle_whose_file_has_gone_is_stale() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o644);
    // The filesystem no longer knows the node: ENOENT. Of a name that would say that it is
    // not there, but these name none, only a handle
    harness
        .counters
        .getattr_error
        .store(libc::ENOENT, Ordering::SeqCst);
    let getattr = [
        (OP_PUTFH, opaque_args(&file)),
        (OP_GETATTR, bitmap_of(&[FATTR4_TYPE])),
    ];
    assert_eq!(harness.status(&getattr), STALE);
    let open = open_args(clientid, b"owner", 1, None, None);
    assert_eq!(harness.open(&file, open).0, STALE);
    harness.counters.getattr_error.store(0, Ordering::SeqCst);
    // A name that is not there is still that
    let lookup = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_LOOKUP, opaque_args(b"missing")),
    ];
    assert_eq!(harness.status(&lookup), NOENT);
    assert_eq!(harness.status(&remove_ops(&root, b"missing")), NOENT);
    let open = open_args(clientid, b"owner", 1, None, Some(b"missing"));
    assert_eq!(harness.open(&root, open).0, NOENT);
    harness.finish();
}

/// A directory removed through the server is asked nothing more of its entries, as the kernel
/// marks it dead: its handle is stale. So a client that still holds it, as for a shell left in
/// the directory, makes no entry that no name leads to, nor moves a file there
#[test]
fn a_removed_directorys_handle_is_stale() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o644);
    let dir = harness.make_dir(&root, "dir", 0o755);
    harness.ok(&remove_ops(&root, b"dir"));
    let in_dir = |op, args| [(OP_PUTFH, opaque_args(&dir)), (op, args)];
    let mkdir = || create_args(NF4DIR, &[], b"x", None);
    let readdir = readdir_args(0, 4096, &[FATTR4_TYPE]);
    assert_eq!(harness.status(&in_dir(OP_LOOKUP, opaque_args(b"x"))), STALE);
    assert_eq!(harness.status(&in_dir(OP_CREATE, mkdir())), STALE);
    assert_eq!(harness.status(&in_dir(OP_READDIR, readdir)), STALE);
    assert_eq!(harness.status(&remove_ops(&dir, b"x")), STALE);
    assert_eq!(harness.status(&rename_ops(&dir, b"x", &root, b"y")), STALE);
    assert_eq!(
        harness.status(&rename_ops(&root, b"file", &dir, b"file")),
        STALE
    );
    let mut link = saved_and_current(&file, &dir);
    link.push((OP_LINK, opaque_args(b"x")));
    assert_eq!(harness.status(&link), STALE);
    for create in [None, Some((0, 0o644))] {
        let open = open_args(clientid, b"owner", 1, create, Some(b"x"));
        assert_eq!(harness.status(&in_dir(OP_OPEN, open)), STALE);
    }
    assert_eq!(harness.lookup(&root, "file"), file);
    // Its attributes are still asked for, and its parent known, as through the kernel
    harness.ok(&in_dir(OP_GETATTR, bitmap_of(&[FATTR4_TYPE])));
    assert_eq!(harness.parent(&dir), root);
    // Likewise a directory that a rename replaced
    let replaced = harness.make_dir(&root, "replaced", 0o755);
    harness.make_dir(&root, "renamed", 0o755);
    harness.ok(&rename_ops(&root, b"renamed", &root, b"replaced"));
    let create = [(OP_PUTFH, opaque_args(&replaced)), (OP_CREATE, mkdir())];
    assert_eq!(harness.status(&create), STALE);
    harness.finish();
}

/// A file that no name leads to any more, once REMOVE or a RENAME over it took its last, is not
/// linked again, as the kernel refuses to link an inode without links, which a filesystem may
/// free. A file that has another name still is
#[test]
fn a_file_without_names_is_not_linked() {
    let mut harness = start(false);
    harness.start_session();
    let root = handle_of(ROOT);
    let link = |file: &[u8], name: &[u8]| {
        let mut ops = saved_and_current(file, &root);
        ops.push((OP_LINK, opaque_args(name)));
        ops
    };
    let removed = harness.make_file("removed", 0o644);
    harness.ok(&remove_ops(&root, b"removed"));
    let replaced = harness.make_file("replaced", 0o644);
    harness.make_file("other", 0o644);
    harness.ok(&rename_ops(&root, b"other", &root, b"replaced"));
    let counters = harness.counters.clone();
    let before = counters.name_changes.load(Ordering::SeqCst);
    for file in [&removed, &replaced] {
        assert_eq!(harness.status(&link(file, b"back")), NOENT);
    }
    let name_changes = counters.name_changes.load(Ordering::SeqCst);
    assert_eq!(name_changes, before, "the filesystem was asked to link");
    let file = harness.make_file("file", 0o644);
    harness.ok(&link(&file, b"second"));
    harness.ok(&remove_ops(&root, b"file"));
    harness.ok(&link(&file, b"third"));
    assert_eq!(harness.lookup(&root, "third"), file);
    harness.finish();
}

/// Nor is a directory linked that the filesystem gave a removed file's id to, as the file's
/// handle now reaches it, even one that the filesystem made itself, unseen by the server: the
/// filesystem is not asked to link it. A node of another type given the id is linked as such
#[test]
fn a_removed_files_handle_links_no_directory_given_its_id() {
    for (mode, status) in [(S_IFDIR | 0o755, PERM), (S_IFIFO | 0o644, 0)] {
        let mut harness = start(false);
        harness.start_session();
        let counters = harness.counters.clone();
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let root = handle_of(ROOT);
        let file = harness.make_file("file", 0o644);
        harness.ok(&remove_ops(&root, b"file"));
        let made = harness.mounted.make_unseen(ROOT, b"made", mode);
        assert_eq!(handle_of(made), file, "{mode:o}");
        let before = counters.name_changes.load(Ordering::SeqCst);
        let mut link = saved_and_current(&file, &root);
        link.push((OP_LINK, opaque_args(b"link")));
        assert_eq!(harness.status(&link), status, "{mode:o}");
        let links = counters.name_changes.load(Ordering::SeqCst) - before;
        assert_eq!(links, u64::from(status == 0), "{mode:o}");
        assert_eq!(counters.dir_links.load(Ordering::SeqCst), 0, "{mode:o}");
        if status == 0 {
            assert_eq!(harness.lookup(&root, "link"), file, "{mode:o}");
        } else {
            let lookup = [
                (OP_PUTFH, opaque_args(&root)),
                (OP_LOOKUP, opaque_args(b"link")),
            ];
            assert_eq!(harness.status(&lookup), NOENT, "{mode:o}");
        }
        harness.finish();
    }
}

/// A directory made, and listed, as a REMOVE of another directory waits for the filesystem's
/// answer, which already removed that one and gave the new one its id: a READDIR of the new
/// directory, begun once it was made, reads it, though it waits for the REMOVE's lock of the id
/// and the removal is noted before it reads, as does one begun after
#[test]
fn a_new_directory_given_a_removed_ones_id_as_the_removal_is_answered_is_listed() {
    let mut harness = start(false);
    harness.start_session();
    let session = harness.session.unwrap();
    let root = handle_of(ROOT);
    let counters = harness.counters.clone();
    counters.reuse_ids.store(true, Ordering::SeqCst);
    let other = harness.make_dir(&root, "other", 0o755);
    let dir = harness.make_dir(&root, "dir", 0o755);
    counters.hold_rmdirs.store(true, Ordering::SeqCst);
    let mut remove = vec![harness.next_sequence(false)];
    remove.extend(remove_ops(&root, b"dir"));
    let removing = harness.send_from_thread(&remove);
    counters.wait_for_held_rmdirs(1);
    counters.hold_rmdirs.store(false, Ordering::SeqCst);
    // On another slot, as the REMOVE holds the first
    let create = vec![
        sequence_on(&session, 1, 1),
        (OP_PUTFH, opaque_args(&other)),
        (OP_CREATE, create_args(NF4DIR, &[], b"made", Some(0o755))),
        (OP_GETFH, Vec::new()),
    ];
    let (status, body) = compound_result(&create, &harness.compound_raw(1, &create));
    assert_eq!(status, 0);
    let made = Reader::new(&body).opaque().unwrap().to_vec();
    assert_eq!(made, dir);
    let readdir = |sequence| {
        vec![
            sequence_on(&session, 1, sequence),
            (OP_PUTFH, opaque_args(&made)),
            (OP_READDIR, readdir_args(0, 4096, &[FATTR4_TYPE])),
        ]
    };
    let first = readdir(2);
    let listing = harness.send_from_thread(&first);
    wait_until("the READDIR waits for the REMOVE", || {
        harness.fuse.lock_waiters() == 1
    });
    counters.answer_held_rmdirs();
    assert_eq!(compound_result(&remove, &removing.join().unwrap()).0, 0);
    assert_eq!(compound_result(&first, &listing.join().unwrap()).0, 0);
    let again = readdir(3);
    let relisted = harness.compound_raw(1, &again);
    assert_eq!(compound_result(&again, &relisted).0, 0);
    harness.finish();
}

/// A directory that another program made in a passthrough's backing filesystem, given the id of
/// a directory that a REMOVE removes, and looked up as the REMOVE waits for the filesystem's
/// answer: the handle that the LOOKUP answers is the new directory's, whether the LOOKUP's
/// answer is noted before the removal is or after, and READDIR and CREATE in it go ahead
#[test]
fn a_directory_looked_up_elsewhere_as_one_with_its_id_is_removed_is_the_new_one() {
    for noted_first in [true, false] {
        let mut harness = start(false);
        harness.start_session();
        let session = harness.session.unwrap();
        let root = handle_of(ROOT);
        let counters = harness.counters.clone();
        counters.reuse_ids.store(true, Ordering::SeqCst);
        let other = harness.make_dir(&root, "other", 0o755);
        let dir = harness.make_dir(&root, "dir", 0o755);
        counters.hold_rmdirs.store(true, Ordering::SeqCst);
        let mut remove = vec![harness.next_sequence(false)];
        remove.extend(remove_ops(&root, b"dir"));
        let removing = harness.send_from_thread(&remove);
        counters.wait_for_held_rmdirs(1);
        counters.hold_rmdirs.store(false, Ordering::SeqCst);
        let made = harness
            .mounted
            .make_unseen(node_of(&other), b"made", S_IFDIR | 0o755);
        assert_eq!(handle_of(made), dir);
        // On another slot, as the REMOVE holds the first
        *counters.held_name.lock() = Some("made".into());
        let lookup = vec![
            sequence_on(&session, 1, 1),
            (OP_PUTFH, opaque_args(&other)),
            (OP_LOOKUP, opaque_args(b"made")),
            (OP_GETFH, Vec::new()),
        ];
        let looking = harness.send_from_thread(&lookup);
        counters.wait_for_held_lookup();
        let (looked, removed) = if noted_first {
            counters.answer_held_lookup();
            let looked = looking.join().unwrap();
            counters.answer_held_rmdirs();
            (looked, removing.join().unwrap())
        } else {
            counters.answer_held_rmdirs();
            let removed = removing.join().unwrap();
            counters.answer_held_lookup();
            (looking.join().unwrap(), removed)
        };
        assert_eq!(compound_result(&remove, &removed).0, 0, "{noted_first}");
        let (status, body) = compound_result(&lookup, &looked);
        assert_eq!(status, 0, "{noted_first}");
        let found = Reader::new(&body).opaque().unwrap().to_vec();
        assert_eq!(found, dir, "{noted_first}");
        let readdir = vec![
            sequence_on(&session, 1, 2),
            (OP_PUTFH, opaque_args(&found)),
            (OP_READDIR, readdir_args(0, 4096, &[FATTR4_TYPE])),
        ];
        let listed = harness.compound_raw(1, &readdir);
        assert_eq!(compound_result(&readdir, &listed).0, 0, "{noted_first}");
        let create = vec![
            sequence_on(&session, 1, 3),
            (OP_PUTFH, opaque_args(&found)),
            (OP_CREATE, create_args(NF4DIR, &[], b"sub", Some(0o755))),
        ];
        let created = harness.compound_raw(1, &create);
        assert_eq!(compound_result(&create, &created).0, 0, "{noted_first}");
        harness.finish();
    }
}

#[test]
fn an_errno_without_a_status_is_sent_as_it_is() {
    let mut harness = start(false);
    harness.start_session();
    let file = harness.make_file("file", 0o644);
    let getattr = [
        (OP_PUTFH, opaque_args(&file)),
        (OP_GETATTR, bitmap_of(&[FATTR4_TYPE])),
    ];
    let mut status_of = |errno: i32| {
        harness
            .counters
            .getattr_error
            .store(errno, Ordering::SeqCst);
        harness.status(&getattr)
    };
    // The client hands these to its caller, where it makes EIO of the statuses NFSv4 has
    // for some of them
    for errno in [
        libc::EBUSY,
        libc::ENOSYS,
        libc::ENOTSUP,
        libc::ELOOP,
        libc::ENODEV,
        libc::ERANGE,
    ] {
        assert_eq!(status_of(errno), errno as u32);
    }
    // These it would act on itself, as on a request that timed out
    for errno in [libc::EAGAIN, libc::ETIMEDOUT, libc::EINTR, libc::ENOMEM] {
        assert_eq!(status_of(errno), IO);
    }
    // And one that no caller knows says nothing
    assert_eq!(status_of(500), IO);
    harness.counters.getattr_error.store(0, Ordering::SeqCst);
    // EBUSY would have a mapped file's pages written out again without end
    for op in [OP_WRITE, OP_COMMIT] {
        assert_eq!(super::status_of_errno(op, libc::EBUSY).0, IO);
    }
    assert_eq!(
        super::status_of_errno(OP_REMOVE, libc::EBUSY).0,
        libc::EBUSY as u32
    );
    harness.finish();
}

#[test]
fn an_owner_is_an_id_that_macos_may_write_as_negative() {
    let mut harness = start(false);
    harness.start_session();
    let file = harness.make_file("file", 0o644);
    let chown = |harness: &mut Harness, owner: &[u8]| {
        let chown = setattr_args(FATTR4_OWNER, &opaque_args(owner));
        harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, chown)])
    };
    // macOS writes an id as a signed number: one past i32::MAX, as its nobody's is, comes
    // negative
    assert_eq!(chown(&mut harness, b"-2"), 0);
    assert_eq!(
        harness.attrs(&file, &[FATTR4_OWNER]),
        opaque_args(b"4294967294")
    );
    assert_eq!(chown(&mut harness, b"2147483648@localdomain"), 0);
    assert_eq!(
        harness.attrs(&file, &[FATTR4_OWNER]),
        opaque_args(b"2147483648")
    );
    // Not -1, which is chown's "leave it as it is", nor what no id is
    for owner in [&b"-1"[..], b"4294967295", b"4294967296", b"-2147483649"] {
        assert_eq!(chown(&mut harness, owner), BADOWNER, "{owner:?}");
    }
    harness.finish();
}

#[test]
fn ids_of_all_ones_are_nobodys() {
    // A session that answers every user
    let mut harness = start_with_acl(false, SessionACL::All);
    harness.start_session();
    // Whom the filesystem is asked by, for a call with these ids
    let asked_by = |harness: &mut Harness, ids: Option<(u32, u32)>| {
        let ops = [
            harness.next_sequence(false),
            (OP_PUTFH, opaque_args(&handle_of(ROOT))),
            (OP_GETATTR, bitmap_of(&[FATTR4_TYPE])),
        ];
        let results = harness.compound_as(1, &ops, ids);
        assert_eq!(compound_result(&ops, &results).0, 0);
        *harness.counters.getattr_uids.lock().last().unwrap()
    };
    assert_eq!(asked_by(&mut harness, Some((1234, 1234))), Some(1234));
    // In a FUSE request these stand for no id at all, which is how the kernel marks requests
    // of its own
    let all_ones = Some((u32::MAX, u32::MAX));
    assert_eq!(asked_by(&mut harness, all_ones), Some(NOBODY.uid));
    // As is a call without credentials
    assert_eq!(asked_by(&mut harness, None), Some(NOBODY.uid));
    harness.finish();
}

#[test]
fn a_node_is_made_though_an_attribute_asked_for_cannot_be_set() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let setattrs = |harness: &Harness| harness.counters.setattrs.load(Ordering::SeqCst);
    // The attributes of a node to make: a mode, which goes with the request that makes it,
    // and an owner, which is set once it is made
    let mode_and_owner = |owner: u32| {
        args(|out| {
            out.extend_from_slice(&bitmap_of(&[FATTR4_MODE, FATTR4_OWNER]));
            out.put_opaque(&args(|out| {
                out.put_u32(0o750);
                out.put_opaque(owner.to_string().as_bytes());
            }));
        })
    };
    let mkdir = |harness: &mut Harness, name: &[u8], owner: u32| {
        let create = args(|out| {
            out.put_u32(NF4DIR);
            out.put_opaque(name);
            out.extend_from_slice(&mode_and_owner(owner));
        });
        let body = harness.ok(&[(OP_PUTFH, opaque_args(&root)), (OP_CREATE, create)]);
        // The attributes set, after the change_info4
        body[20..].to_vec()
    };
    let both = bitmap_of(&[FATTR4_MODE, FATTR4_OWNER]);
    let mode_alone = bitmap_of(&[FATTR4_MODE]);
    // The owner that the node has anyway is not set, though the client is told it is
    assert_eq!(mkdir(&mut harness, b"own", test_user().uid), both);
    assert_eq!(setattrs(&harness), 0);
    assert_eq!(mkdir(&mut harness, b"given", 4321), both);
    assert_eq!(setattrs(&harness), 1);
    // The filesystem refuses the owner. The directory is made all the same, which the client
    // must learn: so it is, with what was set of what it asked for
    harness.counters.failing_setattrs.store(1, Ordering::SeqCst);
    assert_eq!(mkdir(&mut harness, b"refused", 4321), mode_alone);
    let refused = harness.lookup(&root, "refused");
    assert_eq!(
        harness.attrs(&refused, &[FATTR4_MODE, FATTR4_OWNER]),
        args(|out| {
            out.put_u32(0o750);
            out.put_opaque(test_user().uid.to_string().as_bytes());
        })
    );
    // The same of a file that OPEN makes
    harness.counters.failing_setattrs.store(1, Ordering::SeqCst);
    let open = args(|out| {
        // seqid, OPEN4_SHARE_ACCESS_WRITE, OPEN4_SHARE_DENY_NONE, open_owner4
        out.put_u32(0);
        out.put_u32(2);
        out.put_u32(0);
        out.put_u64(clientid);
        out.put_opaque(b"owner");
        // OPEN4_CREATE, UNCHECKED4
        out.put_u32(1);
        out.put_u32(0);
        out.extend_from_slice(&mode_and_owner(4321));
        // CLAIM_NULL
        out.put_u32(0);
        out.put_opaque(b"file");
    });
    let (status, body) = harness.compound(&[(OP_PUTFH, opaque_args(&root)), (OP_OPEN, open)]);
    assert_eq!(status, 0);
    // The attributes set, after the stateid, the change_info4 and the result flags, and then
    // no delegation
    assert_eq!(body[40..], [&mode_alone[..], &[0; 4]].concat());
    let file = harness.lookup(&root, "file");
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&body[..16])),
    ]);
    harness.finish();
}

#[test]
fn a_listing_without_end_of_what_is_not_listed_fails() {
    let mut harness = start(false);
    harness.start_session();
    // A filesystem gone wrong: every entry is ".", at offsets that go on and on
    harness
        .counters
        .endless_listing
        .store(true, Ordering::SeqCst);
    let list = [
        (OP_PUTFH, opaque_args(&handle_of(ROOT))),
        (OP_READDIR, readdir_args(0, 4096, &[FATTR4_TYPE])),
    ];
    assert_eq!(harness.status(&list), IO);
    // Its handle is not kept for a listing that its client was not told of
    await_releases(&harness.fuse);
    assert_eq!(harness.counters.open_dirs.load(Ordering::SeqCst), 0);
    harness.finish();
}

/// What a READDIR answered: the verifier, each name listed with its cookie, and whether the
/// listing ended
struct Page {
    verifier: u64,
    entries: Vec<(String, u64)>,
    eof: bool,
}

impl Page {
    /// What a READDIR answered, from what follows its status
    fn decode(body: &[u8]) -> Self {
        let mut reader = Reader::new(body);
        let verifier = reader.u64().unwrap();
        let mut entries = Vec::new();
        while reader.bool().unwrap() {
            let cookie = reader.u64().unwrap();
            let name = String::from_utf8(reader.opaque().unwrap().to_vec()).unwrap();
            // The bitmap of the attributes, and their values
            for _ in 0..reader.u32().unwrap() {
                reader.u32().unwrap();
            }
            reader.opaque().unwrap();
            entries.push((name, cookie));
        }
        let eof = reader.bool().unwrap();
        Page {
            verifier,
            entries,
            eof,
        }
    }

    fn names(&self) -> Vec<&str> {
        self.entries.iter().map(|(name, _)| name.as_str()).collect()
    }
}

impl Harness {
    /// A READDIR of `dir` from `cookie` of the listing that `verifier` names, in a reply of up
    /// to `maxcount` bytes
    fn read_page(&mut self, dir: u64, cookie: u64, verifier: u64, maxcount: u32) -> Page {
        let body = self.ok(&[
            (OP_PUTFH, opaque_args(&handle_of(dir))),
            (
                OP_READDIR,
                listing_args(cookie, verifier, maxcount, &[FATTR4_TYPE]),
            ),
        ]);
        Page::decode(&body)
    }

    /// Lists `dir` as a client does, a reply of up to `maxcount` bytes at a time, each from the
    /// cookie that the one before ended at, and with its verifier. `between` runs after the
    /// first. Returns the names listed
    fn list(&mut self, dir: u64, maxcount: u32, between: impl FnOnce(&mut Self)) -> Vec<String> {
        let mut page = self.read_page(dir, 0, 0, maxcount);
        let mut between = Some(between);
        let mut names = Vec::new();
        loop {
            names.extend(page.entries.iter().map(|(name, _)| name.clone()));
            if page.eof {
                return names;
            }
            if let Some(between) = between.take() {
                between(self);
            }
            let (_, cookie) = page.entries.last().expect("an entry, or the end");
            page = self.read_page(dir, *cookie, page.verifier, maxcount);
        }
    }
}

/// As by a filesystem that lists a directory as it was when it was opened, at offsets into
/// that, which hold within that open alone: as through the kernel, one open serves the whole
/// listing, however many replies it takes
#[test]
fn a_listing_is_read_through_one_open_of_its_directory() {
    let mut harness = start(false);
    harness.start_session();
    let counters = harness.counters.clone();
    counters.snapshot_listings.store(true, Ordering::SeqCst);
    let names = ["b", "c", "d", "e", "f", "g"];
    // Between the first reply and the next: nothing, the removal of an entry listed, as by a
    // client that removes what it lists, or a new entry
    let changes: [fn(&mut Harness, &[u8]); 3] = [
        |_, _| {},
        |harness, dir| {
            harness.ok(&remove_ops(dir, b"b"));
        },
        |harness, dir| {
            harness.make_dir(dir, "a", 0o755);
        },
    ];
    for (case, change) in changes.into_iter().enumerate() {
        let name = format!("dir{case}");
        let entry = harness.fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap();
        let dir = entry.nodeid;
        for name in names {
            harness.fuse.mkdir(dir, name.as_bytes(), 0o755).unwrap();
        }
        let opened = counters.dirs_opened.load(Ordering::SeqCst);
        // An entry a reply
        let listed = harness.list(dir, 200, |harness| {
            change(harness, &handle_of(dir));
        });
        // Each entry there throughout is listed, once
        assert_eq!(listed, names, "case {case}");
        assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), opened + 1);
    }
    harness.finish();
}

/// macOS's client drops a listing that it read to the end once the second has changed since it
/// began, at its application's next read of the directory, and reads on from where that has got
/// to, with the listing's verifier. As after Rust's `remove_dir_all` removed what it read
#[test]
fn a_listing_is_read_again_through_its_open_after_its_end() {
    let mut harness = start(false);
    harness.start_session();
    harness
        .counters
        .snapshot_listings
        .store(true, Ordering::SeqCst);
    for name in ["b", "c", "d", "e", "f", "g", "h", "i"] {
        harness.fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap();
    }
    let whole = harness.read_page(ROOT, 0, 0, 1 << 20);
    assert!(whole.eof);
    let read = &whole.entries[..4];
    for (name, _) in read {
        harness.ok(&remove_ops(&handle_of(ROOT), name.as_bytes()));
    }
    let (_, cookie) = read.last().unwrap();
    let again = harness.read_page(ROOT, *cookie, whole.verifier, 1 << 20);
    assert_eq!((again.names(), again.eof), (vec!["f", "g", "h", "i"], true));
    assert_eq!(harness.counters.dirs_opened.load(Ordering::SeqCst), 1);
    harness.finish();
}

#[test]
fn a_listing_is_kept_for_its_client_for_a_while() {
    // Every user admitted, for a READDIR by another
    let mut harness = start_with_acl(false, SessionACL::All);
    harness.start_session();
    let counters = harness.counters.clone();
    let opened = || counters.dirs_opened.load(Ordering::SeqCst);
    let open = || counters.open_dirs.load(Ordering::SeqCst);
    for name in ["b", "c", "d"] {
        harness.fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap();
    }
    let first = harness.read_page(ROOT, 0, 0, 200);
    assert_ne!(first.verifier, 0);
    let (_, cookie) = first.entries[0];
    let next = harness.read_page(ROOT, cookie, first.verifier, 200);
    assert_eq!((next.verifier, opened(), open()), (first.verifier, 1, 1));
    // A listing from the start is a new one, whose open is kept in place of the other: the
    // client keeps one verifier for each directory
    let restarted = harness.read_page(ROOT, 0, first.verifier, 200);
    assert_ne!(restarted.verifier, first.verifier);
    await_releases(&harness.fuse);
    assert_eq!((opened(), open()), (2, 1));
    // One whose verifier names no listing kept is read from a new open, at the cookie's offset
    let unknown = harness.read_page(ROOT, cookie, first.verifier, 1 << 20);
    assert_eq!(unknown.names(), ["c", "d"]);
    assert!(![first.verifier, restarted.verifier].contains(&unknown.verifier));
    assert_eq!(opened(), 3);
    // Another user's is not read through this one's open
    let list = [
        (OP_PUTFH, opaque_args(&handle_of(ROOT))),
        (
            OP_READDIR,
            listing_args(cookie, unknown.verifier, 1 << 20, &[FATTR4_TYPE]),
        ),
    ];
    assert_eq!(harness.status_as(test_user().uid + 1, &list), 0);
    await_releases(&harness.fuse);
    assert_eq!((opened(), open()), (4, 1));
    // Released once unused for a while
    harness.fuse.release_idle_listings(Duration::from_secs(60));
    await_releases(&harness.fuse);
    assert_eq!(open(), 1);
    harness.fuse.release_idle_listings(Duration::ZERO);
    await_releases(&harness.fuse);
    assert_eq!(open(), 0);
    // And no more are kept than 64, each of a directory of its own
    for index in 0..100 {
        let name = format!("dir{index}");
        let dir = harness.fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap();
        harness.read_page(dir.nodeid, 0, 0, 200);
    }
    await_releases(&harness.fuse);
    assert_eq!(open(), 64);
    // Those kept are released before the filesystem is destroyed
    harness.finish();
}

/// Removes what `dir` holds, then it, as Rust's `remove_dir_all` does through macOS's client.
/// The client's first READDIR of a directory reads it to its end. The application takes
/// `batch` entries of it at a time, and removes each, a directory ("d...") once it has removed
/// what that holds likewise. Then the client, which drops what it cached of the directory as
/// entries go, reads on from where the application has got to, with the listing's verifier.
/// Returns how many entries of `dir` were listed
fn remove_dir_all(harness: &mut Harness, parent: u64, name: &str, batch: usize) -> usize {
    let dir = harness.fuse.lookup(parent, name.as_bytes()).unwrap().nodeid;
    let first = harness.read_page(dir, 0, 0, 1 << 20);
    assert!(first.eof);
    let mut entries = first.entries;
    let mut listed = 0;
    while !entries.is_empty() {
        let taken = &entries[..batch.min(entries.len())];
        for (name, _) in taken {
            if name.starts_with('d') {
                remove_dir_all(harness, dir, name, batch);
            } else {
                harness.ok(&remove_ops(&handle_of(dir), name.as_bytes()));
            }
        }
        listed += taken.len();
        let (_, cookie) = taken[taken.len() - 1];
        entries = harness
            .read_page(dir, cookie, first.verifier, 1 << 20)
            .entries;
    }
    harness.ok(&remove_ops(&handle_of(parent), name.as_bytes()));
    listed
}

/// A walk that lists more directories between two reads of one than are kept, as Rust's
/// `remove_dir_all` does of a wide tree, still reads that one on through its open: those it
/// removed are not kept, as no client reads them on
#[test]
fn a_wide_tree_is_removed_as_it_is_listed() {
    let mut harness = start(false);
    harness.start_session();
    let counters = harness.counters.clone();
    counters.snapshot_listings.store(true, Ordering::SeqCst);
    let fuse = harness.fuse.clone();
    let top = fuse.mkdir(ROOT, b"top", 0o755).unwrap().nodeid;
    for index in 0..100 {
        let name = format!("d{index:03}");
        let dir = fuse.mkdir(top, name.as_bytes(), 0o755).unwrap().nodeid;
        fuse.mknod(dir, b"f", S_IFREG | 0o644, 0).unwrap();
        let inner = fuse.mkdir(dir, b"d", 0o755).unwrap().nodeid;
        fuse.mknod(inner, b"f", S_IFREG | 0o644, 0).unwrap();
    }
    let opened = counters.dirs_opened.load(Ordering::SeqCst);
    // More directories in one batch than 64, the listings kept
    assert_eq!(remove_dir_all(&mut harness, ROOT, "top", 70), 100);
    // Each opened once, and released as it was removed
    assert_eq!(counters.dirs_opened.load(Ordering::SeqCst) - opened, 201);
    await_releases(&harness.fuse);
    assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 0);
    harness.finish();
}

/// A directory of b..g, listed as it was when opened, and the first page of a listing of it,
/// whose entry is then removed, as `remove_dir_all` removes what it reads
fn listed_in_part(harness: &mut Harness) -> (u64, Page) {
    harness.start_session();
    let counters = harness.counters.clone();
    counters.snapshot_listings.store(true, Ordering::SeqCst);
    let dir = harness.fuse.mkdir(ROOT, b"dir", 0o755).unwrap().nodeid;
    for name in ["b", "c", "d", "e", "f", "g"] {
        harness.fuse.mkdir(dir, name.as_bytes(), 0o755).unwrap();
    }
    let first = harness.read_page(dir, 0, 0, 200);
    assert_eq!(first.names(), ["b"]);
    harness.ok(&remove_ops(&handle_of(dir), b"b"));
    (dir, first)
}

/// A READDIR of `dir` from `cookie` of the listing that `verifier` names, the session's next,
/// sent from a thread once the filesystem is to hold its lookup of "c", which it then holds
fn held_readdir(
    harness: &mut Harness,
    dir: u64,
    cookie: u64,
    verifier: u64,
) -> JoinHandle<Vec<u8>> {
    *harness.counters.held_name.lock() = Some("c".into());
    let readdir = listing_args(cookie, verifier, 200, &[FATTR4_TYPE]);
    let ops = [
        harness.next_sequence(false),
        (OP_PUTFH, opaque_args(&handle_of(dir))),
        (OP_READDIR, readdir),
    ];
    let reading = harness.send_from_thread(&ops);
    harness.counters.wait_for_held_lookup();
    reading
}

/// A READDIR of `dir` on `slot` of the session, with `sequence`
fn read_page_on(
    harness: &mut Harness,
    (slot, sequence): (u32, u32),
    dir: u64,
    cookie: u64,
    verifier: u64,
) -> Page {
    let ops = [
        sequence_on(&harness.session.unwrap(), slot, sequence),
        (OP_PUTFH, opaque_args(&handle_of(dir))),
        (
            OP_READDIR,
            listing_args(cookie, verifier, 200, &[FATTR4_TYPE]),
        ),
    ];
    let (status, body) = compound_result(&ops, &harness.compound_raw(1, &ops));
    assert_eq!(status, 0);
    Page::decode(&body)
}

/// A READDIR that its client gave up on, as when the process listing was interrupted, ends all
/// the same: its listing is not kept in place of the one begun since, which the client reads
/// on, as when the process runs again
#[test]
fn a_readdir_given_up_on_does_not_push_out_the_listing_begun_since() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let opened = || counters.dirs_opened.load(Ordering::SeqCst);
    let (_, cookie_b) = first.entries[0];
    let reading = held_readdir(&mut harness, dir, cookie_b, first.verifier);
    // From the start again, the slot's next request, which gives the other up
    let again = harness.read_page(dir, 0, 0, 200);
    assert_eq!(harness.mounted.transport().interrupts_sent(), 1);
    assert_eq!((again.names(), opened()), (vec!["c"], 2));
    harness.ok(&remove_ops(&handle_of(dir), b"c"));
    counters.answer_held_lookup();
    reading.join().unwrap();
    await_releases(&harness.fuse);
    let (_, cookie_c) = again.entries[0];
    let next = harness.read_page(dir, cookie_c, again.verifier, 200);
    assert_eq!((next.names(), opened()), (vec!["d"], 2));
    harness.finish();
}

/// The same, where the server is never told that the client gave the READDIR up, as the client
/// sends no more on its slot: one begun before another of its directory that is kept already
/// is not kept in its place
#[test]
fn a_readdir_abandoned_does_not_push_out_the_listing_begun_since() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let opened = || counters.dirs_opened.load(Ordering::SeqCst);
    let (_, cookie_b) = first.entries[0];
    let reading = held_readdir(&mut harness, dir, cookie_b, first.verifier);
    let again = read_page_on(&mut harness, (1, 1), dir, 0, 0);
    assert_eq!(harness.mounted.transport().interrupts_sent(), 0);
    assert_eq!((again.names(), opened()), (vec!["c"], 2));
    let mut remove = vec![sequence_on(&harness.session.unwrap(), 1, 2)];
    remove.extend(remove_ops(&handle_of(dir), b"c"));
    let (status, _) = compound_result(&remove, &harness.compound_raw(1, &remove));
    assert_eq!(status, 0);
    counters.answer_held_lookup();
    reading.join().unwrap();
    await_releases(&harness.fuse);
    let (_, cookie_c) = again.entries[0];
    let next = read_page_on(&mut harness, (1, 3), dir, cookie_c, again.verifier);
    assert_eq!((next.names(), opened()), (vec!["d"], 2));
    harness.finish();
}

/// A READDIR given up on, with no listing of its directory begun since, keeps its listing: the
/// client still holds its verifier, and may ask again
#[test]
fn a_readdir_given_up_on_keeps_its_listing_for_the_client_to_read_on() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let (_, cookie_b) = first.entries[0];
    let reading = held_readdir(&mut harness, dir, cookie_b, first.verifier);
    harness.ok(&[(OP_PUTROOTFH, vec![])]);
    assert_eq!(harness.mounted.transport().interrupts_sent(), 1);
    counters.answer_held_lookup();
    reading.join().unwrap();
    await_releases(&harness.fuse);
    let again = harness.read_page(dir, cookie_b, first.verifier, 200);
    assert_eq!(again.names(), ["c"]);
    assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 1);
    harness.finish();
}

/// A listing begun for a READDIR that its client gave up on is not kept, as the client never
/// learns its verifier: not in place of an older listing of its directory, which the client
/// reads on
#[test]
fn a_listing_begun_for_a_readdir_given_up_on_is_not_kept() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let opened = || counters.dirs_opened.load(Ordering::SeqCst);
    // Another process lists the directory from the start, and is interrupted
    let reading = held_readdir(&mut harness, dir, 0, 0);
    let (_, cookie_b) = first.entries[0];
    let second = harness.read_page(dir, cookie_b, first.verifier, 200);
    assert_eq!(harness.mounted.transport().interrupts_sent(), 1);
    assert_eq!(second.verifier, first.verifier);
    assert_eq!((second.names(), opened()), (vec!["c"], 2));
    harness.ok(&remove_ops(&handle_of(dir), b"c"));
    counters.answer_held_lookup();
    reading.join().unwrap();
    await_releases(&harness.fuse);
    let (_, cookie_c) = second.entries[0];
    let third = harness.read_page(dir, cookie_c, first.verifier, 200);
    assert_eq!((third.names(), opened()), (vec!["d"], 2));
    harness.finish();
}

/// A READDIR that is looking entries up as the server shuts down, as on an unmount by force,
/// has its listing's handle released before the filesystem is destroyed: one opened for it,
/// or one kept since the listing's last READDIR. It answers with what it read: entries whose
/// lookups fail once the connection has closed are listed with the error where the client asked
/// for RDATTR_ERROR, as macOS's does, and fail the READDIR where not
#[test]
fn a_listing_being_read_at_shutdown_is_released() {
    let types = [FATTR4_TYPE];
    // As macOS's client asks, so that the READDIR goes on past lookups that fail
    let with_errors = [FATTR4_TYPE, FATTR4_RDATTR_ERROR];
    let cases = [
        (false, &types[..], IO),
        (false, &with_errors[..], 0),
        (true, &types[..], IO),
    ];
    for (case, (kept, attrs, answered)) in cases.into_iter().enumerate() {
        let mut harness = start(false);
        harness.start_session();
        let counters = harness.counters.clone();
        for name in ["b", "c", "d"] {
            harness.fuse.mkdir(ROOT, name.as_bytes(), 0o755).unwrap();
        }
        let (cookie, verifier) = if kept {
            let first = harness.read_page(ROOT, 0, 0, 200);
            (first.entries[0].1, first.verifier)
        } else {
            (0, 0)
        };
        *counters.held_name.lock() = Some("c".into());
        let readdir = listing_args(cookie, verifier, 1 << 20, attrs);
        let ops = [
            harness.next_sequence(false),
            (OP_PUTFH, opaque_args(&handle_of(ROOT))),
            (OP_READDIR, readdir),
        ];
        let reading = harness.send_from_thread(&ops);
        counters.wait_for_held_lookup();
        assert_eq!(counters.open_dirs.load(Ordering::SeqCst), 1, "case {case}");
        harness.nfs.shutdown();
        counters.answer_held_lookup();
        let (status, _) = compound_result(&ops, &reading.join().unwrap());
        assert_eq!(status, answered, "case {case}");
        // Which checks that no directory was open when the filesystem was destroyed
        harness.finish();
    }
}

/// A READDIR of `dir` from `cookie` of the listing that `verifier` names, asking for `attrs`:
/// the session's next COMPOUND
fn readdir_ops(harness: &mut Harness, dir: u64, cookie: u64, verifier: u64, attrs: &[u32]) -> Ops {
    vec![
        harness.next_sequence(false),
        (OP_PUTFH, opaque_args(&handle_of(dir))),
        (OP_READDIR, listing_args(cookie, verifier, 200, attrs)),
    ]
}

/// A change of `dir`'s mode on slot 1 of the session, sent from a thread once the filesystem is
/// to hold it, which it then holds, and the directory with it
fn held_chmod(harness: &mut Harness, dir: u64) -> (Ops, JoinHandle<Vec<u8>>) {
    harness.counters.hold_setattrs.store(true, Ordering::SeqCst);
    let ops = vec![
        sequence_on(&harness.session.unwrap(), 1, 1),
        (OP_PUTFH, opaque_args(&handle_of(dir))),
        (
            OP_SETATTR,
            setattr_args(FATTR4_MODE, &0o755u32.to_be_bytes()),
        ),
    ];
    let changing = harness.send_from_thread(&ops);
    harness.counters.wait_for_held_setattrs(1);
    (ops, changing)
}

/// Answers the directory reads that the filesystem holds, failing them with EINTR, as one may
/// that was interrupted, if `interrupted`
fn answer_held_readdirs(counters: &Counters, interrupted: bool) {
    counters.hold_readdirs.store(false, Ordering::SeqCst);
    for reply in std::mem::take(&mut *counters.held_readdirs.lock()) {
        if interrupted {
            reply.error(Errno::EINTR);
        } else {
            reply.ok();
        }
    }
}

/// Two processes list a directory at once, neither interrupted, and a READDIR of the older
/// listing is answered after the first of one begun since: the client reads on with the older
/// listing's verifier, as macOS's client keeps that of the READDIR reply it took last. So its
/// handle is kept alongside the newer listing's, not let go for it
#[test]
fn a_readdir_answered_last_keeps_its_listing_alongside_one_begun_since() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let opened = || counters.dirs_opened.load(Ordering::SeqCst);
    let (_, cookie_b) = first.entries[0];
    *counters.held_name.lock() = Some("c".into());
    let ops = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &[FATTR4_TYPE]);
    let reading = harness.send_from_thread(&ops);
    counters.wait_for_held_lookup();
    // The other process's, on slot 1, is answered first
    let other = read_page_on(&mut harness, (1, 1), dir, 0, 0);
    assert_eq!((other.names(), opened()), (vec!["c"], 2));
    counters.answer_held_lookup();
    let (status, body) = compound_result(&ops, &reading.join().unwrap());
    assert_eq!(status, 0);
    let page = Page::decode(&body);
    assert_eq!((page.names(), page.verifier), (vec!["c"], first.verifier));
    // The first process removes what it read, as `remove_dir_all` does, and reads on
    harness.ok(&remove_ops(&handle_of(dir), b"c"));
    let (_, cookie_c) = page.entries[0];
    let next = harness.read_page(dir, cookie_c, first.verifier, 200);
    assert_eq!((next.names(), opened()), (vec!["d"], 2));
    harness.finish();
}

/// The same where both READDIRs read on the listing whose verifier the client holds, from
/// different cookies: the second finds its handle in use, reads through an open of its own, and
/// is answered first. The first, answered last, leaves the client with the listing's verifier
#[test]
fn a_readdir_answered_last_keeps_its_listing_alongside_one_opened_meanwhile() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let opened = || counters.dirs_opened.load(Ordering::SeqCst);
    let (_, cookie_b) = first.entries[0];
    let second = harness.read_page(dir, cookie_b, first.verifier, 200);
    assert_eq!(
        (second.names(), second.verifier),
        (vec!["c"], first.verifier)
    );
    harness.ok(&remove_ops(&handle_of(dir), b"c"));
    // The first process reads on, its READDIR waiting while "d" is looked up
    *counters.held_name.lock() = Some("d".into());
    let (_, cookie_c) = second.entries[0];
    let ops = readdir_ops(&mut harness, dir, cookie_c, first.verifier, &[FATTR4_TYPE]);
    let reading = harness.send_from_thread(&ops);
    counters.wait_for_held_lookup();
    // Another reads on from an earlier cookie, on slot 1
    let other = read_page_on(&mut harness, (1, 1), dir, cookie_b, first.verifier);
    assert_ne!(other.verifier, first.verifier);
    assert_eq!(opened(), 2);
    counters.answer_held_lookup();
    let (status, body) = compound_result(&ops, &reading.join().unwrap());
    assert_eq!(status, 0);
    let page = Page::decode(&body);
    assert_eq!((page.names(), page.verifier), (vec!["d"], first.verifier));
    harness.ok(&remove_ops(&handle_of(dir), b"d"));
    let (_, cookie_d) = page.entries[0];
    let next = harness.read_page(dir, cookie_d, first.verifier, 200);
    assert_eq!((next.names(), opened()), (vec!["e"], 2));
    harness.finish();
}

/// A READDIR given up on as it waits for its directory, which another request is changing,
/// fails with EINTR, which its client never sees: the client reads on with the listing's
/// verifier, through the listing's handle
#[test]
fn a_readdir_given_up_on_as_it_waits_for_its_directory_keeps_its_listing() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let (chmod, changing) = held_chmod(&mut harness, dir);
    let (_, cookie_b) = first.entries[0];
    let ops = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &[FATTR4_TYPE]);
    let reading = harness.send_from_thread(&ops);
    // As it waits for the directory, its process is interrupted: the slot's next request gives
    // the READDIR up
    wait_until("the READDIR waits for its directory", || {
        harness.fuse.lock_waiters() == 1
    });
    harness.ok(&[(OP_PUTROOTFH, vec![])]);
    wait_until("the READDIR given up on stops waiting", || {
        reading.is_finished()
    });
    assert_eq!(compound_result(&ops, &reading.join().unwrap()).0, IO);
    counters.hold_setattrs.store(false, Ordering::SeqCst);
    counters.answer_held_setattrs();
    assert_eq!(compound_result(&chmod, &changing.join().unwrap()).0, 0);
    let again = harness.read_page(dir, cookie_b, first.verifier, 200);
    assert_eq!(again.names(), ["c"]);
    assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 1);
    harness.finish();
}

/// A READDIR given up on as the filesystem reads its directory keeps its listing likewise,
/// whether the filesystem answers the read or fails it with EINTR, as the interrupt asks
#[test]
fn a_readdir_given_up_on_as_its_directory_is_read_keeps_its_listing() {
    for interrupted in [false, true] {
        let mut harness = start(false);
        let (dir, first) = listed_in_part(&mut harness);
        let counters = harness.counters.clone();
        counters.takes_interrupts.store(true, Ordering::SeqCst);
        counters.hold_readdirs.store(true, Ordering::SeqCst);
        let (_, cookie_b) = first.entries[0];
        let attrs = [FATTR4_TYPE, FATTR4_RDATTR_ERROR];
        let ops = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &attrs);
        let reading = harness.send_from_thread(&ops);
        counters.wait_for_held_readdirs(1);
        harness.ok(&[(OP_PUTROOTFH, vec![])]);
        assert_eq!(harness.mounted.transport().interrupts_sent(), 1);
        answer_held_readdirs(&counters, interrupted);
        reading.join().unwrap();
        let again = harness.read_page(dir, cookie_b, first.verifier, 200);
        assert_eq!(again.names(), ["c"], "interrupted: {interrupted}");
        assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 1);
        harness.finish();
    }
}

/// A process that reads on after EINTR, as Go's `os` package does, sends its READDIR again,
/// as the slot's next request, which gives up the one the filesystem is reading the directory
/// for. The retry waits for that one to hand the listing's handle back, and reads on through
/// it, whether the filesystem answers the interrupted read or fails it with EINTR
#[test]
fn a_readdir_sent_again_reads_on_through_the_handle_of_the_one_given_up() {
    for interrupted in [false, true] {
        let mut harness = start(false);
        let (dir, first) = listed_in_part(&mut harness);
        let counters = harness.counters.clone();
        counters.takes_interrupts.store(true, Ordering::SeqCst);
        counters.hold_readdirs.store(true, Ordering::SeqCst);
        let (_, cookie_b) = first.entries[0];
        let attrs = [FATTR4_TYPE, FATTR4_RDATTR_ERROR];
        let ops = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &attrs);
        let reading = harness.send_from_thread(&ops);
        counters.wait_for_held_readdirs(1);
        let retry = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &attrs);
        // Read as the connection reads it, which gives the other up
        let (call, arrival) = harness.read_now(&retry);
        assert_eq!(harness.mounted.transport().interrupts_sent(), 1);
        let nfs = harness.nfs.clone();
        let retrying = std::thread::spawn(move || answer_read(&nfs, &call, arrival));
        wait_until("the retry waits for the handle", || {
            harness.fuse.listing_waiters() == 1
        });
        answer_held_readdirs(&counters, interrupted);
        reading.join().unwrap();
        let (status, body) = compound_result(&retry, &retrying.join().unwrap());
        assert_eq!(status, 0, "interrupted: {interrupted}");
        let page = Page::decode(&body);
        assert_eq!((page.names(), page.verifier), (vec!["c"], first.verifier));
        assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 1);
        harness.finish();
    }
}

/// The same where the READDIR given up waits for its directory, which another request is
/// changing: it stops waiting, and hands the handle back, whether before the retry comes to
/// take it or after
#[test]
fn a_readdir_sent_again_reads_on_through_the_handle_of_the_one_given_up_waiting() {
    for _ in 0..10 {
        let mut harness = start(false);
        let (dir, first) = listed_in_part(&mut harness);
        let counters = harness.counters.clone();
        let (chmod, changing) = held_chmod(&mut harness, dir);
        let (_, cookie_b) = first.entries[0];
        let attrs = [FATTR4_TYPE, FATTR4_RDATTR_ERROR];
        let ops = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &attrs);
        let reading = harness.send_from_thread(&ops);
        wait_until("the READDIR waits for its directory", || {
            harness.fuse.lock_waiters() == 1
        });
        let retry = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &attrs);
        // Read as the connection reads it, which gives the other up
        let (call, arrival) = harness.read_now(&retry);
        let nfs = harness.nfs.clone();
        let retrying = std::thread::spawn(move || answer_read(&nfs, &call, arrival));
        wait_until("the READDIR given up on stops waiting", || {
            reading.is_finished()
        });
        assert_eq!(compound_result(&ops, &reading.join().unwrap()).0, IO);
        wait_until("the retry waits for the directory in its turn", || {
            harness.fuse.lock_waiters() == 1
        });
        counters.hold_setattrs.store(false, Ordering::SeqCst);
        counters.answer_held_setattrs();
        assert_eq!(compound_result(&chmod, &changing.join().unwrap()).0, 0);
        let (status, body) = compound_result(&retry, &retrying.join().unwrap());
        assert_eq!(status, 0);
        let page = Page::decode(&body);
        assert_eq!((page.names(), page.verifier), (vec!["c"], first.verifier));
        assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 1);
        harness.finish();
    }
}

/// A READDIR waiting for the handle of one given up on stops waiting once given up on itself,
/// as by the next request on its slot. The one it waited for keeps its listing all the same
#[test]
fn a_readdir_given_up_on_as_it_waits_for_a_listings_handle_stops_waiting() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let (_, cookie_b) = first.entries[0];
    let reading = held_readdir(&mut harness, dir, cookie_b, first.verifier);
    let retry = readdir_ops(&mut harness, dir, cookie_b, first.verifier, &[FATTR4_TYPE]);
    let retrying = harness.send_from_thread(&retry);
    // As it waits for the handle
    wait_until("the retry waits for the handle", || {
        harness.fuse.listing_waiters() == 1
    });
    assert!(!retrying.is_finished());
    harness.ok(&[(OP_PUTROOTFH, vec![])]);
    let started = Instant::now();
    while !retrying.is_finished() && started.elapsed() < Duration::from_secs(10) {
        std::thread::yield_now();
    }
    let stopped = retrying.is_finished();
    counters.answer_held_lookup();
    reading.join().unwrap();
    assert!(stopped, "it waited on once given up on");
    assert_eq!(compound_result(&retry, &retrying.join().unwrap()).0, IO);
    let again = harness.read_page(dir, cookie_b, first.verifier, 200);
    assert_eq!(again.names(), ["c"]);
    assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 1);
    harness.finish();
}

/// A READDIR given up on looks no more entries up, as nothing more of it reaches its client: so
/// one sent again, which waits for the listing's handle, waits only for the request that the
/// first had in flight, as getdents(2) waits for one interrupted on the same open
#[test]
fn a_readdir_given_up_on_looks_no_more_entries_up() {
    let mut harness = start(false);
    let (dir, first) = listed_in_part(&mut harness);
    let counters = harness.counters.clone();
    let (_, cookie_b) = first.entries[0];
    // With room for all the rest, which tests' budget leaves the time to look up
    let readdir = |harness: &mut Harness| -> Ops {
        let readdir = listing_args(cookie_b, first.verifier, 4000, &[FATTR4_TYPE]);
        vec![
            harness.next_sequence(false),
            (OP_PUTFH, opaque_args(&handle_of(dir))),
            (OP_READDIR, readdir),
        ]
    };
    *counters.held_name.lock() = Some("c".into());
    let ops = readdir(&mut harness);
    let reading = harness.send_from_thread(&ops);
    counters.wait_for_held_lookup();
    // Its process is interrupted, and reads on at once: the same READDIR, which gives it up
    let retry = readdir(&mut harness);
    let (call, arrival) = harness.read_now(&retry);
    let nfs = harness.nfs.clone();
    let retrying = std::thread::spawn(move || answer_read(&nfs, &call, arrival));
    *counters.held_name.lock() = Some("d".into());
    counters.answer_held_lookup();
    wait_until("the READDIR given up on ends, without looking d up", || {
        reading.is_finished()
    });
    reading.join().unwrap();
    // As the retry looks it up
    counters.wait_for_held_lookup();
    counters.answer_held_lookup();
    let (status, body) = compound_result(&retry, &retrying.join().unwrap());
    assert_eq!(status, 0);
    let page = Page::decode(&body);
    let names = vec!["c", "d", "e", "f", "g"];
    assert_eq!((page.names(), page.verifier), (names, first.verifier));
    assert_eq!(counters.dirs_opened.load(Ordering::SeqCst), 1);
    harness.finish();
}

// Sessions and their slots

/// A file of 10000 bytes: more than a reply that is kept unasked holds
fn large_file(harness: &mut Harness) -> Vec<u8> {
    let file = harness.make_file("large", 0o644);
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(2);
        out.put_opaque(&[7; 10_000]);
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    file
}

/// A COMPOUND, next in the session, that reads all of `large_file`
fn read_large_file(harness: &mut Harness, file: &[u8]) -> Ops {
    let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(10_000));
    vec![
        harness.next_sequence(false),
        (OP_PUTFH, opaque_args(file)),
        (OP_READ, read),
    ]
}

#[test]
fn a_request_given_up_on_does_not_hold_its_slot() {
    let mut harness = start(false);
    harness.start_session();
    let large = large_file(&mut harness);
    let empty = harness.make_file("empty", 0o644);
    // The size of a file, asked in the session's next request
    let size_of = |harness: &mut Harness, file: &[u8]| {
        vec![
            harness.next_sequence(false),
            (OP_PUTFH, opaque_args(file)),
            (OP_GETATTR, bitmap_of(&[FATTR4_SIZE])),
        ]
    };
    // A read that the filesystem takes its time over
    harness.counters.hold_reads.store(true, Ordering::SeqCst);
    let slow = read_large_file(&mut harness, &large);
    let reading = harness.send_from_thread(&slow);
    harness.counters.wait_for_held_reads(1);
    // Interrupted, the macOS client goes on to the slot's next request, which is answered
    // though the read has yet to be
    let next = size_of(&mut harness, &large);
    let (status, body) = compound_result(&next, &harness.compound_raw(1, &next));
    assert_eq!(
        (status, &body[body.len() - 8..]),
        (0, &10_000u64.to_be_bytes()[..])
    );
    // Having timed a request out, it sends another under the same sequence id. That one is
    // run, not answered with the reply kept for the first
    harness.sequence -= 1;
    let reused = size_of(&mut harness, &empty);
    let answer = harness.compound_raw(1, &reused);
    let (status, body) = compound_result(&reused, &answer);
    assert_eq!((status, &body[body.len() - 8..]), (0, &[0; 8][..]));
    // Nor is the same request from someone else, who gets what the filesystem has for them
    let other_user = Some((test_user().uid.wrapping_add(4242), test_user().gid));
    let as_other_user = harness.compound_as(1, &reused, other_user);
    assert_eq!(compound_result(&reused, &as_other_user).0, ACCESS);
    assert_eq!(harness.compound_raw(1, &reused), answer);
    // The read is answered at last, to no one: the slot is no longer its own, and still has
    // the reply of the request that is
    harness.counters.hold_reads.store(false, Ordering::SeqCst);
    harness.counters.answer_held_reads();
    assert_eq!(compound_result(&slow, &reading.join().unwrap()).0, 0);
    assert_eq!(harness.compound_raw(1, &reused), answer);
    harness.finish();
}

#[test]
fn a_request_given_up_on_is_interrupted_and_goes_no_further() {
    let mut harness = start(false);
    harness.start_session();
    let large = large_file(&mut harness);
    let getattrs = |harness: &Harness| harness.counters.getattr_uids.lock().len();
    // A read that the filesystem takes its time over, and an operation after it
    harness.counters.hold_reads.store(true, Ordering::SeqCst);
    let mut slow = read_large_file(&mut harness, &large);
    slow.push((OP_GETATTR, bitmap_of(&[FATTR4_SIZE])));
    let reading = harness.send_from_thread(&slow);
    harness.counters.wait_for_held_reads(1);
    // The client gives up on it for the slot's next request: the read is interrupted, as the
    // kernel interrupts the request of a process that was
    let next = vec![harness.next_sequence(false), (OP_PUTROOTFH, vec![])];
    assert_eq!(compound_result(&next, &harness.compound_raw(1, &next)).0, 0);
    assert_eq!(harness.mounted.transport().interrupts_sent(), 1);
    // Answered at last, it goes no further: the operation after it does not begin
    let before = getattrs(&harness);
    harness.counters.hold_reads.store(false, Ordering::SeqCst);
    harness.counters.answer_held_reads();
    let (status, _) = compound_result(&slow, &reading.join().unwrap());
    assert_ne!(status, 0);
    assert_eq!(getattrs(&harness), before);
    harness.finish();
}

#[test]
fn an_open_given_up_on_is_closed() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o644);
    harness.attrs(&file, &[FATTR4_TYPE]);
    let open_handles = |harness: &Harness| harness.counters.open.load(Ordering::SeqCst);
    assert_eq!(open_handles(&harness), 0);
    // An OPEN whose lookup the filesystem takes its time over
    *harness.counters.held_name.lock() = Some("file".into());
    let open = vec![
        harness.next_sequence(false),
        (OP_PUTFH, opaque_args(&root)),
        (
            OP_OPEN,
            open_args(clientid, b"owner", 1, None, Some(b"file")),
        ),
    ];
    let opening = harness.send_from_thread(&open);
    harness.counters.wait_for_held_lookup();
    // The client gives up on it for the slot's next request, and so never learns of the open
    // it is answered with
    let next = vec![harness.next_sequence(false), (OP_PUTROOTFH, vec![])];
    assert_eq!(compound_result(&next, &harness.compound_raw(1, &next)).0, 0);
    // The filesystem answers the lookup all the same, and then opens the file: the open is
    // made, and ended, which closes its handle
    harness.counters.answer_held_lookup();
    assert_eq!(compound_result(&open, &opening.join().unwrap()).0, 0);
    await_releases(&harness.fuse);
    assert_eq!(open_handles(&harness), 0);
    // An open the client knows of is kept
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 1, None, None));
    assert_eq!((status, open_handles(&harness)), (0, 1));
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn an_open_whose_client_went_meanwhile_is_not_made() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o644);
    harness.attrs(&file, &[FATTR4_TYPE]);
    let open_handles = |harness: &Harness| harness.counters.open.load(Ordering::SeqCst);
    // An OPEN whose lookup the filesystem takes its time over
    *harness.counters.held_name.lock() = Some("file".into());
    let open = vec![
        harness.next_sequence(false),
        (OP_PUTFH, opaque_args(&root)),
        (
            OP_OPEN,
            open_args(clientid, b"owner", 1, None, Some(b"file")),
        ),
    ];
    let opening = harness.send_from_thread(&open);
    harness.counters.wait_for_held_lookup();
    // Meanwhile its client starts over, which ends what it was
    let restarted = [(OP_EXCHANGE_ID, exchange_id_args(b"test client", [2; 8]))];
    let (status, body) = compound_result(&restarted, &harness.compound_raw(1, &restarted));
    assert_eq!(status, 0);
    let new_client = u64::from_be_bytes(body[..8].try_into().unwrap());
    let create = create_session_args(new_client, 1, [0, 1 << 20, 1 << 20, 0, 32, 4]);
    assert_eq!(harness.sessionless(OP_CREATE_SESSION, create).0, 0);
    // The OPEN goes on once the filesystem answers, and fails: no one is left to close what
    // it would have opened
    harness.counters.answer_held_lookup();
    let opened = opening.join().unwrap();
    assert_eq!(compound_result(&open, &opened).0, STALE_CLIENTID);
    await_releases(&harness.fuse);
    assert_eq!(open_handles(&harness), 0);
    harness.finish();
}

#[test]
fn notifications_have_clients_drop_what_they_invalidate() {
    let mut harness = start(false);
    harness.start_session();
    let dir = harness.make_dir(&handle_of(ROOT), "dir", 0o755);
    let file = harness.make_file("file", 0o644);
    let other = harness.make_file("other", 0o644);
    let change = |harness: &mut Harness, node: &[u8]| harness.attrs(node, &[FATTR4_CHANGE]);
    let (dir_change, file_change, other_change) = (
        change(&mut harness, &dir),
        change(&mut harness, &file),
        change(&mut harness, &other),
    );
    let notifier = harness.mounted.background.notifier();
    // A file's cached data and attributes: its change attribute changes
    let ino = INodeNo(node_of(&file));
    notifier.inval_inode(ino, 0, -1).unwrap();
    let file_changed = change(&mut harness, &file);
    assert_ne!(file_changed, file_change);
    assert_eq!(change(&mut harness, &other), other_change);
    // An entry: its directory's, so that the client looks its names up again
    notifier
        .inval_entry(INodeNo(node_of(&dir)), OsStr::new("name"))
        .unwrap();
    assert_ne!(change(&mut harness, &dir), dir_change);
    assert_eq!(change(&mut harness, &file), file_changed);
    // Everything, where the ABI agreed on has INC_EPOCH: macOS's has not
    #[cfg(not(target_os = "macos"))]
    {
        notifier.inc_epoch().unwrap();
        assert_ne!(change(&mut harness, &other), other_change);
        assert_ne!(change(&mut harness, &file), file_changed);
    }
    harness.finish();
}

#[test]
fn sessions_are_made_room_for_as_clients_are() {
    let mut harness = start(false);
    let create = |clientid, sequence| {
        create_session_args(clientid, sequence, [0, 1 << 20, 1 << 20, 0, 32, 4])
    };
    // Sessions of the client starting at its CREATE_SESSION `first`, as many as `count`
    let make = |harness: &mut Harness, clientid, first, count| -> Vec<[u8; 16]> {
        (first..first + count)
            .map(|sequence| {
                let (status, body) =
                    harness.sessionless(OP_CREATE_SESSION, create(clientid, sequence));
                assert_eq!(status, 0);
                body[..16].try_into().unwrap()
            })
            .collect()
    };
    let in_session = |harness: &mut Harness, session: [u8; 16]| {
        harness.session = Some(session);
        harness.sequence = 0;
        harness.status(&[(OP_PUTROOTFH, Vec::new())])
    };
    // As many as are kept, of a client heard from within its lease: one more is refused
    let (clientid, sequence) = harness.new_client(b"test client");
    let max = MAX_SESSIONS as u32;
    let before = make(&mut harness, clientid, sequence, max);
    let (other, other_sequence) = harness.new_client(b"another");
    let status = harness
        .sessionless(OP_CREATE_SESSION, create(other, other_sequence))
        .0;
    assert_eq!(status, NOSPC);
    // Once the client starts over, its first session has the room of those it replaces
    let restarted = [(OP_EXCHANGE_ID, exchange_id_args(b"test client", [2; 8]))];
    let (status, body) = compound_result(&restarted, &harness.compound_raw(1, &restarted));
    assert_eq!(status, 0);
    let clientid = u64::from_be_bytes(body[..8].try_into().unwrap());
    let sequence = u32::from_be_bytes(body[8..12].try_into().unwrap());
    let after = make(&mut harness, clientid, sequence, max);
    assert_eq!(in_session(&mut harness, before[0]), BADSESSION);
    // Once its lease has run out, another client's session takes the room of its sessions:
    // never one of its own
    harness.nfs.lapse_leases();
    let status = harness
        .sessionless(OP_CREATE_SESSION, create(clientid, sequence + max))
        .0;
    assert_eq!(status, NOSPC);
    let (other, other_sequence) = harness.new_client(b"a third");
    let status = harness
        .sessionless(OP_CREATE_SESSION, create(other, other_sequence))
        .0;
    assert_eq!(status, 0);
    assert_eq!(in_session(&mut harness, after[0]), BADSESSION);
    harness.finish();
}

#[test]
fn a_retransmission_waits_for_the_request_it_repeats() {
    let mut harness = start(false);
    harness.start_session();
    let session = harness.session.unwrap();
    let large = large_file(&mut harness);
    let reads = |harness: &Harness| harness.counters.reads.load(Ordering::SeqCst);
    // A read that the filesystem has yet to answer when it is sent again, as it is to a
    // connection made anew
    harness.counters.hold_reads.store(true, Ordering::SeqCst);
    let ids = Some((test_user().uid, test_user().gid));
    let slow = read_large_file(&mut harness, &large);
    let call = harness.compound_call(1, &slow, ids);
    let send = |harness: &Harness, call: &[u8]| {
        let (nfs, call) = (harness.nfs.clone(), call.to_vec());
        std::thread::spawn(move || send_compound(&nfs, &call))
    };
    let first = send(&harness, &call);
    harness.counters.wait_for_held_reads(1);
    let second = send(&harness, &call);
    while !harness.nfs.has_waiting_retransmission(&session) {
        std::thread::yield_now();
    }
    harness.counters.hold_reads.store(false, Ordering::SeqCst);
    harness.counters.answer_held_reads();
    // Read once, and answered to both: with a reply that would not have been kept unasked
    let reply = first.join().unwrap();
    let (status, body) = compound_result(&slow, &reply);
    assert_eq!((status, body.len()), (0, 8 + 10_000));
    assert_eq!(second.join().unwrap(), reply);
    assert_eq!(send(&harness, &call).join().unwrap(), reply);
    assert_eq!(reads(&harness), 1);

    // One retransmitted once it is answered, whose reply was not kept, is not run again
    let slow = read_large_file(&mut harness, &large);
    assert_eq!(compound_result(&slow, &harness.compound_raw(1, &slow)).0, 0);
    let again = harness.compound_raw(1, &slow);
    assert_eq!(compound_result(&slow, &again).0, RETRY_UNCACHED_REP);
    assert_eq!(reads(&harness), 2);

    // One that the filesystem takes long over waits for as long, and is never told to ask
    // again, which the macOS client would not do. Its wait ends once the client has given up
    // on the request for the slot's next one, which is answered
    harness.counters.hold_reads.store(true, Ordering::SeqCst);
    let slow = read_large_file(&mut harness, &large);
    let call = harness.compound_call(1, &slow, ids);
    let reading = send(&harness, &call);
    harness.counters.wait_for_held_reads(1);
    let retransmitted = send(&harness, &call);
    while !harness.nfs.has_waiting_retransmission(&session) {
        std::thread::yield_now();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(!retransmitted.is_finished());
    let next = vec![harness.next_sequence(false), (OP_PUTROOTFH, vec![])];
    assert_eq!(compound_result(&next, &harness.compound_raw(1, &next)).0, 0);
    let refused = retransmitted.join().unwrap();
    assert_eq!(compound_result(&slow, &refused).0, SEQ_MISORDERED);
    harness.counters.hold_reads.store(false, Ordering::SeqCst);
    harness.counters.answer_held_reads();
    reading.join().unwrap();
    assert_eq!(reads(&harness), 3);
    harness.finish();
}

#[test]
fn a_retransmission_waiting_in_a_session_that_went_is_answered() {
    let mut harness = start(false);
    harness.start_session();
    let session = harness.session.unwrap();
    let large = large_file(&mut harness);
    // A read that the filesystem has yet to answer, sent again
    harness.counters.hold_reads.store(true, Ordering::SeqCst);
    let ids = Some((test_user().uid, test_user().gid));
    let slow = read_large_file(&mut harness, &large);
    let call = harness.compound_call(1, &slow, ids);
    let send = |harness: &Harness| {
        let (nfs, call) = (harness.nfs.clone(), call.clone());
        std::thread::spawn(move || send_compound(&nfs, &call))
    };
    let reading = send(&harness);
    harness.counters.wait_for_held_reads(1);
    let retransmitted = send(&harness);
    while !harness.nfs.has_waiting_retransmission(&session) {
        std::thread::yield_now();
    }
    // The client starts over, and its first session replaces the one the retransmission
    // waits in: which it is told, though the read is still being answered
    let restarted = [(OP_EXCHANGE_ID, exchange_id_args(b"test client", [2; 8]))];
    let (status, body) = compound_result(&restarted, &harness.compound_raw(1, &restarted));
    assert_eq!(status, 0);
    let clientid = u64::from_be_bytes(body[..8].try_into().unwrap());
    let create = create_session_args(clientid, 1, [0, 1 << 20, 1 << 20, 0, 32, 4]);
    assert_eq!(harness.sessionless(OP_CREATE_SESSION, create).0, 0);
    let started = std::time::Instant::now();
    while !retransmitted.is_finished() && started.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(1));
    }
    let told = retransmitted.is_finished();
    harness.counters.hold_reads.store(false, Ordering::SeqCst);
    harness.counters.answer_held_reads();
    assert!(told, "the retransmission waited on for the read");
    let refused = retransmitted.join().unwrap();
    assert_eq!(compound_result(&slow, &refused).0, BADSESSION);
    reading.join().unwrap();
    harness.finish();
}

#[test]
fn a_sequence_that_fails_leaves_its_slot_as_it_was() {
    let mut harness = start(false);
    let (clientid, sequence) = harness.new_client(b"test client");
    // A session of requests or replies too small for a COMPOUND is not made
    for fore_channel in [[0, 100, 1 << 20, 0, 32, 4], [0, 1 << 20, 100, 0, 32, 4]] {
        let args = create_session_args(clientid, sequence, fore_channel);
        assert_eq!(harness.sessionless(OP_CREATE_SESSION, args).0, TOOSMALL);
    }
    // One that keeps no replies is, with the sequence id that those refused did not use up
    let args = create_session_args(clientid, sequence, [0, 1 << 20, 1 << 20, 0, 32, 4]);
    let (status, body) = harness.sessionless(OP_CREATE_SESSION, args);
    assert_eq!(status, 0);
    harness.session = Some(body[..16].try_into().unwrap());
    // A request whose reply is to be kept, where not even SEQUENCE's would be, is refused
    // before it takes the slot: the sequence id is still the slot's next
    let ops = [harness.next_sequence(true), (OP_PUTROOTFH, Vec::new())];
    assert_eq!(
        compound_result(&ops, &harness.compound_raw(1, &ops)).0,
        REP_TOO_BIG_TO_CACHE
    );
    // and the one after is not: the request refused does not count among those read for it
    let session = harness.session.unwrap();
    let skipping = [(
        OP_SEQUENCE,
        sequence_args(&session, harness.sequence + 1, false),
    )];
    assert_eq!(
        compound_result(&skipping, &harness.compound_raw(1, &skipping)).0,
        SEQ_MISORDERED
    );
    harness.sequence -= 1;
    harness.ok(&[(OP_PUTROOTFH, Vec::new())]);
    harness.finish();
}

/// The macOS client gives up on a request that waits for a thread, as on an interrupt, and
/// sends the slot's next, such as its lease renewal: whichever of them a thread takes up
/// first, the next takes the slot, the one given up on is not run, and the slot goes on as
/// the client counts
#[test]
fn a_request_given_up_on_before_it_ran_is_not_run() {
    for next_first in [false, true] {
        let mut harness = start(false);
        harness.start_session();
        let session = harness.session.unwrap();
        let file = harness.make_file("file", 0o644);
        let last = harness.sequence;
        let given_up_ops = write_on(&session, 0, last + 1, &file, b"given up");
        let next_ops = [sequence_on(&session, 0, last + 2)];
        let (given_up, next) = (harness.read_now(&given_up_ops), harness.read_now(&next_ops));
        let status = |ops: &[(u32, Vec<u8>)], (call, arrival): &(Vec<u8>, u64)| {
            compound_result(ops, &answer_read(&harness.nfs, call, *arrival)).0
        };
        let statuses = if next_first {
            let next = status(&next_ops, &next);
            (next, status(&given_up_ops, &given_up))
        } else {
            let given_up = status(&given_up_ops, &given_up);
            (status(&next_ops, &next), given_up)
        };
        assert_eq!(statuses, (0, SEQ_MISORDERED), "next first: {next_first}");
        harness.sequence = last + 2;
        assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 0u64.to_be_bytes());
        harness.finish();
    }
}

/// A request the client gave up on, and whose sequence id it gave the slot's next, as the macOS
/// client does with one it lets time out: taken up after that one, it is not run, and the slot
/// stays that one's
#[test]
fn a_request_read_before_the_slots_own_is_not_run() {
    let mut harness = start(false);
    harness.start_session();
    let session = harness.session.unwrap();
    let file = harness.make_file("file", 0o644);
    let last = harness.sequence;
    let timed_out_ops = write_on(&session, 0, last + 1, &file, b"timed out");
    let next_ops = [
        sequence_on(&session, 0, last + 1),
        (OP_PUTFH, opaque_args(&file)),
        (OP_GETATTR, bitmap_of(&[FATTR4_SIZE])),
    ];
    let (timed_out, next) = (
        harness.read_now(&timed_out_ops),
        harness.read_now(&next_ops),
    );
    let reply = answer_read(&harness.nfs, &next.0, next.1);
    assert_eq!(compound_result(&next_ops, &reply).0, 0);
    let refused = answer_read(&harness.nfs, &timed_out.0, timed_out.1);
    assert_eq!(compound_result(&timed_out_ops, &refused).0, SEQ_MISORDERED);
    // A retransmission of the slot's request is answered as it was
    assert_eq!(harness.compound_raw(1, &next_ops), reply);
    harness.sequence = last + 1;
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 0u64.to_be_bytes());
    harness.finish();
}

/// A copy of a request read after it, as one resent on a new connection is: whichever of them
/// a thread takes up first, the request runs once, and both are answered alike
#[test]
fn a_copy_read_after_its_request_runs_it_once() {
    for copy_first in [false, true] {
        let mut harness = start(false);
        harness.start_session();
        let session = harness.session.unwrap();
        let file = harness.make_file("file", 0o644);
        let ops = write_on(&session, 0, harness.sequence + 1, &file, b"once");
        let (original, copy) = (harness.read_now(&ops), harness.read_now(&ops));
        let (first, second) = if copy_first {
            (&copy, &original)
        } else {
            (&original, &copy)
        };
        let reply = answer_read(&harness.nfs, &first.0, first.1);
        assert_eq!(compound_result(&ops, &reply).0, 0);
        assert_eq!(answer_read(&harness.nfs, &second.0, second.1), reply);
        assert_eq!(harness.counters.writes.load(Ordering::SeqCst), 1);
        harness.sequence += 1;
        harness.finish();
    }
}

/// Serves the harness's filesystem from an RPC server on a socket, as a mount does, whose
/// program the harness then calls too: each connection's calls are answered on threads of its
/// own, priority ones apart. Returns where the socket is, what stops the server, and its thread
fn serve(harness: &mut Harness) -> (SocketDir, rpc::StopHandle, JoinHandle<()>) {
    let socket_dir = SocketDir::create().unwrap();
    let nfs = Nfs4::new(harness.fuse.clone(), false, "export");
    let server = rpc::Server::bind(nfs, socket_dir.socket()).unwrap();
    harness.nfs = server.program();
    let stop = server.stop_handle();
    (socket_dir, stop, std::thread::spawn(move || server.run()))
}

/// Sends a COMPOUND of `ops` over `stream`: its xid
fn send_over(harness: &mut Harness, stream: &mut UnixStream, ops: &[(u32, Vec<u8>)]) -> u32 {
    let call = harness.compound_call(1, ops, Some((test_user().uid, test_user().gid)));
    rpc::write_record(stream, &call).unwrap();
    harness.xid
}

/// The status of a COMPOUND's reply read from `stream`, by its xid
fn reply_over(stream: &mut UnixStream) -> std::io::Result<(u32, u32)> {
    let reply = rpc::read_record(stream)?;
    let xid = u32::from_be_bytes(reply[..4].try_into().unwrap());
    let (stat, results) = accepted(&reply, xid);
    assert_eq!(stat, 0);
    Ok((xid, u32::from_be_bytes(results[..4].try_into().unwrap())))
}

/// Through the RPC server, which answers a lease renewal (SEQUENCE alone) while the filesystem
/// holds every thread that waits on it: the renewal takes the slot of a request that waits for
/// one of them, given up on, and the slot goes on as the client counts. The request given up
/// on is not run
#[test]
fn a_renewal_that_overtakes_a_request_given_up_on_keeps_the_slot_in_step() {
    let mut harness = start(false);
    let (socket_dir, stop, running) = serve(&mut harness);
    harness.start_session();
    let session = harness.session.unwrap();
    let large = large_file(&mut harness);
    let file = harness.make_file("file", 0o644);
    let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    // Reads that the filesystem holds, on slots 1 to 16, take every thread that waits on it
    harness.counters.hold_reads.store(true, Ordering::SeqCst);
    let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(100));
    let reads: Vec<u32> = (1..=rpc::WORKERS as u32)
        .map(|slot| {
            let ops = [
                sequence_on(&session, slot, 1),
                (OP_PUTFH, opaque_args(&large)),
                (OP_READ, read.clone()),
            ];
            send_over(&mut harness, &mut stream, &ops)
        })
        .collect();
    harness.counters.wait_for_held_reads(rpc::WORKERS);
    // A write on slot 0 waits for one. Its process is interrupted, and the client's renewal,
    // on the lowest free slot, takes the slot's next sequence id
    let last = harness.sequence;
    let write = write_on(&session, 0, last + 1, &file, b"given up");
    let given_up = send_over(&mut harness, &mut stream, &write);
    let renewal_ops = [sequence_on(&session, 0, last + 2)];
    let renewal = send_over(&mut harness, &mut stream, &renewal_ops);
    let answered = reply_over(&mut stream);
    harness.counters.hold_reads.store(false, Ordering::SeqCst);
    harness.counters.answer_held_reads();
    assert_eq!(answered.unwrap(), (renewal, 0));
    let mut statuses = HashMap::new();
    for _ in 0..=rpc::WORKERS {
        let (xid, status) = reply_over(&mut stream).unwrap();
        statuses.insert(xid, status);
    }
    assert_eq!(statuses.remove(&given_up), Some(SEQ_MISORDERED));
    assert_eq!(statuses, reads.iter().map(|xid| (*xid, 0)).collect());
    harness.sequence = last + 2;
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 0u64.to_be_bytes());
    drop(stream);
    stop.stop();
    running.join().unwrap();
    harness.finish();
}

/// The client gives up on a request that the filesystem holds, for the slot's next: the request
/// is interrupted as soon as that is read, before any thread takes it up, as none may be free
/// to. Only once, though that tells it again as it takes the slot, and the filesystem takes
/// interrupts
#[test]
fn a_request_given_up_on_is_interrupted_as_the_next_on_its_slot_is_read() {
    let mut harness = start(false);
    harness.start_session();
    let large = large_file(&mut harness);
    let interrupts = |harness: &Harness| harness.mounted.transport().interrupts_sent();
    let counters = harness.counters.clone();
    counters.takes_interrupts.store(true, Ordering::SeqCst);
    counters.hold_reads.store(true, Ordering::SeqCst);
    let slow = read_large_file(&mut harness, &large);
    let reading = harness.send_from_thread(&slow);
    counters.wait_for_held_reads(1);
    let next = vec![harness.next_sequence(false), (OP_PUTROOTFH, vec![])];
    let (call, arrival) = harness.read_now(&next);
    let when_read = interrupts(&harness);
    let reply = answer_read(&harness.nfs, &call, arrival);
    let when_answered = interrupts(&harness);
    counters.hold_reads.store(false, Ordering::SeqCst);
    counters.answer_held_reads();
    reading.join().unwrap();
    assert_eq!(compound_result(&next, &reply).0, 0);
    assert_eq!((when_read, when_answered), (1, 1));
    harness.finish();
}

/// Through the RPC server: a write that the filesystem holds, and 15 more of the file, which
/// wait for its lock, take every thread. The client gives up on them all, as on an interrupt,
/// and sends each slot's next request: those waiting are told as that is read, and fail, and
/// the held write is interrupted. So the next requests are answered while the filesystem still
/// holds the write, and the writes given up on never reach it
#[test]
fn requests_given_up_on_are_told_while_every_thread_waits() {
    let mut harness = start(false);
    let (socket_dir, stop, running) = serve(&mut harness);
    harness.start_session();
    let session = harness.session.unwrap();
    let file = harness.make_file("file", 0o644);
    let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let counters = harness.counters.clone();
    let writes = || counters.writes.load(Ordering::SeqCst);
    let writes_before = writes();
    counters.hold_writes.store(true, Ordering::SeqCst);
    let slots = 1..=rpc::WORKERS as u32;
    for slot in slots.clone() {
        let ops = write_on(&session, slot, 1, &file, b"given up");
        send_over(&mut harness, &mut stream, &ops);
    }
    counters.wait_for_held_writes(1);
    // Each taken up by a thread, so that none still waits in the queue, where the next request
    // for its slot would drop it unanswered
    wait_until("the others wait for the file's lock", || {
        harness.fuse.lock_waiters() == rpc::WORKERS - 1
    });
    let nexts: Vec<u32> = slots
        .map(|slot| {
            let ops = [sequence_on(&session, slot, 2), (OP_PUTROOTFH, Vec::new())];
            send_over(&mut harness, &mut stream, &ops)
        })
        .collect();
    // Every reply but the held write's
    let mut statuses = HashMap::new();
    while statuses.len() < 2 * rpc::WORKERS - 1 {
        let Ok((xid, status)) = reply_over(&mut stream) else {
            break;
        };
        statuses.insert(xid, status);
    }
    let interrupts = harness.mounted.transport().interrupts_sent();
    counters.hold_writes.store(false, Ordering::SeqCst);
    counters.answer_held_writes();
    let held_write = reply_over(&mut stream);
    assert_eq!(statuses.len(), 2 * rpc::WORKERS - 1);
    assert!(nexts.iter().all(|xid| statuses.get(xid) == Some(&0)));
    assert_eq!((held_write.unwrap().1, writes() - writes_before), (0, 1));
    assert!(interrupts > 0);
    drop(stream);
    stop.stop();
    running.join().unwrap();
    harness.finish();
}

/// As `an_open_given_up_on_is_closed`, where the OPEN is answered once the request sent in its
/// place has been read, but before a thread takes that up: the slot is still the OPEN's, and
/// its open is ended all the same
#[test]
fn an_open_given_up_on_is_closed_though_answered_while_its_slot_is_its_own() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o644);
    harness.attrs(&file, &[FATTR4_TYPE]);
    let open_handles = |harness: &Harness| harness.counters.open.load(Ordering::SeqCst);
    *harness.counters.held_name.lock() = Some("file".into());
    let open = vec![
        harness.next_sequence(false),
        (OP_PUTFH, opaque_args(&root)),
        (
            OP_OPEN,
            open_args(clientid, b"owner", 1, None, Some(b"file")),
        ),
    ];
    let opening = harness.send_from_thread(&open);
    harness.counters.wait_for_held_lookup();
    let next = vec![harness.next_sequence(false), (OP_PUTROOTFH, vec![])];
    let (call, arrival) = harness.read_now(&next);
    harness.counters.answer_held_lookup();
    assert_eq!(compound_result(&open, &opening.join().unwrap()).0, 0);
    await_releases(&harness.fuse);
    assert_eq!(open_handles(&harness), 0);
    let reply = answer_read(&harness.nfs, &call, arrival);
    assert_eq!(compound_result(&next, &reply).0, 0);
    harness.finish();
}

/// A FILE_SYNC write is told that its client gave it up as its slot's next request is read,
/// while the filesystem holds its FUSE_WRITE, which the filesystem answers all the same, as it
/// may: before the next request takes the slot, which tells the write again, or after. The
/// FSYNC sent then, which the filesystem holds until interrupted, is interrupted from the start,
/// its call having been given up on, even once told for the last time: so the write ends. No
/// request is interrupted twice
#[test]
fn a_request_sent_once_its_call_was_told_is_interrupted_from_the_start() {
    for answered_first in [true, false] {
        let mut harness = start(false);
        harness.start_session();
        let file = harness.make_file("file", 0o644);
        let interrupts = |harness: &Harness| harness.mounted.transport().interrupts_sent();
        let counters = harness.counters.clone();
        counters.takes_interrupts.store(true, Ordering::SeqCst);
        counters.interruptible_fsyncs.store(true, Ordering::SeqCst);
        counters.hold_writes.store(true, Ordering::SeqCst);
        let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
            // FILE_SYNC4
            out.put_u32(2);
            out.put_opaque(b"data");
        });
        let ops = vec![
            harness.next_sequence(false),
            (OP_PUTFH, opaque_args(&file)),
            (OP_WRITE, write),
        ];
        let writing = harness.send_from_thread(&ops);
        counters.wait_for_held_writes(1);
        let next = vec![harness.next_sequence(false), (OP_PUTROOTFH, vec![])];
        let (call, arrival) = harness.read_now(&next);
        let when_read = interrupts(&harness);
        // Its interrupt is queued as the session reads it, before it reaches the filesystem
        let answer_write = |harness: &Harness| {
            counters.hold_writes.store(false, Ordering::SeqCst);
            counters.answer_held_writes();
            counters.wait_for_fsyncs(1);
            interrupts(harness)
        };
        let mut when_synced = 0;
        if answered_first {
            when_synced = answer_write(&harness);
        }
        let reply = answer_read(&harness.nfs, &call, arrival);
        if !answered_first {
            when_synced = answer_write(&harness);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while !writing.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let ended = writing.is_finished();
        let at_end = interrupts(&harness);
        // Should it not have been interrupted
        for (_, reply) in counters.fsyncs_until_interrupted.lock().drain(..) {
            reply.error(Errno::EINTR);
        }
        let written = compound_result(&ops, &writing.join().unwrap()).0;
        assert_eq!(compound_result(&next, &reply).0, 0);
        assert!(
            ended,
            "the FSYNC sent once told was not interrupted ({answered_first})"
        );
        assert_eq!(
            (when_read, when_synced, at_end),
            (1, 2, 2),
            "{answered_first}"
        );
        assert_ne!(written, 0);
        harness.finish();
    }
}

/// A COMPOUND on `slot` of `session`, with `sequence`, that asks for the root's type
fn getattr_on(session: &[u8; 16], slot: u32, sequence: u32) -> Ops {
    vec![
        sequence_on(session, slot, sequence),
        (OP_PUTROOTFH, Vec::new()),
        (OP_GETATTR, bitmap_of(&[FATTR4_TYPE])),
    ]
}

/// Through the RPC server, with the slots as the macOS client takes them, lowest free first: a
/// write on slot 0 that the filesystem holds, and 15 more of the file on slots 1 to 15 that
/// wait for its lock, take every thread. COMPOUNDs that `queued` makes in the session then wait
/// for one, each marked if it is the last its client sent on its slot: it gave up on the others
/// for the one after. Then the client gives up on the 16 too, and sends each slot's next
/// request. These are read all the same, so those waiting for the lock fail, and the next
/// requests and the last queued on each slot are answered while the filesystem still holds
/// the write, which alone reaches it. Those given up on while queued are not answered at all
fn given_up_on_while_every_thread_waits(
    takes_interrupts: bool,
    queued: impl FnOnce(&[u8; 16]) -> Vec<(Ops, bool)>,
) {
    let mut harness = start(false);
    let (socket_dir, stop, running) = serve(&mut harness);
    harness.start_session();
    let session = harness.session.unwrap();
    let file = harness.make_file("file", 0o644);
    let mut stream = UnixStream::connect(socket_dir.socket()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let counters = harness.counters.clone();
    counters
        .takes_interrupts
        .store(takes_interrupts, Ordering::SeqCst);
    let writes = || counters.writes.load(Ordering::SeqCst);
    let writes_before = writes();
    counters.hold_writes.store(true, Ordering::SeqCst);
    // Slot 0 is the harness's too: its sequence ids go on from the harness's
    let first = harness.sequence + 1;
    let sequence = |slot: u32, n: u32| if slot == 0 { first + n - 1 } else { n };
    let slots = 0..rpc::WORKERS as u32;
    let mut written = Vec::new();
    for slot in slots.clone() {
        let ops = write_on(&session, slot, sequence(slot, 1), &file, b"given up");
        written.push(send_over(&mut harness, &mut stream, &ops));
        if slot == 0 {
            counters.wait_for_held_writes(1);
        }
    }
    // Each taken up by a thread, so that none still waits in the queue, where the next request
    // for its slot would drop it unanswered, nor has yet to lock the file: one given up on as its
    // WRITE began would lock it once the held write is answered, as an operation begun finishes
    wait_until("the others wait for the file's lock", || {
        harness.fuse.lock_waiters() == rpc::WORKERS - 1
    });
    let (mut wanted, mut given_up) = (Vec::new(), Vec::new());
    for (ops, last) in queued(&session) {
        let xid = send_over(&mut harness, &mut stream, &ops);
        if last { &mut wanted } else { &mut given_up }.push(xid);
    }
    for slot in slots {
        let ops = [
            sequence_on(&session, slot, sequence(slot, 2)),
            (OP_PUTROOTFH, Vec::new()),
        ];
        wanted.push(send_over(&mut harness, &mut stream, &ops));
    }
    let mut statuses = HashMap::new();
    while !wanted.iter().all(|xid| statuses.contains_key(xid)) {
        let Ok((xid, status)) = reply_over(&mut stream) else {
            break;
        };
        statuses.insert(xid, status);
    }
    let while_held = wanted.iter().all(|xid| statuses.get(xid) == Some(&0));
    let interrupts = harness.mounted.transport().interrupts_sent();
    counters.hold_writes.store(false, Ordering::SeqCst);
    counters.answer_held_writes();
    let held = written[0];
    while !statuses.contains_key(&held) {
        let Ok((xid, status)) = reply_over(&mut stream) else {
            break;
        };
        statuses.insert(xid, status);
    }
    let reached = writes() - writes_before;
    drop(stream);
    stop.stop();
    running.join().unwrap();
    harness.finish();
    assert!(while_held, "replies: {statuses:?}");
    assert_eq!(statuses.get(&held), Some(&0));
    // Those waiting for the lock failed
    assert!(written[1..].iter().all(|xid| statuses.get(xid) != Some(&0)));
    assert!(given_up.iter().all(|xid| !statuses.contains_key(xid)));
    assert!(interrupts > 0);
    assert_eq!(reached, 1);
}

/// As the macOS client has it when the processes waiting on calls queued on slots 16 to 31 are
/// interrupted, then those waiting on the 16 that take every thread: each queued call is given
/// up on for another on its slot, which would leave no room for the next requests that tell of
/// the 16, were the calls given up on not dropped
#[test]
fn calls_given_up_on_while_they_wait_for_a_thread_leave_room() {
    given_up_on_while_every_thread_waits(false, |session| {
        let slots = rpc::WORKERS as u32..2 * rpc::WORKERS as u32;
        let round = |sequence: u32| {
            let last = sequence == 2;
            slots
                .clone()
                .map(move |slot| (getattr_on(session, slot, sequence), last))
        };
        round(1).chain(round(2)).collect()
    });
}

/// Calls on one slot, each given up on for the next while every thread is taken: more than
/// there is room for, of which only the last waits
#[test]
fn calls_given_up_on_one_slot_while_they_wait_for_a_thread_leave_room() {
    given_up_on_while_every_thread_waits(false, |session| {
        let count = rpc::QUEUE_DEPTH as u32 + 1;
        let slot = rpc::WORKERS as u32;
        let call = |n: u32| (getattr_on(session, slot, n), n == count);
        (1..=count).map(call).collect()
    });
}

/// As the macOS client has it once it lets requests time out, such as statfs, which it sends
/// again under the sequence id it gave the one timed out: more copies under one sequence id
/// than there is room for, of which only the last waits, then a lease renewal on another slot.
/// Whether or not the filesystem takes interrupts
#[test]
fn copies_under_one_sequence_id_leave_room_for_others_and_a_renewal() {
    for takes_interrupts in [false, true] {
        given_up_on_while_every_thread_waits(takes_interrupts, |session| {
            let count = rpc::QUEUE_DEPTH + 1;
            let slot = rpc::WORKERS as u32;
            let copy = |n| (getattr_on(session, slot, 1), n == count);
            let mut queued: Vec<_> = (1..=count).map(copy).collect();
            queued.push((vec![sequence_on(session, slot + 1, 1)], true));
            queued
        });
    }
}

#[test]
fn connections_are_bound_to_sessions_as_asked() {
    let mut harness = start(false);
    let (_, session) = harness.new_session(b"test client");
    let bind = |session: &[u8; 16], direction: u32| {
        args(|out| {
            out.put_fixed(session);
            out.put_u32(direction);
            out.put_bool(false);
        })
    };
    // For requests, for callbacks, or for both, which either "or both" gets
    for (asked, bound) in [(1, 1), (2, 2), (3, 3), (7, 3)] {
        let (status, body) = harness.sessionless(OP_BIND_CONN_TO_SESSION, bind(&session, asked));
        assert_eq!(status, 0);
        assert_eq!(
            body,
            [&session[..], &u32::to_be_bytes(bound), &[0; 4]].concat()
        );
    }
    for direction in [0, 4, 8] {
        let status = harness
            .sessionless(OP_BIND_CONN_TO_SESSION, bind(&session, direction))
            .0;
        assert_eq!(status, BADXDR);
    }
    assert_eq!(
        harness
            .sessionless(OP_BIND_CONN_TO_SESSION, bind(&[7; 16], 1))
            .0,
        BADSESSION
    );
    // How a client's state is protected: not at all, or by its machine credentials, which
    // comes to the same. SSV takes algorithms that the server has none of
    let exchange_id = |state_protect: u32| {
        args(|out| {
            out.put_fixed(&[1; 8]);
            out.put_opaque(b"client");
            out.put_u32(0);
            out.put_u32(state_protect);
            if state_protect == 1 {
                // The operations to enforce and to allow: none
                out.put_u32(0);
                out.put_u32(0);
            }
            out.put_u32(0);
        })
    };
    assert_eq!(harness.sessionless(OP_EXCHANGE_ID, exchange_id(0)).0, 0);
    assert_eq!(harness.sessionless(OP_EXCHANGE_ID, exchange_id(1)).0, 0);
    assert_eq!(
        harness.sessionless(OP_EXCHANGE_ID, exchange_id(2)).0,
        ENCR_ALG_UNSUPP
    );
    assert_eq!(
        harness.sessionless(OP_EXCHANGE_ID, exchange_id(3)).0,
        BADXDR
    );
    harness.finish();
}

#[test]
fn operations_not_answered_say_so() {
    let mut harness = start(false);
    harness.start_session();
    let root = handle_of(ROOT);
    // NFSv4.0's client and open confirmation, VERIFY and NVERIFY, and what takes named
    // attributes, delegations, pNFS or SSV
    let not_answered = [
        7, 17, 19, 20, 30, 35, 36, 37, 39, 46, 47, 48, 49, 50, 51, 54, 56,
    ];
    for op in 3..=58 {
        let status = harness.status(&[(OP_PUTFH, opaque_args(&root)), (op, Vec::new())]);
        assert_eq!(status == NOTSUPP, not_answered.contains(&op), "{op}");
    }
    // There is no saved filehandle to restore until one is saved
    assert_eq!(
        harness.status(&[(OP_PUTROOTFH, Vec::new()), (OP_RESTOREFH, Vec::new())]),
        NOFILEHANDLE
    );
    harness.finish();
}

// Opens and locks

const OP_CLOSE: u32 = 4;
const OP_LOCK: u32 = 12;
const OP_LOCKT: u32 = 13;
const OP_LOCKU: u32 = 14;
const OP_FREE_STATEID: u32 = 45;
const OP_TEST_STATEID: u32 = 55;

/// The current stateid, which stands for the one the last operation left
const CURRENT_STATEID: [u8; 16] = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// OPEN's arguments: by `owner`, for `access`, creating with a createmode4 and mode if asked,
/// the file `name` in the current directory (CLAIM_NULL), or the current file (CLAIM_FH)
fn open_args(
    clientid: u64,
    owner: &[u8],
    access: u32,
    create: Option<(u32, u32)>,
    name: Option<&[u8]>,
) -> Vec<u8> {
    args(|out| {
        // seqid, share_access, share_deny, open_owner4
        out.put_u32(0);
        out.put_u32(access);
        out.put_u32(0);
        out.put_u64(clientid);
        out.put_opaque(owner);
        out.put_u32(u32::from(create.is_some()));
        if let Some((how, mode)) = create {
            out.put_u32(how);
            out.extend_from_slice(&mode_fattr(Some(mode)));
        }
        match name {
            Some(name) => {
                out.put_u32(0);
                out.put_opaque(name);
            }
            None => out.put_u32(4),
        }
    })
}

fn close_args(stateid: &[u8]) -> Vec<u8> {
    args(|out| {
        out.put_u32(0);
        out.put_fixed(stateid);
    })
}

/// A LOCKT of bytes 50..51 by `owner`
fn lockt_ops(file: &[u8], clientid: u64, owner: &[u8]) -> Ops {
    let mut out = Vec::new();
    // WRITE_LT
    out.put_u32(2);
    out.put_u64(50);
    out.put_u64(1);
    out.put_u64(clientid);
    out.put_opaque(owner);
    vec![(OP_PUTFH, opaque_args(file)), (OP_LOCKT, out)]
}

/// LOCK's arguments: a write lock on `offset` for `length`, by a new lock-owner `owner` of the
/// open `stateid`
fn lock_args(stateid: &[u8], clientid: u64, owner: &[u8], offset: u64, length: u64) -> Vec<u8> {
    args(|out| {
        // WRITE_LT, not a reclaim
        out.put_u32(2);
        out.put_bool(false);
        out.put_u64(offset);
        out.put_u64(length);
        // open_to_lock_owner4
        out.put_bool(true);
        out.put_u32(0);
        out.put_fixed(stateid);
        out.put_u32(0);
        out.put_u64(clientid);
        out.put_opaque(owner);
    })
}

impl Harness {
    /// Opens a file, returning the status and the open's stateid
    fn open(&mut self, dir: &[u8], open: Vec<u8>) -> (u32, Vec<u8>) {
        let (status, body) = self.compound(&[(OP_PUTFH, opaque_args(dir)), (OP_OPEN, open)]);
        (status, body.get(..16).unwrap_or_default().to_vec())
    }
}

/// As after an unmount by force, which does not wait for files to be closed
#[test]
fn what_a_client_left_open_is_closed_before_the_filesystem_is_destroyed() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"writer", 3, None, None));
    assert_eq!(status, 0);
    let write = io_args(&stateid, 0, |out| {
        out.put_u32(0);
        out.put_opaque(b"data");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    // And one that has nothing to flush
    let (status, _) = harness.open(&file, open_args(clientid, b"reader", 1, None, None));
    assert_eq!(status, 0);
    let counters = harness.counters.clone();
    assert_eq!(counters.open.load(Ordering::SeqCst), 2);
    let flushes = counters.flushes.load(Ordering::SeqCst);

    harness.nfs.shutdown();
    // Every file handle was released by the time the filesystem was destroyed
    harness.finish();
    assert_eq!(counters.flushes.load(Ordering::SeqCst), flushes + 1);
}

#[test]
fn a_lock_is_tested_through_an_open_of_its_client() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    // A file no one may read: only an open for writing has a handle to ask through
    let file = harness.make_file("write-only", 0o200);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 2, None, None));
    assert_eq!(status, 0);
    assert_eq!(harness.status(&lockt_ops(&file, clientid, b"locker")), 0);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn an_open_and_its_locks_are_named_with_their_file_current() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let other = harness.make_file("other", 0o600);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
    assert_eq!(status, 0);
    let lock = lock_args(&stateid, clientid, b"locker", 0, 100);
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)]);
    let lock_stateid = body[..16].to_vec();
    // What changes the open or its locks: another lock-owner's first lock through it, a
    // further lock of the first's, an unlock, a downgrade to reading, and the close
    let lock_again = args(|out| {
        // WRITE_LT, not a reclaim, by a lock-owner that has a stateid
        out.put_u32(2);
        out.put_bool(false);
        out.put_u64(200);
        out.put_u64(10);
        out.put_bool(false);
        out.put_fixed(&lock_stateid);
        out.put_u32(0);
    });
    let unlock = args(|out| {
        out.put_u32(2);
        out.put_u32(0);
        out.put_fixed(&lock_stateid);
        out.put_u64(0);
        out.put_u64(u64::MAX);
    });
    let downgrade = args(|out| {
        out.put_fixed(&stateid);
        out.put_u32(0);
        // OPEN4_SHARE_ACCESS_READ, OPEN4_SHARE_DENY_NONE
        out.put_u32(1);
        out.put_u32(0);
    });
    let changes = [
        (OP_LOCK, lock_args(&stateid, clientid, b"second", 300, 10)),
        (OP_LOCK, lock_again),
        (OP_LOCKU, unlock),
        (OP_OPEN_DOWNGRADE, downgrade),
        (OP_CLOSE, close_args(&stateid)),
    ];
    // With another file current, none is made: the stateid is not one of that file's
    for change in &changes {
        let ops = [(OP_PUTFH, opaque_args(&other)), change.clone()];
        assert_eq!(harness.status(&ops), BAD_STATEID, "operation {}", change.0);
    }
    // NFS4ERR_DENIED: the lock is still held
    assert_eq!(
        harness.status(&lockt_ops(&file, clientid, b"other")),
        DENIED
    );
    for change in changes {
        harness.ok(&[(OP_PUTFH, opaque_args(&file)), change]);
    }
    harness.finish();
}

#[test]
fn an_open_truncates_only_once_it_has_opened() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    // A file with data that its owner may write, but not read
    let file = harness.make_file("write-only", 0o200);
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(2);
        out.put_opaque(b"data");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    // open(2) with O_CREAT and O_TRUNC: an UNCHECKED4 create with a size of 0
    let truncating = |access: u32| {
        args(|out| {
            out.put_u32(0);
            out.put_u32(access);
            out.put_u32(0);
            out.put_u64(clientid);
            out.put_opaque(b"owner");
            out.put_u32(1);
            out.put_u32(0);
            out.extend_from_slice(&bitmap_of(&[FATTR4_SIZE]));
            out.put_opaque(&0u64.to_be_bytes());
            out.put_u32(0);
            out.put_opaque(b"write-only");
        })
    };
    // To read and write, it is refused: the file keeps its data
    assert_eq!(harness.open(&root, truncating(3)).0, ACCESS);
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 4u64.to_be_bytes());
    // To write, it is opened, and then truncated through the open's handle
    let (status, stateid) = harness.open(&root, truncating(2));
    assert_eq!(status, 0);
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 0u64.to_be_bytes());
    assert_eq!(
        harness
            .counters
            .truncates_with_handle
            .load(Ordering::SeqCst),
        1
    );
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn a_create_opens_a_file_made_since_it_was_looked_up() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o600);
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(2);
        out.put_opaque(b"data");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    // An OPEN that creates, with a createmode4, and truncates: its lookup does not find the
    // file, which is there by the time it is created
    let mut racing = |how: u32| {
        let open = args(|out| {
            out.put_u32(0);
            out.put_u32(2);
            out.put_u32(0);
            out.put_u64(clientid);
            out.put_opaque(b"owner");
            out.put_u32(1);
            out.put_u32(how);
            out.extend_from_slice(&bitmap_of(&[FATTR4_SIZE]));
            out.put_opaque(&0u64.to_be_bytes());
            out.put_u32(0);
            out.put_opaque(b"file");
        });
        harness.counters.missing_lookups.store(1, Ordering::SeqCst);
        let opened = harness.open(&root, open);
        (opened, harness.attrs(&file, &[FATTR4_SIZE]))
    };
    // GUARDED4 takes no file that is there
    let ((status, _), size) = racing(1);
    assert_eq!(status, EXIST);
    assert_eq!(size, 4u64.to_be_bytes());
    // UNCHECKED4 does: it opens the one someone else made, and truncates it
    let ((status, stateid), size) = racing(0);
    assert_eq!(status, 0);
    assert_eq!(size, 0u64.to_be_bytes());
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn a_commit_syncs_each_handle_of_an_open() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    // Written through an open for writing, which the owner then upgrades to read as well
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 2, None, None));
    assert_eq!(status, 0);
    let write = io_args(&stateid, 0, |out| {
        // UNSTABLE4
        out.put_u32(0);
        out.put_opaque(b"data");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
    assert_eq!(status, 0);
    // The filesystem may hold the data with the first handle: both are synced
    let commit = args(|out| {
        out.put_u64(0);
        out.put_u32(0);
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_COMMIT, commit)]);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 2);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

/// Two of a user's processes open a file, one to read and one to write. macOS's client sends
/// both OPENs as the user's open-owner, and one to write asks to read as well, then to write
/// alone if that is refused. Each opens the file for just what it asks, as open(2) would,
/// rather than for both, which the filesystem may refuse where it allows each: as once the
/// user may no longer do what the first open was for, or where it opens a file for one or the
/// other only. What goes through the open goes through the handle opened for it
#[test]
fn an_owners_second_open_opens_the_file_for_just_what_it_asks() {
    for refused_by_mode in [true, false] {
        for read_first in [true, false] {
            let case = format!("refused by mode: {refused_by_mode}, read first: {read_first}");
            let mut harness = start(false);
            let counters = Arc::clone(&harness.counters);
            counters.handles_by_access.store(true, Ordering::SeqCst);
            let clientid = harness.start_session();
            let file = harness.make_file("file", 0o600);
            let opened_for = |access| handle_by_access(node_of(&file), access);
            let open = |access| open_args(clientid, b"user", access, None, None);
            let (first, second) = if read_first { (1, 2) } else { (2, 1) };
            let (status, stateid) = harness.open(&file, open(first));
            assert_eq!(status, 0);
            if refused_by_mode {
                // The user may now do only what the second is for
                let mode: u32 = if read_first { 0o200 } else { 0o400 };
                let chmod = setattr_args(FATTR4_MODE, &mode.to_be_bytes());
                harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, chmod)]);
            } else {
                counters.refuse_read_write.store(true, Ordering::SeqCst);
            }
            if second == 2 {
                assert_eq!(harness.open(&file, open(3)).0, ACCESS, "{case}");
            }
            let (status, opened) = harness.open(&file, open(second));
            assert_eq!(status, 0, "{case}");
            // The same open, with a handle for each. Another for what it has a handle for
            // opens nothing more
            assert_eq!(opened[4..], stateid[4..]);
            assert_eq!(harness.open(&file, open(second)).0, 0);
            assert_eq!(counters.open.load(Ordering::SeqCst), 2);
            let read = io_args(&stateid, 0, |out| out.put_u32(4));
            harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]);
            let write = io_args(&stateid, 0, |out| {
                // FILE_SYNC4
                out.put_u32(2);
                out.put_opaque(b"data");
            });
            harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
            assert_eq!(
                *counters.io_handles.lock(),
                [opened_for(libc::O_RDONLY), opened_for(libc::O_WRONLY)],
                "{case}"
            );
            let truncate = setattr_args(FATTR4_SIZE, &1u64.to_be_bytes());
            let truncate = [&stateid[..], &truncate[16..]].concat();
            harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, truncate)]);
            let truncates = &counters.truncates_with_handle;
            assert_eq!(truncates.load(Ordering::SeqCst), 1);
            assert_eq!(counters.open.load(Ordering::SeqCst), 2);
            harness.ok(&[
                (OP_PUTFH, opaque_args(&file)),
                (OP_CLOSE, close_args(&stateid)),
            ]);
            await_releases(&harness.fuse);
            assert_eq!(counters.open.load(Ordering::SeqCst), 0);
            harness.finish();
        }
    }
}

/// A lock goes through a handle of its open that can do what it locks for, where the open has
/// one, as fcntl takes a lock through a descriptor open for that: a filesystem may lock the
/// file it opened as asked. Where the open has none, the lock is taken all the same: macOS
/// sends a write lock through an open only for reading for flock(LOCK_EX), which flock(2)
/// allows on a descriptor open only to read
#[test]
fn a_lock_goes_through_a_handle_open_for_what_it_locks() {
    let mut harness = start(false);
    let counters = Arc::clone(&harness.counters);
    counters.handles_by_access.store(true, Ordering::SeqCst);
    counters.setlk.store(true, Ordering::SeqCst);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let opened_for = |access| handle_by_access(node_of(&file), access);
    let lock = |stateid: &[u8], owner: &[u8], lock_type: u32| {
        let mut lock = lock_args(stateid, clientid, owner, 0, 10);
        // READ_LT or WRITE_LT
        lock[..4].copy_from_slice(&lock_type.to_be_bytes());
        [(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)]
    };
    let open = open_args(clientid, b"user", 1, None, None);
    let (status, stateid) = harness.open(&file, open);
    assert_eq!(status, 0);
    harness.ok(&lock(&stateid, b"flock", 2));
    // Opened to write as well, by a filesystem that opens a file for one or the other only
    counters.refuse_read_write.store(true, Ordering::SeqCst);
    let open = open_args(clientid, b"user", 2, None, None);
    let (status, stateid) = harness.open(&file, open);
    assert_eq!(status, 0);
    harness.ok(&lock(&stateid, b"writer", 2));
    harness.ok(&lock(&stateid, b"reader", 1));
    // c_short on macOS
    #[allow(clippy::unnecessary_cast)]
    let (read_lock, write_lock) = (libc::F_RDLCK as i32, libc::F_WRLCK as i32);
    assert_eq!(
        *counters.setlks.lock(),
        [
            (opened_for(libc::O_RDONLY), write_lock),
            (opened_for(libc::O_WRONLY), write_lock),
            (opened_for(libc::O_RDONLY), read_lock),
        ]
    );
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn names_are_listed_where_they_cannot_be_looked_up() {
    let mut harness = start(false);
    harness.start_session();
    // A directory that may be read but not searched: its names can be listed, not looked up
    let node = harness.fuse.mkdir(ROOT, b"listed", 0o755).unwrap().nodeid;
    let dir = harness.lookup(&handle_of(ROOT), "listed");
    for name in [&b"one"[..], b"two"] {
        let (_, opened) = harness.fuse.create_open(node, name, 0o644, true).unwrap();
        harness.fuse.close_file(node, opened.unwrap()).unwrap();
    }
    let chmod = [&ANONYMOUS_STATEID[..], &mode_fattr(Some(0o444))].concat();
    harness.ok(&[(OP_PUTFH, opaque_args(&dir)), (OP_SETATTR, chmod)]);
    // Each is listed with the reason it has no attributes, for a client that asked for it
    let asked = [FATTR4_RDATTR_ERROR, FATTR4_FILEID];
    let list = [
        (OP_PUTFH, opaque_args(&dir)),
        (OP_READDIR, readdir_args(0, 4096, &asked)),
    ];
    let body = harness.ok(&list);
    let mut reader = Reader::new(&body[8..]);
    let mut names = Vec::new();
    while reader.bool().unwrap() {
        reader.u64().unwrap();
        names.push(reader.opaque().unwrap().to_vec());
        assert_eq!(reader.u32(), Ok(1));
        assert_eq!(reader.u32(), Ok(1 << FATTR4_RDATTR_ERROR));
        assert_eq!(reader.opaque().unwrap(), ACCESS.to_be_bytes());
    }
    assert_eq!(names, [&b"one"[..], b"two"]);
    assert_eq!(reader.bool(), Ok(true));
    // One that did not is told that the listing failed, not that it is empty
    let list = [
        (OP_PUTFH, opaque_args(&dir)),
        (OP_READDIR, readdir_args(0, 4096, &[FATTR4_FILEID])),
    ];
    assert_eq!(harness.status(&list), ACCESS);
    harness.finish();
}

#[test]
fn a_close_ends_its_open_though_a_flush_fails() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    // Opened for writing, then upgraded to read as well: two handles, both flushed at CLOSE
    let (status, _) = harness.open(&file, open_args(clientid, b"owner", 2, None, None));
    assert_eq!(status, 0);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
    assert_eq!(status, 0);
    let flushes = |harness: &Harness| harness.counters.flushes.load(Ordering::SeqCst);
    let flushes_before = flushes(&harness);
    // The filesystem could not complete a write made through the first, as its flush says.
    // The open has ended all the same, and that is what CLOSE answers: a client told that it
    // failed would go on counting the file as open
    harness.counters.failing_flushes.store(1, Ordering::SeqCst);
    let close = [
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ];
    harness.ok(&close);
    assert_eq!(flushes(&harness), flushes_before + 2);
    assert_eq!(harness.status(&close), BAD_STATEID);
    // Both handles are released, which finish() checks
    harness.finish();
}

#[test]
fn testing_a_lock_drops_none() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
    assert_eq!(status, 0);
    // A filesystem that takes locks, but does not say who holds one
    harness.counters.setlk.store(true, Ordering::SeqCst);
    let lock = lock_args(&stateid, clientid, b"locker", 0, 100);
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)]);
    // Its owner tests a lock in what it has locked. Whether locks are the filesystem's is
    // found out with an unlock, which must not be that owner's: it is of one that holds none
    assert_eq!(
        harness.status(&lockt_ops(&file, clientid, b"locker")),
        NOTSUPP
    );
    assert_eq!(*harness.counters.unlocked.lock(), [u64::MAX]);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn a_handle_outlives_its_open_while_a_call_uses_it() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let node = harness.fuse.lookup(ROOT, b"file").unwrap().nodeid;
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 2, None, None));
    assert_eq!(status, 0);
    let open = |harness: &Harness| {
        await_releases(&harness.fuse);
        harness.counters.open.load(Ordering::SeqCst)
    };
    // A COMMIT that has found the handles to sync, as another call closes the file
    let syncing = harness.nfs.writable_handles(node);
    assert_eq!(syncing.len(), 1);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    // The filesystem still has the handle, which is released once the COMMIT is done with it
    assert_eq!(open(&harness), 1);
    harness.fuse.fsync_with(node, syncing[0].file).unwrap();
    drop(syncing);
    assert_eq!(open(&harness), 0);
    harness.finish();
}

#[test]
fn a_lock_taken_as_its_open_closes_is_dropped() {
    // With locks kept by the server, and then by the filesystem
    for filesystem_locks in [false, true] {
        let mut harness = start(false);
        let clientid = harness.start_session();
        harness
            .counters
            .setlk
            .store(filesystem_locks, Ordering::SeqCst);
        let file = harness.make_file("file", 0o600);
        let node = harness.fuse.lookup(ROOT, b"file").unwrap().nodeid;
        let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
        assert_eq!(status, 0);
        let lock = lock_args(&stateid, clientid, b"locker", 0, 10);
        let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)]);
        let id = u64::from_be_bytes(body[4..12].try_into().unwrap());
        // A second LOCK has found where its lock goes, as another request closes the file:
        // which drops the lock-owner's locks, and forgets its stateid
        let target = harness.nfs.lock_target(id, node, LockType::Write).unwrap();
        harness.ok(&[
            (OP_PUTFH, opaque_args(&file)),
            (OP_CLOSE, close_args(&stateid)),
        ]);
        let unlocks = harness.counters.unlocked.lock().len();
        // The lock it then takes has nothing left to drop it by: it is dropped again
        let range = ByteRange::new(50, 1).unwrap();
        let taken = harness.nfs.change_lock(id, &target, range, LockType::Write);
        assert!(matches!(taken, Err(Error::Status(status)) if status.0 == BAD_STATEID));
        drop(target);
        if filesystem_locks {
            assert_eq!(harness.counters.unlocked.lock().len(), unlocks + 1);
        } else {
            // No one is denied the bytes it locked
            assert_eq!(harness.status(&lockt_ops(&file, clientid, b"other")), 0);
        }
        harness.finish();
    }
}

#[test]
fn a_change_is_not_made_unless_its_reply_fits() {
    let mut harness = start(false);
    harness.start_session();
    let root = handle_of(ROOT);
    let big = harness.make_file("big", 0o644);
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(0);
        out.put_opaque(&[7; 66_000]);
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&big)), (OP_WRITE, write)]);
    // Replies to be kept, of which the session keeps 65536 bytes: after a READ of about that,
    // REMOVE's answer fits, or the file is not removed
    let victim = [
        (OP_PUTFH, opaque_args(&root)),
        (OP_REMOVE, opaque_args(b"victim")),
    ];
    let mut statuses = Vec::new();
    for count in (65_300..65_400).step_by(4) {
        harness.make_file("victim", 0o644);
        let read = io_args(&ANONYMOUS_STATEID, 0, |out| out.put_u32(count));
        let mut ops = vec![
            harness.next_sequence(true),
            (OP_PUTFH, opaque_args(&big)),
            (OP_READ, read),
        ];
        ops.extend_from_slice(&victim);
        let status = compound_result(&ops, &harness.compound_raw(1, &ops)).0;
        let removed = harness.status(&victim) == NOENT;
        assert_eq!(removed, status == 0, "after a READ of {count}");
        assert!([0, REP_TOO_BIG_TO_CACHE].contains(&status));
        statuses.push(status);
    }
    assert!(statuses.contains(&0) && statuses.contains(&REP_TOO_BIG_TO_CACHE));
    harness.finish();
}

#[test]
fn a_commit_syncs_writes_made_without_an_open() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 2, None, None));
    assert_eq!(status, 0);
    // Written with the anonymous stateid, so through a handle that is not the open's
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        // UNSTABLE4
        out.put_u32(0);
        out.put_opaque(b"data");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    let commit = args(|out| {
        out.put_u64(0);
        out.put_u32(0);
    });
    // The filesystem may hold the data with either handle: both are synced
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_COMMIT, commit.clone())]);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 2);
    // And with the open closed, the one that wrote it still is
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_COMMIT, commit)]);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 3);
    harness.finish();
}

#[test]
fn the_write_verifier_changes_when_writes_may_be_lost() {
    let mut harness = start(false);
    harness.start_session();
    let file = harness.make_file("file", 0o600);
    // Written without an open and not committed: UNSTABLE4
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(0);
        out.put_opaque(b"data");
    });
    let write = [(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)];
    let commit = args(|out| {
        out.put_u64(0);
        out.put_u32(0);
    });
    let commit = [(OP_PUTFH, opaque_args(&file)), (OP_COMMIT, commit)];
    let written = harness.ok(&write)[8..].to_vec();
    // The handle kept for the write goes idle, and is synced before it is released
    harness.fuse.release_idle(Duration::ZERO);
    assert_eq!(harness.ok(&commit), written);
    // Another, which the filesystem fails to sync. The COMMIT that follows cannot reach the
    // handle any more, and succeeds: its verifier tells the client to write again
    let written = harness.ok(&write)[8..].to_vec();
    harness.counters.failing_fsyncs.store(1, Ordering::SeqCst);
    harness.fuse.release_idle(Duration::ZERO);
    let committed = harness.ok(&commit);
    assert_ne!(committed, written);
    // Which is then committed
    assert_eq!(harness.ok(&write)[8..], committed);
    assert_eq!(harness.ok(&commit), committed);
    harness.finish();
}

#[test]
fn opens_and_locks() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    // An open that creates, written and read through its stateid, then closed. POSIX locks
    // are promised, and that the file stays open if removed: no confirmation, as in NFSv4.0
    let open = open_args(clientid, b"owner", 3, Some((0, 0o640)), Some(b"file"));
    let (status, body) = harness.compound(&[(OP_PUTFH, opaque_args(&root)), (OP_OPEN, open)]);
    assert_eq!(status, 0);
    let stateid = body[..16].to_vec();
    // rflags, after the change_info4: OPEN4_RESULT_LOCKTYPE_POSIX and _PRESERVE_UNLINKED
    assert_eq!(body[36..40], 12u32.to_be_bytes());
    let file = harness.lookup(&root, "file");
    let data: Vec<u8> = (0..10_000u32).map(|index| index as u8).collect();
    let write = io_args(&stateid, 0, |out| {
        // UNSTABLE4
        out.put_u32(0);
        out.put_opaque(&data);
    });
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    assert_eq!(&body[..8], [0, 0, 0x27, 0x10, 0, 0, 0, 0]);
    let read = io_args(&stateid, 9000, |out| out.put_u32(5000));
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]);
    let mut reader = Reader::new(&body);
    assert_eq!(
        (reader.bool(), reader.opaque()),
        (Ok(true), Ok(&data[9000..]))
    );
    let mode = harness.attrs(&file, &[FATTR4_MODE]);
    assert_eq!(mode, 0o640u32.to_be_bytes());
    // A size set through the open is an ftruncate, which carries the open's handle
    let mut out = Vec::new();
    out.put_fixed(&stateid);
    out.extend_from_slice(&bitmap_of(&[FATTR4_SIZE]));
    out.put_opaque(&10_000u64.to_be_bytes());
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_SETATTR, out)]);
    assert_eq!(
        harness
            .counters
            .truncates_with_handle
            .load(Ordering::SeqCst),
        1
    );

    // Byte-range locks, kept here as the filesystem has none
    let lock = lock_args(&stateid, clientid, b"locker", 0, 100);
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)]);
    let lock = body[..16].to_vec();
    // NFS4ERR_DENIED for another owner, not for the one holding it
    assert_eq!(
        harness.status(&lockt_ops(&file, clientid, b"other")),
        DENIED
    );
    assert_eq!(harness.status(&lockt_ops(&file, clientid, b"locker")), 0);
    let mut out = Vec::new();
    out.put_u32(2);
    out.put_u32(0);
    out.put_fixed(&lock);
    out.put_u64(0);
    out.put_u64(u64::MAX);
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCKU, out)]);
    assert_eq!(harness.status(&lockt_ops(&file, clientid, b"other")), 0);
    // Lock offsets beyond FUSE's: NFS4ERR_BAD_RANGE
    let lock = lock_args(&stateid, clientid, b"locker", u64::MAX - 1, 1);
    assert_eq!(
        harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)]),
        BAD_RANGE
    );

    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    // NFS4ERR_BAD_STATEID once closed
    let read = io_args(&stateid, 0, |out| out.put_u32(1));
    assert_eq!(
        harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]),
        BAD_STATEID
    );
    // An open of the current file (CLAIM_FH), read and closed through the current stateid
    let open = open_args(clientid, b"owner", 1, None, None);
    let read = io_args(&CURRENT_STATEID, 0, |out| out.put_u32(3));
    let body = harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_OPEN, open.clone()),
        (OP_READ, read),
        (OP_CLOSE, close_args(&CURRENT_STATEID)),
    ]);
    // The invalid stateid once closed
    assert_eq!(body, [&u32::MAX.to_be_bytes()[..], &[0; 12]].concat());
    // Without an operation before it to set one, the current stateid is NFS4ERR_BAD_STATEID
    let ops = [
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&CURRENT_STATEID)),
    ];
    assert_eq!(harness.status(&ops), BAD_STATEID);
    // TEST_STATEID knows an open's stateid, and FREE_STATEID leaves it to CLOSE
    let (status, stateid) = harness.open(&file, open);
    assert_eq!(status, 0);
    let mut test = Vec::new();
    test.put_u32(2);
    test.put_fixed(&stateid);
    test.put_fixed(&[9; 16]);
    let body = harness.ok(&[(OP_TEST_STATEID, test)]);
    assert_eq!(body, [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0x27, 0x29]);
    assert_eq!(
        harness.status(&[(OP_FREE_STATEID, stateid.clone())]),
        LOCKS_HELD
    );
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    let open = open_args(clientid, b"owner", 1, None, Some(b"missing"));
    assert_eq!(harness.open(&root, open).0, NOENT);
    harness.finish();
}

/// What OPEN4_RESULT_PRESERVE_UNLINKED promises, for which a client removes a file it has open
/// rather than rename it to a ".nfs" name: the file, unlinked as by the kernel, is still
/// written, read, locked, committed and opened again by its handle, though its directory went
/// too, until CLOSE releases it
#[test]
fn a_file_removed_while_open_stays_open() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let dir = harness.make_dir(&root, "dir", 0o755);
    let open = open_args(clientid, b"owner", 3, Some((0, 0o644)), Some(b"file"));
    let (status, body) = harness.compound(&[(OP_PUTFH, opaque_args(&dir)), (OP_OPEN, open)]);
    assert_eq!(status, 0);
    let stateid = body[..16].to_vec();
    // OPEN4_RESULT_PRESERVE_UNLINKED, in rflags after the change_info4
    assert_eq!(u32::from_be_bytes(body[36..40].try_into().unwrap()) & 8, 8);
    let file = harness.lookup(&dir, "file");
    let write = |offset: u64, data: &[u8]| {
        let write = io_args(&stateid, offset, |out| {
            out.put_u32(0);
            out.put_opaque(data);
        });
        [(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]
    };
    harness.ok(&write(0, b"hello"));
    // Its name goes, as the client expects though RFC 8881 18.25.4 says it is kept, and then
    // the directory it was in, which is empty
    harness.ok(&remove_ops(&dir, b"file"));
    let lookup = [
        (OP_PUTFH, opaque_args(&dir)),
        (OP_LOOKUP, opaque_args(b"file")),
    ];
    assert_eq!(harness.status(&lookup), NOENT);
    harness.ok(&remove_ops(&root, b"dir"));
    // Its open goes on
    harness.ok(&write(5, b" world"));
    let read = io_args(&stateid, 0, |out| out.put_u32(100));
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_READ, read)]);
    let mut reader = Reader::new(&body);
    reader.bool().unwrap();
    assert_eq!(reader.opaque().unwrap(), b"hello world");
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 11u64.to_be_bytes());
    let lock = lock_args(&stateid, clientid, b"locker", 0, 100);
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)]);
    assert_eq!(
        harness.status(&lockt_ops(&file, clientid, b"other")),
        DENIED
    );
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_COMMIT, commit_args())]);
    // Opened again by its handle (CLAIM_FH), with the directory it was in saved, as macOS's
    // client sends it: which gets the open it has
    let mut reopen = saved_and_current(&dir, &file);
    reopen.push((OP_OPEN, open_args(clientid, b"owner", 1, None, None)));
    assert_eq!(harness.ok(&reopen)[4..16], stateid[4..]);
    // Its one handle, which only CLOSE releases
    assert_eq!(harness.counters.open.load(Ordering::SeqCst), 1);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

/// Likewise a file that a RENAME replaces while open, which a client then renames over at
/// once, rather than first rename it to a ".nfs" name
#[test]
fn a_file_renamed_over_while_open_stays_open() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let open = open_args(clientid, b"owner", 3, Some((0, 0o644)), Some(b"target"));
    let (status, stateid) = harness.open(&root, open);
    assert_eq!(status, 0);
    let target = harness.lookup(&root, "target");
    let write = io_args(&stateid, 0, |out| {
        out.put_u32(0);
        out.put_opaque(b"old");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&target)), (OP_WRITE, write)]);
    let new = harness.make_file("new", 0o644);
    harness.ok(&rename_ops(&root, b"new", &root, b"target"));
    assert_eq!(harness.lookup(&root, "target"), new);
    let read = io_args(&stateid, 0, |out| out.put_u32(100));
    let body = harness.ok(&[(OP_PUTFH, opaque_args(&target)), (OP_READ, read)]);
    let mut reader = Reader::new(&body);
    reader.bool().unwrap();
    assert_eq!(reader.opaque().unwrap(), b"old");
    harness.ok(&[
        (OP_PUTFH, opaque_args(&target)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

/// Reads and writes through an open, or through a lock taken through it, of a file that the
/// filesystem has since answered is a directory, as when another program put one in its place
/// with its inode number, fail as without an open and reach nothing: the filesystem is asked
/// for the data of regular files alone. Not with NFS4ERR_BAD_STATEID, which would have the
/// client recover its state
#[test]
fn an_open_reads_and_writes_nothing_once_its_node_is_a_directory() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let open = open_args(clientid, b"owner", 3, Some((0, 0o644)), Some(b"file"));
    let (status, stateid) = harness.open(&root, open);
    assert_eq!(status, 0);
    let file = harness.lookup(&root, "file");
    let on = |op, args| [(OP_PUTFH, opaque_args(&file)), (op, args)];
    let lock = lock_args(&stateid, clientid, b"locker", 0, 1);
    let lock_stateid = harness.ok(&on(OP_LOCK, lock))[..16].to_vec();
    let write = |stateid: &[u8]| {
        io_args(stateid, 0, |out| {
            out.put_u32(0);
            out.put_opaque(b"data");
        })
    };
    let read = |stateid: &[u8]| io_args(stateid, 0, |out| out.put_u32(100));
    for stateid in [&stateid, &lock_stateid] {
        harness.ok(&on(OP_WRITE, write(stateid)));
        harness.ok(&on(OP_READ, read(stateid)));
    }
    *harness.counters.retyped.lock() = Some((node_of(&file), FileType::Directory));
    assert_eq!(harness.attrs(&file, &[FATTR4_TYPE]), NF4DIR.to_be_bytes());
    let writes = harness.counters.writes.load(Ordering::SeqCst);
    let reads = harness.counters.reads.load(Ordering::SeqCst);
    for stateid in [&stateid[..], &lock_stateid, &ANONYMOUS_STATEID] {
        assert_eq!(harness.status(&on(OP_WRITE, write(stateid))), ISDIR);
        assert_eq!(harness.status(&on(OP_READ, read(stateid))), ISDIR);
    }
    assert_eq!(harness.counters.writes.load(Ordering::SeqCst), writes);
    assert_eq!(harness.counters.reads.load(Ordering::SeqCst), reads);
    harness.ok(&on(OP_CLOSE, close_args(&stateid)));
    harness.finish();
}

#[test]
fn opens_and_their_handles() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    // A file created without write permission can still be written through the open that
    // created it, as a local open(O_CREAT) followed by write(2) can
    let create = open_args(clientid, b"owner", 2, Some((1, 0o444)), Some(b"file"));
    let (status, stateid) = harness.open(&root, create.clone());
    assert_eq!(status, 0);
    assert_eq!(harness.open(&root, create).0, EXIST);
    let file = harness.lookup(&root, "file");
    let write = io_args(&stateid, 0, |out| {
        out.put_u32(2);
        out.put_opaque(&[7; 10]);
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    // Through the handle written through
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 1);
    // Others are refused by the filesystem, which owns the mode
    let open = open_args(clientid, b"other", 2, None, Some(b"file"));
    assert_eq!(harness.open(&root, open).0, ACCESS);
    // A stateid is for the file it was opened for
    let read = io_args(&stateid, 0, |out| out.put_u32(1));
    assert_eq!(
        harness.status(&[(OP_PUTFH, opaque_args(&root)), (OP_READ, read)]),
        BAD_STATEID
    );
    assert_eq!(
        harness.status(&[
            (OP_PUTFH, opaque_args(&root)),
            (
                OP_OPEN,
                open_args(clientid, b"owner", 3, Some((0, 0o644)), Some(b"a/b"))
            ),
        ]),
        BADNAME
    );
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    // Only a regular file is opened: a FIFO is NFS4ERR_WRONG_TYPE
    harness.ok(&[
        (OP_PUTFH, opaque_args(&root)),
        (OP_CREATE, create_args(NF4FIFO, &[], b"fifo", Some(0o600))),
    ]);
    let open = open_args(clientid, b"owner", 1, None, Some(b"fifo"));
    assert_eq!(harness.open(&root, open).0, WRONG_TYPE);

    // An open upgraded from reading to both: the old handle is released with the open, as a
    // READ may still be using it
    let file = harness.make_file("shared", 0o644);
    let read = open_args(clientid, b"owner", 1, None, Some(b"shared"));
    let (status, stateid) = harness.open(&root, read);
    assert_eq!(status, 0);
    let both = open_args(clientid, b"owner", 3, None, Some(b"shared"));
    let (status, upgraded) = harness.open(&root, both);
    // The same open, a later seqid
    assert_eq!((status, &upgraded[4..]), (0, &stateid[4..]));
    harness.attrs(&file, &[FATTR4_TYPE]);
    assert_eq!(harness.counters.open.load(Ordering::SeqCst), 2);

    // The client cannot go while its session is there; after DESTROY_SESSION it can, and the
    // open it held is released
    let destroy = (OP_DESTROY_CLIENTID, args(|out| out.put_u64(clientid)));
    let session = harness.session.take().unwrap();
    harness.ok(&[(OP_DESTROY_SESSION, session.to_vec())]);
    harness.ok(&[destroy]);
    await_releases(&harness.fuse);
    assert_eq!(harness.counters.open.load(Ordering::SeqCst), 0);
    harness.finish();
}

#[test]
fn read_only_refuses_opens_that_change() {
    let mut harness = start(true);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let create = open_args(clientid, b"owner", 1, Some((0, 0o644)), Some(b"file"));
    assert_eq!(harness.open(&root, create).0, ROFS);
    let write = open_args(clientid, b"owner", 2, None, Some(b"file"));
    assert_eq!(harness.open(&root, write).0, ROFS);
    // Reading is not a change
    let read = open_args(clientid, b"owner", 1, None, Some(b"file"));
    assert_eq!(harness.open(&root, read).0, NOENT);
    harness.finish();
}

#[test]
fn a_downgrade_that_gives_up_writing_flushes_what_was_written() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
    assert_eq!(status, 0);
    let flushes = |harness: &Harness| harness.counters.flushes.load(Ordering::SeqCst);
    let flushes_before = flushes(&harness);
    let downgrade = |harness: &mut Harness, access: u32| {
        let downgrade = args(|out| {
            out.put_fixed(&stateid);
            out.put_u32(0);
            out.put_u32(access);
            // OPEN4_SHARE_DENY_NONE
            out.put_u32(0);
        });
        harness.status(&[
            (OP_PUTFH, opaque_args(&file)),
            (OP_OPEN_DOWNGRADE, downgrade),
        ])
    };
    // To no access at all is no downgrade. One that keeps writing gives nothing up
    assert_eq!(downgrade(&mut harness, 0), INVAL);
    assert_eq!(downgrade(&mut harness, 3), 0);
    assert_eq!(flushes(&harness), flushes_before);
    // To reading alone: the descriptor that wrote is closed, by a user that has the file open
    // still to read. The filesystem is asked to flush, as when a descriptor is closed, and
    // what it answers is not the downgrade's to fail with
    harness.counters.failing_flushes.store(1, Ordering::SeqCst);
    assert_eq!(downgrade(&mut harness, 1), 0);
    assert_eq!(flushes(&harness), flushes_before + 1);
    // CLOSE flushes once more, as the last close of the handle
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    assert_eq!(flushes(&harness), flushes_before + 2);
    harness.finish();
}

#[test]
fn a_lock_that_fails_leaves_no_stateid() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let file = harness.make_file("file", 0o600);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
    assert_eq!(status, 0);
    // How many lock stateids, and lock-owners, the server keeps
    let kept = |harness: &Harness| {
        let state = harness.nfs.state.lock();
        (state.locks.len(), state.lock_owners.len())
    };
    let lock = |harness: &mut Harness, owner: &[u8], offset: u64, length: u64| {
        let lock = lock_args(&stateid, clientid, owner, offset, length);
        harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCK, lock)])
    };
    // An owner's first lock, of no bytes, or of bytes beyond FUSE's offsets: it is told of no
    // stateid, and none is kept for it
    assert_eq!(lock(&mut harness, b"first", 0, 0), INVAL);
    assert_eq!(lock(&mut harness, b"first", u64::MAX - 1, 1), BAD_RANGE);
    assert_eq!(kept(&harness), (0, 0));
    assert_eq!(lock(&mut harness, b"first", 0, 100), 0);
    assert_eq!(kept(&harness), (1, 1));
    // Nor for one whose first lock another holds
    assert_eq!(lock(&mut harness, b"second", 50, 10), DENIED);
    assert_eq!(kept(&harness), (1, 1));
    // One that has a lock keeps its stateid when a further lock fails
    assert_eq!(lock(&mut harness, b"second", 200, 10), 0);
    assert_eq!(lock(&mut harness, b"second", 50, 10), DENIED);
    assert_eq!(kept(&harness), (2, 2));
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    assert_eq!(kept(&harness), (0, 0));
    harness.finish();
}

/// As a file is closed, the macOS client frees the stateid it has for each lock-owner that
/// asked for a lock through the open: all zeros where no LOCK of that owner succeeded, and
/// one freed before where the owner outlived that
#[test]
fn a_stateid_that_names_no_state_is_freed_without_an_error() {
    for filesystem_locks in [false, true] {
        let mut harness = start(false);
        let clientid = harness.start_session();
        harness
            .counters
            .setlk
            .store(filesystem_locks, Ordering::SeqCst);
        let file = harness.make_file("file", 0o600);
        let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
        assert_eq!(status, 0);
        let lock = |owner: &[u8]| {
            [
                (OP_PUTFH, opaque_args(&file)),
                (OP_LOCK, lock_args(&stateid, clientid, owner, 0, 100)),
            ]
        };
        let free = |stateid: &[u8]| [(OP_FREE_STATEID, stateid.to_vec())];
        let lock_stateid = harness.ok(&lock(b"locker"))[..16].to_vec();
        // The first lock of another owner fails: one is in its way, which the filesystem may
        // know of where the client does not
        harness
            .counters
            .setlk_error
            .store(libc::EAGAIN, Ordering::SeqCst);
        assert_eq!(harness.status(&lock(b"refused")), DENIED);
        harness.counters.setlk_error.store(0, Ordering::SeqCst);
        harness.ok(&free(&ANONYMOUS_STATEID));
        // A stateid that still has locks stays, where they are kept here. The filesystem's
        // cannot be seen: they go with it
        let freed = harness.status(&free(&lock_stateid));
        if filesystem_locks {
            assert_eq!(freed, 0);
            assert_eq!(harness.counters.unlocked.lock().len(), 1);
        } else {
            assert_eq!(freed, LOCKS_HELD);
            let unlock = args(|out| {
                out.put_u32(2);
                out.put_u32(0);
                out.put_fixed(&lock_stateid);
                out.put_u64(0);
                out.put_u64(u64::MAX);
            });
            harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCKU, unlock)]);
            harness.ok(&free(&lock_stateid));
        }
        let state = harness.nfs.state.lock();
        assert_eq!((state.locks.len(), state.lock_owners.len()), (0, 0));
        drop(state);
        // Freed once more, it names nothing
        harness.ok(&free(&lock_stateid));
        // An open's is freed by CLOSE
        assert_eq!(harness.status(&free(&stateid)), LOCKS_HELD);
        harness.ok(&[
            (OP_PUTFH, opaque_args(&file)),
            (OP_CLOSE, close_args(&stateid)),
        ]);
        harness.ok(&free(&stateid));
        harness.finish();
    }
}

#[test]
fn a_lock_the_filesystem_refuses_is_denied_only_where_another_is_in_its_way() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    // A filesystem that takes locks, but does not say who holds one
    harness.counters.setlk.store(true, Ordering::SeqCst);
    let file = harness.make_file("file", 0o600);
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 3, None, None));
    assert_eq!(status, 0);
    let lock = [
        (OP_PUTFH, opaque_args(&file)),
        (OP_LOCK, lock_args(&stateid, clientid, b"locker", 0, 100)),
    ];
    let lock_stateid = harness.ok(&lock)[..16].to_vec();
    let fail_setlk = |harness: &Harness, errno: i32| {
        harness.counters.setlk_error.store(errno, Ordering::SeqCst);
    };
    // EAGAIN: a lock that another holds is in the way. NFS4ERR_DENIED, by a write lock on
    // the bytes asked for, as the filesystem names none
    fail_setlk(&harness, libc::EAGAIN);
    let (status, denied) = harness.compound(&lock);
    assert_eq!(status, DENIED);
    let mut reader = Reader::new(&denied);
    assert_eq!(
        (reader.u64(), reader.u64(), reader.u32()),
        (Ok(0), Ok(100), Ok(2))
    );
    // EACCES may say the same, or that the lock is not the caller's to take: with no lock
    // named as in the way, the latter
    fail_setlk(&harness, libc::EACCES);
    assert_eq!(harness.status(&lock), ACCESS);
    // An unlock has nothing in its way, whatever it fails with
    fail_setlk(&harness, libc::EAGAIN);
    let unlock = args(|out| {
        out.put_u32(2);
        out.put_u32(0);
        out.put_fixed(&lock_stateid);
        out.put_u64(0);
        out.put_u64(u64::MAX);
    });
    assert_eq!(
        harness.status(&[(OP_PUTFH, opaque_args(&file)), (OP_LOCKU, unlock)]),
        IO
    );
    fail_setlk(&harness, 0);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

/// OPEN's arguments for open(2) with O_CREAT of `name`, by `owner`, to write: an UNCHECKED4
/// create, with the size that O_TRUNC, or a client that wants a file of some size, asks for
fn create_with_size_args(clientid: u64, owner: &[u8], name: &[u8], size: u64) -> Vec<u8> {
    args(|out| {
        // seqid, OPEN4_SHARE_ACCESS_WRITE, OPEN4_SHARE_DENY_NONE, open_owner4
        out.put_u32(0);
        out.put_u32(2);
        out.put_u32(0);
        out.put_u64(clientid);
        out.put_opaque(owner);
        // OPEN4_CREATE, UNCHECKED4
        out.put_u32(1);
        out.put_u32(0);
        out.extend_from_slice(&bitmap_of(&[FATTR4_SIZE]));
        out.put_opaque(&size.to_be_bytes());
        // CLAIM_NULL
        out.put_u32(0);
        out.put_opaque(name);
    })
}

#[test]
fn a_create_of_a_file_that_is_there_sets_no_size_but_none() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o600);
    let write = io_args(&ANONYMOUS_STATEID, 0, |out| {
        out.put_u32(2);
        out.put_opaque(b"data");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    // What an OPEN answers after the stateid, the change_info4 and the result flags: the
    // attributes it set, and then no delegation
    let create = |harness: &mut Harness, size: u64| {
        let open = create_with_size_args(clientid, b"owner", b"file", size);
        let (status, body) = harness.compound(&[(OP_PUTFH, opaque_args(&root)), (OP_OPEN, open)]);
        assert_eq!(status, 0);
        (body[..16].to_vec(), body[40..].to_vec())
    };
    // A size is for the file the create would make. One that is there is opened as it is
    let (_, attrs_set) = create(&mut harness, 2);
    assert_eq!(attrs_set, [0; 8]);
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 4u64.to_be_bytes());
    // But for the size 0, which is how it is truncated
    let (stateid, attrs_set) = create(&mut harness, 0);
    assert_eq!(
        attrs_set,
        [0, 0, 0, 1, 0, 0, 0, 1 << FATTR4_SIZE, 0, 0, 0, 0]
    );
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 0u64.to_be_bytes());
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn an_open_whose_truncate_fails_ends_unless_its_owner_had_it() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    let file = harness.make_file("file", 0o600);
    let opens = |harness: &Harness| harness.nfs.state.lock().opens.len();
    let truncating = create_with_size_args(clientid, b"owner", b"file", 0);
    // The filesystem refuses the new size. The OPEN fails, and its client learns of no open:
    // none is left
    harness.counters.failing_setattrs.store(1, Ordering::SeqCst);
    assert_eq!(harness.open(&root, truncating.clone()).0, PERM);
    assert_eq!(opens(&harness), 0);
    // Unless its owner had the file open already, which it still has
    let (status, stateid) = harness.open(&file, open_args(clientid, b"owner", 2, None, None));
    assert_eq!(status, 0);
    harness.counters.failing_setattrs.store(1, Ordering::SeqCst);
    assert_eq!(harness.open(&root, truncating).0, PERM);
    assert_eq!(opens(&harness), 1);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}

#[test]
fn a_commit_of_a_file_no_one_wrote_opens_it_to_read() {
    let mut harness = start(false);
    harness.start_session();
    let write_opens = |harness: &Harness| harness.counters.write_opens.load(Ordering::SeqCst);
    // Synced through a handle opened for it, as none is there: to read, which asks less of
    // the caller and of the filesystem
    let file = harness.make_file("file", 0o644);
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_COMMIT, commit_args())]);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 1);
    assert_eq!(write_opens(&harness), 0);
    // To write only where the caller may not read
    let write_only = harness.make_file("write-only", 0o200);
    harness.ok(&[
        (OP_PUTFH, opaque_args(&write_only)),
        (OP_COMMIT, commit_args()),
    ]);
    assert_eq!(harness.counters.fsyncs.load(Ordering::SeqCst), 2);
    assert_eq!(write_opens(&harness), 1);
    harness.finish();
}

#[test]
fn a_file_is_made_and_opened_where_the_filesystem_has_no_create() {
    let mut harness = start(false);
    let clientid = harness.start_session();
    let root = handle_of(ROOT);
    harness.counters.no_create.store(true, Ordering::SeqCst);
    // Made with MKNOD and then opened, as the kernel does
    let create = open_args(clientid, b"owner", 3, Some((1, 0o600)), Some(b"file"));
    let (status, stateid) = harness.open(&root, create);
    assert_eq!(status, 0);
    let file = harness.lookup(&root, "file");
    let write = io_args(&stateid, 0, |out| {
        out.put_u32(2);
        out.put_opaque(b"data");
    });
    harness.ok(&[(OP_PUTFH, opaque_args(&file)), (OP_WRITE, write)]);
    assert_eq!(harness.attrs(&file, &[FATTR4_SIZE]), 4u64.to_be_bytes());
    harness.ok(&[
        (OP_PUTFH, opaque_args(&file)),
        (OP_CLOSE, close_args(&stateid)),
    ]);
    harness.finish();
}
