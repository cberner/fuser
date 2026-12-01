//! The NFSv4.1 server, called with RPC messages as a client would send them, against a real
//! session over the in-process transport, with an in-memory filesystem behind it.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::super::fuse::Fuse;
use super::super::fuse::ROOT;
use super::super::rpc;
use super::super::test::Counters;
use super::super::test::Mounted;
use super::super::test::NAME_MAX;
use super::super::test::me;
use super::super::test::mount;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Nfs4;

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
const OP_PUTFH: u32 = 22;
const OP_PUTROOTFH: u32 = 24;
const OP_READ: u32 = 25;
const OP_READDIR: u32 = 26;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_RENEW: u32 = 30;
const OP_SAVEFH: u32 = 32;
const OP_SETATTR: u32 = 34;
const OP_WRITE: u32 = 38;
const OP_EXCHANGE_ID: u32 = 42;
const OP_CREATE_SESSION: u32 = 43;
const OP_DESTROY_SESSION: u32 = 44;
const OP_SEQUENCE: u32 = 53;
const OP_DESTROY_CLIENTID: u32 = 57;
const OP_RECLAIM_COMPLETE: u32 = 58;

// nfsstat4
const NOENT: u32 = 2;
const ACCESS: u32 = 13;
const EXIST: u32 = 17;
const INVAL: u32 = 22;
const ROFS: u32 = 30;
const NAMETOOLONG: u32 = 63;
const NOTEMPTY: u32 = 66;
const BADHANDLE: u32 = 10001;
const TOOSMALL: u32 = 10005;
const BADTYPE: u32 = 10007;
const BAD_STATEID: u32 = 10025;
const BADNAME: u32 = 10041;

// nfs_ftype4
const NF4DIR: u32 = 2;
const NF4LNK: u32 = 5;
const NF4CHR: u32 = 4;
const NF4FIFO: u32 = 7;
const NF4REG: u32 = 1;

// Attributes
const A_TYPE: u32 = 1;
const A_SIZE: u32 = 4;
const A_FILEHANDLE: u32 = 19;
const A_FILEID: u32 = 20;
const A_FILES_TOTAL: u32 = 23;
const A_MAXNAME: u32 = 29;
const A_MODE: u32 = 33;
const A_NUMLINKS: u32 = 35;
const A_RAWDEV: u32 = 41;
const A_SPACE_AVAIL: u32 = 42;
const A_SPACE_FREE: u32 = 43;
const A_SPACE_TOTAL: u32 = 44;
const A_TIME_ACCESS: u32 = 47;
const A_TIME_ACCESS_SET: u32 = 48;
const A_TIME_MODIFY: u32 = 53;
const A_TIME_MODIFY_SET: u32 = 54;

/// The anonymous stateid, for I/O without an open
const ANONYMOUS_STATEID: [u8; 16] = [0; 16];

type Ops = Vec<(u32, Vec<u8>)>;

/// A session on a `MemFs`, and an NFS server for it
struct Harness {
    mounted: Mounted,
    fuse: Fuse,
    nfs: Nfs4,
    counters: Arc<Counters>,
    xid: u32,
    /// The session COMPOUNDs are sent in, and the sequence id of its slot 0
    session: Option<[u8; 16]>,
    sequence: u32,
}

fn start(read_only: bool) -> Harness {
    let mounted = mount();
    let nfs = Nfs4::new(mounted.fuse.clone(), read_only, "export");
    KEY.set(nfs.handle_key());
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
        Some((me().uid, me().gid)),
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
    let mut r = Reader::new(reply);
    assert_eq!(r.u32(), Ok(xid));
    // REPLY, MSG_ACCEPTED, AUTH_NONE verifier
    assert_eq!(r.u32(), Ok(1));
    assert_eq!(r.u32(), Ok(0));
    assert_eq!(r.u32(), Ok(0));
    assert_eq!(r.opaque(), Ok(&[][..]));
    let stat = r.u32().unwrap();
    (stat, r.rest().to_vec())
}

fn args(f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut a = Vec::new();
    f(&mut a);
    a
}

thread_local! {
    /// The key of the server the test on this thread talks to
    static KEY: std::cell::Cell<[u8; 8]> = const { std::cell::Cell::new([0; 8]) };
}

/// The file handle of a node: its id, then the server's key
fn fh(node: u64) -> Vec<u8> {
    [&node.to_be_bytes()[..], &KEY.get()].concat()
}

/// The node id a file handle names
fn node_of(fh: &[u8]) -> u64 {
    u64::from_be_bytes(fh[..8].try_into().unwrap())
}

fn opaque4(data: &[u8]) -> Vec<u8> {
    args(|a| a.put_opaque(data))
}

/// A bitmap4 of `bits`
fn bits4(bits: &[u32]) -> Vec<u8> {
    let mut mask = [0u32; 2];
    for bit in bits {
        mask[(bit / 32) as usize] |= 1 << (bit % 32);
    }
    args(|a| {
        a.put_u32(2);
        a.put_u32(mask[0]);
        a.put_u32(mask[1]);
    })
}

/// An fattr4 setting the mode, or nothing
fn mode4(mode: Option<u32>) -> Vec<u8> {
    match mode {
        Some(mode) => [bits4(&[A_MODE]), opaque4(&mode.to_be_bytes())].concat(),
        None => [bits4(&[]), opaque4(&[])].concat(),
    }
}

/// CREATE's arguments: the type, what it takes (a symlink's target, a device's numbers), the
/// name and the mode
fn create4(kind: u32, extra: &[u8], name: &[u8], mode: Option<u32>) -> Vec<u8> {
    args(|a| {
        a.put_u32(kind);
        a.extend_from_slice(extra);
        a.put_opaque(name);
        a.extend_from_slice(&mode4(mode));
    })
}

/// I/O arguments: a stateid, an offset, then `rest`
fn io4(stateid: &[u8], offset: u64, rest: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    args(|a| {
        a.put_fixed(stateid);
        a.put_u64(offset);
        rest(a);
    })
}

/// READDIR's arguments, from `cookie`, for replies of up to `maxcount` bytes
fn readdir4(cookie: u64, maxcount: u32, attrs: &[u32]) -> Vec<u8> {
    args(|a| {
        a.put_u64(cookie);
        a.put_fixed(&[0; 8]);
        a.put_u32(maxcount);
        a.put_u32(maxcount);
        a.extend_from_slice(&bits4(attrs));
    })
}

/// SAVEFH of `from`, then `to` as the current handle: what RENAME and LINK work on
fn two(from: &[u8], to: &[u8]) -> Ops {
    vec![
        (OP_PUTFH, opaque4(from)),
        (OP_SAVEFH, Vec::new()),
        (OP_PUTFH, opaque4(to)),
    ]
}

impl Harness {
    /// Sends a COMPOUND with credentials for `ids`, returning the whole of its reply
    fn compound_as(
        &mut self,
        minor: u32,
        ops: &[(u32, Vec<u8>)],
        ids: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let mut a = Vec::new();
        a.put_opaque(b"tag");
        a.put_u32(minor);
        a.put_u32(ops.len() as u32);
        for (op, args) in ops {
            a.put_u32(*op);
            a.extend_from_slice(args);
        }
        self.xid += 1;
        let call = call_message_as(self.xid, NFS, 4, 1, &a, ids);
        let reply = rpc::answer(&self.nfs, &call).unwrap();
        let (stat, results) = accepted(&reply, self.xid);
        assert_eq!(stat, 0);
        results
    }

    /// Sends a COMPOUND, the whole of whose reply is returned
    fn compound_raw(&mut self, minor: u32, ops: &[(u32, Vec<u8>)]) -> Vec<u8> {
        self.compound_as(minor, ops, Some((me().uid, me().gid)))
    }

    /// The SEQUENCE that starts the next COMPOUND of the session, on slot 0
    fn sequence4(&mut self, cache: bool) -> (u32, Vec<u8>) {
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
            all.push(self.sequence4(false));
        }
        all.extend_from_slice(ops);
        let results = self.compound_raw(1, &all);
        compound_result(&all, &results)
    }

    /// The status of a COMPOUND of `ops`
    fn status(&mut self, ops: &[(u32, Vec<u8>)]) -> u32 {
        self.compound(ops).0
    }

    /// What the last of `ops` answered, which must succeed
    fn ok(&mut self, ops: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let (status, body) = self.compound(ops);
        assert_eq!(status, 0, "{ops:?}");
        body
    }

    /// The handle the last of `ops` leaves current
    fn fh4(&mut self, ops: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut ops = ops.to_vec();
        ops.push((OP_GETFH, Vec::new()));
        let body = self.ok(&ops);
        Reader::new(&body).opaque().unwrap().to_vec()
    }

    /// The handle of `name` in `dir`
    fn lookup4(&mut self, dir: &[u8], name: &str) -> Vec<u8> {
        self.fh4(&[
            (OP_PUTFH, opaque4(dir)),
            (OP_LOOKUP, opaque4(name.as_bytes())),
        ])
    }

    /// The values of the attributes `bits` of `file`, after checking all were answered
    fn attrs4(&mut self, file: &[u8], bits: &[u32]) -> Vec<u8> {
        let body = self.ok(&[(OP_PUTFH, opaque4(file)), (OP_GETATTR, bits4(bits))]);
        let mut r = Reader::new(&body);
        let mut mask: Vec<u32> = (0..r.u32().unwrap()).map(|_| r.u32().unwrap()).collect();
        mask.resize(mask.len().max(2), 0);
        let asked = Reader::new(&bits4(bits)[4..]).rest().to_vec();
        assert_eq!(
            args(|a| mask[..2].iter().for_each(|w| a.put_u32(*w))),
            asked
        );
        assert!(mask[2..].iter().all(|w| *w == 0));
        r.opaque().unwrap().to_vec()
    }

    /// A regular file, made by the filesystem as another client's OPEN would: its handle
    fn make_file(&mut self, name: &str, mode: u32) -> Vec<u8> {
        let (entry, opened) = self
            .fuse
            .create_open(ROOT, name.as_bytes(), mode, true)
            .unwrap();
        let (handle, flags) = opened.unwrap();
        self.fuse.close_file(entry.nodeid, handle, flags);
        self.lookup4(&fh(ROOT), name)
    }

    /// EXCHANGE_ID and CREATE_SESSION for `owner`, outside any session. Returns the client and
    /// session ids
    fn new_session4(&mut self, owner: &[u8]) -> (u64, [u8; 16]) {
        let a = exchange_id4(owner, [1; 8]);
        let sessionless = |h: &mut Harness, ops: &[(u32, Vec<u8>)]| {
            let (status, body) = compound_result(ops, &h.compound_raw(1, ops));
            assert_eq!(status, 0);
            body
        };
        let body = sessionless(self, &[(OP_EXCHANGE_ID, a)]);
        let mut r = Reader::new(&body);
        let clientid = r.u64().unwrap();
        let sequence = r.u32().unwrap();
        // Not pNFS, and not yet confirmed
        assert_eq!(r.u32(), Ok(0x0001_0000));
        let mut a = Vec::new();
        a.put_u64(clientid);
        a.put_u32(sequence);
        // CONN_BACK_CHAN and PERSIST
        a.put_u32(3);
        for attrs in [
            [0, 1 << 20, 1 << 20, 1 << 16, 32, 64],
            [0, 4096, 4096, 0, 2, 1],
        ] {
            for value in attrs {
                a.put_u32(value);
            }
            a.put_u32(0);
        }
        a.put_u32(0x4000_0000);
        // AUTH_NONE for callbacks
        a.put_u32(1);
        a.put_u32(0);
        let body = sessionless(self, &[(OP_CREATE_SESSION, a.clone())]);
        let mut r = Reader::new(&body);
        let session: [u8; 16] = r.fixed(16).unwrap().try_into().unwrap();
        assert_eq!(r.u32(), Ok(sequence));
        // Not persistent; the backchannel taken
        assert_eq!(r.u32(), Ok(2));
        // The fore channel: no padding, the sizes asked for, no more operations than 128 and
        // slots than 16
        let fore: Vec<u32> = (0..6).map(|_| r.u32().unwrap()).collect();
        assert_eq!(fore, [0, 1 << 20, 1 << 20, 1 << 16, 32, 16]);
        // A retransmitted CREATE_SESSION gets the same reply
        let again = sessionless(self, &[(OP_CREATE_SESSION, a)]);
        assert_eq!(again, body);
        (clientid, session)
    }

    /// A session for the mount's client, after which COMPOUNDs go in it, and the export looked
    /// up as `mount_nfs` does. Returns the client id
    fn session4(&mut self) -> u64 {
        let (clientid, session) = self.new_session4(b"test client");
        self.session = Some(session);
        self.sequence = 0;
        self.ok(&[(OP_RECLAIM_COMPLETE, args(|a| a.put_bool(false)))]);
        let export = self.nfs.export_path();
        let ops = [
            (OP_PUTROOTFH, Vec::new()),
            (
                OP_LOOKUP,
                opaque4(export.trim_start_matches('/').as_bytes()),
            ),
        ];
        self.ok(&ops);
        clientid
    }

    /// Ends the session, checking that every file handle was released
    fn finish(self) {
        self.mounted.finish();
    }
}

/// EXCHANGE_ID's arguments for a client `owner`, with SP4_NONE and an implementation id
fn exchange_id4(owner: &[u8], verifier: [u8; 8]) -> Vec<u8> {
    let mut a = Vec::new();
    a.put_fixed(&verifier);
    a.put_opaque(owner);
    a.put_u32(0);
    a.put_u32(0);
    a.put_u32(1);
    a.put_opaque(b"example.com");
    a.put_opaque(b"test");
    a.put_u64(0);
    a.put_u32(0);
    a
}

fn sequence_args(session: &[u8; 16], sequence: u32, cache: bool) -> Vec<u8> {
    let mut a = Vec::new();
    a.put_fixed(session);
    a.put_u32(sequence);
    // Slot 0, the highest in use
    a.put_u32(0);
    a.put_u32(0);
    a.put_bool(cache);
    a
}

/// The status of a COMPOUND's reply to `ops`, and what its last operation answered after its
/// status, checking that the others succeeded
fn compound_result(ops: &[(u32, Vec<u8>)], results: &[u8]) -> (u32, Vec<u8>) {
    let mut r = Reader::new(results);
    let status = r.u32().unwrap();
    assert_eq!(r.opaque(), Ok(&b"tag"[..]));
    let count = r.u32().unwrap();
    for i in 0..count {
        let op = r.u32().unwrap();
        let op_status = r.u32().unwrap();
        assert_eq!(op, ops[i as usize].0, "results of {ops:?}");
        if i + 1 == count {
            return (status, r.rest().to_vec());
        }
        assert_eq!(op_status, 0, "operation {op} failed");
        // The bodies of those that have one
        match op {
            OP_SEQUENCE => {
                r.fixed(16 + 20).unwrap();
            }
            OP_OPEN => {
                // stateid, change_info4, rflags, attrset and no delegation
                r.fixed(16 + 20 + 4).unwrap();
                for _ in 0..r.u32().unwrap() {
                    r.u32().unwrap();
                }
                r.u32().unwrap();
            }
            OP_READ => {
                r.bool().unwrap();
                r.opaque().unwrap();
            }
            OP_CREATE => {
                // change_info4 and attrset
                r.fixed(20).unwrap();
                for _ in 0..r.u32().unwrap() {
                    r.u32().unwrap();
                }
            }
            _ => {}
        }
    }
    (status, Vec::new())
}

#[test]
fn mount_and_the_pseudo_root() {
    let mut h = start(false);
    let clientid = h.session4();
    // The export is the pseudo-root's one entry, by its secret name
    let export = h.nfs.export_path();
    let name = export.trim_start_matches('/').to_owned();
    assert!(name.starts_with("export.") && name.len() > 20);
    let root = h.fh4(&[
        (OP_PUTROOTFH, Vec::new()),
        (OP_LOOKUP, opaque4(name.as_bytes())),
    ]);
    assert_eq!(node_of(&root), ROOT);
    let body = h.ok(&[
        (OP_PUTFH, opaque4(&root)),
        (OP_GETATTR, bits4(&[A_TYPE, A_FILEID, A_MODE])),
    ]);
    let mut r = Reader::new(&body);
    // The attributes asked for come back, in order: type, fileid, mode
    assert_eq!(
        (r.u32(), r.u32(), r.u32()),
        (Ok(2), Ok((1 << 1) | (1 << 20)), Ok(1 << 1))
    );
    let values = r.opaque().unwrap().to_vec();
    let mut v = Reader::new(&values);
    assert_eq!(v.u32(), Ok(NF4DIR));
    assert_eq!(v.u64(), Ok(1));
    assert_eq!(v.u32(), Ok(0o755));
    // Among the attributes supported, NFSv4.1's suppattr_exclcreat, in the third word
    let body = h.ok(&[(OP_PUTFH, opaque4(&root)), (OP_GETATTR, bits4(&[0]))]);
    let mut r = Reader::new(&body);
    assert_eq!((r.u32(), r.u32(), r.u32()), (Ok(1), Ok(1), Ok(4 + 3 * 4)));
    assert_eq!(r.u32(), Ok(3));
    r.u32().unwrap();
    r.u32().unwrap();
    assert_eq!(r.u32(), Ok(1 << (75 - 64)));
    // LOOKUPP from the root leads back to the pseudo-root, which may be read and searched,
    // not changed
    let pseudo = h.fh4(&[(OP_PUTFH, opaque4(&root)), (OP_LOOKUPP, Vec::new())]);
    // Without the server's key, which anyone may have
    assert_eq!(pseudo, [0; 8]);
    let body = h.ok(&[
        (OP_PUTROOTFH, Vec::new()),
        (OP_ACCESS, args(|a| a.put_u32(0x3f))),
    ]);
    assert_eq!(body, [0, 0, 0, 0x3f, 0, 0, 0, 0x23]);
    // NFSv4.0's RENEW is gone
    assert_eq!(
        h.status(&[(OP_RENEW, args(|a| a.put_u64(clientid)))]),
        10004
    );
    // A handle with another key is NFS4ERR_BADHANDLE
    let mut forged = root.clone();
    forged[15] ^= 1;
    assert_eq!(h.status(&[(OP_PUTFH, opaque4(&forged))]), BADHANDLE);
    h.finish();
}

#[test]
fn namespace_operations_reach_the_filesystem() {
    let mut h = start(false);
    h.session4();
    let root = fh(ROOT);

    // Directories, created with the mode asked for, then the current handle
    let ops = [
        (OP_PUTFH, opaque4(&root)),
        (OP_CREATE, create4(NF4DIR, &[], b"dir", Some(0o750))),
        (OP_GETATTR, bits4(&[A_TYPE, A_MODE])),
    ];
    let body = h.ok(&ops);
    assert_eq!(
        body[body.len() - 8..],
        [&NF4DIR.to_be_bytes()[..], &0o750u32.to_be_bytes()].concat()
    );
    let create_dir = [
        (OP_PUTFH, opaque4(&root)),
        (OP_CREATE, create4(NF4DIR, &[], b"dir", None)),
    ];
    assert_eq!(h.status(&create_dir), EXIST);
    let dir = h.lookup4(&root, "dir");
    assert_eq!(
        h.fh4(&[(OP_PUTFH, opaque4(&dir)), (OP_LOOKUPP, Vec::new())]),
        root
    );
    assert_eq!(
        h.status(&[(OP_PUTFH, opaque4(&root)), (OP_LOOKUP, opaque4(b"missing"))]),
        NOENT
    );

    // Symlinks, hard links and special files
    let ops = [
        (OP_PUTFH, opaque4(&dir)),
        (
            OP_CREATE,
            create4(NF4LNK, &opaque4(b"target"), b"link", None),
        ),
        (OP_READLINK, Vec::new()),
    ];
    assert_eq!(h.ok(&ops), opaque4(b"target"));
    let link = h.lookup4(&dir, "link");
    assert_eq!(h.attrs4(&link, &[A_TYPE]), NF4LNK.to_be_bytes());
    let ops = [
        (OP_PUTFH, opaque4(&dir)),
        (OP_CREATE, create4(NF4FIFO, &[], b"fifo", Some(0o600))),
        (OP_GETATTR, bits4(&[A_TYPE, A_MODE])),
    ];
    let body = h.ok(&ops);
    assert_eq!(
        body[body.len() - 8..],
        [&NF4FIFO.to_be_bytes()[..], &0o600u32.to_be_bytes()].concat()
    );
    let devices = args(|a| {
        a.put_u32(1);
        a.put_u32(2);
    });
    h.ok(&[
        (OP_PUTFH, opaque4(&dir)),
        (OP_CREATE, create4(NF4CHR, &devices, b"chr", Some(0o600))),
    ]);
    let chr = h.lookup4(&dir, "chr");
    assert_eq!(
        h.attrs4(&chr, &[A_TYPE, A_RAWDEV]),
        [NF4CHR, 1, 2].map(u32::to_be_bytes).concat()
    );
    // Regular files are made by OPEN
    let ops = [
        (OP_PUTFH, opaque4(&dir)),
        (OP_CREATE, create4(NF4REG, &[], b"reg", None)),
    ];
    assert_eq!(h.status(&ops), BADTYPE);
    let mut ops = two(&chr, &dir);
    ops.push((OP_LINK, opaque4(b"hard")));
    h.ok(&ops);
    assert_eq!(h.attrs4(&chr, &[A_NUMLINKS]), 2u32.to_be_bytes());

    // Listing a directory a page at a time, resuming at each page's last cookie. Neither "."
    // nor ".." is listed
    for i in 0..20 {
        let name = format!("d{i:02}");
        h.ok(&[
            (OP_PUTFH, opaque4(&root)),
            (OP_CREATE, create4(NF4DIR, &[], name.as_bytes(), None)),
        ]);
    }
    let mut names = Vec::new();
    let mut cookie = 0;
    let mut pages = 0;
    loop {
        let ops = [
            (OP_PUTFH, opaque4(&root)),
            (OP_READDIR, readdir4(cookie, 1000, &[A_FILEHANDLE])),
        ];
        let body = h.ok(&ops);
        pages += 1;
        let mut r = Reader::new(&body[8..]);
        let before = names.len();
        while r.bool().unwrap() {
            cookie = r.u64().unwrap();
            let name = String::from_utf8(r.opaque().unwrap().to_vec()).unwrap();
            // The handle asked for, which is the one LOOKUP gives
            assert_eq!(r.u32(), Ok(1));
            assert_eq!(r.u32(), Ok(1 << A_FILEHANDLE));
            let values = r.opaque().unwrap().to_vec();
            assert_eq!(
                Reader::new(&values).opaque().unwrap(),
                h.lookup4(&root, &name)
            );
            names.push(name);
        }
        assert!(names.len() > before);
        if r.bool().unwrap() {
            break;
        }
    }
    assert!(pages > 1);
    let mut expected: Vec<String> = (0..20).map(|i| format!("d{i:02}")).collect();
    expected.push("dir".to_string());
    assert_eq!(names, expected);
    // Too small for one entry: NFS4ERR_TOOSMALL
    let ops = [
        (OP_PUTFH, opaque4(&root)),
        (OP_READDIR, readdir4(0, 30, &[A_TYPE])),
    ];
    assert_eq!(h.status(&ops), TOOSMALL);

    // Renaming into another directory, which LOOKUPP then leads back to
    let mut ops = two(&root, &dir);
    ops.push((
        OP_RENAME,
        args(|a| {
            a.put_opaque(b"d00");
            a.put_opaque(b"moved");
        }),
    ));
    h.ok(&ops);
    let moved = h.lookup4(&dir, "moved");
    assert_eq!(
        h.fh4(&[(OP_PUTFH, opaque4(&moved)), (OP_LOOKUPP, Vec::new())]),
        dir
    );
    // REMOVE takes files and empty directories
    let remove = |name: &str| {
        vec![
            (OP_PUTFH, opaque4(&dir)),
            (OP_REMOVE, opaque4(name.as_bytes())),
        ]
    };
    let not_empty = vec![(OP_PUTFH, opaque4(&root)), (OP_REMOVE, opaque4(b"dir"))];
    assert_eq!(h.status(&not_empty), NOTEMPTY);
    for name in ["link", "fifo", "chr", "hard", "moved"] {
        h.ok(&remove(name));
    }
    h.ok(&not_empty);
    assert_eq!(
        h.status(&[(OP_PUTFH, opaque4(&root)), (OP_LOOKUP, opaque4(b"dir"))]),
        NOENT
    );

    // What the filesystem is: its statfs, and the name limit clients size their names by
    let values = h.attrs4(
        &root,
        &[
            A_FILES_TOTAL,
            A_MAXNAME,
            A_SPACE_AVAIL,
            A_SPACE_FREE,
            A_SPACE_TOTAL,
        ],
    );
    let mut v = Reader::new(&values);
    assert_eq!((v.u64(), v.u32()), (Ok(10), Ok(NAME_MAX)));
    assert_eq!(
        (v.u64(), v.u64(), v.u64()),
        (Ok(163_840), Ok(204_800), Ok(409_600))
    );
    h.finish();
}

#[test]
fn data_and_attributes_reach_the_filesystem() {
    let mut h = start(false);
    h.session4();
    let file = h.make_file("file", 0o644);
    // Written and read without an open, through the anonymous stateid
    let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
    let write = |stable: u32, data: &[u8]| {
        io4(&ANONYMOUS_STATEID, 0, |a| {
            a.put_u32(stable);
            a.put_opaque(data);
        })
    };
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_WRITE, write(0, &data))]);
    let mut r = Reader::new(&body);
    // count, UNSTABLE4, the verifier
    assert_eq!((r.u32(), r.u32()), (Ok(10_000), Ok(0)));
    let verifier = r.fixed(8).unwrap().to_vec();
    // Split at the session's max_write
    assert_eq!(h.counters.largest_write.load(Ordering::SeqCst), 4096);
    assert_eq!(h.counters.fsyncs.load(Ordering::SeqCst), 0);
    for (offset, eof) in [(0, false), (9000, true)] {
        let read = io4(&ANONYMOUS_STATEID, offset, |a| a.put_u32(5000));
        let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_READ, read)]);
        let mut r = Reader::new(&body);
        assert_eq!(r.bool(), Ok(eof));
        let end = (offset as usize + 5000).min(data.len());
        assert_eq!(r.opaque(), Ok(&data[offset as usize..end]));
    }
    // COMMIT reaches the filesystem's fsync, as does a stable write
    let commit = args(|a| {
        a.put_u64(0);
        a.put_u32(0);
    });
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_COMMIT, commit)]);
    assert_eq!(body, verifier);
    assert_eq!(h.counters.fsyncs.load(Ordering::SeqCst), 1);
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_WRITE, write(2, &[8]))]);
    assert_eq!(body[..8], [0, 0, 0, 1, 0, 0, 0, 2]);
    assert_eq!(h.counters.fsyncs.load(Ordering::SeqCst), 2);
    // ACCESS is the filesystem's own answer: no MODIFY or EXTEND without write bits. DELETE is
    // the directory's to decide, at REMOVE
    let readonly = h.make_file("readonly", 0o444);
    let body = h.ok(&[
        (OP_PUTFH, opaque4(&readonly)),
        (OP_ACCESS, args(|a| a.put_u32(0x3f))),
    ]);
    assert_eq!(body, [0x3f, 0x33].map(u32::to_be_bytes).concat());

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
    let mut a = Vec::new();
    a.put_fixed(&ANONYMOUS_STATEID);
    a.extend_from_slice(&bits4(&[
        A_SIZE,
        A_MODE,
        A_TIME_ACCESS_SET,
        A_TIME_MODIFY_SET,
    ]));
    a.put_opaque(&values);
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_SETATTR, a.clone())]);
    // The attributes set
    assert_eq!(
        body,
        bits4(&[A_SIZE, A_MODE, A_TIME_ACCESS_SET, A_TIME_MODIFY_SET])
    );
    // A size set without an open is a truncate, without a handle
    assert_eq!(h.counters.truncates_with_handle.load(Ordering::SeqCst), 0);
    let values = h.attrs4(&file, &[A_SIZE, A_MODE, A_TIME_ACCESS, A_TIME_MODIFY]);
    let mut v = Reader::new(&values);
    assert_eq!((v.u64(), v.u32()), (Ok(5), Ok(0o640)));
    assert_eq!((v.u64(), v.u32()), (Ok(1000), Ok(7)));
    assert_eq!((v.u64().map(|s| s as i64), v.u32()), (Ok(-1000), Ok(9)));
    // Nanoseconds beyond a second are not a time
    let at = a.len() - 4;
    a[at..].copy_from_slice(&1_000_000_000u32.to_be_bytes());
    assert_eq!(
        h.status(&[(OP_PUTFH, opaque4(&file)), (OP_SETATTR, a)]),
        INVAL
    );
    h.finish();
}

#[test]
fn compound_errors() {
    let mut h = start(false);
    // Outside a session, only what sets one up, and alone
    assert_eq!(h.status(&[(OP_PUTROOTFH, Vec::new())]), 10071);
    let ops = [
        (OP_DESTROY_SESSION, vec![0; 16]),
        (OP_PUTROOTFH, Vec::new()),
    ];
    assert_eq!(h.status(&ops), 10081);
    // An operation that is not one: NFS4ERR_OP_ILLEGAL, with OP_ILLEGAL as its result
    let mut a = Vec::new();
    a.put_opaque(b"tag");
    a.put_u32(1);
    a.put_u32(1);
    a.put_u32(99);
    h.xid += 1;
    let reply = rpc::answer(&h.nfs, &call_message(h.xid, NFS, 4, 1, &a)).unwrap();
    let (_, results) = accepted(&reply, h.xid);
    let illegal = 10044u32.to_be_bytes();
    assert_eq!(&results[..4], illegal);
    assert_eq!(&results[results.len() - 8..], [illegal, illegal].concat());
    // Minor versions other than 1, NFSv4.0 included
    let results = h.compound_raw(0, &[]);
    assert_eq!(&results[..4], 10021u32.to_be_bytes());

    let clientid = h.session4();
    // Once the mount is made, the client it was made with is the only one: no other owner, nor
    // the same one claiming to have restarted, which would drop what it holds
    h.nfs.seal();
    let ops = [(OP_EXCHANGE_ID, exchange_id4(b"another", [1; 8]))];
    assert_eq!(h.status(&ops), 1);
    let ops = [(OP_EXCHANGE_ID, exchange_id4(b"test client", [2; 8]))];
    assert_eq!(h.status(&ops), 1);
    let ops = [(OP_EXCHANGE_ID, exchange_id4(b"test client", [1; 8]))];
    let body = h.ok(&ops);
    assert_eq!(body[..8], clientid.to_be_bytes());
    // No current handle: NFS4ERR_NOFILEHANDLE
    assert_eq!(h.status(&[(OP_GETFH, Vec::new())]), 10020);
    // SEQUENCE only first
    let session = h.session.unwrap();
    let ops = [(OP_SEQUENCE, sequence_args(&session, 1, false))];
    assert_eq!(h.status(&ops), 10064);
    // Handles that are not this server's: too short, or with another key
    for handle in [
        &b"abc"[..],
        &[0, 0, 0, 0, 0, 0, 0, 1, 9, 9, 9, 9, 9, 9, 9, 9],
    ] {
        assert_eq!(h.status(&[(OP_PUTFH, opaque4(handle))]), BADHANDLE);
    }

    // A retransmission is answered from the slot, without running again
    let sequence = h.sequence4(true);
    let ops = [
        sequence,
        (OP_PUTROOTFH, Vec::new()),
        (OP_CREATE, create4(NF4DIR, &[], b"dir", None)),
    ];
    // The pseudo-root takes no directory
    let first = h.compound_raw(1, &ops);
    assert_eq!(compound_result(&ops, &first).0, ACCESS);
    let again = h.compound_raw(1, &ops);
    assert_eq!(again, first);
    // A large reply not asked to be cached is not, and its retransmission is not run again
    let big = h.make_file("big", 0o644);
    let write = io4(&ANONYMOUS_STATEID, 0, |a| {
        a.put_u32(2);
        a.put_opaque(&[7; 8192]);
    });
    h.ok(&[(OP_PUTFH, opaque4(&big)), (OP_WRITE, write)]);
    let sequence = h.sequence4(false);
    let read = io4(&ANONYMOUS_STATEID, 0, |a| a.put_u32(8192));
    let ops = [sequence, (OP_PUTFH, opaque4(&big)), (OP_READ, read)];
    let (status, body) = compound_result(&ops, &h.compound_raw(1, &ops));
    assert_eq!((status, body.len()), (0, 8 + 8192));
    let results = h.compound_raw(1, &ops);
    assert_eq!(compound_result(&ops, &results).0, 10068);
    // Sequence ids out of order, slots and sessions that are not
    let ops = [(OP_SEQUENCE, sequence_args(&session, h.sequence + 5, false))];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 10063);
    let ops = [(OP_SEQUENCE, sequence_args(&[7; 16], 1, false))];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 10052);
    let mut slot = sequence_args(&session, 1, false);
    slot[20..24].copy_from_slice(&99u32.to_be_bytes());
    let ops = [(OP_SEQUENCE, slot)];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 10053);

    // The client cannot go while its session is there; after DESTROY_SESSION it can
    let destroy = (OP_DESTROY_CLIENTID, args(|a| a.put_u64(clientid)));
    assert_eq!(h.status(&[destroy.clone()]), 10074);
    h.session = None;
    h.ok(&[(OP_DESTROY_SESSION, session.to_vec())]);
    let ops = [(OP_SEQUENCE, sequence_args(&session, h.sequence + 1, false))];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 10052);
    h.ok(&[destroy.clone()]);
    assert_eq!(h.status(&[destroy]), 10022);
    h.finish();
}

#[test]
fn the_server_is_the_mounts_alone() {
    let mut h = start(false);
    let root = fh(ROOT);
    // Another local user's client, with a session before the mount's
    let (_, other) = h.new_session4(b"another user");
    let mut sequence = 0;
    let mut as_other = |h: &mut Harness, ops: &[(u32, Vec<u8>)]| {
        sequence += 1;
        let mut all = vec![(OP_SEQUENCE, sequence_args(&other, sequence, false))];
        all.extend_from_slice(ops);
        compound_result(&all, &h.compound_raw(1, &all)).0
    };
    // The pseudo-root is anyone's, but its handle does not carry the key, and a handle that
    // does is refused to a client that is not the mount's, even before the mount is made
    let ops = [(OP_PUTROOTFH, Vec::new()), (OP_GETFH, Vec::new())];
    assert_eq!(as_other(&mut h, &ops), 0);
    assert_eq!(as_other(&mut h, &[(OP_PUTFH, opaque4(&root))]), BADHANDLE);
    // The mount's client looks the export up first: the server is its own. The other client's
    // session is gone, and no new client is taken
    let clientid = h.session4();
    assert_eq!(as_other(&mut h, &[(OP_PUTROOTFH, Vec::new())]), 10052);
    let ops = [(OP_EXCHANGE_ID, exchange_id4(b"another user", [2; 8]))];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 1);
    // The mount's client may look the export up again
    let name = h.nfs.export_path().trim_start_matches('/').to_owned();
    let ops = [
        (OP_PUTROOTFH, Vec::new()),
        (OP_LOOKUP, opaque4(name.as_bytes())),
    ];
    h.ok(&ops);
    // Its own EXCHANGE_ID, repeated, is still answered
    let body = h.ok(&[(OP_EXCHANGE_ID, exchange_id4(b"test client", [1; 8]))]);
    assert_eq!(body[..8], clientid.to_be_bytes());
    h.finish();

    // Whoever looks the export up first has it: the mount then fails, rather than be shared
    let mut h = start(false);
    let (_, first) = h.new_session4(b"another user");
    let name = h.nfs.export_path().trim_start_matches('/').to_owned();
    let ops = [
        (OP_SEQUENCE, sequence_args(&first, 1, false)),
        (OP_PUTROOTFH, Vec::new()),
        (OP_LOOKUP, opaque4(name.as_bytes())),
    ];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 0);
    let ops = [(OP_EXCHANGE_ID, exchange_id4(b"test client", [1; 8]))];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 1);
    h.finish();

    // Once the mount is made, no client can become its own, nor be taken
    let mut h = start(false);
    let (_, session) = h.new_session4(b"test client");
    h.nfs.seal();
    let ops = [(OP_EXCHANGE_ID, exchange_id4(b"another user", [1; 8]))];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 1);
    let ops = [
        (OP_SEQUENCE, sequence_args(&session, 1, false)),
        (OP_PUTROOTFH, Vec::new()),
        (OP_LOOKUP, opaque4(name.as_bytes())),
    ];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, NOENT);
    h.finish();
}

#[test]
fn edge_cases() {
    let mut h = start(false);
    h.session4();
    let file = h.make_file("file", 0o644);
    // Reading beyond where offsets reach: the end
    let read = io4(&ANONYMOUS_STATEID, u64::MAX - 10, |a| a.put_u32(100));
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_READ, read)]);
    assert_eq!(body, [0, 0, 0, 1, 0, 0, 0, 0]);
    // The invalid special stateid is not the anonymous one, nor is a stateid of no open
    let invalid = [&u32::MAX.to_be_bytes()[..], &[0; 12]].concat();
    for stateid in [
        invalid,
        [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0].to_vec(),
    ] {
        let read = io4(&stateid, 0, |a| a.put_u32(1));
        assert_eq!(
            h.status(&[(OP_PUTFH, opaque4(&file)), (OP_READ, read)]),
            BAD_STATEID
        );
    }

    // A reply asked to be kept that is larger than the session keeps: so the client knows
    let write = io4(&ANONYMOUS_STATEID, 0, |a| {
        a.put_u32(0);
        a.put_opaque(&[1; 70_000]);
    });
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_WRITE, write)]);
    let sequence = h.sequence4(true);
    let read = io4(&ANONYMOUS_STATEID, 0, |a| a.put_u32(70_000));
    let ops = [sequence, (OP_PUTFH, opaque4(&file)), (OP_READ, read)];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 10067);
    // A slot not yet used has no request to retransmit
    let session = h.session.unwrap();
    let mut first = sequence_args(&session, 0, false);
    first[20..28].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1]);
    let ops = [(OP_SEQUENCE, first)];
    assert_eq!(compound_result(&ops, &h.compound_raw(1, &ops)).0, 10063);
    h.finish();
}

#[test]
fn requests_carry_the_callers_ids() {
    let mut h = start(false);
    h.session4();
    let me = (me().uid, me().gid);
    let getattr = |h: &mut Harness, ids: Option<(u32, u32)>| {
        let mut ops = vec![h.sequence4(false)];
        ops.push((OP_PUTFH, opaque4(&fh(ROOT))));
        ops.push((OP_GETATTR, bits4(&[A_TYPE])));
        let results = h.compound_as(1, &ops, ids);
        compound_result(&ops, &results).0
    };
    // The session admits only the mounting user, as FUSE mounts do without allow_other: so
    // the caller's uid reached it
    assert_eq!(getattr(&mut h, Some(me)), 0);
    assert_eq!(
        getattr(&mut h, Some((me.0.wrapping_add(4242), me.1))),
        ACCESS
    );
    // A call without credentials is nobody's
    assert_eq!(getattr(&mut h, None), ACCESS);
    h.finish();
}

#[test]
fn names_are_checked() {
    let mut h = start(false);
    h.session4();
    let root = fh(ROOT);
    let mut status = |op: u32, args: Vec<u8>| h.status(&[(OP_PUTFH, opaque4(&root)), (op, args)]);
    let mkdir = |name: &[u8]| create4(NF4DIR, &[], name, None);
    // As the kernel never would: '/', NUL or nothing
    assert_eq!(status(OP_CREATE, mkdir(b"a/b")), BADNAME);
    assert_eq!(status(OP_CREATE, mkdir(b"a\0b")), BADNAME);
    assert_eq!(status(OP_CREATE, mkdir(b"")), INVAL);
    // NFSv4 has no "." or ".." to look up. As targets they get what POSIX says, not the
    // filesystem's say: they exist, and are not empty
    for name in [&b"."[..], b".."] {
        assert_eq!(status(OP_LOOKUP, opaque4(name)), BADNAME, "{name:?}");
        assert_eq!(status(OP_CREATE, mkdir(name)), EXIST, "{name:?}");
    }
    assert_eq!(status(OP_REMOVE, opaque4(b".")), INVAL);
    assert_eq!(status(OP_REMOVE, opaque4(b"..")), NOTEMPTY);
    // Longer than NAME_MAX
    assert_eq!(status(OP_CREATE, mkdir(&[b'x'; 256])), NAMETOOLONG);
    assert_eq!(status(OP_CREATE, mkdir(&[b'x'; 255])), 0);
    let mut ops = two(&root, &root);
    ops.push((
        OP_RENAME,
        args(|a| {
            a.put_opaque(b".");
            a.put_opaque(b"x");
        }),
    ));
    assert_eq!(h.status(&ops), INVAL);
    h.finish();
}

#[test]
fn read_only_refuses_changes() {
    let mut h = start(true);
    h.session4();
    let root = fh(ROOT);
    let ops = [
        (OP_PUTFH, opaque4(&root)),
        (OP_CREATE, create4(NF4DIR, &[], b"dir", None)),
    ];
    assert_eq!(h.status(&ops), ROFS);
    assert_eq!(
        h.status(&[(OP_PUTFH, opaque4(&root)), (OP_REMOVE, opaque4(b"dir"))]),
        ROFS
    );
    h.attrs4(&root, &[A_TYPE]);
    h.finish();
}

#[test]
fn idle_handles_are_released() {
    let mut h = start(false);
    h.session4();
    let file = h.make_file("f", 0o644);
    // The handle CREATE opened, released: answered before this later request is
    h.attrs4(&file, &[A_TYPE]);
    assert_eq!(h.counters.open.load(Ordering::SeqCst), 0);
    // I/O without an open, by the anonymous stateid, uses a handle kept here
    let write = io4(&ANONYMOUS_STATEID, 0, |a| {
        a.put_u32(2);
        a.put_opaque(b"x");
    });
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_WRITE, write)]);
    let read = io4(&ANONYMOUS_STATEID, 0, |a| a.put_u32(1));
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_READ, read)]);
    // One to read and one to write, kept for further use
    h.fuse.release_idle(Duration::from_secs(60));
    h.attrs4(&file, &[A_TYPE]);
    assert_eq!(h.counters.open.load(Ordering::SeqCst), 2);
    // Released once idle. The release is answered before this later request is
    h.fuse.release_idle(Duration::ZERO);
    h.attrs4(&file, &[A_TYPE]);
    assert_eq!(h.counters.open.load(Ordering::SeqCst), 0);
    h.finish();
}

#[test]
fn rpc_errors() {
    let h = start(false);
    let answer = |call: &[u8]| rpc::answer(&h.nfs, call).unwrap();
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
    h.finish();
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
    args(|a| {
        // seqid, share_access, share_deny, open_owner4
        a.put_u32(0);
        a.put_u32(access);
        a.put_u32(0);
        a.put_u64(clientid);
        a.put_opaque(owner);
        a.put_u32(u32::from(create.is_some()));
        if let Some((how, mode)) = create {
            a.put_u32(how);
            a.extend_from_slice(&mode4(Some(mode)));
        }
        match name {
            Some(name) => {
                a.put_u32(0);
                a.put_opaque(name);
            }
            None => a.put_u32(4),
        }
    })
}

fn close4(stateid: &[u8]) -> Vec<u8> {
    args(|a| {
        a.put_u32(0);
        a.put_fixed(stateid);
    })
}

/// A LOCKT of bytes 50..51 by `owner`
fn lockt4(file: &[u8], clientid: u64, owner: &[u8]) -> Ops {
    let mut a = Vec::new();
    // WRITE_LT
    a.put_u32(2);
    a.put_u64(50);
    a.put_u64(1);
    a.put_u64(clientid);
    a.put_opaque(owner);
    vec![(OP_PUTFH, opaque4(file)), (OP_LOCKT, a)]
}

/// LOCK's arguments: a write lock on `offset` for `length`, by a new lock-owner `owner` of the
/// open `stateid`
fn lock4(stateid: &[u8], clientid: u64, owner: &[u8], offset: u64, length: u64) -> Vec<u8> {
    args(|a| {
        // WRITE_LT, not a reclaim
        a.put_u32(2);
        a.put_bool(false);
        a.put_u64(offset);
        a.put_u64(length);
        // open_to_lock_owner4
        a.put_bool(true);
        a.put_u32(0);
        a.put_fixed(stateid);
        a.put_u32(0);
        a.put_u64(clientid);
        a.put_opaque(owner);
    })
}

impl Harness {
    /// Opens a file, returning the status and the open's stateid
    fn open4(&mut self, dir: &[u8], open: Vec<u8>) -> (u32, Vec<u8>) {
        let (status, body) = self.compound(&[(OP_PUTFH, opaque4(dir)), (OP_OPEN, open)]);
        (status, body.get(..16).unwrap_or_default().to_vec())
    }
}

#[test]
fn opens_and_locks() {
    let mut h = start(false);
    let clientid = h.session4();
    let root = fh(ROOT);
    // An open that creates, written and read through its stateid, then closed. Only POSIX
    // locks are promised: no confirmation, as in NFSv4.0
    let open = open_args(clientid, b"owner", 3, Some((0, 0o640)), Some(b"file"));
    let (status, body) = h.compound(&[(OP_PUTFH, opaque4(&root)), (OP_OPEN, open)]);
    assert_eq!(status, 0);
    let stateid = body[..16].to_vec();
    // rflags, after the change_info4
    assert_eq!(body[36..40], 4u32.to_be_bytes());
    let file = h.lookup4(&root, "file");
    let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
    let write = io4(&stateid, 0, |a| {
        // UNSTABLE4
        a.put_u32(0);
        a.put_opaque(&data);
    });
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_WRITE, write)]);
    assert_eq!(&body[..8], [0, 0, 0x27, 0x10, 0, 0, 0, 0]);
    let read = io4(&stateid, 9000, |a| a.put_u32(5000));
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_READ, read)]);
    let mut r = Reader::new(&body);
    assert_eq!((r.bool(), r.opaque()), (Ok(true), Ok(&data[9000..])));
    let mode = h.attrs4(&file, &[A_MODE]);
    assert_eq!(mode, 0o640u32.to_be_bytes());
    // A size set through the open is an ftruncate, which carries the open's handle
    let mut a = Vec::new();
    a.put_fixed(&stateid);
    a.extend_from_slice(&bits4(&[A_SIZE]));
    a.put_opaque(&10_000u64.to_be_bytes());
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_SETATTR, a)]);
    assert_eq!(h.counters.truncates_with_handle.load(Ordering::SeqCst), 1);

    // Byte-range locks, kept here as the filesystem has none
    let lock = lock4(&stateid, clientid, b"locker", 0, 100);
    let body = h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_LOCK, lock)]);
    let lock = body[..16].to_vec();
    // NFS4ERR_DENIED for another owner, not for the one holding it
    assert_eq!(h.status(&lockt4(&file, clientid, b"other")), 10010);
    assert_eq!(h.status(&lockt4(&file, clientid, b"locker")), 0);
    let mut a = Vec::new();
    a.put_u32(2);
    a.put_u32(0);
    a.put_fixed(&lock);
    a.put_u64(0);
    a.put_u64(u64::MAX);
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_LOCKU, a)]);
    assert_eq!(h.status(&lockt4(&file, clientid, b"other")), 0);
    // Lock offsets beyond FUSE's: NFS4ERR_BAD_RANGE
    let lock = lock4(&stateid, clientid, b"locker", u64::MAX - 1, 1);
    assert_eq!(
        h.status(&[(OP_PUTFH, opaque4(&file)), (OP_LOCK, lock)]),
        10042
    );

    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_CLOSE, close4(&stateid))]);
    // NFS4ERR_BAD_STATEID once closed
    let read = io4(&stateid, 0, |a| a.put_u32(1));
    assert_eq!(
        h.status(&[(OP_PUTFH, opaque4(&file)), (OP_READ, read)]),
        BAD_STATEID
    );
    // An open of the current file (CLAIM_FH), read and closed through the current stateid
    let open = open_args(clientid, b"owner", 1, None, None);
    let read = io4(&CURRENT_STATEID, 0, |a| a.put_u32(3));
    let body = h.ok(&[
        (OP_PUTFH, opaque4(&file)),
        (OP_OPEN, open.clone()),
        (OP_READ, read),
        (OP_CLOSE, close4(&CURRENT_STATEID)),
    ]);
    // The invalid stateid once closed
    assert_eq!(body, [&u32::MAX.to_be_bytes()[..], &[0; 12]].concat());
    // Without an operation before it to set one, the current stateid is NFS4ERR_BAD_STATEID
    let ops = [
        (OP_PUTFH, opaque4(&file)),
        (OP_CLOSE, close4(&CURRENT_STATEID)),
    ];
    assert_eq!(h.status(&ops), BAD_STATEID);
    // TEST_STATEID knows an open's stateid, and FREE_STATEID leaves it to CLOSE
    let (status, stateid) = h.open4(&file, open);
    assert_eq!(status, 0);
    let mut test = Vec::new();
    test.put_u32(2);
    test.put_fixed(&stateid);
    test.put_fixed(&[9; 16]);
    let body = h.ok(&[(OP_TEST_STATEID, test)]);
    assert_eq!(body, [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0x27, 0x29]);
    assert_eq!(h.status(&[(OP_FREE_STATEID, stateid.clone())]), 10037);
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_CLOSE, close4(&stateid))]);
    let open = open_args(clientid, b"owner", 1, None, Some(b"missing"));
    assert_eq!(h.open4(&root, open).0, NOENT);
    h.finish();
}

#[test]
fn opens_and_their_handles() {
    let mut h = start(false);
    let clientid = h.session4();
    let root = fh(ROOT);
    // A file created without write permission can still be written through the open that
    // created it, as a local open(O_CREAT) followed by write(2) can
    let create = open_args(clientid, b"owner", 2, Some((1, 0o444)), Some(b"file"));
    let (status, stateid) = h.open4(&root, create.clone());
    assert_eq!(status, 0);
    assert_eq!(h.open4(&root, create).0, EXIST);
    let file = h.lookup4(&root, "file");
    let write = io4(&stateid, 0, |a| {
        a.put_u32(2);
        a.put_opaque(&[7; 10]);
    });
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_WRITE, write)]);
    // Through the handle written through
    assert_eq!(h.counters.fsyncs.load(Ordering::SeqCst), 1);
    // Others are refused by the filesystem, which owns the mode
    let open = open_args(clientid, b"other", 2, None, Some(b"file"));
    assert_eq!(h.open4(&root, open).0, ACCESS);
    // A stateid is for the file it was opened for
    let read = io4(&stateid, 0, |a| a.put_u32(1));
    assert_eq!(
        h.status(&[(OP_PUTFH, opaque4(&root)), (OP_READ, read)]),
        BAD_STATEID
    );
    assert_eq!(
        h.status(&[
            (OP_PUTFH, opaque4(&root)),
            (
                OP_OPEN,
                open_args(clientid, b"owner", 3, Some((0, 0o644)), Some(b"a/b"))
            ),
        ]),
        BADNAME
    );
    h.ok(&[(OP_PUTFH, opaque4(&file)), (OP_CLOSE, close4(&stateid))]);

    // An open upgraded from reading to both: the old handle is released with the open, as a
    // READ may still be using it
    let file = h.make_file("shared", 0o644);
    let read = open_args(clientid, b"owner", 1, None, Some(b"shared"));
    let (status, stateid) = h.open4(&root, read);
    assert_eq!(status, 0);
    let both = open_args(clientid, b"owner", 3, None, Some(b"shared"));
    let (status, upgraded) = h.open4(&root, both);
    // The same open, a later seqid
    assert_eq!((status, &upgraded[4..]), (0, &stateid[4..]));
    h.attrs4(&file, &[A_TYPE]);
    assert_eq!(h.counters.open.load(Ordering::SeqCst), 2);

    // The client cannot go while its session is there; after DESTROY_SESSION it can, and the
    // open it held is released
    let destroy = (OP_DESTROY_CLIENTID, args(|a| a.put_u64(clientid)));
    let session = h.session.take().unwrap();
    h.ok(&[(OP_DESTROY_SESSION, session.to_vec())]);
    h.ok(&[destroy]);
    // The releases are posted: answered before this later request is
    h.fuse.getattr(ROOT).unwrap();
    assert_eq!(h.counters.open.load(Ordering::SeqCst), 0);
    h.finish();
}

#[test]
fn read_only_refuses_opens_that_change() {
    let mut h = start(true);
    let clientid = h.session4();
    let root = fh(ROOT);
    let create = open_args(clientid, b"owner", 1, Some((0, 0o644)), Some(b"file"));
    assert_eq!(h.open4(&root, create).0, ROFS);
    let write = open_args(clientid, b"owner", 2, None, Some(b"file"));
    assert_eq!(h.open4(&root, write).0, ROFS);
    // Reading is not a change
    let read = open_args(clientid, b"owner", 1, None, Some(b"file"));
    assert_eq!(h.open4(&root, read).0, NOENT);
    h.finish();
}
