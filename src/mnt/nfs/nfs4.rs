//! NFSv4.1 (RFC 8881): COMPOUND and the operations a client needs to mount and use one
//! filesystem, answered with FUSE requests.
//!
//! Each COMPOUND but those setting up a session starts with SEQUENCE, whose slot remembers the
//! last reply, so that a retransmitted request is answered again rather than run twice. Other
//! state is kept in its simplest form: client ids never expire, and there are no delegations,
//! callbacks or pNFS. OPEN and CLOSE map onto FUSE open and release. Byte-range locks go to
//! the filesystem's getlk and setlk, or to a table kept here when it has none.
//!
//! Other local users can connect too. The root is a pseudo-filesystem whose one entry, the
//! export, has a name made up for the server, and the first client to look it up is the
//! mount's: the server then belongs to it alone. Every other client and session is dropped,
//! no new client is taken, and handles of the filesystem work only in the mount's sessions.
//! Those handles carry a key made up for the server, which the pseudo-root's does not, and
//! client and session ids are random: so no one else can name a file, nor ask for the replies
//! a session keeps. Someone who reads the export's name, which `mount_nfs`'s arguments show,
//! and looks it up first makes the mount fail, rather than share it.
//!
//! This module has COMPOUND and the operations on names and data; [`session`] has clients,
//! sessions and their reply cache, [`attr`] file attributes, and [`state`] opens and locks.

mod attr;
mod session;
mod state;
#[cfg(test)]
mod test;

use std::fmt::Write as _;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use log::debug;
use log::warn;
use parking_lot::Mutex;
use zerocopy::IntoBytes;

use super::MAX_IO;
use super::fuse::DirEntry;
use super::fuse::Fuse;
use super::fuse::ROOT;
use super::fuse::S_IFDIR;
use super::fuse::S_IFMT;
use super::fuse::as_caller;
use super::rpc::AuthSys;
use super::rpc::MAX_RECORD;
use super::rpc::Program;
use super::rpc::Refused;
use super::rpc::SLOW_CALL;
use super::transport::Caller;
use super::xdr;
use super::xdr::Reader;
use super::xdr::Writer;
use crate::ll::flags::fattr_flags::FattrFlags;
use crate::ll::fuse_abi::fuse_link_in;
use crate::ll::fuse_abi::fuse_mkdir_in;
use crate::ll::fuse_abi::fuse_opcode;
use attr::NF4BLK;
use attr::NF4CHR;
use attr::NF4DIR;
use attr::NF4FIFO;
use attr::NF4LNK;
use attr::NF4SOCK;
use attr::bitmap;
use attr::put_bitmap;
use attr::setattr_in;
use attr::settable;
use session::SESSIONLESS;
use session::Sequenced;
use session::SlotGuard;
use state::State;

/// The largest offset FUSE carries: its offsets are signed
const OFFSET_MAX: u64 = i64::MAX as u64;
/// The node id of the pseudo-root, which no FUSE node has
const PSEUDO: u64 = 0;
/// The pseudo-root's file handle, which unlike the others does not carry the server's key:
/// whoever can connect may have it
const PSEUDO_HANDLE: [u8; 8] = [0; 8];

// ACCESS bits
const ACCESS4_READ: u32 = 0x1;
const ACCESS4_LOOKUP: u32 = 0x2;
const ACCESS4_EXECUTE: u32 = 0x20;

// Operations: those answered, by number
const OP_ACCESS: u32 = 3;
const OP_CLOSE: u32 = 4;
const OP_COMMIT: u32 = 5;
const OP_CREATE: u32 = 6;
const OP_DELEGRETURN: u32 = 8;
const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_LOCK: u32 = 12;
const OP_LOCKT: u32 = 13;
const OP_LOCKU: u32 = 14;
const OP_LOOKUP: u32 = 15;
const OP_LOOKUPP: u32 = 16;
const OP_OPEN: u32 = 18;
const OP_OPEN_DOWNGRADE: u32 = 21;
const OP_PUTFH: u32 = 22;
const OP_PUTPUBFH: u32 = 23;
const OP_PUTROOTFH: u32 = 24;
const OP_READ: u32 = 25;
const OP_READDIR: u32 = 26;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_RESTOREFH: u32 = 31;
const OP_SAVEFH: u32 = 32;
const OP_SECINFO: u32 = 33;
const OP_SETATTR: u32 = 34;
const OP_WRITE: u32 = 38;
const OP_BACKCHANNEL_CTL: u32 = 40;
const OP_BIND_CONN_TO_SESSION: u32 = 41;
const OP_EXCHANGE_ID: u32 = 42;
const OP_CREATE_SESSION: u32 = 43;
const OP_DESTROY_SESSION: u32 = 44;
const OP_FREE_STATEID: u32 = 45;
const OP_SECINFO_NO_NAME: u32 = 52;
const OP_SEQUENCE: u32 = 53;
const OP_TEST_STATEID: u32 = 55;
const OP_DESTROY_CLIENTID: u32 = 57;
const OP_RECLAIM_COMPLETE: u32 = 58;
const OP_ILLEGAL: u32 = 10044;

// nfsstat4
const NFS4_OK: u32 = 0;
const NFS4ERR_PERM: u32 = 1;
const NFS4ERR_NOENT: u32 = 2;
const NFS4ERR_IO: u32 = 5;
const NFS4ERR_NXIO: u32 = 6;
const NFS4ERR_ACCESS: u32 = 13;
const NFS4ERR_EXIST: u32 = 17;
const NFS4ERR_XDEV: u32 = 18;
const NFS4ERR_NOTDIR: u32 = 20;
const NFS4ERR_ISDIR: u32 = 21;
const NFS4ERR_INVAL: u32 = 22;
const NFS4ERR_FBIG: u32 = 27;
const NFS4ERR_NOSPC: u32 = 28;
const NFS4ERR_ROFS: u32 = 30;
const NFS4ERR_MLINK: u32 = 31;
const NFS4ERR_NAMETOOLONG: u32 = 63;
const NFS4ERR_NOTEMPTY: u32 = 66;
const NFS4ERR_DQUOT: u32 = 69;
const NFS4ERR_STALE: u32 = 70;
const NFS4ERR_BADHANDLE: u32 = 10001;
const NFS4ERR_BAD_COOKIE: u32 = 10003;
const NFS4ERR_NOTSUPP: u32 = 10004;
const NFS4ERR_TOOSMALL: u32 = 10005;
const NFS4ERR_BADTYPE: u32 = 10007;
const NFS4ERR_DELAY: u32 = 10008;
const NFS4ERR_DENIED: u32 = 10010;
const NFS4ERR_NOFILEHANDLE: u32 = 10020;
const NFS4ERR_MINOR_VERS_MISMATCH: u32 = 10021;
const NFS4ERR_STALE_CLIENTID: u32 = 10022;
const NFS4ERR_BAD_STATEID: u32 = 10025;
const NFS4ERR_NOT_SAME: u32 = 10027;
const NFS4ERR_SYMLINK: u32 = 10029;
const NFS4ERR_RESTOREFH: u32 = 10030;
const NFS4ERR_ATTRNOTSUPP: u32 = 10032;
const NFS4ERR_NO_GRACE: u32 = 10033;
const NFS4ERR_BADXDR: u32 = 10036;
const NFS4ERR_LOCKS_HELD: u32 = 10037;
const NFS4ERR_BADOWNER: u32 = 10039;
const NFS4ERR_BADNAME: u32 = 10041;
const NFS4ERR_BAD_RANGE: u32 = 10042;
const NFS4ERR_OP_ILLEGAL: u32 = 10044;
const NFS4ERR_BADSESSION: u32 = 10052;
const NFS4ERR_BADSLOT: u32 = 10053;
const NFS4ERR_SEQ_MISORDERED: u32 = 10063;
const NFS4ERR_SEQUENCE_POS: u32 = 10064;
const NFS4ERR_REP_TOO_BIG: u32 = 10066;
const NFS4ERR_REP_TOO_BIG_TO_CACHE: u32 = 10067;
const NFS4ERR_RETRY_UNCACHED_REP: u32 = 10068;
const NFS4ERR_TOO_MANY_OPS: u32 = 10070;
const NFS4ERR_OP_NOT_IN_SESSION: u32 = 10071;
const NFS4ERR_CLIENTID_BUSY: u32 = 10074;
const NFS4ERR_NOT_ONLY_OP: u32 = 10081;

/// How an operation failed
#[derive(Debug)]
enum Error {
    Garbage,
    Errno(i32),
    Status(u32),
    /// NFS4ERR_DENIED, with the LOCK4denied that says by what
    Denied(Vec<u8>),
}

impl From<xdr::Garbage> for Error {
    fn from(_: xdr::Garbage) -> Self {
        Error::Garbage
    }
}

impl From<i32> for Error {
    fn from(errno: i32) -> Self {
        Error::Errno(errno)
    }
}

type Result<T = ()> = std::result::Result<T, Error>;

/// What a COMPOUND's operations leave for those after them
#[derive(Debug, Default)]
struct Ctx {
    current: Option<u64>,
    saved: Option<u64>,
    /// The current stateid, which the special stateid {1, 0} stands for, and the saved one
    stateid: Option<u64>,
    saved_stateid: Option<u64>,
    /// The client of the session that SEQUENCE named
    clientid: Option<u64>,
    /// The session and slot SEQUENCE took, and whether the client asked for the reply to be
    /// cached
    slot: Option<([u8; 16], u32, bool)>,
    /// The largest reply the session takes, and keeps
    max_response: Option<usize>,
    max_cached: usize,
}

impl Ctx {
    fn current(&self) -> Result<u64> {
        self.current.ok_or(Error::Status(NFS4ERR_NOFILEHANDLE))
    }

    /// The current handle, which must not be the pseudo-root's
    fn file(&self) -> Result<u64> {
        match self.current()? {
            PSEUDO => Err(Error::Status(NFS4ERR_ACCESS)),
            node => Ok(node),
        }
    }

    /// The client of the session, or the one an operation names outside of one
    fn client(&self, named: u64) -> u64 {
        self.clientid.unwrap_or(named)
    }

    /// Decodes a stateid: None for the anonymous and read-bypass ones. Of the other special
    /// stateids, the current one stands for the one the last operation left, and the invalid
    /// one, as any other, is NFS4ERR_BAD_STATEID
    fn stateid(&self, a: &mut Reader<'_>) -> Result<Option<u64>> {
        let seqid = a.u32()?;
        let other = a.fixed(12)?;
        let zeros = other.iter().all(|b| *b == 0);
        let ones = other.iter().all(|b| *b == 0xff);
        match (seqid, zeros, ones) {
            (0, true, _) | (u32::MAX, _, true) => Ok(None),
            (1, true, _) => self
                .stateid
                .map(Some)
                .ok_or(Error::Status(NFS4ERR_BAD_STATEID)),
            (_, true, _) | (_, _, true) => Err(Error::Status(NFS4ERR_BAD_STATEID)),
            // Those made here: an id, then zeros
            _ if other[8..] != [0; 4] => Err(Error::Status(NFS4ERR_BAD_STATEID)),
            _ => Ok(Some(u64::from_be_bytes(
                other[..8].try_into().expect("8 bytes"),
            ))),
        }
    }
}

/// Answers NFSv4.1 calls for one FUSE session
#[derive(Debug)]
pub(crate) struct Nfs4 {
    fuse: Fuse,
    read_only: bool,
    key: [u8; 8],
    verifier: [u8; 8],
    /// The export's name under the pseudo-root
    export: Vec<u8>,
    /// No client can become the mount's any more: the mount has been made
    sealed: AtomicBool,
    /// The filesystem answered getlk or setlk with ENOSYS, so locks are kept here
    local_locks: AtomicBool,
    state: Mutex<State>,
}

// A WRITE of MAX_IO, with its headers, fits a record
const _: () = assert!(MAX_IO as usize + 4096 <= MAX_RECORD);

/// Whom calls without AUTH_SYS credentials act as
#[cfg(target_os = "macos")]
const NOBODY: Caller = Caller {
    uid: u32::MAX - 1,
    gid: u32::MAX - 1,
};
#[cfg(not(target_os = "macos"))]
const NOBODY: Caller = Caller {
    uid: 65534,
    gid: 65534,
};

impl Program for Nfs4 {
    const PROGRAM: u32 = 100003;
    const VERSION: u32 = 4;

    /// NULL or COMPOUND, whose FUSE requests carry the caller's ids. Calls naming no one are
    /// nobody's
    fn call(
        &self,
        procedure: u32,
        args: &[u8],
        caller: Option<AuthSys>,
    ) -> std::result::Result<Vec<u8>, Refused> {
        let caller = caller.map_or(NOBODY, |c| Caller {
            uid: c.uid,
            gid: c.gid,
        });
        as_caller(Some(caller), || match procedure {
            0 => Ok(Vec::new()),
            1 => self.compound(args).map_err(|_| Refused::Garbage),
            _ => Err(Refused::NoProcedure),
        })
    }
}

impl Nfs4 {
    /// A server for `fuse`, whose export is named `name` and a secret made up for it
    pub(crate) fn new(fuse: Fuse, read_only: bool, name: &str) -> Self {
        let secret = random::<12>().iter().fold(String::new(), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        });
        let export = if name.is_empty() {
            secret
        } else {
            format!("{name}.{secret}")
        };
        Self {
            fuse,
            read_only,
            key: random(),
            verifier: random(),
            export: export.into_bytes(),
            sealed: AtomicBool::new(false),
            local_locks: AtomicBool::new(false),
            state: Mutex::default(),
        }
    }

    /// What every file handle ends with, for tests to make handles of their own
    #[cfg(test)]
    pub(crate) fn handle_key(&self) -> [u8; 8] {
        self.key
    }

    /// The path `mount_nfs` mounts
    pub(crate) fn export_path(&self) -> String {
        format!("/{}", String::from_utf8_lossy(&self.export))
    }

    /// Once the mount is made: no client can become the mount's any more, if none has. Serving
    /// only, the mount is someone else's to make
    #[cfg_attr(fuser_nfs_serve_only, allow(dead_code))]
    pub(crate) fn seal(&self) {
        self.sealed.store(true, Ordering::SeqCst);
    }

    fn compound(&self, args: &[u8]) -> xdr::Result<Vec<u8>> {
        let a = &mut Reader::new(args);
        let tag = a.opaque()?.to_vec();
        let minor = a.u32()?;
        let count = a.u32()?;
        let mut results = Vec::new();
        let mut done = 0u32;
        let mut status = NFS4_OK;
        let mut c = Ctx::default();
        let mut uncached = false;
        let mut ops = Vec::new();
        let started = Instant::now();
        // Frees the slot taken should answering panic, which would otherwise keep it busy
        let mut guard = SlotGuard {
            nfs: self,
            slot: None,
        };
        if minor != 1 {
            status = NFS4ERR_MINOR_VERS_MISMATCH;
        }
        for i in 0..count {
            if status != NFS4_OK {
                break;
            }
            let op = match a.u32() {
                Ok(op) => op,
                Err(_) => {
                    status = NFS4ERR_BADXDR;
                    break;
                }
            };
            ops.push(op);
            let known = (OP_ACCESS..=OP_RECLAIM_COMPLETE).contains(&op);
            let start = results.len();
            results.put_u32(if known { op } else { OP_ILLEGAL });
            results.put_u32(NFS4_OK);
            done += 1;
            let result = if !known {
                Err(Error::Status(NFS4ERR_OP_ILLEGAL))
            } else if op == OP_SEQUENCE && i > 0 {
                Err(Error::Status(NFS4ERR_SEQUENCE_POS))
            } else if op == OP_SEQUENCE {
                match self.sequence(a, &mut results, count, &mut c) {
                    Ok(Sequenced::Replay(reply)) => return Ok(reply),
                    Ok(Sequenced::Uncached) => {
                        uncached = true;
                        Ok(())
                    }
                    Ok(Sequenced::New) => Ok(()),
                    Err(err) => Err(err),
                }
            } else if i == 0 && !SESSIONLESS.contains(&op) {
                Err(Error::Status(NFS4ERR_OP_NOT_IN_SESSION))
            } else if i == 0 && count > 1 {
                Err(Error::Status(NFS4ERR_NOT_ONLY_OP))
            } else if uncached {
                // A retransmission whose reply was not kept: it is not run again
                Err(Error::Status(NFS4ERR_RETRY_UNCACHED_REP))
            } else {
                self.op(op, a, &mut results, &mut c)
            };
            if let (Ok(()), Some((id, slotid, _))) = (&result, c.slot) {
                guard.slot.get_or_insert((id, slotid));
            }
            // The status, tag and count before the results, with room for the RPC's header
            let size = 12 + tag.len().next_multiple_of(4) + results.len() + 64;
            let result = match result {
                Ok(()) if c.max_response.is_some_and(|max| size > max) => {
                    Err(Error::Status(NFS4ERR_REP_TOO_BIG))
                }
                // A reply the client asked to be kept must fit what the session keeps
                Ok(()) if c.slot.is_some_and(|slot| slot.2) && size > c.max_cached => {
                    Err(Error::Status(NFS4ERR_REP_TOO_BIG_TO_CACHE))
                }
                result => result,
            };
            if let Err(err) = result {
                let (code, extra) = match err {
                    Error::Garbage => (NFS4ERR_BADXDR, Vec::new()),
                    Error::Errno(errno) => (errno_status(errno), Vec::new()),
                    Error::Status(code) => (code, Vec::new()),
                    Error::Denied(denied) => (NFS4ERR_DENIED, denied),
                };
                results.truncate(start + 4);
                results.put_u32(code);
                results.extend_from_slice(&extra);
                // SETATTR answers with the attributes it set even when it fails: none here
                if op == OP_SETATTR {
                    results.put_u32(0);
                }
                status = code;
            }
        }
        let took = started.elapsed();
        if took > SLOW_CALL {
            warn!("NFSv4 COMPOUND {ops:?} took {took:?}: status {status}");
        } else {
            debug!("NFSv4 COMPOUND {ops:?}: status {status}");
        }
        let mut out = Vec::new();
        out.put_u32(status);
        out.put_opaque(&tag);
        out.put_u32(done);
        out.extend_from_slice(&results);
        guard.slot = None;
        if let Some((session, slot, cache)) = c.slot {
            self.finish(session, slot, cache, &out);
        }
        Ok(out)
    }

    fn op(&self, op: u32, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &mut Ctx) -> Result {
        let modifies = matches!(
            op,
            OP_CREATE | OP_LINK | OP_REMOVE | OP_RENAME | OP_SETATTR | OP_WRITE
        );
        if self.read_only && modifies {
            return Err(Error::Status(NFS4ERR_ROFS));
        }
        match op {
            OP_PUTROOTFH | OP_PUTPUBFH => {
                c.current = Some(PSEUDO);
                c.stateid = None;
            }
            OP_PUTFH => {
                let node = self.handle(a)?;
                // Only the mount's client may use the filesystem
                if node != PSEUDO && !self.is_bound(c.clientid) {
                    return Err(Error::Status(NFS4ERR_BADHANDLE));
                }
                c.current = Some(node);
                c.stateid = None;
            }
            OP_GETFH => self.put_handle(out, c.current()?),
            OP_SAVEFH => {
                c.saved = Some(c.current()?);
                c.saved_stateid = c.stateid;
            }
            OP_RESTOREFH => {
                c.current = Some(c.saved.ok_or(Error::Status(NFS4ERR_RESTOREFH))?);
                c.stateid = c.saved_stateid;
            }
            OP_LOOKUP => {
                let name = name4(a.opaque()?, Name::Lookup)?;
                let dir = c.current()?;
                if dir == PSEUDO {
                    if name != self.export.as_slice() {
                        return Err(Error::Status(NFS4ERR_NOENT));
                    }
                    self.bind(c.clientid)?;
                    c.current = Some(ROOT);
                } else {
                    c.current = Some(self.fuse.lookup(dir, name)?.nodeid);
                }
            }
            OP_LOOKUPP => {
                c.current = Some(match c.current()? {
                    PSEUDO => return Err(Error::Status(NFS4ERR_NOENT)),
                    ROOT => PSEUDO,
                    node => self.fuse.resolve(node, b"..")?,
                });
            }
            OP_GETATTR => {
                let request = bitmap(a)?;
                self.put_fattr(out, c.current()?, &request)?;
            }
            OP_ACCESS => {
                let access = a.u32()?;
                let granted = match c.current()? {
                    // The pseudo-root may be read and searched, not changed
                    PSEUDO => access & (ACCESS4_READ | ACCESS4_LOOKUP | ACCESS4_EXECUTE),
                    node => self.fuse.granted_access(node, access)?,
                };
                // supported: every bit asked about is answered
                out.put_u32(access);
                out.put_u32(granted);
            }
            OP_READLINK => {
                let target = self.fuse.call(fuse_opcode::FUSE_READLINK, c.file()?, &[])?;
                out.put_opaque(&target);
            }
            OP_READ => self.read(a, out, c)?,
            OP_WRITE => self.write(a, out, c)?,
            OP_COMMIT => {
                a.u64()?;
                a.u32()?;
                self.commit(c.file()?)?;
                out.put_fixed(&self.verifier);
            }
            OP_CREATE => self.create(a, out, c)?,
            OP_REMOVE => {
                let name = name4(a.opaque()?, Name::Rmdir)?;
                let dir = c.file()?;
                let entry = self.fuse.lookup(dir, name)?;
                let opcode = if entry.attr.mode & S_IFMT == S_IFDIR {
                    fuse_opcode::FUSE_RMDIR
                } else {
                    fuse_opcode::FUSE_UNLINK
                };
                self.fuse.call(opcode, dir, &[name, b"\0"])?;
                put_change_info(out);
            }
            OP_RENAME => {
                let from = name4(a.opaque()?, Name::Rename)?;
                let to = name4(a.opaque()?, Name::Rename)?;
                let from_dir = c.saved.ok_or(Error::Status(NFS4ERR_NOFILEHANDLE))?;
                let to_dir = c.file()?;
                if from_dir == PSEUDO {
                    return Err(Error::Status(NFS4ERR_ACCESS));
                }
                self.fuse.rename(from_dir, from, to_dir, to)?;
                put_change_info(out);
                put_change_info(out);
            }
            OP_LINK => {
                let name = name4(a.opaque()?, Name::Create)?;
                let node = c.saved.ok_or(Error::Status(NFS4ERR_NOFILEHANDLE))?;
                let arg = fuse_link_in { oldnodeid: node };
                self.fuse.make(
                    fuse_opcode::FUSE_LINK,
                    c.file()?,
                    &[arg.as_bytes(), name, b"\0"],
                )?;
                put_change_info(out);
            }
            OP_SETATTR => {
                let id = c.stateid(a)?;
                let attrs = settable(a)?;
                let node = c.file()?;
                if let Some(mut arg) = setattr_in(&attrs.sattr, false) {
                    // A size set through an open for writing is an ftruncate: the
                    // filesystem is told the handle, as it may allow what the file's mode
                    // would not
                    if let Some((fh, flags)) = self.open_of(id, node)? {
                        if attrs.sattr.size.is_some() && flags & libc::O_ACCMODE != libc::O_RDONLY {
                            arg.fh = fh;
                            arg.valid |= FattrFlags::FATTR_FH.bits();
                        }
                    }
                    self.fuse.setattr(node, &arg)?;
                }
                put_bitmap(out, &attrs.mask);
            }
            OP_READDIR => self.readdir(a, out, c.current()?)?,
            OP_SECINFO | OP_SECINFO_NO_NAME => {
                let node = c.current()?;
                if op == OP_SECINFO {
                    a.opaque()?;
                } else if a.u32()? == 1 && node == PSEUDO {
                    // SECINFO_STYLE4_PARENT of the pseudo-root
                    return Err(Error::Status(NFS4ERR_NOENT));
                }
                // AUTH_SYS only
                out.put_u32(1);
                out.put_u32(1);
                // Both consume the current handle
                c.current = None;
            }
            OP_EXCHANGE_ID => self.exchange_id(a, out)?,
            OP_CREATE_SESSION => self.create_session(a, out)?,
            OP_DESTROY_SESSION => self.destroy_session(a)?,
            OP_BIND_CONN_TO_SESSION => self.bind_conn_to_session(a, out)?,
            OP_BACKCHANNEL_CTL => self.backchannel_ctl(a)?,
            OP_DESTROY_CLIENTID => self.destroy_clientid(a)?,
            // There is nothing to reclaim
            OP_RECLAIM_COMPLETE => {
                a.bool()?;
            }
            OP_TEST_STATEID => self.test_stateid(a, out)?,
            OP_FREE_STATEID => self.free_stateid(a, c)?,
            OP_OPEN => self.open(a, out, c)?,
            OP_OPEN_DOWNGRADE => self.open_downgrade(a, out, c)?,
            OP_CLOSE => self.close(a, out, c)?,
            OP_LOCK => self.lock(a, out, c)?,
            OP_LOCKT => self.lockt(a, c)?,
            OP_LOCKU => self.locku(a, out, c)?,
            OP_DELEGRETURN => {
                // There are no delegations to return
                c.stateid(a)?;
                return Err(Error::Status(NFS4ERR_BAD_STATEID));
            }
            // NFSv4.0's client and open confirmation, which sessions replace, and what needs
            // named attributes, delegations or pNFS
            _ => return Err(Error::Status(NFS4ERR_NOTSUPP)),
        }
        Ok(())
    }
    /// Decodes a file handle: the pseudo-root's, or a node id and then this server's key
    fn handle(&self, a: &mut Reader<'_>) -> Result<u64> {
        let data = a.opaque()?;
        if data == PSEUDO_HANDLE {
            return Ok(PSEUDO);
        }
        match (data.get(..8), data.get(8..)) {
            (Some(node), Some(key)) if key == self.key => {
                match u64::from_be_bytes(node.try_into().expect("8 bytes")) {
                    PSEUDO => Err(Error::Status(NFS4ERR_BADHANDLE)),
                    node => Ok(node),
                }
            }
            _ => Err(Error::Status(NFS4ERR_BADHANDLE)),
        }
    }

    fn put_handle(&self, out: &mut Vec<u8>, node: u64) {
        if node == PSEUDO {
            out.put_opaque(&PSEUDO_HANDLE);
        } else {
            out.put_opaque(&[&node.to_be_bytes()[..], &self.key].concat());
        }
    }

    /// Syncs a file through each handle opened to write it, which is where a filesystem may
    /// hold what was written; or through one kept here, for writes made without an open
    fn commit(&self, node: u64) -> Result {
        let writable = self.writable_handles(node);
        for fh in &writable {
            self.fuse.fsync_with(node, *fh)?;
        }
        if writable.is_empty() {
            self.fuse.fsync(node)?;
        }
        Ok(())
    }

    fn read(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &Ctx) -> Result {
        let node = c.file()?;
        let id = c.stateid(a)?;
        let offset = a.u64()?;
        let count = a.u32()?.min(MAX_IO);
        // Beyond where FUSE's signed offsets reach, no file has data
        if offset > OFFSET_MAX {
            self.open_of(id, node)?;
            out.put_bool(true);
            out.put_opaque(&[]);
            return Ok(());
        }
        let (data, eof) = match self.open_of(id, node)? {
            Some((fh, flags)) if flags & libc::O_ACCMODE != libc::O_WRONLY => {
                self.fuse.read_with(node, fh, flags, offset, count)?
            }
            _ => self.fuse.read(node, offset, count)?,
        };
        out.put_bool(eof);
        out.put_opaque(&data);
        Ok(())
    }

    fn write(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &Ctx) -> Result {
        let node = c.file()?;
        let id = c.stateid(a)?;
        let offset = a.u64()?;
        let stable = a.u32()?;
        let data = a.opaque()?;
        let through = match self.open_of(id, node)? {
            Some((fh, flags)) if flags & libc::O_ACCMODE != libc::O_RDONLY => {
                self.fuse.write_with(node, fh, flags, offset, data)?;
                Some(fh)
            }
            _ => {
                self.fuse.write(node, offset, data)?;
                None
            }
        };
        // UNSTABLE4, or FILE_SYNC4 once the filesystem has synced what was written, through
        // the handle it was written through
        let committed = if stable == 0 {
            0
        } else {
            match through {
                Some(fh) => self.fuse.fsync_with(node, fh)?,
                None => self.fuse.fsync(node)?,
            }
            2
        };
        out.put_u32(data.len() as u32);
        out.put_u32(committed);
        out.put_fixed(&self.verifier);
        Ok(())
    }

    fn create(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, c: &mut Ctx) -> Result {
        let kind = a.u32()?;
        let target = if kind == NF4LNK {
            Some(a.opaque()?)
        } else {
            None
        };
        let rdev = if kind == NF4BLK || kind == NF4CHR {
            let (major, minor) = (a.u32()?, a.u32()?);
            // u32 on Linux, i32 on macOS
            libc::makedev(major as _, minor as _) as u32
        } else {
            0
        };
        let name = name4(a.opaque()?, Name::Create)?;
        let attrs = settable(a)?;
        let dir = c.file()?;
        let mode = attrs
            .sattr
            .mode
            .unwrap_or(if kind == NF4DIR { 0o755 } else { 0o644 })
            & 0o7777;
        let entry = match kind {
            NF4DIR => {
                let arg = fuse_mkdir_in { mode, umask: 0 };
                self.fuse
                    .make(fuse_opcode::FUSE_MKDIR, dir, &[arg.as_bytes(), name, b"\0"])?
            }
            NF4LNK => self.fuse.make(
                fuse_opcode::FUSE_SYMLINK,
                dir,
                &[name, b"\0", target.unwrap_or_default(), b"\0"],
            )?,
            NF4BLK | NF4CHR | NF4SOCK | NF4FIFO => {
                let kind_bits = match kind {
                    NF4BLK => 0o060000,
                    NF4CHR => 0o020000,
                    NF4SOCK => 0o140000,
                    _ => 0o010000,
                };
                self.fuse.mknod(dir, name, kind_bits | mode, rdev)?
            }
            // Regular files are made by OPEN
            _ => return Err(Error::Status(NFS4ERR_BADTYPE)),
        };
        if kind != NF4LNK {
            if let Some(arg) = setattr_in(&attrs.sattr, true) {
                self.fuse.setattr(entry.nodeid, &arg)?;
            }
        }
        c.current = Some(entry.nodeid);
        put_change_info(out);
        put_bitmap(out, &attrs.mask);
        Ok(())
    }

    fn readdir(&self, a: &mut Reader<'_>, out: &mut Vec<u8>, dir: u64) -> Result {
        let cookie = a.u64()?;
        a.fixed(8)?;
        // dircount is a hint; maxcount bounds the reply
        a.u32()?;
        let maxcount = a.u32()? as usize;
        let request = bitmap(a)?;
        out.put_fixed(&[0; 8]);
        if dir == PSEUDO {
            // The export is not listed: it is looked up by name
            out.put_bool(false);
            out.put_bool(true);
            return Ok(());
        }
        // Cookies 1 and 2 are reserved, so FUSE offsets are shifted past them
        let offset = match cookie {
            0 => 0,
            1 | 2 => return Err(Error::Status(NFS4ERR_BAD_COOKIE)),
            cookie => cookie - 2,
        };
        // status, verifier, the list's end and eof
        let fixed = 4 + 8 + 4 + 4;
        let mut estimate = fixed;
        // NFSv4 lists neither "." nor "..", which clients make up themselves
        let dots = |name: &[u8]| name == b"." || name == b"..";
        let (entries, mut eof) = self.fuse.read_dir(dir, offset, |name| {
            if dots(name) {
                return true;
            }
            // Room for the name and its attributes, to stop listing early
            estimate += 4 + 8 + 4 + name.len().next_multiple_of(4) + 200;
            estimate <= maxcount
        })?;
        let start = out.len();
        let mut listed = 0;
        let started = Instant::now();
        for DirEntry { name, cookie } in &entries {
            if dots(name) {
                continue;
            }
            // Looking each entry up may take long: the client asks again for the rest
            if listed > 0 && started.elapsed() > READDIR_BUDGET {
                eof = false;
                break;
            }
            // Cookies 0 to 2 are not the client's to resume at: past the last FUSE offsets
            // that leave room for them, the listing cannot go on
            let Some(cookie) = cookie.checked_add(2) else {
                warn!("NFSv4 READDIR: the filesystem's directory offset {cookie} is too large");
                return Err(Error::Status(NFS4ERR_IO));
            };
            let mut entry = Vec::new();
            entry.put_bool(true);
            entry.put_u64(cookie);
            entry.put_opaque(name);
            match self.fuse.lookup(dir, name) {
                Ok(found) => self.put_fattr_of(&mut entry, found.nodeid, &found.attr, &request)?,
                // Gone since it was listed
                Err(_) => continue,
            }
            if fixed + (out.len() - start) + entry.len() > maxcount {
                eof = false;
                break;
            }
            out.extend_from_slice(&entry);
            listed += 1;
        }
        if listed == 0 && !eof {
            return Err(Error::Status(NFS4ERR_TOOSMALL));
        }
        out.put_bool(false);
        out.put_bool(eof);
        Ok(())
    }
}

/// How long a listing may spend looking its entries up before it answers with those it has:
/// clients give up on calls that take seconds
const READDIR_BUDGET: Duration = Duration::from_millis(100);

/// The longest name taken, as Linux's and macOS's NAME_MAX
const NAME_MAX: usize = 255;

/// What a name in a request is for, which decides what "." and ".." get
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name {
    Lookup,
    Create,
    Rmdir,
    Rename,
}

/// A name from a request (a component4), checked as the kernel would before passing it on: not
/// empty, without '/' or NUL, and no longer than NAME_MAX. NFSv4 has no "." or ".." entries to
/// look up; as targets they get what POSIX says, rather than reaching the filesystem, which
/// might act on the parent. A REMOVE's "." and ".." are directories
fn name4(name: &[u8], name_use: Name) -> Result<&[u8]> {
    if name.is_empty() {
        return Err(Error::Status(NFS4ERR_INVAL));
    }
    let dot = name == b".";
    let dots = dot || name == b"..";
    if name.contains(&b'/') || name.contains(&0) || (dots && name_use == Name::Lookup) {
        return Err(Error::Status(NFS4ERR_BADNAME));
    }
    if name.len() > NAME_MAX {
        return Err(Error::Status(NFS4ERR_NAMETOOLONG));
    }
    if !dots {
        return Ok(name);
    }
    Err(Error::Errno(match name_use {
        Name::Lookup | Name::Rename => libc::EINVAL,
        Name::Create => libc::EEXIST,
        Name::Rmdir if dot => libc::EINVAL,
        Name::Rmdir => libc::ENOTEMPTY,
    }))
}

/// The status for an errno. NFSv4 has one for most of what a filesystem would reply; the rest
/// become NFS4ERR_IO
fn errno_status(errno: i32) -> u32 {
    match errno {
        libc::EPERM => NFS4ERR_PERM,
        libc::ENOENT => NFS4ERR_NOENT,
        libc::ENXIO | libc::ENODEV => NFS4ERR_NXIO,
        libc::EACCES => NFS4ERR_ACCESS,
        libc::EEXIST => NFS4ERR_EXIST,
        libc::EXDEV => NFS4ERR_XDEV,
        libc::ENOTDIR => NFS4ERR_NOTDIR,
        libc::EISDIR => NFS4ERR_ISDIR,
        libc::EINVAL => NFS4ERR_INVAL,
        libc::EFBIG => NFS4ERR_FBIG,
        libc::ENOSPC => NFS4ERR_NOSPC,
        libc::EROFS => NFS4ERR_ROFS,
        libc::EMLINK => NFS4ERR_MLINK,
        libc::ENAMETOOLONG => NFS4ERR_NAMETOOLONG,
        libc::ENOTEMPTY => NFS4ERR_NOTEMPTY,
        libc::EDQUOT => NFS4ERR_DQUOT,
        libc::ESTALE => NFS4ERR_STALE,
        libc::ELOOP => NFS4ERR_SYMLINK,
        libc::ENOSYS | libc::ENOTSUP => NFS4ERR_NOTSUPP,
        // The same number elsewhere
        #[cfg(target_os = "macos")]
        libc::EOPNOTSUPP => NFS4ERR_NOTSUPP,
        _ => NFS4ERR_IO,
    }
}

/// Bytes from the system's random source, which does not fail for so few
fn random<const N: usize>() -> [u8; N] {
    const { assert!(N <= 256) };
    let mut bytes = [0; N];
    // getentropy, which musl's libc does not declare; getrandom fills up to 256 bytes at once
    // SAFETY: the buffer is N bytes long
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let filled = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), N, 0) } == N as isize;
    // SAFETY: the buffer is N bytes long
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let filled = unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), N) } == 0;
    assert!(filled, "the system's random source failed");
    bytes
}

fn put_stateid(out: &mut Vec<u8>, seqid: u32, id: u64) {
    out.put_u32(seqid);
    out.put_fixed(&[&id.to_be_bytes()[..], &[0; 4]].concat());
}

/// change_info4 that says nothing: not atomic, so the client looks again
fn put_change_info(out: &mut Vec<u8>) {
    out.put_bool(false);
    out.put_u64(0);
    out.put_u64(0);
}
