//! NFSv4.1 (RFC 8881): COMPOUND and the operations a client needs to mount and use one
//! filesystem, answered with FUSE requests.
//!
//! Each COMPOUND but those setting up a session starts with SEQUENCE, whose slot remembers the
//! last reply, so that a retransmitted request is answered again rather than run twice. Where
//! the macOS client does not keep to the protocol's rules for slots, the server follows the
//! client: see `slots::Slot`. Other state is kept in its simplest form: client ids never
//! expire, and there are no delegations, callbacks or pNFS. OPEN and CLOSE map onto FUSE open
//! and release. Byte-range locks go to the filesystem's getlk and setlk, or to a table that
//! `Fuse` keeps when it has none.
//!
//! The server's root is a pseudo-filesystem whose one entry, the export, is the filesystem's
//! root. The export is named after the filesystem, which the mount table then shows.
//!
//! Whoever can connect is a client, and is served as one: the server's socket is where only
//! the user running the filesystem can reach it.
//!
//! This module has COMPOUND, which runs each operation through the table in [`Nfs4::dispatch`], and
//! the operations on filehandles. The others are in:
//! - [`session`]: clients, sessions and each slot's reply cache;
//! - [`names`]: LOOKUP, CREATE, REMOVE, RENAME, LINK, READDIR and READLINK;
//! - [`attr`]: GETATTR, SETATTR and ACCESS;
//! - [`data`]: READ, WRITE and COMMIT;
//! - [`open`]: OPEN, OPEN_DOWNGRADE and CLOSE;
//! - [`lock`]: LOCK, LOCKT and LOCKU.
//!
//! [`state`] has what the server keeps between calls, and [`proto`] the protocol's numbers.

mod attr;
mod data;
mod lock;
mod names;
mod open;
mod proto;
mod session;
mod slots;
mod state;
#[cfg(test)]
mod test;

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use log::debug;
use log::warn;
use parking_lot::Condvar;
use parking_lot::Mutex;

use super::MAX_IO;
use super::fuse::Fuse;
use super::fuse::PendingCall;
use super::fuse::S_IFDIR;
use super::fuse::S_IFLNK;
use super::fuse::S_IFREG;
use super::fuse::as_caller;
use super::fuse::within_call;
use super::random;
use super::rpc::AuthSys;
use super::rpc::CallError;
use super::rpc::CallKey;
use super::rpc::MAX_RECORD;
use super::rpc::Program;
use super::rpc::SLOW_CALL;
use super::transport::Caller;
use super::xdr;
use super::xdr::Reader;
use super::xdr::Writer;
use open::Open;
use proto::*;
use session::PRIORITY_OPERATIONS;
use session::SESSIONLESS;
use slots::SlotGuard;
use slots::TakenSlot;
use slots::UNPLACED;
use slots::request_digest;
use state::State;

/// What clients are told the lease lasts, in seconds. A client renews it twice in that time,
/// while it has a session slot free, which shows it that the server is still there. One that
/// lets it run out is still served, and is forgotten only to make room for another client
pub(crate) const LEASE_TIME: u32 = 90;
/// The largest offset FUSE carries: its offsets are signed
const OFFSET_MAX: u64 = i64::MAX as u64;
/// The node id of the pseudo-root, which no FUSE node has
const PSEUDO_ROOT: u64 = 0;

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

/// How an operation ended, if not with its results
#[derive(Debug)]
enum Error {
    /// Arguments that do not decode: NFS4ERR_BADXDR
    BadXdr,
    /// The filesystem's answer
    Errno(i32),
    Status(Status),
    /// NFS4ERR_DENIED, with the LOCK4denied that says by what
    Denied(Vec<u8>),
    /// Not a failure: SEQUENCE found the request to be a retransmission, which is answered
    /// with the reply kept from the first time
    Replay(Vec<u8>),
}

impl From<xdr::DecodeError> for Error {
    fn from(_: xdr::DecodeError) -> Self {
        Error::BadXdr
    }
}

impl From<i32> for Error {
    fn from(errno: i32) -> Self {
        Error::Errno(errno)
    }
}

impl From<Status> for Error {
    fn from(status: Status) -> Self {
        Error::Status(status)
    }
}

type Result<T = ()> = std::result::Result<T, Error>;

/// What a COMPOUND's operations leave for those after them
#[derive(Debug, Default)]
struct Context {
    /// The current filehandle's node, and the saved one's
    current: Option<u64>,
    saved: Option<u64>,
    /// The current stateid, which the special stateid {1, 0} stands for, and the saved one
    stateid: Option<u64>,
    saved_stateid: Option<u64>,
    /// The client of the session that SEQUENCE named
    clientid: Option<u64>,
    /// The slot SEQUENCE took
    slot: Option<TakenSlot>,
    /// SEQUENCE found a retransmission whose reply was not kept
    retry_uncached: bool,
    /// What tells the request from every other, for SEQUENCE to know a retransmission by
    request_digest: u64,
    /// Where the request came among those read for its slot: see `Nfs4::place_request`
    place: u64,
    /// What a reply is, in bytes, besides its operations' results
    reply_overhead: usize,
    /// The call, which SEQUENCE has its slot remember, for a later request on the slot to give
    /// it up
    call: Arc<PendingCall>,
    /// The opens OPEN made, which are ended should the client give the call up: it never
    /// learns of them, so would never close them
    new_opens: Vec<u64>,
    /// The opens CLOSE ended, whose handles are released once the COMPOUND is done, as under
    /// knfsd the current filehandle holds its file: macOS's client asks for a file's
    /// attributes after CLOSE, which a filesystem that frees a removed file as it is released
    /// would answer with ENOENT
    closed: Vec<Open>,
}

impl Context {
    /// The current filehandle's node
    fn current(&self) -> Result<u64> {
        Ok(self.current.ok_or(NFS4ERR_NOFILEHANDLE)?)
    }

    /// The current filehandle's node, which must not be the pseudo-root
    fn file(&self) -> Result<u64> {
        match self.current()? {
            PSEUDO_ROOT => Err(NFS4ERR_ACCESS.into()),
            node => Ok(node),
        }
    }

    /// The saved filehandle's node, which must not be the pseudo-root
    fn saved_file(&self) -> Result<u64> {
        match self.saved.ok_or(NFS4ERR_NOFILEHANDLE)? {
            PSEUDO_ROOT => Err(NFS4ERR_ACCESS.into()),
            node => Ok(node),
        }
    }

    /// Makes a filehandle the client gave the current one, which comes with no stateid
    fn set_current(&mut self, node: u64) {
        self.current = Some(node);
        self.stateid = None;
    }

    /// The client of the session, or the one an operation names outside of one
    fn client(&self, named: u64) -> u64 {
        self.clientid.unwrap_or(named)
    }

    /// Decodes a stateid: None for the anonymous and read-bypass ones. Of the other special
    /// stateids, the current one stands for the one the last operation left, and the invalid
    /// one, as any other, is NFS4ERR_BAD_STATEID
    fn stateid(&self, args: &mut Reader<'_>) -> Result<Option<u64>> {
        let seqid = args.u32()?;
        let other = args.fixed(12)?;
        let all_zeros = other.iter().all(|byte| *byte == 0);
        let all_ones = other.iter().all(|byte| *byte == 0xff);
        match (seqid, all_zeros, all_ones) {
            (0, true, _) | (u32::MAX, _, true) => Ok(None),
            (1, true, _) => Ok(Some(self.stateid.ok_or(NFS4ERR_BAD_STATEID)?)),
            (_, true, _) | (_, _, true) => Err(NFS4ERR_BAD_STATEID.into()),
            // Those made here: an id, then zeros
            _ if other[8..] != [0; 4] => Err(NFS4ERR_BAD_STATEID.into()),
            _ => Ok(Some(u64::from_be_bytes(
                other[..8].try_into().expect("8 bytes"),
            ))),
        }
    }

    /// Decodes a stateid that must be one made here, not a special one
    fn regular_stateid(&self, args: &mut Reader<'_>) -> Result<u64> {
        Ok(self.stateid(args)?.ok_or(NFS4ERR_BAD_STATEID)?)
    }
}

/// Answers NFSv4.1 calls for one FUSE session
#[derive(Debug)]
pub(crate) struct Nfs4 {
    fuse: Fuse,
    read_only: bool,
    /// What the write verifier starts as, which tells this server from one that ran before it
    verifier: [u8; 8],
    /// The export's name under the pseudo-root
    export: Vec<u8>,
    state: Mutex<State>,
    /// Told when a slot's request is answered, or given up on for another, and when another
    /// is read for a slot whose request a retransmission waits for
    slot_changed: Condvar,
    /// `READDIR_BUDGET` and `READDIR_LIMIT`, but in tests, which set their own
    readdir_budget: Duration,
    readdir_limit: Duration,
}

impl Program for Nfs4 {
    const PROGRAM: u32 = 100003;
    const VERSION: u32 = 4;

    /// NULL or COMPOUND, whose FUSE requests carry the caller's ids. Calls naming no one are
    /// nobody's, as are ids of all ones: in a FUSE request those stand for no id at all, which
    /// a filesystem takes to be the kernel's own
    fn call(
        &self,
        procedure: u32,
        args: &[u8],
        caller: Option<AuthSys>,
        place: u64,
    ) -> std::result::Result<Vec<u8>, CallError> {
        let known_id = |id: u32, nobody: u32| if id == u32::MAX { nobody } else { id };
        let caller = caller.map_or(NOBODY, |credentials| Caller {
            uid: known_id(credentials.uid, NOBODY.uid),
            gid: known_id(credentials.gid, NOBODY.gid),
        });
        let call = Arc::new(PendingCall::default());
        as_caller(caller, || {
            within_call(call.clone(), || match procedure {
                0 => Ok(Vec::new()),
                1 => self
                    .compound(args, caller, call, place)
                    .map_err(|_| CallError::GarbageArgs),
                _ => Err(CallError::NoProcedure),
            })
        })
    }

    /// A COMPOUND is placed among the requests read for the slot it names: see
    /// `Nfs4::place_request`
    fn arrived(&self, procedure: u32, args: &[u8]) -> (u64, Option<CallKey>) {
        match procedure {
            1 => self.place_request(args),
            _ => (UNPLACED, None),
        }
    }

    /// NULL, and a COMPOUND of one operation that the server's own state answers, without the
    /// filesystem: such as SEQUENCE alone, with which a client renews its lease. A client
    /// whose other calls all wait on the filesystem thus does not take the server for gone,
    /// unless they hold every slot, so that it cannot send the renewal
    fn is_priority(&self, procedure: u32, args: &[u8]) -> bool {
        let is_priority_compound = || -> xdr::Result<bool> {
            let args = &mut Reader::new(args);
            // The tag and minor version
            args.opaque()?;
            args.u32()?;
            Ok(args.u32()? == 1 && PRIORITY_OPERATIONS.contains(&args.u32()?))
        };
        match procedure {
            0 => true,
            1 => is_priority_compound().unwrap_or(false),
            _ => false,
        }
    }
}

impl Nfs4 {
    /// A server for `fuse`, whose export is named `export`
    pub(crate) fn new(fuse: Fuse, read_only: bool, export: &str) -> Self {
        Self {
            fuse,
            read_only,
            verifier: random(),
            export: export.as_bytes().to_vec(),
            state: Mutex::default(),
            slot_changed: Condvar::new(),
            readdir_budget: names::READDIR_BUDGET,
            readdir_limit: names::READDIR_LIMIT,
        }
    }

    /// The path `mount_nfs` mounts
    pub(crate) fn export_path(&self) -> String {
        format!("/{}", String::from_utf8_lossy(&self.export))
    }

    /// COMPOUND: runs operations in order, each on what those before it left, until one fails
    fn compound(
        &self,
        request: &[u8],
        caller: Caller,
        call: Arc<PendingCall>,
        place: u64,
    ) -> xdr::Result<Vec<u8>> {
        self.apply_invalidations();
        let args = &mut Reader::new(request);
        let tag = args.opaque()?;
        let minor = args.u32()?;
        let count = args.u32()?;
        let started = Instant::now();
        let mut context = Context {
            request_digest: request_digest(caller, request),
            place,
            reply_overhead: reply_overhead(tag),
            call,
            ..Context::default()
        };
        // Whether the session takes a reply of these results and `extra`
        let reply_fits = |context: &Context, results: &[u8], extra: usize| {
            let size = context.reply_overhead + results.len() + extra;
            context
                .slot
                .map_or(Ok(()), |slot| slot.check_reply_size(size))
        };
        // Gives back the slot SEQUENCE takes, even should answering panic
        let mut slot = SlotGuard::new(self);
        let mut ops = Vec::new();
        let mut results = Vec::new();
        let mut status = if minor == 1 {
            NFS4_OK
        } else {
            NFS4ERR_MINOR_VERS_MISMATCH
        };
        while status == NFS4_OK && (ops.len() as u32) < count {
            let Ok(op) = args.u32() else {
                status = NFS4ERR_BADXDR;
                break;
            };
            let position = ops.len() as u32;
            ops.push(op);
            // Each result is the operation, its status, and what it answered
            let start = results.len();
            results.put_u32(if is_operation(op) { op } else { OP_ILLEGAL });
            results.put_u32(NFS4_OK.0);
            // A change is not made unless the session takes its answer: the client could
            // not be told that it was
            let max_reply = max_mutating_reply(op);
            // One the client gave up on begins no more: see `Fuse::give_up`
            let result = if context.call.is_given_up() {
                Err(Error::Errno(libc::EINTR))
            } else {
                reply_fits(&context, &results, max_reply.unwrap_or(0))
            }
            .and_then(|()| self.run(op, position, count, args, &mut results, &mut context));
            slot.taken = context.slot;
            let failure = match result.and_then(|()| reply_fits(&context, &results, 0)) {
                Ok(()) => {
                    let reply_size = results.len() - start - 8;
                    debug_assert!(
                        max_reply.is_none_or(|max_reply| reply_size <= max_reply),
                        "{op}"
                    );
                    continue;
                }
                Err(Error::Replay(reply)) => return Ok(reply),
                Err(failure) => failure,
            };
            // A failed operation answers with its status alone, but for these
            results.truncate(start + 4);
            status = match &failure {
                Error::BadXdr => NFS4ERR_BADXDR,
                Error::Errno(errno) => status_of_errno(op, *errno),
                Error::Status(status) => *status,
                Error::Denied(_) => NFS4ERR_DENIED,
                Error::Replay(_) => unreachable!("answered above"),
            };
            results.put_u32(status.0);
            if let Error::Denied(denied) = &failure {
                results.extend_from_slice(denied);
            }
            // SETATTR says which attributes it set: none
            if op == OP_SETATTR {
                results.put_u32(0);
            }
        }
        drop(std::mem::take(&mut context.closed));
        let (status, elapsed) = (status.0, started.elapsed());
        if elapsed > SLOW_CALL {
            warn!("NFSv4 COMPOUND {ops:?} took {elapsed:?}: status {status}");
        } else {
            debug!("NFSv4 COMPOUND {ops:?}: status {status}");
        }
        let mut reply = Vec::new();
        reply.put_u32(status);
        reply.put_opaque(tag);
        reply.put_u32(ops.len() as u32);
        reply.extend_from_slice(&results);
        // The client gave the call up if another request took its slot meanwhile, or was read
        // for it: see `Nfs4::place_request`
        if slot.finish(&reply) || context.call.is_given_up() {
            self.end_new_opens(&context.new_opens);
        }
        Ok(reply)
    }

    /// Has clients drop what they cached of what the filesystem's notifications invalidated,
    /// as the kernel drops it: they are told by the change attribute, and see it within the
    /// time they cache attributes for
    fn apply_invalidations(&self) {
        let invalidated = self.fuse.take_invalidated();
        if invalidated.nodes.is_empty() && !invalidated.all {
            return;
        }
        let mut state = self.state.lock();
        if invalidated.all {
            state.drop_all_cached_data();
        }
        for node in invalidated.nodes {
            state.drop_cached_data(node);
        }
    }

    /// Runs the operation at `position` of a COMPOUND of `count`. In a session, SEQUENCE comes
    /// first, and only there. Outside of one, a COMPOUND is a single operation, one of those
    /// that set sessions up
    fn run(
        &self,
        op: u32,
        position: u32,
        count: u32,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        if !is_operation(op) {
            return Err(NFS4ERR_OP_ILLEGAL.into());
        }
        match (op, position) {
            (OP_SEQUENCE, 0) => self.sequence(args, out, count, context),
            (OP_SEQUENCE, _) => Err(NFS4ERR_SEQUENCE_POS.into()),
            (_, 0) if !SESSIONLESS.contains(&op) => Err(NFS4ERR_OP_NOT_IN_SESSION.into()),
            (_, 0) if count > 1 => Err(NFS4ERR_NOT_ONLY_OP.into()),
            // A retransmission whose reply was not kept is not run again
            _ if context.retry_uncached => Err(NFS4ERR_RETRY_UNCACHED_REP.into()),
            _ => self.dispatch(op, args, out, context),
        }
    }

    /// Runs one operation: decodes its arguments from `args` and encodes its results onto `out`
    fn dispatch(
        &self,
        op: u32,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        // COMMIT among them: there is nothing written to commit
        let modifies = matches!(
            op,
            OP_CREATE | OP_LINK | OP_REMOVE | OP_RENAME | OP_SETATTR | OP_WRITE | OP_COMMIT
        );
        if self.read_only && modifies {
            return Err(NFS4ERR_ROFS.into());
        }
        match op {
            // Filehandles
            OP_PUTROOTFH | OP_PUTPUBFH => self.putrootfh(context),
            OP_PUTFH => self.putfh(args, context),
            OP_GETFH => self.getfh(out, context),
            OP_SAVEFH => self.savefh(context),
            OP_RESTOREFH => self.restorefh(context),
            OP_SECINFO | OP_SECINFO_NO_NAME => self.secinfo(op, args, out, context),
            // Names
            OP_LOOKUP => self.lookup(args, context),
            OP_LOOKUPP => self.lookupp(context),
            OP_CREATE => self.create(args, out, context),
            OP_REMOVE => self.remove(args, out, context),
            OP_RENAME => self.rename(args, out, context),
            OP_LINK => self.link(args, out, context),
            OP_READDIR => self.readdir(args, out, context),
            OP_READLINK => self.readlink(out, context),
            // Attributes
            OP_GETATTR => self.getattr(args, out, context),
            OP_SETATTR => self.setattr(args, out, context),
            OP_ACCESS => self.access(args, out, context),
            // Data
            OP_READ => self.read(args, out, context),
            OP_WRITE => self.write(args, out, context),
            OP_COMMIT => self.commit(args, out, context),
            // Opens and locks
            OP_OPEN => self.open(args, out, context),
            OP_OPEN_DOWNGRADE => self.open_downgrade(args, out, context),
            OP_CLOSE => self.close(args, out, context),
            OP_LOCK => self.lock(args, out, context),
            OP_LOCKT => self.lockt(args, context),
            OP_LOCKU => self.locku(args, out, context),
            OP_TEST_STATEID => self.test_stateid(args, out),
            OP_FREE_STATEID => self.free_stateid(args, context),
            OP_DELEGRETURN => self.delegreturn(args, context),
            // Clients and sessions
            OP_EXCHANGE_ID => self.exchange_id(args, out),
            OP_CREATE_SESSION => self.create_session(args, out),
            OP_DESTROY_SESSION => self.destroy_session(args),
            OP_BIND_CONN_TO_SESSION => self.bind_conn_to_session(args, out),
            OP_BACKCHANNEL_CTL => self.backchannel_ctl(args),
            OP_DESTROY_CLIENTID => self.destroy_clientid(args),
            OP_RECLAIM_COMPLETE => self.reclaim_complete(args),
            // The rest: NFSv4.0's client and open confirmation, which sessions replace, what
            // needs named attributes, delegations or pNFS, and VERIFY and NVERIFY, which the
            // macOS client sends only for named attributes
            _ => Err(NFS4ERR_NOTSUPP.into()),
        }
    }
}

/// Filehandles: the current one, which most operations act on, and the saved one
impl Nfs4 {
    /// PUTROOTFH, and PUTPUBFH: the pseudo-root
    fn putrootfh(&self, context: &mut Context) -> Result {
        context.set_current(PSEUDO_ROOT);
        Ok(())
    }

    /// PUTFH. A filehandle is its node's id, which for the pseudo-root is `PSEUDO_ROOT`
    fn putfh(&self, args: &mut Reader<'_>, context: &mut Context) -> Result {
        let node: [u8; 8] = args.opaque()?.try_into().map_err(|_| NFS4ERR_BADHANDLE)?;
        context.set_current(u64::from_be_bytes(node));
        Ok(())
    }

    fn getfh(&self, out: &mut Vec<u8>, context: &Context) -> Result {
        put_handle(out, context.current()?);
        Ok(())
    }

    fn savefh(&self, context: &mut Context) -> Result {
        context.saved = Some(context.current()?);
        context.saved_stateid = context.stateid;
        Ok(())
    }

    fn restorefh(&self, context: &mut Context) -> Result {
        context.current = Some(context.saved.ok_or(NFS4ERR_NOFILEHANDLE)?);
        context.stateid = context.saved_stateid;
        Ok(())
    }

    /// The current filehandle's node, which must be a regular file: only those have data and
    /// byte-range locks. See `check_regular`
    fn regular_file(&self, context: &Context) -> Result<u64> {
        let node = context.file()?;
        check_regular(self.fuse.file_type(node))?;
        Ok(node)
    }

    /// SECINFO and SECINFO_NO_NAME: AUTH_SYS only. Both consume the current filehandle
    fn secinfo(
        &self,
        op: u32,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        context: &mut Context,
    ) -> Result {
        let node = context.current()?;
        if op == OP_SECINFO {
            args.opaque()?;
        } else {
            match args.u32()? {
                // SECINFO_STYLE4_CURRENT_FH
                0 => {}
                // SECINFO_STYLE4_PARENT, which the pseudo-root has none of
                1 if node == PSEUDO_ROOT => return Err(NFS4ERR_NOENT.into()),
                1 => {}
                _ => return Err(Error::BadXdr),
            }
        }
        // One flavor: AUTH_SYS
        out.put_u32(1);
        out.put_u32(1);
        context.current = None;
        context.stateid = None;
        Ok(())
    }
}

/// Fails unless `file_type`, of `S_IFMT`, is a regular file's, as RFC 8881 has it of opens,
/// I/O and byte-range locks: with NFS4ERR_ISDIR for a directory, NFS4ERR_SYMLINK for a
/// symlink and NFS4ERR_WRONG_TYPE for anything else. So the filesystem is asked for these of
/// regular files alone, as the kernel asks
fn check_regular(file_type: u32) -> Result {
    match file_type {
        S_IFREG => Ok(()),
        S_IFDIR => Err(NFS4ERR_ISDIR.into()),
        S_IFLNK => Err(NFS4ERR_SYMLINK.into()),
        _ => Err(NFS4ERR_WRONG_TYPE.into()),
    }
}

/// The status for the errno a filesystem answered an operation with. ENOENT says that a name
/// is not there, to an operation that names one. To the others it can only be about the file
/// their handle names, which is gone: NFS4ERR_STALE.
///
/// EBUSY is not passed on for what writes data: the macOS client takes it for passing when it
/// writes a mapped file's pages out, and would try those again for as long as it lasts
fn status_of_errno(op: u32, errno: i32) -> Status {
    let names_entry = matches!(
        op,
        OP_LOOKUP | OP_CREATE | OP_REMOVE | OP_RENAME | OP_LINK | OP_OPEN
    );
    match Status::of_errno(errno) {
        NFS4ERR_NOENT if !names_entry => NFS4ERR_STALE,
        _ if errno == libc::EBUSY && matches!(op, OP_WRITE | OP_COMMIT) => NFS4ERR_IO,
        status => status,
    }
}

/// What the reply to a COMPOUND tagged `tag` is, in bytes, besides its operations' results: the
/// status, tag and count before them, with room for the RPC's header
fn reply_overhead(tag: &[u8]) -> usize {
    12 + tag.len().next_multiple_of(4) + 64
}

/// The most that an operation answers with when it succeeds, after its status, if it is one
/// that changes something: the filesystem, or what the server keeps. Running it again would
/// not go as it did
fn max_mutating_reply(op: u32) -> Option<usize> {
    const STATEID: usize = 16;
    const CHANGE_INFO: usize = 20;
    // Of the three words this server uses
    const BITMAP: usize = 16;
    Some(match op {
        // With the result flags and the delegation, of which there is none
        OP_OPEN => STATEID + CHANGE_INFO + 4 + BITMAP + 4,
        OP_CREATE => CHANGE_INFO + BITMAP,
        OP_RENAME => 2 * CHANGE_INFO,
        OP_LINK | OP_REMOVE => CHANGE_INFO,
        OP_SETATTR => BITMAP,
        // The count, how it was committed, and the verifier
        OP_WRITE => 16,
        OP_OPEN_DOWNGRADE | OP_CLOSE | OP_LOCK | OP_LOCKU => STATEID,
        OP_FREE_STATEID | OP_DESTROY_SESSION | OP_DESTROY_CLIENTID => 0,
        _ => return None,
    })
}

/// The seqid a stateid gets when what it stands for changes: one more, and past zero, which no
/// stateid's is
fn next_seqid(seqid: u32) -> u32 {
    seqid.wrapping_add(1).max(1)
}

/// Encodes a node's filehandle: its id
fn put_handle(out: &mut Vec<u8>, node: u64) {
    out.put_opaque(&node.to_be_bytes());
}

/// Encodes a stateid made here: its seqid, then an id and zeros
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
