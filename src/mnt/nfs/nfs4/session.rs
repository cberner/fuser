//! Clients and sessions: EXCHANGE_ID, CREATE_SESSION, SEQUENCE and the reply cache of each
//! session's slots.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use super::super::fuse::PendingCall;
use super::super::rpc::CallKey;
use super::super::rpc::MAX_RECORD;
use super::super::rpc::QUEUE_DEPTH;
use super::super::rpc::WORKERS;
use super::super::transport::Caller;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Context;
use super::Error;
use super::LEASE_TIME;
use super::Nfs4;
use super::Result;
use super::attr::Bitmap;
use super::proto::*;
use super::random;
use super::reply_overhead;
use super::state::EndedOpen;
use super::state::State;

// EXCHANGE_ID and CREATE_SESSION flags
const EXCHGID4_FLAG_USE_NON_PNFS: u32 = 0x0001_0000;
const EXCHGID4_FLAG_UPD_CONFIRMED_REC_A: u32 = 0x4000_0000;
const EXCHGID4_FLAG_CONFIRMED_R: u32 = 0x8000_0000;
/// What a client may set of EXCHANGE_ID's flags: SUPP_MOVED_REFER, SUPP_MOVED_MIGR,
/// BIND_PRINC_STATEID, the pNFS roles, and UPD_CONFIRMED_REC_A
const EXCHGID4_FLAG_MASK_A: u32 = 0x4007_0103;
const CREATE_SESSION4_FLAG_CONN_BACK_CHAN: u32 = 2;

/// Slots in a session's table: requests a client may have outstanding at once. More than
/// there are threads to answer requests that wait on the filesystem, so that a client whose
/// requests all wait can have a slot left to renew its lease with, which has priority. Not
/// always: requests waiting for a thread keep their slots while their client waits for them, so
/// that one large copy can take every slot, however many there are. No more than are read while
/// those wait, so that the renewal is read, and so is the next request on any slot, which tells
/// of the one given up on there: a request placed as it is read replaces any queued for its
/// slot, which its client no longer waits for (see `Nfs4::place_request`), so that one at most
/// is queued for each. Requests out of order, or not placed, are not replaced, though, and a
/// second session on the connection has slots of its own: with these the queue may fill, but
/// the macOS client sends none of them on a mount
const MAX_SLOTS: u32 = 32;
const _: () = assert!(MAX_SLOTS as usize > WORKERS && MAX_SLOTS as usize <= QUEUE_DEPTH);
/// Operations in a COMPOUND
const MAX_OPS: u32 = 128;
/// Replies cached even when the client did not ask, as they are small
const SMALL_REPLY: usize = 4096;
/// Clients and sessions kept at once: a mount needs one client, and a session or two
pub(super) const MAX_CLIENTS: usize = 64;
pub(super) const MAX_SESSIONS: usize = 64;
/// How long a client's lease lasts
const LEASE: Duration = Duration::from_secs(LEASE_TIME as u64);
/// NFS4_OPAQUE_LIMIT: the longest name a client or an owner may give itself
pub(super) const OPAQUE_LIMIT: usize = 1024;
/// What SEQUENCE answers with: the operation and its status, the session's id and five words
const SEQUENCE_RESULT: usize = 8 + 16 + 5 * 4;
/// The smallest that a session's requests and replies may be limited to: less would not hold
/// a COMPOUND of SEQUENCE and little else
const SMALLEST_MESSAGE: u32 = 512;
/// Operations that, alone in a COMPOUND, are answered without the filesystem, and without
/// waiting on anything that may: see `Program::is_priority`. SEQUENCE alone only waits for a
/// retransmitted request, which is then such a one too. EXCHANGE_ID and CREATE_SESSION may
/// release what a client they forget held, which can wait on the filesystem: but that holds up
/// only the client setting itself up
pub(super) const PRIORITY_OPERATIONS: &[u32] = &[
    OP_SEQUENCE,
    OP_EXCHANGE_ID,
    OP_CREATE_SESSION,
    OP_DESTROY_SESSION,
    OP_BIND_CONN_TO_SESSION,
];
/// The place among those read for its slot of a request not placed as it was read, which
/// SEQUENCE then places, and that of one whose sequence id is out of order there: see [`Slot`]
pub(super) const UNPLACED: u64 = 0;
const OUT_OF_ORDER: u64 = u64::MAX;
/// What a COMPOUND without SEQUENCE may do, alone
pub(super) const SESSIONLESS: &[u32] = &[
    OP_EXCHANGE_ID,
    OP_CREATE_SESSION,
    OP_DESTROY_SESSION,
    OP_BIND_CONN_TO_SESSION,
    OP_DESTROY_CLIENTID,
];

/// A client, as EXCHANGE_ID records it
#[derive(Debug)]
pub(super) struct Client {
    owner: Vec<u8>,
    verifier: [u8; 8],
    /// A CREATE_SESSION has confirmed it
    confirmed: bool,
    /// When it was last heard from: recorded, or making or naming a session
    renewed: Instant,
    /// The csa_sequence the next CREATE_SESSION carries
    sequence: u32,
    /// The reply to the last CREATE_SESSION, for its retransmission
    create_session_reply: Option<Vec<u8>>,
}

impl Client {
    /// Whether its lease has run out, since it was last heard from
    fn has_lapsed(&self) -> bool {
        self.renewed.elapsed() > LEASE
    }
}

#[derive(Debug)]
pub(super) struct Session {
    pub(super) clientid: u64,
    slots: Vec<Slot>,
    max_ops: u32,
    /// The largest reply the client takes, and the largest kept for a retransmission
    max_response: usize,
    max_cached: usize,
}

/// One request at a time uses a slot, and each is numbered one more than the last: so a
/// retransmission is known for one, and answered with the reply kept.
///
/// That is the protocol, which has a client wait for a request's reply before it uses the slot
/// again. The macOS client does not wait once it has given up on a request: after an
/// interrupt it sends the next one, and after a reconnection, or one of the few requests it
/// lets time out, another under the same sequence id.
/// Refusing those, as the protocol allows, leaves that client out of step with the slot for
/// good, since it never looks for where the server is. So the slot's request is whichever came
/// last: only one that is the same as it, to the byte and from the same caller, is a
/// retransmission.
///
/// Last as the client sent them, that is, as its connection read them: the threads answering a
/// connection take requests up in an order of their own, and SEQUENCE alone, which has
/// priority, overtakes those queued. So each request is placed among those read for its slot
/// as it is read, if it has the last one's sequence id or the next: others are refused. It
/// takes the slot from one read before it, which may be more than one sequence id behind when
/// those read between have yet to be taken up. One read before the slot's own, or before one
/// of another sequence id, was given up on, and is not run: it is refused, or dropped
/// unanswered should it still wait in the same queue for a thread (see `MAX_SLOTS`). The
/// one being answered when one of another sequence id is read was given up on too: it is told
/// then (see `Fuse::give_up`), rather than once a thread takes that one up, as every thread
/// may be held up meanwhile. Under the same sequence id, a request may be a retransmission,
/// which only SEQUENCE knows: one that is not tells the request it replaces once a thread
/// takes it up.
///
/// This gives up three things the protocol promises, none of which that client counts on. A request
/// given up on may still be running when the next one runs, and its reply is not kept. One that
/// still waits in a queue for a thread when another for its slot joins that queue is dropped
/// without a reply, where RFC 8881 2.9.2 has a server answer every request, if only with an error,
/// or close the connection: that client no longer waits for it. And a late copy of a request,
/// coming after another took its sequence id, is run again rather than refused with
/// NFS4ERR_SEQ_FALSE_RETRY: a client resends only what it still waits for, so none should come
#[derive(Debug, Default, Clone)]
struct Slot {
    /// The sequence id of the request last taken, what tells that request from another, and
    /// its place among those read
    sequence: u32,
    digest: u64,
    place: u64,
    /// A request has been taken, so a retransmission of `sequence` is one
    used: bool,
    /// That request is being answered
    busy: bool,
    /// It was retransmitted meanwhile, so its reply is kept for the retransmission, however
    /// large
    retransmitted: bool,
    /// Its reply, if kept
    reply: Option<Vec<u8>>,
    /// The call answering it, for a request that takes the slot meanwhile to give up
    call: Option<Arc<PendingCall>>,
    /// How many requests were read for the slot, and the sequence id of the last
    reads: u64,
    read_sequence: u32,
}

impl Slot {
    /// Places a request of `sequence` read for the slot: returns its place, or `OUT_OF_ORDER`
    /// unless `sequence` is that of the last read or the next
    fn place_read(&mut self, sequence: u32) -> u64 {
        let is_last = self.reads > 0 && sequence == self.read_sequence;
        if !is_last && sequence != self.read_sequence.wrapping_add(1) {
            return OUT_OF_ORDER;
        }
        self.reads += 1;
        self.read_sequence = sequence;
        self.reads
    }

    /// Whether a new request of `sequence` takes the slot from the request it has, as [`Slot`]
    /// says: its place if so, which is `place`, or one it is given now if it was not placed as
    /// it was read
    fn taken_by(&mut self, sequence: u32, place: u64) -> Option<u64> {
        let place = match place {
            UNPLACED => self.place_read(sequence),
            place => place,
        };
        let is_latest = place == self.reads || sequence == self.read_sequence;
        (place != OUT_OF_ORDER && place > self.place && is_latest).then_some(place)
    }
}

/// What SEQUENCE names: a session, the slot of it the request takes and the request's sequence
/// id there, and whether the client asks for the reply to be kept
#[derive(Debug, Clone, Copy)]
struct SequenceArgs {
    session: [u8; 16],
    sequence: u32,
    slot: u32,
    cache_reply: bool,
}

impl SequenceArgs {
    fn decode(args: &mut Reader<'_>) -> Result<Self> {
        let session = args.fixed(16)?.try_into().expect("16 bytes");
        let sequence = args.u32()?;
        let slot = args.u32()?;
        // The highest slot the client uses
        args.u32()?;
        let cache_reply = args.bool()?;
        Ok(Self {
            session,
            sequence,
            slot,
            cache_reply,
        })
    }
}

impl Session {
    /// The slot that SEQUENCE's `args` name, in a COMPOUND of `count` operations whose reply is
    /// `reply_overhead` besides their results, once the session is known to take such a
    /// COMPOUND: one that it does not leaves the slot as it was
    fn slot(
        &mut self,
        args: &SequenceArgs,
        count: u32,
        reply_overhead: usize,
    ) -> Result<&mut Slot> {
        if count > self.max_ops {
            return Err(NFS4ERR_TOO_MANY_OPS.into());
        }
        let slot = self
            .slots
            .get_mut(args.slot as usize)
            .ok_or(NFS4ERR_BADSLOT)?;
        // SEQUENCE's own answer is to fit
        let size = reply_overhead + SEQUENCE_RESULT;
        check_reply_size(size, args.cache_reply, self.max_response, self.max_cached)?;
        Ok(slot)
    }
}

/// The slot SEQUENCE took for the request being answered
#[derive(Debug, Clone, Copy)]
pub(super) struct TakenSlot {
    session: [u8; 16],
    slot: u32,
    /// The request's, which tell whether the slot is still its own once it is answered
    sequence: u32,
    digest: u64,
    /// The client asked for the reply to be kept
    cache_reply: bool,
    max_response: usize,
    max_cached: usize,
}

impl TakenSlot {
    /// Whether the session takes a reply of `size`
    pub(super) fn check_reply_size(&self, size: usize) -> Result {
        check_reply_size(size, self.cache_reply, self.max_response, self.max_cached)
    }
}

/// Whether a session whose replies are at most `max_response`, and those kept `max_cached`,
/// takes a reply of `size`, to be kept if `cache_reply`
fn check_reply_size(
    size: usize,
    cache_reply: bool,
    max_response: usize,
    max_cached: usize,
) -> Result {
    if size > max_response {
        return Err(NFS4ERR_REP_TOO_BIG.into());
    }
    // A reply the client asked to be kept must fit what the session keeps
    if cache_reply && size > max_cached {
        return Err(NFS4ERR_REP_TOO_BIG_TO_CACHE.into());
    }
    Ok(())
}

/// What tells a request from every other: who made it and all that it carries, hashed. The
/// hash is a fast one, as a WRITE carries a lot, and not one that keeps anyone from making
/// two requests of the same digest: only a session's client could, to be answered with its
/// own reply
pub(super) fn request_digest(caller: Caller, request: &[u8]) -> u64 {
    const MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;
    // Four words at a time, each into a state of its own, so that they do not wait for
    // each other
    const BLOCK: usize = 32;
    fn mix(states: &mut [u64; 4], block: &[u8]) {
        for (state, word) in states.iter_mut().zip(block.chunks_exact(8)) {
            let word = u64::from_le_bytes(word.try_into().expect("8 bytes"));
            *state = (*state ^ word).wrapping_mul(MULTIPLIER).rotate_left(29);
        }
    }
    let mut states = [
        u64::from(caller.uid),
        u64::from(caller.gid),
        request.len() as u64,
        MULTIPLIER,
    ];
    let mut blocks = request.chunks_exact(BLOCK);
    for block in &mut blocks {
        mix(&mut states, block);
    }
    let mut last_block = [0; BLOCK];
    let remainder = blocks.remainder();
    last_block[..remainder.len()].copy_from_slice(remainder);
    mix(&mut states, &last_block);
    states.iter().fold(0, |digest, state| {
        (digest ^ state).wrapping_mul(MULTIPLIER).rotate_left(29)
    })
}

/// Gives back the slot a COMPOUND took, once it is answered: `finish` with the reply. Dropped
/// without one, as when answering panics, the slot is freed with nothing kept, rather than
/// stay busy
pub(super) struct SlotGuard<'a> {
    nfs: &'a Nfs4,
    pub(super) taken: Option<TakenSlot>,
}

impl<'a> SlotGuard<'a> {
    pub(super) fn new(nfs: &'a Nfs4) -> Self {
        Self { nfs, taken: None }
    }

    /// Gives the slot back once the request is answered with `reply`. Returns whether another
    /// took the slot meanwhile, which the client gave this one up for, so that the reply never
    /// reaches it
    pub(super) fn finish(mut self, reply: &[u8]) -> bool {
        self.taken
            .take()
            .is_some_and(|taken| self.nfs.free_slot(&taken, Some(reply)))
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if let Some(taken) = self.taken.take() {
            self.nfs.free_slot(&taken, None);
        }
    }
}

/// A channel_attrs4, but for its RDMA part, which is dropped
#[derive(Debug, Clone, Copy)]
struct ChannelAttrs {
    header_pad: u32,
    max_request: u32,
    max_response: u32,
    max_cached: u32,
    max_ops: u32,
    max_slots: u32,
}

impl ChannelAttrs {
    fn decode(args: &mut Reader<'_>) -> Result<Self> {
        let attrs = Self {
            header_pad: args.u32()?,
            max_request: args.u32()?,
            max_response: args.u32()?,
            max_cached: args.u32()?,
            max_ops: args.u32()?,
            max_slots: args.u32()?,
        };
        // RDMA's, if any
        match args.u32()? {
            0 => {}
            1 => {
                args.u32()?;
            }
            _ => return Err(Error::BadXdr),
        }
        Ok(attrs)
    }

    fn put(&self, out: &mut Vec<u8>) {
        out.put_u32(self.header_pad);
        out.put_u32(self.max_request);
        out.put_u32(self.max_response);
        out.put_u32(self.max_cached);
        out.put_u32(self.max_ops);
        out.put_u32(self.max_slots);
        // No RDMA
        out.put_u32(0);
    }
}

/// Decodes the callback program and its security, unused: no callback is ever made
fn decode_callback(args: &mut Reader<'_>) -> Result {
    args.u32()?;
    for _ in 0..args.u32()? {
        // A callback_sec_parms4
        match args.u32()? {
            // AUTH_NONE
            0 => {}
            // AUTH_SYS: stamp, machine name, uid, gid and groups
            1 => {
                args.u32()?;
                args.opaque()?;
                args.u32()?;
                args.u32()?;
                for _ in 0..args.u32()? {
                    args.u32()?;
                }
            }
            // RPCSEC_GSS
            6 => {
                args.u32()?;
                args.opaque()?;
                args.opaque()?;
            }
            _ => return Err(Error::BadXdr),
        }
    }
    Ok(())
}

/// Requests in a session
impl Nfs4 {
    /// SEQUENCE: takes the slot it names for a new request. A retransmission of the slot's
    /// last request is answered as that was, once it is answered, or not at all if its reply
    /// was not kept. See [`Slot`] for what is taken for a new request.
    ///
    /// A retransmission waits for as long as the request it repeats takes, rather than be
    /// told to ask again with NFS4ERR_DELAY, as the protocol would have it: the macOS client
    /// does not ask again in a session, but fails the call with EBADRPC. The wait ends with
    /// the request, which the connection's end fails, or once another takes the slot
    pub(super) fn sequence(
        &self,
        args: &mut Reader<'_>,
        out: &mut Vec<u8>,
        count: u32,
        context: &mut Context,
    ) -> Result {
        let args = SequenceArgs::decode(args)?;
        let SequenceArgs {
            session: id,
            sequence,
            slot: slotid,
            cache_reply,
        } = args;
        let digest = context.request_digest;
        let mut waited = false;
        let mut state = self.state.lock();
        // Naming a session renews its client's lease, whatever comes of the request
        if let Some(clientid) = state.sessions.get(&id).map(|session| session.clientid) {
            if let Some(client) = state.clients.get_mut(&clientid) {
                client.renewed = Instant::now();
            }
        }
        let highest_slot = loop {
            let session = state.sessions.get_mut(&id).ok_or(NFS4ERR_BADSESSION)?;
            let highest_slot = session.slots.len() as u32 - 1;
            // Whoever names a session is its client, whatever comes of the request
            context.clientid = Some(session.clientid);
            let taken = TakenSlot {
                session: id,
                slot: slotid,
                sequence,
                digest,
                cache_reply,
                max_response: session.max_response,
                max_cached: session.max_cached,
            };
            // A SEQUENCE that fails leaves its slot as it was: so before the slot is touched,
            // the session is known to take the request
            let slot = session.slot(&args, count, context.reply_overhead)?;
            let is_last = sequence == slot.sequence && slot.used;
            if is_last && digest == slot.digest {
                // A retransmission, which waits for the request to be answered: its reply
                // is then kept for it
                if slot.busy {
                    slot.retransmitted = true;
                    self.slot_changed.wait(&mut state);
                    waited = true;
                    continue;
                }
                match &slot.reply {
                    Some(reply) => return Err(Error::Replay(reply.clone())),
                    None => context.retry_uncached = true,
                }
            } else if waited {
                // The request it waited for was given up on, for the one the slot has now
                return Err(NFS4ERR_SEQ_MISORDERED.into());
            } else if let Some(place) = slot.taken_by(sequence, context.place) {
                // A new request. Should the last one still be being answered, its client has
                // given up on it: the filesystem is told, and its reply is not kept
                if slot.busy {
                    if let Some(call) = &slot.call {
                        self.fuse.give_up(call);
                    }
                }
                *slot = Slot {
                    sequence,
                    digest,
                    place,
                    used: true,
                    busy: true,
                    retransmitted: false,
                    reply: None,
                    call: Some(context.call.clone()),
                    reads: slot.reads,
                    read_sequence: slot.read_sequence,
                };
                context.slot = Some(taken);
                self.slot_changed.notify_all();
            } else {
                return Err(NFS4ERR_SEQ_MISORDERED.into());
            }
            break highest_slot;
        };
        out.put_fixed(&id);
        out.put_u32(sequence);
        out.put_u32(slotid);
        // The highest slot, and the one wanted: all of them
        out.put_u32(highest_slot);
        out.put_u32(highest_slot);
        // No status flags
        out.put_u32(0);
        Ok(())
    }

    /// Places a COMPOUND among the requests read for the slot its SEQUENCE names, as its
    /// connection reads it, before any thread takes it up: see [`Slot`]. Returns its place, or
    /// `UNPLACED` for one that names no slot that SEQUENCE would look at, and, for one placed,
    /// the key of the requests it replaces: those read before it for the slot, which the
    /// connection drops should they still wait for a thread in the queue it joins (see
    /// `MAX_SLOTS`). It runs on the thread reading the connection, so it hashes nothing, and
    /// holds `state` as briefly as others do. The request the slot is busy with, should the
    /// client have given it up for this one, is told so here: no thread may be free to take
    /// this one up, which is read all the same
    pub(super) fn place_request(&self, request: &[u8]) -> (u64, Option<CallKey>) {
        // The tag, the minor version and the number of operations, the first of which is to
        // be SEQUENCE
        let named = || -> Result<Option<(SequenceArgs, u32, usize)>> {
            let args = &mut Reader::new(request);
            let tag = args.opaque()?;
            let (minor, count) = (args.u32()?, args.u32()?);
            if minor != 1 || count == 0 || args.u32()? != OP_SEQUENCE {
                return Ok(None);
            }
            Ok(Some((
                SequenceArgs::decode(args)?,
                count,
                reply_overhead(tag),
            )))
        };
        let Ok(Some((args, count, overhead))) = named() else {
            return (UNPLACED, None);
        };
        let mut state = self.state.lock();
        let session = state.sessions.get_mut(&args.session);
        let Some(Ok(slot)) = session.map(|session| session.slot(&args, count, overhead)) else {
            return (UNPLACED, None);
        };
        let place = slot.place_read(args.sequence);
        if place == OUT_OF_ORDER {
            return (place, None);
        }
        // Under the same sequence id, this may be a retransmission, which only SEQUENCE tells
        if slot.busy && args.sequence != slot.sequence {
            if let Some(call) = &slot.call {
                self.fuse.give_up(call);
            }
        }
        (place, Some((args.session, args.slot)))
    }

    /// Frees a slot once its request is answered. The reply is kept if the client asked, if it
    /// is small, or if the request was retransmitted meanwhile. Returns whether the client gave
    /// the request up, for another that took the slot meanwhile
    fn free_slot(&self, taken: &TakenSlot, reply: Option<&[u8]>) -> bool {
        let mut state = self.state.lock();
        // Gone if the COMPOUND destroyed its session
        let slot = state
            .sessions
            .get_mut(&taken.session)
            .and_then(|session| session.slots.get_mut(taken.slot as usize));
        let given_up = match slot {
            Some(slot) if slot.sequence == taken.sequence && slot.digest == taken.digest => {
                let should_cache = |reply: &&[u8]| {
                    let cacheable = taken.cache_reply || reply.len() <= SMALL_REPLY;
                    slot.retransmitted || (cacheable && reply.len() <= taken.max_cached)
                };
                slot.reply = reply.filter(should_cache).map(<[u8]>::to_vec);
                slot.busy = false;
                slot.call = None;
                false
            }
            Some(_) => true,
            None => false,
        };
        self.slot_changed.notify_all();
        given_up
    }

    /// Has every client's lease run out, as though none had been heard from in that time
    #[cfg(test)]
    pub(super) fn lapse_leases(&self) {
        for client in self.state.lock().clients.values_mut() {
            client.renewed -= LEASE + Duration::from_secs(1);
        }
    }

    /// Whether a retransmission waits for the request that slot 0 of `session` is answering
    #[cfg(test)]
    pub(super) fn has_waiting_retransmission(&self, session: &[u8; 16]) -> bool {
        let state = self.state.lock();
        let slot = &state.sessions[session].slots[0];
        slot.busy && slot.retransmitted
    }

    /// RECLAIM_COMPLETE: there is nothing to reclaim
    pub(super) fn reclaim_complete(&self, args: &mut Reader<'_>) -> Result {
        args.bool()?;
        Ok(())
    }
}

/// Setting clients and sessions up, and ending them
impl Nfs4 {
    /// EXCHANGE_ID: a client says who it is, and gets the id it makes sessions with.
    ///
    /// Clients are looked up by the owner they name, as RFC 8881 18.35.4 has it, though not
    /// by principal, which AUTH_SYS proves nothing of. The owner's confirmed record, of the
    /// verifier named, is the client as it was, which is told its id again: a client that lost
    /// its session, or the reply, asks once more. It is told the sequence id of its next
    /// CREATE_SESSION, which is what the macOS client sends one with. Another verifier is the
    /// client started over, which gets a new record, as a new owner does, in place of any the
    /// owner had that was not confirmed. Its CREATE_SESSION confirms it, and only then is what
    /// it was before forgotten, with what that held.
    ///
    /// A client whose lease runs out is still served, but forgotten to make room for another:
    /// with as many clients as are kept, the one heard from least recently of those whose
    /// lease ran out goes. With none, the new one is told to ask again
    pub(super) fn exchange_id(&self, args: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let verifier: [u8; 8] = args.fixed(8)?.try_into().expect("8 bytes");
        let owner = args.opaque()?;
        if owner.len() > OPAQUE_LIMIT {
            return Err(Error::BadXdr);
        }
        let flags = args.u32()?;
        // SP4_NONE, or SP4_MACH_CRED, agreed to with nothing enforced: AUTH_SYS proves nothing
        let state_protect = args.u32()?;
        match state_protect {
            0 => {}
            1 => {
                Bitmap::decode(args)?;
                Bitmap::decode(args)?;
            }
            // SP4_SSV, none of whose algorithms are known here
            2 => return Err(NFS4ERR_ENCR_ALG_UNSUPP.into()),
            _ => return Err(Error::BadXdr),
        }
        // The client's implementation, if it says
        match args.u32()? {
            0 => {}
            1 => {
                args.opaque()?;
                args.opaque()?;
                args.u64()?;
                args.u32()?;
            }
            _ => return Err(Error::BadXdr),
        }
        // A client sets only the flags it may: not CONFIRMED_R, which is the server's, nor one
        // not defined
        if flags & !EXCHGID4_FLAG_MASK_A != 0 {
            return Err(NFS4ERR_INVAL.into());
        }
        let update = flags & EXCHGID4_FLAG_UPD_CONFIRMED_REC_A != 0;
        let mut forgotten = Vec::new();
        let (clientid, sequence, confirmed) = {
            let mut state = self.state.lock();
            let known = state
                .clients
                .iter()
                .find(|(_, client)| client.confirmed && client.owner == owner)
                .map(|(id, client)| (*id, client.verifier == verifier));
            let clientid = match known {
                // The client as it was, or updating what it said, none of which is kept
                Some((id, true)) => id,
                // A client that started over, updating the record of what it was before
                Some((_, false)) if update => return Err(NFS4ERR_NOT_SAME.into()),
                // There is no record to update
                None if update => return Err(NFS4ERR_NOENT.into()),
                // A new client, or one that started over
                _ => {
                    state
                        .clients
                        .retain(|_, client| client.confirmed || client.owner != owner);
                    if state.clients.len() >= MAX_CLIENTS {
                        forgotten =
                            forget_lapsed_client(&mut state, |_| true).ok_or(NFS4ERR_DELAY)?;
                        // A retransmission waiting on a slot of its sessions has none left
                        self.slot_changed.notify_all();
                    }
                    let id = state.next_id();
                    state.clients.insert(
                        id,
                        Client {
                            owner: owner.to_vec(),
                            verifier,
                            confirmed: false,
                            renewed: Instant::now(),
                            sequence: 1,
                            create_session_reply: None,
                        },
                    );
                    id
                }
            };
            let client = state
                .clients
                .get_mut(&clientid)
                .expect("the client is kept");
            client.renewed = Instant::now();
            (clientid, client.sequence, client.confirmed)
        };
        self.release_opens(forgotten);
        out.put_u64(clientid);
        out.put_u32(sequence);
        let confirmed = if confirmed {
            EXCHGID4_FLAG_CONFIRMED_R
        } else {
            0
        };
        out.put_u32(EXCHGID4_FLAG_USE_NON_PNFS | confirmed);
        out.put_u32(state_protect);
        if state_protect == 1 {
            Bitmap::default().put(out);
            Bitmap::default().put(out);
        }
        // server_owner4 and server scope: this server, which shares nothing with any other
        out.put_u64(0);
        out.put_opaque(&self.verifier);
        out.put_opaque(&self.verifier);
        // No implementation id
        out.put_u32(0);
        Ok(())
    }

    /// CREATE_SESSION, the first of a client's confirming it: see [`Nfs4::exchange_id`]
    pub(super) fn create_session(&self, args: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let clientid = args.u64()?;
        let sequence = args.u32()?;
        let flags = args.u32()?;
        let fore_channel = ChannelAttrs::decode(args)?;
        let back_channel = ChannelAttrs::decode(args)?;
        decode_callback(args)?;
        let mut state = self.state.lock();
        let client = state.clients.get(&clientid).ok_or(NFS4ERR_STALE_CLIENTID)?;
        // A record not confirmed within a lease is forgotten, as RFC 8881 18.35.4 would have it
        if !client.confirmed && client.has_lapsed() {
            state.clients.remove(&clientid);
            return Err(NFS4ERR_STALE_CLIENTID.into());
        }
        if fore_channel.max_request < SMALLEST_MESSAGE
            || fore_channel.max_response < SMALLEST_MESSAGE
        {
            return Err(NFS4ERR_TOOSMALL.into());
        }
        // A retransmission, answered as before
        if sequence == client.sequence.wrapping_sub(1) {
            if let Some(reply) = &client.create_session_reply {
                out.extend_from_slice(reply);
                return Ok(());
            }
        }
        if sequence != client.sequence {
            return Err(NFS4ERR_SEQ_MISORDERED.into());
        }
        // What the client was before it started over, which its first session replaces
        let replaced: Vec<u64> = if client.confirmed {
            Vec::new()
        } else {
            state
                .clients
                .iter()
                .filter(|(id, other)| {
                    **id != clientid && other.confirmed && other.owner == client.owner
                })
                .map(|(id, _)| *id)
                .collect()
        };
        // Room for the session. The sessions of what it replaces go with that; should that
        // leave none, those of another client go, heard from least recently of those holding
        // sessions whose lease ran out
        let holders: HashSet<u64> = state
            .sessions
            .values()
            .map(|session| session.clientid)
            .filter(|holder| !replaced.contains(holder))
            .collect();
        let kept = state
            .sessions
            .values()
            .filter(|session| !replaced.contains(&session.clientid))
            .count();
        let forgotten = if kept >= MAX_SESSIONS {
            let may_go = |id| id != clientid && holders.contains(&id);
            forget_lapsed_client(&mut state, may_go).ok_or(NFS4ERR_NOSPC)?
        } else {
            Vec::new()
        };
        let client = state
            .clients
            .get_mut(&clientid)
            .expect("the client is kept");
        // Random, so that no other session has it
        let id: [u8; 16] = random();
        // No header padding, and no more than this server takes
        let max_size = MAX_RECORD as u32;
        let fore_channel = ChannelAttrs {
            header_pad: 0,
            max_request: fore_channel.max_request.min(max_size),
            max_response: fore_channel.max_response.min(max_size),
            max_cached: fore_channel.max_cached.min(max_size),
            max_ops: fore_channel.max_ops.min(MAX_OPS),
            max_slots: fore_channel.max_slots.clamp(1, MAX_SLOTS),
        };
        let mut reply = Vec::new();
        reply.put_fixed(&id);
        reply.put_u32(sequence);
        // Not persistent, nor RDMA. A backchannel is accepted, though never called
        reply.put_u32(flags & CREATE_SESSION4_FLAG_CONN_BACK_CHAN);
        fore_channel.put(&mut reply);
        back_channel.put(&mut reply);
        out.extend_from_slice(&reply);
        client.sequence = client.sequence.wrapping_add(1);
        client.create_session_reply = Some(reply);
        client.renewed = Instant::now();
        client.confirmed = true;
        state.sessions.insert(
            id,
            Session {
                clientid,
                slots: vec![Slot::default(); fore_channel.max_slots as usize],
                max_ops: fore_channel.max_ops,
                max_response: fore_channel.max_response as usize,
                max_cached: fore_channel.max_cached as usize,
            },
        );
        let mut ended = forgotten;
        for before in replaced {
            ended.extend(state.remove_client(before));
        }
        drop(state);
        // A retransmission waiting on a slot of a session that went has none left to wait in
        self.slot_changed.notify_all();
        self.release_opens(ended);
        Ok(())
    }

    pub(super) fn destroy_session(&self, args: &mut Reader<'_>) -> Result {
        let id = args.fixed(16)?;
        self.state
            .lock()
            .sessions
            .remove(id)
            .ok_or(NFS4ERR_BADSESSION)?;
        // A retransmission waiting on one of its slots has no session left to wait in
        self.slot_changed.notify_all();
        Ok(())
    }

    /// BIND_CONN_TO_SESSION: connections are not told apart, so any is bound
    pub(super) fn bind_conn_to_session(&self, args: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let id = args.fixed(16)?;
        let bound = match args.u32()? {
            // CDFC4_FORE or CDFC4_BACK: CDFS4_FORE or CDFS4_BACK, as asked
            direction @ (1 | 2) => direction,
            // CDFC4_FORE_OR_BOTH or CDFC4_BACK_OR_BOTH: CDFS4_BOTH
            3 | 7 => 3,
            _ => return Err(Error::BadXdr),
        };
        args.bool()?;
        if !self.state.lock().sessions.contains_key(id) {
            return Err(NFS4ERR_BADSESSION.into());
        }
        out.put_fixed(id);
        out.put_u32(bound);
        out.put_bool(false);
        Ok(())
    }

    /// BACKCHANNEL_CTL: taken, though no callback is ever made
    pub(super) fn backchannel_ctl(&self, args: &mut Reader<'_>) -> Result {
        decode_callback(args)
    }

    /// DESTROY_CLIENTID: what the client holds is released
    pub(super) fn destroy_clientid(&self, args: &mut Reader<'_>) -> Result {
        let clientid = args.u64()?;
        let ended_opens = {
            let mut state = self.state.lock();
            if !state.clients.contains_key(&clientid) {
                return Err(NFS4ERR_STALE_CLIENTID.into());
            }
            if state
                .sessions
                .values()
                .any(|session| session.clientid == clientid)
            {
                return Err(NFS4ERR_CLIENTID_BUSY.into());
            }
            state.remove_client(clientid)
        };
        self.release_opens(ended_opens);
        Ok(())
    }
}

/// Forgets, to make room for another client or session, the client heard from least recently
/// of those whose lease ran out and that `may_go`: returns its opens, to be released. None if
/// there is no such client
fn forget_lapsed_client(state: &mut State, may_go: impl Fn(u64) -> bool) -> Option<Vec<EndedOpen>> {
    let lapsed = state
        .clients
        .iter()
        .filter(|(id, client)| client.has_lapsed() && may_go(**id))
        .min_by_key(|(_, client)| client.renewed)
        .map(|(id, _)| *id)?;
    Some(state.remove_client(lapsed))
}
