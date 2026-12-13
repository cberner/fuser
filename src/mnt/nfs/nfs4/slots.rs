//! The slots of a session: SEQUENCE, and the reply kept of each slot's last request for its
//! retransmission

use std::sync::Arc;
use std::time::Instant;

use super::super::fuse::PendingCall;
use super::super::rpc::CallKey;
use super::super::rpc::QUEUE_DEPTH;
use super::super::rpc::WORKERS;
use super::super::transport::Caller;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Context;
use super::Error;
use super::Nfs4;
use super::Result;
use super::proto::*;
use super::reply_overhead;
use super::session::Session;

/// Slots in a session's table: requests a client may have outstanding at once.
///
/// - More than there are threads to answer requests that wait on the filesystem, so that a
///   client whose requests all wait can have a slot left to renew its lease with, which has
///   priority. Not always: requests waiting for a thread keep their slots while their client
///   waits for them, so that one large copy can take every slot, however many there are.
/// - No more than are read while those wait, so that the renewal is read, and so is the next
///   request on any slot, which tells of the one given up on there: a request placed as it is
///   read replaces any queued for its slot, which its client no longer waits for (see
///   `Nfs4::place_request`), so that one at most is queued for each.
///
/// Requests out of order, or not placed, are not replaced, though, and a second session on the
/// connection has slots of its own: with these the queue may fill, but the macOS client sends
/// none of them on a mount
pub(super) const MAX_SLOTS: u32 = 32;
const _: () = assert!(MAX_SLOTS as usize > WORKERS && MAX_SLOTS as usize <= QUEUE_DEPTH);
/// Replies cached even when the client did not ask, as they are small
const SMALL_REPLY: usize = 4096;
/// What SEQUENCE answers with: the operation and its status, the session's id and five words
const SEQUENCE_RESULT: usize = 8 + 16 + 5 * 4;
/// The place among those read for its slot of a request not placed as it was read, which
/// SEQUENCE then places, and that of one whose sequence id is out of order there: see [`Slot`]
pub(super) const UNPLACED: u64 = 0;
const OUT_OF_ORDER: u64 = u64::MAX;

/// One request at a time uses a slot, and each is numbered one more than the last: so a
/// retransmission is known for one, and answered with the reply kept.
///
/// That is the protocol, which has a client wait for a request's reply before it uses the slot
/// again. The macOS client does not wait once it has given up on a request:
/// - after an interrupt, it sends the next one;
/// - after a reconnection, or one of the few requests it lets time out, it sends another under
///   the same sequence id.
///
/// Refusing those, as the protocol allows, leaves that client out of step with the slot for
/// good, since it never looks for where the server is. So the slot's request is whichever came
/// last: only one that is the same as it, to the byte and from the same caller, is a
/// retransmission.
///
/// Last as the client sent them, that is, as its connection read them: the threads answering a
/// connection take requests up in an order of their own, and SEQUENCE alone, which has
/// priority, overtakes those queued. So each request is placed among those read for its slot
/// as it is read (see `Nfs4::place_request`):
/// - With the last one's sequence id or the next, it takes the slot from one read before it,
///   which may be more than one sequence id behind when those read between have yet to be
///   taken up. With any other, it is refused.
/// - One read before the slot's own, or before one of another sequence id, was given up on,
///   and is not run: it is refused, or dropped unanswered should it still wait in the same
///   queue for a thread (see `MAX_SLOTS`).
/// - The one being answered when one of another sequence id is read was given up on too: it is
///   told then (see `Fuse::give_up`), rather than once a thread takes that one up, as every
///   thread may be held up meanwhile.
/// - Under the same sequence id, a request may be a retransmission, which only SEQUENCE knows:
///   one that is not tells the request it replaces once a thread takes it up. One that is waits
///   for that request to be answered, until another is read for the slot in its turn: it is
///   then refused like any read before the last, so that a request sent again and again holds
///   one thread besides its own, and not one each time.
///
/// This gives up three things the protocol promises, none of which that client counts on:
/// - A request given up on may still be running when the next one runs, and its reply is not
///   kept.
/// - One that still waits in a queue for a thread when another for its slot joins that queue is
///   dropped without a reply, where RFC 8881 2.9.2 has a server answer every request, if only
///   with an error, or close the connection: that client no longer waits for it.
/// - A late copy of a request, coming after another took its sequence id, is run again rather
///   than refused with NFS4ERR_SEQ_FALSE_RETRY: a client resends only what it still waits for,
///   so none should come
#[derive(Debug, Default, Clone)]
pub(super) struct Slot {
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

    /// Whether a request was read for the slot after the one placed at `place`
    fn read_since(&self, place: u64) -> bool {
        place != UNPLACED && self.reads > place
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
    /// The request's place among those read for the slot, which tells whether the slot is
    /// still its own once it is answered. Its sequence id and what it carries would not: a
    /// client may send the same request anew, once another had the slot
    place: u64,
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

/// Requests in a session
impl Nfs4 {
    /// SEQUENCE: takes the slot it names for a new request. A retransmission of the slot's
    /// last request is answered as that was, once it is answered, or not at all if its reply
    /// was not kept. See [`Slot`] for what is taken for a new request.
    ///
    /// A retransmission waits for as long as the request it repeats takes, rather than be
    /// told to ask again with NFS4ERR_DELAY, as the protocol would have it: the macOS client
    /// does not ask again in a session, but fails the call with EBADRPC. The wait ends with
    /// the request, which the connection's end fails, or once another request is read for the
    /// slot, which is what its client then waits for: so a request that is sent again and
    /// again does not keep a thread, and the connection it came over, for each time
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
            let (max_response, max_cached) = (session.max_response, session.max_cached);
            // A SEQUENCE that fails leaves its slot as it was: so before the slot is touched,
            // the session is known to take the request
            let slot = session.slot(&args, count, context.reply_overhead)?;
            let is_last = sequence == slot.sequence && slot.used;
            if is_last && digest == slot.digest {
                // A retransmission, which waits for the request to be answered: its reply
                // is then kept for it. Not once its client has sent another for the slot
                if slot.busy {
                    if slot.read_since(context.place) {
                        return Err(NFS4ERR_SEQ_MISORDERED.into());
                    }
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
                context.slot = Some(TakenSlot {
                    session: id,
                    slot: slotid,
                    place,
                    cache_reply,
                    max_response,
                    max_cached,
                });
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
    /// client have given it up for this one, is told so here, and so is a retransmission that
    /// waits for that request: no thread may be free to take this one up, which is read all
    /// the same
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
        if slot.busy && slot.retransmitted {
            self.slot_changed.notify_all();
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
            Some(slot) if slot.place == taken.place => {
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

    /// Whether a retransmission waits for the request that slot 0 of `session` is answering
    #[cfg(test)]
    pub(super) fn has_waiting_retransmission(&self, session: &[u8; 16]) -> bool {
        let state = self.state.lock();
        let slot = &state.sessions[session].slots[0];
        slot.busy && slot.retransmitted
    }
}
