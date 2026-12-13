//! Clients and sessions: EXCHANGE_ID, CREATE_SESSION, the leases of clients and what ends
//! them. The slots of a session are in `slots`

use std::collections::HashSet;
use std::time::Duration;
use std::time::Instant;

use super::super::rpc::MAX_RECORD;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Error;
use super::LEASE_TIME;
use super::Nfs4;
use super::Result;
use super::attr::Bitmap;
use super::proto::*;
use super::random;
use super::slots::MAX_SLOTS;
use super::slots::Slot;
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

/// Operations in a COMPOUND
const MAX_OPS: u32 = 128;
/// Clients and sessions kept at once: a mount needs one client, and a session or two
pub(super) const MAX_CLIENTS: usize = 64;
pub(super) const MAX_SESSIONS: usize = 64;
/// How long a client's lease lasts
const LEASE: Duration = Duration::from_secs(LEASE_TIME as u64);
/// NFS4_OPAQUE_LIMIT: the longest name a client or an owner may give itself
pub(super) const OPAQUE_LIMIT: usize = 1024;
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
    pub(super) renewed: Instant,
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
    pub(super) slots: Vec<Slot>,
    pub(super) max_ops: u32,
    /// The largest reply the client takes, and the largest kept for a retransmission
    pub(super) max_response: usize,
    pub(super) max_cached: usize,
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

    /// Has every client's lease run out, as though none had been heard from in that time
    #[cfg(test)]
    pub(super) fn lapse_leases(&self) {
        for client in self.state.lock().clients.values_mut() {
            client.renewed -= LEASE + Duration::from_secs(1);
        }
    }

    /// RECLAIM_COMPLETE: there is nothing to reclaim
    pub(super) fn reclaim_complete(&self, args: &mut Reader<'_>) -> Result {
        args.bool()?;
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
