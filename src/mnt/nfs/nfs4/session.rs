//! Clients and sessions: EXCHANGE_ID, CREATE_SESSION, SEQUENCE and the reply cache of each
//! session's slots, and the binding of the server to the mount's client.

use std::sync::atomic::Ordering;

use super::super::rpc::MAX_RECORD;
use super::super::xdr::Reader;
use super::super::xdr::Writer;
use super::Ctx;
use super::Error;
use super::NFS4ERR_BADSESSION;
use super::NFS4ERR_BADSLOT;
use super::NFS4ERR_CLIENTID_BUSY;
use super::NFS4ERR_DELAY;
use super::NFS4ERR_NOENT;
use super::NFS4ERR_NOSPC;
use super::NFS4ERR_NOT_SAME;
use super::NFS4ERR_NOTSUPP;
use super::NFS4ERR_PERM;
use super::NFS4ERR_SEQ_MISORDERED;
use super::NFS4ERR_STALE_CLIENTID;
use super::NFS4ERR_TOO_MANY_OPS;
use super::Nfs4;
use super::OP_BIND_CONN_TO_SESSION;
use super::OP_CREATE_SESSION;
use super::OP_DESTROY_CLIENTID;
use super::OP_DESTROY_SESSION;
use super::OP_EXCHANGE_ID;
use super::Result;
use super::attr::bitmap;
use super::attr::put_bitmap;
use super::random;

// EXCHANGE_ID and CREATE_SESSION flags
const EXCHGID4_FLAG_USE_NON_PNFS: u32 = 0x0001_0000;
const EXCHGID4_FLAG_UPD_CONFIRMED_REC_A: u32 = 0x4000_0000;
const EXCHGID4_FLAG_CONFIRMED_R: u32 = 0x8000_0000;
const CREATE_SESSION4_FLAG_CONN_BACK_CHAN: u32 = 2;

/// Slots in a session's table: requests a client may have outstanding at once
const MAX_SLOTS: u32 = 16;
/// Operations in a COMPOUND
const MAX_OPS: u32 = 128;
/// Replies cached even when the client did not ask, as they are small
const SMALL_REPLY: usize = 4096;
/// Clients and sessions kept at once: a mount needs one client, and a session or two
const MAX_CLIENTS: usize = 64;
const MAX_SESSIONS: usize = 64;

/// What SEQUENCE found
#[derive(Debug)]
pub(super) enum Sequenced {
    /// A new request, which has taken the slot
    New,
    /// A retransmission, with the reply it had
    Replay(Vec<u8>),
    /// A retransmission whose reply was not kept
    Uncached,
}

/// The slot a COMPOUND took, freed if answering it panics
pub(super) struct SlotGuard<'a> {
    pub(super) nfs: &'a Nfs4,
    pub(super) slot: Option<([u8; 16], u32)>,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if let Some((id, slotid)) = self.slot {
            if let Some(slot) = self
                .nfs
                .state
                .lock()
                .sessions
                .get_mut(&id)
                .and_then(|session| session.slots.get_mut(slotid as usize))
            {
                slot.busy = false;
                slot.reply = None;
            }
        }
    }
}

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
    pub(super) owner: Vec<u8>,
    pub(super) verifier: [u8; 8],
    /// A session has been made for it
    confirmed: bool,
    /// The csa_sequence the next CREATE_SESSION carries
    pub(super) sequence: u32,
    /// The reply to the last CREATE_SESSION, for its retransmission
    created: Option<Vec<u8>>,
}

#[derive(Debug, Default, Clone)]
struct Slot {
    /// The sequence id of the request last taken
    pub(super) sequence: u32,
    /// A request has been taken, so a retransmission of `sequence` is one
    used: bool,
    /// That request is being answered
    busy: bool,
    /// It was retransmitted meanwhile, so its reply is kept for the retransmission, however
    /// large
    retransmitted: bool,
    /// Its reply, if cached
    reply: Option<Vec<u8>>,
}

#[derive(Debug)]
pub(super) struct Session {
    pub(super) clientid: u64,
    slots: Vec<Slot>,
    max_ops: u32,
    pub(super) max_response: usize,
    pub(super) max_cached: usize,
}

/// The values of a channel_attrs4 but its RDMA one, which is dropped
fn channel_attrs(a: &mut Reader<'_>) -> Result<[u32; 6]> {
    let mut attrs = [0; 6];
    for value in &mut attrs {
        *value = a.u32()?;
    }
    match a.u32()? {
        0 => {}
        1 => {
            a.u32()?;
        }
        _ => return Err(Error::Garbage),
    }
    Ok(attrs)
}

fn put_channel_attrs(out: &mut Vec<u8>, attrs: &[u32; 6]) {
    for value in attrs {
        out.put_u32(*value);
    }
    // No RDMA
    out.put_u32(0);
}

/// Decodes a callback_sec_parms4, which is not used
fn callback_sec_parms(a: &mut Reader<'_>) -> Result {
    match a.u32()? {
        // AUTH_NONE
        0 => {}
        // AUTH_SYS: stamp, machine name, uid, gid and groups
        1 => {
            a.u32()?;
            a.opaque()?;
            a.u32()?;
            a.u32()?;
            for _ in 0..a.u32()? {
                a.u32()?;
            }
        }
        // RPCSEC_GSS
        6 => {
            a.u32()?;
            a.opaque()?;
            a.opaque()?;
        }
        _ => return Err(Error::Garbage),
    }
    Ok(())
}

impl Nfs4 {
    /// Makes `clientid` the mount's client, the server's only one, if no other is: the first
    /// to look the export up. Every other client is dropped
    pub(super) fn bind(&self, clientid: Option<u64>) -> Result {
        let clientid = clientid.ok_or(Error::Status(NFS4ERR_NOENT))?;
        let released = {
            let mut state = self.state.lock();
            match state.bound {
                Some(bound) if bound == clientid => return Ok(()),
                Some(_) => return Err(Error::Status(NFS4ERR_NOENT)),
                None if self.sealed.load(Ordering::SeqCst) => {
                    return Err(Error::Status(NFS4ERR_NOENT));
                }
                None => {}
            }
            state.bound = Some(clientid);
            let others: Vec<u64> = state
                .clients
                .keys()
                .copied()
                .filter(|id| *id != clientid)
                .collect();
            others
                .into_iter()
                .flat_map(|id| state.drop_client(id))
                .collect()
        };
        self.release(released);
        Ok(())
    }

    /// Whether `clientid` is the mount's client, whose sessions alone may use the filesystem
    pub(super) fn is_bound(&self, clientid: Option<u64>) -> bool {
        clientid.is_some() && self.state.lock().bound == clientid
    }

    /// Takes the slot SEQUENCE names, or finds the request a retransmission
    pub(super) fn sequence(
        &self,
        a: &mut Reader<'_>,
        out: &mut Vec<u8>,
        count: u32,
        c: &mut Ctx,
    ) -> Result<Sequenced> {
        let id: [u8; 16] = a.fixed(16)?.try_into().expect("16 bytes");
        let sequence = a.u32()?;
        let slotid = a.u32()?;
        a.u32()?;
        let cache = a.bool()?;
        let mut state = self.state.lock();
        let session = state
            .sessions
            .get_mut(&id)
            .ok_or(Error::Status(NFS4ERR_BADSESSION))?;
        if count > session.max_ops {
            return Err(Error::Status(NFS4ERR_TOO_MANY_OPS));
        }
        let highest = session.slots.len() as u32 - 1;
        let clientid = session.clientid;
        let max_response = session.max_response;
        let max_cached = session.max_cached;
        let slot = session
            .slots
            .get_mut(slotid as usize)
            .ok_or(Error::Status(NFS4ERR_BADSLOT))?;
        let sequenced = if sequence == slot.sequence.wrapping_add(1) && !slot.busy {
            slot.sequence = sequence;
            slot.used = true;
            slot.busy = true;
            slot.retransmitted = false;
            slot.reply = None;
            c.slot = Some((id, slotid, cache));
            Sequenced::New
        } else if sequence == slot.sequence && slot.used {
            if slot.busy {
                slot.retransmitted = true;
                return Err(Error::Status(NFS4ERR_DELAY));
            }
            match &slot.reply {
                Some(reply) => return Ok(Sequenced::Replay(reply.clone())),
                None => Sequenced::Uncached,
            }
        } else {
            return Err(Error::Status(NFS4ERR_SEQ_MISORDERED));
        };
        c.clientid = Some(clientid);
        c.max_response = Some(max_response);
        c.max_cached = max_cached;
        out.put_fixed(&id);
        out.put_u32(sequence);
        out.put_u32(slotid);
        // The highest slot, and the one wanted: all of them
        out.put_u32(highest);
        out.put_u32(highest);
        out.put_u32(0);
        Ok(sequenced)
    }

    /// Frees a slot once its reply is made, keeping the reply if asked to, if it is small, or if
    /// the request was retransmitted while it was answered
    pub(super) fn finish(&self, id: [u8; 16], slotid: u32, cache: bool, reply: &[u8]) {
        let mut state = self.state.lock();
        // Gone if the COMPOUND destroyed it
        let Some(session) = state.sessions.get_mut(&id) else {
            return;
        };
        let max_cached = session.max_cached;
        if let Some(slot) = session.slots.get_mut(slotid as usize) {
            let keep = slot.retransmitted
                || ((cache || reply.len() <= SMALL_REPLY) && reply.len() <= max_cached);
            slot.busy = false;
            slot.reply = keep.then(|| reply.to_vec());
        }
    }

    /// DESTROY_SESSION
    pub(super) fn destroy_session(&self, a: &mut Reader<'_>) -> Result {
        let id = a.fixed(16)?;
        if self.state.lock().sessions.remove(id).is_none() {
            return Err(Error::Status(NFS4ERR_BADSESSION));
        }
        Ok(())
    }

    /// BIND_CONN_TO_SESSION: connections are not told apart, so any is bound
    pub(super) fn bind_conn_to_session(&self, a: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let id = a.fixed(16)?;
        let dir = a.u32()?;
        a.bool()?;
        if !self.state.lock().sessions.contains_key(id) {
            return Err(Error::Status(NFS4ERR_BADSESSION));
        }
        out.put_fixed(id);
        // CDFS4_FORE, CDFS4_BACK or CDFS4_BOTH: connections are not told apart
        out.put_u32(match dir {
            1 | 2 => dir,
            _ => 3,
        });
        out.put_bool(false);
        Ok(())
    }

    /// BACKCHANNEL_CTL: taken, though no callback is ever made
    pub(super) fn backchannel_ctl(&self, a: &mut Reader<'_>) -> Result {
        a.u32()?;
        for _ in 0..a.u32()? {
            callback_sec_parms(a)?;
        }
        Ok(())
    }

    /// DESTROY_CLIENTID: what the client holds is released
    pub(super) fn destroy_clientid(&self, a: &mut Reader<'_>) -> Result {
        let clientid = a.u64()?;
        let opens = {
            let mut state = self.state.lock();
            if !state.clients.contains_key(&clientid) {
                return Err(Error::Status(NFS4ERR_STALE_CLIENTID));
            }
            if state.sessions.values().any(|s| s.clientid == clientid) {
                return Err(Error::Status(NFS4ERR_CLIENTID_BUSY));
            }
            state.drop_client(clientid)
        };
        self.release(opens);
        Ok(())
    }

    pub(super) fn exchange_id(&self, a: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let verifier: [u8; 8] = a.fixed(8)?.try_into().expect("8 bytes");
        let owner = a.opaque()?.to_vec();
        let flags = a.u32()?;
        // SP4_NONE, or SP4_MACH_CRED, agreed to with nothing enforced: AUTH_SYS proves nothing
        let protect = a.u32()?;
        match protect {
            0 => {}
            1 => {
                bitmap(a)?;
                bitmap(a)?;
            }
            _ => return Err(Error::Status(NFS4ERR_NOTSUPP)),
        }
        // The client's implementation, if it says
        match a.u32()? {
            0 => {}
            1 => {
                a.opaque()?;
                a.opaque()?;
                a.u64()?;
                a.u32()?;
            }
            _ => return Err(Error::Garbage),
        }
        let update = flags & EXCHGID4_FLAG_UPD_CONFIRMED_REC_A != 0;
        let (clientid, released) = {
            let mut state = self.state.lock();
            let known = state
                .clients
                .iter()
                .find(|(_, client)| client.owner == owner)
                .map(|(id, client)| (*id, client.verifier == verifier));
            match known {
                Some((id, true)) => (id, Vec::new()),
                // Once mounted, the server is the mount's: another client, or one claiming to
                // have restarted, which would drop what it holds, may be another local user
                _ if state.bound.is_some() || self.sealed.load(Ordering::SeqCst) => {
                    return Err(Error::Status(NFS4ERR_PERM));
                }
                Some((_, false)) if update => return Err(Error::Status(NFS4ERR_NOT_SAME)),
                None if update => return Err(Error::Status(NFS4ERR_NOENT)),
                None if state.clients.len() >= MAX_CLIENTS => {
                    return Err(Error::Status(NFS4ERR_DELAY));
                }
                known => {
                    // A new client, or one that has restarted and so holds nothing any more
                    let released = known.map_or_else(Vec::new, |(id, _)| state.drop_client(id));
                    // Random, as CREATE_SESSION answers whoever names it
                    let id = u64::from_be_bytes(random()).max(1);
                    state.clients.insert(
                        id,
                        Client {
                            owner,
                            verifier,
                            confirmed: false,
                            sequence: 1,
                            created: None,
                        },
                    );
                    (id, released)
                }
            }
        };
        self.release(released);
        let state = self.state.lock();
        let client = state
            .clients
            .get(&clientid)
            .ok_or(Error::Status(NFS4ERR_STALE_CLIENTID))?;
        out.put_u64(clientid);
        out.put_u32(client.sequence);
        let confirmed = if client.confirmed {
            EXCHGID4_FLAG_CONFIRMED_R
        } else {
            0
        };
        out.put_u32(EXCHGID4_FLAG_USE_NON_PNFS | confirmed);
        out.put_u32(protect);
        if protect == 1 {
            put_bitmap(out, &[0; 3]);
            put_bitmap(out, &[0; 3]);
        }
        // server_owner4 and server scope: this server, which shares nothing with any other
        out.put_u64(0);
        out.put_opaque(&self.verifier);
        out.put_opaque(&self.verifier);
        // No implementation id
        out.put_u32(0);
        Ok(())
    }

    pub(super) fn create_session(&self, a: &mut Reader<'_>, out: &mut Vec<u8>) -> Result {
        let clientid = a.u64()?;
        let sequence = a.u32()?;
        let flags = a.u32()?;
        let fore = channel_attrs(a)?;
        let back = channel_attrs(a)?;
        // The callback program and its security, unused: no callback is ever made
        a.u32()?;
        for _ in 0..a.u32()? {
            callback_sec_parms(a)?;
        }
        let mut state = self.state.lock();
        {
            let client = state
                .clients
                .get_mut(&clientid)
                .ok_or(Error::Status(NFS4ERR_STALE_CLIENTID))?;
            // A retransmission, answered as before
            if sequence == client.sequence.wrapping_sub(1) {
                if let Some(reply) = &client.created {
                    out.extend_from_slice(reply);
                    return Ok(());
                }
            }
            if sequence != client.sequence {
                return Err(Error::Status(NFS4ERR_SEQ_MISORDERED));
            }
        }
        if state.sessions.len() >= MAX_SESSIONS {
            return Err(Error::Status(NFS4ERR_NOSPC));
        }
        if let Some(client) = state.clients.get_mut(&clientid) {
            client.sequence = client.sequence.wrapping_add(1);
            client.confirmed = true;
        }
        let mut id = [0; 16];
        // Random, as SEQUENCE answers whoever names it, with the replies it has kept
        id.copy_from_slice(&random::<16>());
        let max = MAX_RECORD as u32;
        // No header padding, and no more than this server takes
        let fore = [
            0,
            fore[1].min(max),
            fore[2].min(max),
            fore[3].min(max),
            fore[4].min(MAX_OPS),
            fore[5].clamp(1, MAX_SLOTS),
        ];
        let mut reply = Vec::new();
        reply.put_fixed(&id);
        reply.put_u32(sequence);
        // Not persistent, nor RDMA. A backchannel is accepted, though never called
        reply.put_u32(flags & CREATE_SESSION4_FLAG_CONN_BACK_CHAN);
        put_channel_attrs(&mut reply, &fore);
        put_channel_attrs(&mut reply, &back);
        if let Some(client) = state.clients.get_mut(&clientid) {
            client.created = Some(reply.clone());
        }
        state.sessions.insert(
            id,
            Session {
                clientid,
                slots: vec![Slot::default(); fore[5] as usize],
                max_ops: fore[4],
                max_response: fore[2] as usize,
                max_cached: fore[3] as usize,
            },
        );
        out.extend_from_slice(&reply);
        Ok(())
    }
}
