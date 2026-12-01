//! What the server keeps of its clients: their sessions, and the client the server belongs to.
//! There are no opens yet, so the only stateids are the special ones.

use std::collections::HashMap;

use super::Error;
use super::NFS4ERR_BAD_STATEID;
use super::Nfs4;
use super::Result;
use super::session::Client;
use super::session::Session;

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) clients: HashMap<u64, Client>,
    pub(super) sessions: HashMap<[u8; 16], Session>,
    /// The mount's client: the first to look the export up, to which the server then belongs
    pub(super) bound: Option<u64>,
}

impl State {
    /// Forgets a client and its sessions
    pub(super) fn drop_client(&mut self, clientid: u64) {
        self.clients.remove(&clientid);
        self.sessions
            .retain(|_, session| session.clientid != clientid);
    }
}

impl Nfs4 {
    /// The open behind a stateid, which must be of `node`; None for the special stateids, which
    /// use a handle kept here. There are no opens yet
    pub(super) fn open_of(&self, id: Option<u64>, _node: u64) -> Result<Option<(u64, i32)>> {
        match id {
            None => Ok(None),
            Some(_) => Err(Error::Status(NFS4ERR_BAD_STATEID)),
        }
    }

    /// The handles a file is open for writing through, which is where a filesystem may hold
    /// what was written: none yet
    pub(super) fn writable_handles(&self, _node: u64) -> Vec<u64> {
        Vec::new()
    }
}
