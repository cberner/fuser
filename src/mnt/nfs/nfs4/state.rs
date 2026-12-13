//! What the server keeps between calls: clients and their sessions, opens, and locks, all
//! under one lock.

use std::collections::HashMap;
use std::collections::HashSet;

use super::super::xdr::Reader;
use super::Context;
use super::Error;
use super::Result;
use super::lock::LockState;
use super::open::Open;
use super::session::Client;
use super::session::OPAQUE_LIMIT;
use super::session::Session;

/// How many files are remembered to have had their cached data dropped: see
/// `State::drop_cached_data`
const CACHE_DROPS_MAX: usize = 1 << 16;

/// Who opens or locks: an open-owner or a lock-owner, as its client names it
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Owner {
    pub(super) clientid: u64,
    pub(super) name: Vec<u8>,
}

impl Owner {
    /// Decodes an open_owner4 or lock_owner4, whose client is the session's
    pub(super) fn decode(args: &mut Reader<'_>, context: &Context) -> Result<Self> {
        let clientid = context.client(args.u64()?);
        let name = args.opaque()?;
        if name.len() > OPAQUE_LIMIT {
            return Err(Error::BadXdr);
        }
        Ok(Self {
            clientid,
            name: name.to_vec(),
        })
    }
}

#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) clients: HashMap<u64, Client>,
    pub(super) sessions: HashMap<[u8; 16], Session>,
    /// Opens, and lock-owners' locks through them, each by the id its stateid carries
    pub(super) opens: HashMap<u64, Open>,
    /// `Nfs4::shutdown` has closed every open, and none is made from then on
    pub(super) shut_down: bool,
    pub(super) locks: HashMap<u64, LockState>,
    /// The ids FUSE locks carry for lock-owners
    pub(super) lock_owners: HashMap<Owner, u64>,
    /// The files opened so that what clients cached of their data no longer holds, each with
    /// the number of the open that last did: see `drop_cached_data`
    cache_drops: HashMap<u64, u64>,
    /// How many opens have done so
    cache_drop_count: u64,
    /// The number of the last drop of what was cached of every file
    all_cache_drop: u64,
    /// The last id given to a client, a stateid or a lock-owner
    last_id: u64,
}

/// An open that has ended, and the lock-owners whose locks through it are to be dropped
#[derive(Debug)]
pub(super) struct EndedOpen {
    pub(super) open: Open,
    pub(super) lock_owners: Vec<u64>,
}

impl State {
    /// An id for a new client, stateid or lock-owner, which none had before
    pub(super) fn next_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    /// The id FUSE locks carry for a lock-owner, made up when it is first seen
    pub(super) fn lock_owner_id(&mut self, owner: Owner) -> u64 {
        if let Some(&id) = self.lock_owners.get(&owner) {
            return id;
        }
        let id = self.next_id();
        self.lock_owners.insert(owner, id);
        id
    }

    /// Forgets an open, and the lock stateids of those who locked through it
    pub(super) fn end_open(&mut self, id: u64) -> Option<EndedOpen> {
        let open = self.opens.remove(&id)?;
        let lock_owners = self
            .locks
            .values()
            .filter(|lock| lock.open == id)
            .map(|lock| lock.owner)
            .collect();
        self.locks.retain(|_, lock| lock.open != id);
        self.remove_unused_lock_owners();
        Some(EndedOpen { open, lock_owners })
    }

    /// Forgets the lock-owners no lock stateid is for any more
    pub(super) fn remove_unused_lock_owners(&mut self) {
        let used: HashSet<u64> = self.locks.values().map(|lock| lock.owner).collect();
        self.lock_owners.retain(|_, id| used.contains(id));
    }

    /// Has clients drop what they cached of a file's data, as the kernel drops a file's pages
    /// when it is opened, unless the filesystem answers the open with FOPEN_KEEP_CACHE. A
    /// client is told by the file's change attribute, which `cache_drop` is part of
    pub(super) fn drop_cached_data(&mut self, node: u64) {
        // No more files are remembered than this. Forgetting them alone would give each the
        // number it had before its drop, which a client that has not asked since still holds,
        // and would keep what it cached by: so every file is given a new one
        if self.cache_drops.len() >= CACHE_DROPS_MAX {
            return self.drop_all_cached_data();
        }
        self.cache_drop_count += 1;
        self.cache_drops.insert(node, self.cache_drop_count);
    }

    /// Has clients drop what they cached of every file, as `drop_cached_data` does of one
    pub(super) fn drop_all_cached_data(&mut self) {
        self.cache_drop_count += 1;
        self.all_cache_drop = self.cache_drop_count;
        // Each file's own number is an earlier one, which says nothing more
        self.cache_drops.clear();
    }

    /// The number of the last drop of what was cached of a file's data, which no other has: 0
    /// if none is remembered
    pub(super) fn cache_drop(&self, node: u64) -> u64 {
        let own = self.cache_drops.get(&node).copied().unwrap_or(0);
        own.max(self.all_cache_drop)
    }

    /// Forgets a client and everything it holds, returning its opens, to be released
    pub(super) fn remove_client(&mut self, clientid: u64) -> Vec<EndedOpen> {
        self.clients.remove(&clientid);
        self.sessions
            .retain(|_, session| session.clientid != clientid);
        let opens: Vec<u64> = self
            .opens
            .iter()
            .filter(|(_, open)| open.owner.clientid == clientid)
            .map(|(id, _)| *id)
            .collect();
        // Its lock stateids go with the opens they are for, and its lock-owners with those:
        // the locks themselves are dropped as the opens are released
        opens.iter().filter_map(|id| self.end_open(*id)).collect()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn an_open_drops_cached_data_by_a_number_no_other_had() {
        let mut state = State::default();
        assert_eq!(state.cache_drop(7), 0);
        state.drop_cached_data(7);
        let first = state.cache_drop(7);
        assert_ne!(first, 0);
        // More files than are remembered: every file is given a number that none had, and
        // not the one it had before its drop, which a client may still hold
        for node in 100..100 + CACHE_DROPS_MAX as u64 {
            state.drop_cached_data(node);
        }
        let forgotten = state.cache_drop(7);
        assert!(forgotten > first);
        // One never dropped, too
        assert_eq!(state.cache_drop(8), forgotten);
        // And then with the file's next open, to what it never was
        state.drop_cached_data(7);
        assert!(state.cache_drop(7) > forgotten);
    }
}
