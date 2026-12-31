//! Where a service keeps its state across restarts.
//!
//! A [`RecordStore`] holds the records of one service, in [`Table`]s. It
//! knows nothing of what they say. The service reads them all once, at startup,
//! and works in memory from then on: it saves each change before it counts.

use crate::keys::{EphemeralKeys, KeyChange, KeyStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Table {
    Definitions = 1,
    Holders = 2,
    Processes = 3,
    /// Those this service issued.
    Credentials = 4,
    /// The deliveries of credentials this service received.
    Received = 5,
}

impl Table {
    pub const ALL: [Self; 5] = [
        Self::Definitions,
        Self::Holders,
        Self::Processes,
        Self::Credentials,
        Self::Received,
    ];
}

#[derive(Debug, Clone)]
pub enum Change {
    /// Creates the record `id`, or replaces it where it is.
    Put {
        table: Table,
        id: String,
        record: Vec<u8>,
    },
    Delete {
        table: Table,
        id: String,
    },
}

/// Saved state that can't be read or written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("saved state: {0}")]
pub struct StoreError(pub String);

pub trait RecordStore: Send + Sync {
    /// The records of `table` with their ids, in the order they were created.
    fn load(&self, table: Table) -> Result<Vec<(String, Vec<u8>)>, StoreError>;

    /// Makes all of `changes` or none, and returns once they are durable. After
    /// an error it is unknown which, so a store that failed once refuses every
    /// later change: a restart reads what was really saved.
    fn commit(&self, changes: &[Change]) -> Result<(), StoreError>;
}

/// Keeps nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRecords;

impl RecordStore for NoRecords {
    fn load(&self, _: Table) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        Ok(Vec::new())
    }
    fn commit(&self, _: &[Change]) -> Result<(), StoreError> {
        Ok(())
    }
}

/// All that a hub keeps across restarts: the keys of its identities, and the
/// state of its services.
pub trait Vault: KeyStore {
    /// The records of the service `did`. Asked once per service: two stores
    /// of the same one would overwrite each other's records.
    fn records(&self, did: &str) -> Result<Box<dyn RecordStore>, StoreError>;

    /// Erases the key and the records of `did`, for good. `false` if there was nothing. Not for a
    /// service that runs: it would go on with what it read, and write among nothing.
    fn forget(&self, did: &str) -> Result<bool, StoreError>;

    /// Gives `did` a new key, and returns its id once it is durable, or `None` if it has no key to
    /// change. Its private key is erased. A service that runs goes on with the key that it read, until
    /// its next start.
    fn change_key(&self, _did: &str, _change: KeyChange) -> Result<Option<String>, StoreError> {
        Ok(None)
    }
}

impl Vault for EphemeralKeys {
    fn records(&self, _: &str) -> Result<Box<dyn RecordStore>, StoreError> {
        Ok(Box::new(NoRecords))
    }
    fn forget(&self, _: &str) -> Result<bool, StoreError> {
        Ok(false)
    }
}
