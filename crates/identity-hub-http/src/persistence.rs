//! How the Issuer Service's state is saved: as JSON, in the
//! [`RecordStore`] of its vault. (The credentials that a Credential Service
//! receives are saved by their store, `identity_hub_core::store`.)
//!
//! Every change is saved before it is made in memory, under the lock of what it
//! changes. So nothing is answered, sent or published that a restart would
//! forget, and a change that can't be saved is refused. Saving waits for the
//! disk, which is a few milliseconds during which others wait for the lock.

use identity_hub_core::records::{Change, NoRecords, RecordStore, StoreError, Table};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::issuer::{Holder, IssuanceProcess, IssuedCredential, StoredProcess};

pub struct Records(Box<dyn RecordStore>);

/// Keeps nothing.
impl Default for Records {
    fn default() -> Self {
        Self(Box::new(NoRecords))
    }
}

impl Records {
    pub fn new(store: Box<dyn RecordStore>) -> Self {
        Self(store)
    }

    pub fn load<T: DeserializeOwned>(&self, table: Table) -> Result<Vec<(String, T)>, StoreError> {
        let records = self.0.load(table)?.into_iter();
        records
            .map(|(id, record)| match serde_json::from_slice(&record) {
                Ok(record) => Ok((id, record)),
                Err(e) => Err(StoreError(format!("{table:?} '{id}': {e}"))),
            })
            .collect()
    }

    pub fn save(&self, changes: Changes) -> Result<(), StoreError> {
        if changes.0.is_empty() {
            return Ok(());
        }
        self.0.commit(&changes.0).inspect_err(|e| {
            tracing::error!(error = %e, "a change of the issuer's state could not be saved");
        })
    }
}

/// Changes saved together or not at all.
#[derive(Default)]
pub struct Changes(Vec<Change>);

impl Changes {
    pub fn put(mut self, table: Table, id: &str, record: &impl Serialize) -> Self {
        self.0.push(Change::Put {
            table,
            id: id.to_string(),
            record: serde_json::to_vec(record).expect("issuer records always serialize"),
        });
        self
    }

    pub fn delete(mut self, table: Table, id: &str) -> Self {
        self.0.push(Change::Delete {
            table,
            id: id.to_string(),
        });
        self
    }

    pub fn holder(self, holder: &Holder) -> Self {
        self.put(Table::Holders, &holder.holder_id, holder)
    }

    pub fn process(self, process: &IssuanceProcess) -> Self {
        self.put(
            Table::Processes,
            &process.id,
            &StoredProcess::from(process.clone()),
        )
    }

    pub fn credential(self, credential: &IssuedCredential) -> Self {
        self.put(Table::Credentials, &credential.id, credential)
    }
}
