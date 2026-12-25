//! A Contreforts-backed semantic store of credentials accepted through the
//! Storage API (`POST /credentials` on a Credential Service). Public
//! surface (`new`/`store`/`all`/`credentials_of_types`, and
//! `StoredCredentialBatch`'s own fields) is unchanged from this crate's
//! original bare `Mutex<Vec<StoredCredentialBatch>>` - every existing call
//! site in `identity-hub-http` compiles and behaves exactly as before.
//! What changed is what backs it: `CredentialStore` now wraps a
//! real, SPARQL-addressable RDF graph
//! ([`identity_hub_graph::CredentialGraph`]) instead of a bare `Vec`, so a
//! stored credential is a real triple, reachable through Contreforts'
//! connector interface (`identity-hub-contreforts`) - see
//! `../../ARCHITECTURE.md`, "Provenance: Contreforts". The graph is in
//! memory; the batches are saved in the hub's vault, if it has one, and put
//! back in the graph at startup: see `../../ARCHITECTURE.md`, "Persistent
//! received credentials".

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use dcp_core::{decode_jws_unverified, now_secs};
use identity_hub_graph::{
    CredentialEntry, CredentialGraph, MAX_CREDENTIAL_BATCHES, NewCredentialBatch,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::credential::JwtCredential;
use crate::messages::CredentialContainer;
use crate::records::{Change, NoRecords, RecordStore, StoreError, Table};

/// One accepted `CredentialMessage`, kept in full (not decomposed at this
/// layer - decomposition into RDF happens one level down, in
/// [`identity_hub_graph::CredentialGraph::add_batch`]) so the Storage API's
/// own correlation fields (`issuerPid`/`holderPid`) survive for the
/// Presentation API and any future inspection to use.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCredentialBatch {
    pub issuer_pid: String,
    pub holder_pid: Option<String>,
    pub status: String,
    pub rejection_reason: Option<String>,
    pub credentials: Vec<CredentialContainer>,
}

fn to_graph_entry(container: CredentialContainer) -> CredentialEntry {
    CredentialEntry {
        credential_type: container.credential_type,
        payload: container.payload,
        format: container.format,
    }
}

fn from_graph_entry(entry: CredentialEntry) -> CredentialContainer {
    CredentialContainer {
        credential_type: entry.credential_type,
        payload: entry.payload,
        format: entry.format,
    }
}

/// The credentials received, real RDF-graph-backed
/// acceptance (not a stub): every `CredentialMessage` the Storage API route
/// receives is decomposed into triples and inserted unconditionally, which
/// is what lets the TCK's own `dataspacetck.credentials.correlation.id`
/// pre-load step succeed - see `../../ARCHITECTURE.md`, "What's
/// implemented".
pub struct CredentialStore {
    graph: Arc<CredentialGraph>,
    /// The saved batches, oldest first. Held while they change.
    saved: Mutex<Vec<Saved>>,
    records: Box<dyn RecordStore>,
}

/// What decides when a saved batch is deleted.
struct Saved {
    id: String,
    /// Whether it has credentials, accepted by their issuer.
    issued: bool,
    /// When the last of its credentials expires, if they all do.
    ends_at: Option<u64>,
}

impl Saved {
    fn new(id: String, batch: &StoredCredentialBatch) -> Self {
        let ends = batch.credentials.iter().map(ends_at);
        Self {
            id,
            issued: batch.status == "ISSUED" && !batch.credentials.is_empty(),
            ends_at: ends
                .collect::<Option<Vec<_>>>()
                .and_then(|e| e.into_iter().max()),
        }
    }

    fn can_be_presented(&self, now: u64) -> bool {
        self.issued && self.ends_at.is_none_or(|end| now < end)
    }
}

fn ends_at(container: &CredentialContainer) -> Option<u64> {
    let (_, _, payload) = decode_jws_unverified(container.payload.as_str()?).ok()?;
    JwtCredential::read(&payload).ok()?.ends_at()
}

/// The ids of what to delete from `saved` for it to hold `capacity` batches:
/// first those that can't be presented any more, then the oldest.
fn excess(saved: &[Saved], capacity: usize) -> Vec<String> {
    let now = now_secs();
    let (useful, useless): (Vec<_>, Vec<_>) = saved.iter().partition(|s| s.can_be_presented(now));
    let all = useless.into_iter().chain(useful);
    all.take(saved.len().saturating_sub(capacity))
        .map(|s| s.id.clone())
        .collect()
}

fn deletions(ids: &[String]) -> impl Iterator<Item = Change> {
    ids.iter().map(|id| Change::Delete {
        table: Table::Received,
        id: id.clone(),
    })
}

impl Default for CredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialStore {
    /// An empty store, which saves nothing.
    pub fn new() -> Self {
        Self::load(Box::new(NoRecords)).expect("no record can't be read")
    }

    /// The store of what `records` has, which saves there what it receives.
    pub fn load(records: Box<dyn RecordStore>) -> Result<Self, StoreError> {
        let store = Self {
            graph: Arc::new(CredentialGraph::open_in_memory().expect("in-memory RDF store opens")),
            saved: Mutex::default(),
            records,
        };
        let mut batches = Vec::new();
        let mut saved = store.lock_saved();
        for (id, record) in store.records.load(Table::Received)? {
            let batch = serde_json::from_slice(&record)
                .map_err(|e| StoreError(format!("{:?} '{id}': {e}", Table::Received)))?;
            saved.push(Saved::new(id, &batch));
            batches.push(batch);
        }
        // More than the graph holds, if an earlier version held more.
        let excess = excess(&saved, MAX_CREDENTIAL_BATCHES);
        if !excess.is_empty() {
            // If this fails, the next start comes to it again.
            let _ = store
                .records
                .commit(&deletions(&excess).collect::<Vec<_>>());
        }
        for (saved, batch) in saved.iter().zip(batches) {
            if !excess.contains(&saved.id) {
                store.add(&saved.id, batch);
            }
        }
        saved.retain(|s| !excess.contains(&s.id));
        drop(saved);
        Ok(store)
    }

    fn lock_saved(&self) -> MutexGuard<'_, Vec<Saved>> {
        self.saved.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Deletes the batches whose credentials all expired before `before`.
    /// Returns how many.
    pub fn purge_expired(&self, before: u64) -> Result<usize, StoreError> {
        let mut saved = self.lock_saved();
        let expired = saved
            .iter()
            .filter(|s| s.ends_at.is_some_and(|e| e < before));
        let expired: Vec<String> = expired.map(|s| s.id.clone()).collect();
        if !expired.is_empty() {
            self.records
                .commit(&deletions(&expired).collect::<Vec<_>>())?;
            self.forget(&mut saved, &expired);
        }
        Ok(expired.len())
    }

    /// Removes `ids`, already deleted from the records.
    fn forget(&self, saved: &mut Vec<Saved>, ids: &[String]) {
        saved.retain(|s| !ids.contains(&s.id));
        self.graph
            .remove_batches(ids)
            .expect("credential batch removal from RDF store");
    }

    /// Keeps `batch`: it is durable once this returns, if the hub has a vault.
    /// Not kept if it can't be saved. When [`MAX_CREDENTIAL_BATCHES`] are
    /// there, one is deleted for it (see [`excess`]).
    pub fn store(&self, batch: StoredCredentialBatch) -> Result<(), StoreError> {
        let id = Uuid::new_v4().to_string();
        let mut changes = vec![Change::Put {
            table: Table::Received,
            id: id.clone(),
            record: serde_json::to_vec(&batch).expect("a batch always serializes"),
        }];
        let mut saved = self.lock_saved();
        let excess = excess(&saved, MAX_CREDENTIAL_BATCHES - 1);
        changes.extend(deletions(&excess));
        self.records.commit(&changes)?;
        // First, so that the graph never has to choose which to evict.
        self.forget(&mut saved, &excess);
        saved.push(Saved::new(id.clone(), &batch));
        self.add(&id, batch);
        Ok(())
    }

    fn add(&self, id: &str, batch: StoredCredentialBatch) {
        let batch = NewCredentialBatch {
            issuer_pid: batch.issuer_pid,
            holder_pid: batch.holder_pid,
            status: batch.status,
            rejection_reason: batch.rejection_reason,
            credentials: batch.credentials.into_iter().map(to_graph_entry).collect(),
        };
        self.graph
            .add_batch_as(id, batch)
            .expect("credential batch insert into RDF store");
    }

    pub fn all(&self) -> Vec<StoredCredentialBatch> {
        self.graph
            .batches()
            .expect("credential batch query")
            .into_iter()
            .map(|batch| StoredCredentialBatch {
                issuer_pid: batch.issuer_pid,
                holder_pid: batch.holder_pid,
                status: batch.status,
                rejection_reason: batch.rejection_reason,
                credentials: batch
                    .credentials
                    .into_iter()
                    .map(from_graph_entry)
                    .collect(),
            })
            .collect()
    }

    /// All `ISSUED`-status credential containers whose `credentialType`
    /// appears in `types`, across every accepted batch - the Presentation
    /// API's own lookup for a scope-based `PresentationQueryMessage`.
    pub fn credentials_of_types(&self, types: &[String]) -> Vec<CredentialContainer> {
        self.graph
            .credentials_of_types(types)
            .expect("credential type query")
            .into_iter()
            .map(from_graph_entry)
            .collect()
    }

    /// The underlying RDF graph, shared (not copied) - what lets
    /// `identity-hub-contreforts`'s connector be wired to the exact same
    /// graph this store reads and writes, rather than a separate,
    /// out-of-sync instance. See `../../ARCHITECTURE.md`, "Provenance:
    /// Contreforts".
    pub fn graph(&self) -> Arc<CredentialGraph> {
        self.graph.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container(credential_type: &str) -> CredentialContainer {
        CredentialContainer {
            credential_type: credential_type.to_string(),
            payload: serde_json::json!("fake-jws"),
            format: "jwt".to_string(),
        }
    }

    #[test]
    fn stores_and_filters_issued_credentials_by_type() {
        let store = CredentialStore::new();
        store
            .store(StoredCredentialBatch {
                issuer_pid: "issuer-1".to_string(),
                holder_pid: Some("holder-1".to_string()),
                status: "ISSUED".to_string(),
                rejection_reason: None,
                credentials: vec![container("MembershipCredential")],
            })
            .unwrap();
        store
            .store(StoredCredentialBatch {
                issuer_pid: "issuer-2".to_string(),
                holder_pid: None,
                status: "REJECTED".to_string(),
                rejection_reason: Some("nope".to_string()),
                credentials: vec![container("SensitiveDataCredential")],
            })
            .unwrap();

        let found = store.credentials_of_types(&["MembershipCredential".to_string()]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].credential_type, "MembershipCredential");

        // The rejected batch's credential must never surface, even if its
        // type is requested.
        let none = store.credentials_of_types(&["SensitiveDataCredential".to_string()]);
        assert!(none.is_empty());

        assert_eq!(store.all().len(), 2);
    }
}
