//! A [`CredentialStore`] loaded from its records is the one that wrote them.

use std::sync::{Arc, Mutex};

use identity_hub_core::messages::CredentialContainer;
use identity_hub_core::records::{Change, RecordStore, StoreError, Table};
use identity_hub_core::store::{CredentialStore, StoredCredentialBatch};
use identity_hub_graph::MAX_CREDENTIAL_BATCHES;
use serde_json::{Value, json};

/// A record, with its id.
type Saved = (String, Vec<u8>);

/// Records in memory.
#[derive(Clone, Default)]
struct Disk {
    records: Arc<Mutex<Vec<Saved>>>,
    full: bool,
}

impl RecordStore for Disk {
    fn load(&self, table: Table) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        assert_eq!(table, Table::Received);
        Ok(self.records.lock().unwrap().clone())
    }
    fn commit(&self, changes: &[Change]) -> Result<(), StoreError> {
        if self.full {
            return Err(StoreError("no space left".into()));
        }
        let mut records = self.records.lock().unwrap();
        for change in changes.iter().cloned() {
            match change {
                Change::Put { id, record, .. } => records.push((id, record)),
                Change::Delete { id, .. } => records.retain(|r| r.0 != id),
            }
        }
        Ok(())
    }
}

fn batch(number: usize, payload: Value) -> StoredCredentialBatch {
    StoredCredentialBatch {
        issuer_pid: number.to_string(),
        holder_pid: None,
        status: "ISSUED".to_string(),
        rejection_reason: None,
        credentials: vec![CredentialContainer {
            credential_type: "Any".to_string(),
            payload,
            format: "jwt".to_string(),
        }],
    }
}

fn load(disk: &Disk) -> CredentialStore {
    CredentialStore::load(Box::new(disk.clone())).unwrap()
}

/// All that a store holds, with the ids that Contreforts knows.
fn content(store: &CredentialStore) -> String {
    format!("{:?}", store.graph().batches().unwrap())
}

#[test]
fn a_store_loaded_again_is_the_same() {
    let disk = Disk::default();
    let store = load(&disk);
    let rejected = StoredCredentialBatch {
        holder_pid: Some("holder".to_string()),
        status: "REJECTED".to_string(),
        rejection_reason: Some("no".to_string()),
        credentials: Vec::new(),
        ..batch(1, Value::Null)
    };
    store.store(batch(0, json!("a \"JWS\""))).unwrap();
    store.store(rejected).unwrap();
    store.store(batch(2, json!({"not": ["a", "JWS"]}))).unwrap();

    let loaded = load(&disk);
    assert_eq!(loaded.all().len(), 3);
    assert_eq!(content(&loaded), content(&store));
}

#[test]
fn what_the_cap_evicts_is_deleted_from_the_records_too() {
    let disk = Disk::default();
    // More than a store holds, as if the cap had been lowered.
    for number in 0..MAX_CREDENTIAL_BATCHES + 2 {
        let record = serde_json::to_vec(&batch(number, json!("jws"))).unwrap();
        let records = &mut disk.records.lock().unwrap();
        records.push((format!("id-{number}"), record));
    }
    let store = load(&disk);
    assert_eq!(store.all().len(), MAX_CREDENTIAL_BATCHES);
    store.store(batch(9999, json!("jws"))).unwrap();
    assert_eq!(disk.records.lock().unwrap().len(), MAX_CREDENTIAL_BATCHES);

    let loaded = load(&disk);
    assert_eq!(content(&loaded), content(&store));
    let kept = loaded.all();
    assert_eq!(kept[0].issuer_pid, "3", "the oldest go first");
    assert_eq!(kept.last().unwrap().issuer_pid, "9999");
}

#[test]
fn what_cannot_be_saved_is_not_kept() {
    let disk = Disk {
        full: true,
        ..Disk::default()
    };
    let store = load(&disk);
    assert!(store.store(batch(0, json!("jws"))).is_err());
    assert!(store.all().is_empty());
}

#[test]
fn a_record_that_cannot_be_read_is_an_error() {
    let disk = Disk::default();
    let unreadable = ("broken".to_string(), b"{".to_vec());
    disk.records.lock().unwrap().push(unreadable);
    let Err(error) = CredentialStore::load(Box::new(disk)) else {
        panic!("the store was loaded")
    };
    assert!(error.to_string().contains("'broken'"), "{error}");
}
