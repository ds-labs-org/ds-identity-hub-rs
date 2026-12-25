//! A [`CredentialStore`] loaded from its records is the one that wrote them.

use std::sync::{Arc, Mutex};

use identity_hub_core::dcp_core::{DcpKeyPair, now_secs, sign_jws};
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

/// A credential valid until `end`, if it has one.
fn jws(end: Option<u64>) -> Value {
    let key = DcpKeyPair::generate("did:web:issuer.example".to_string());
    let mut credential = json!({"@context": ["https://www.w3.org/ns/credentials/v2"]});
    if let Some(end) = end {
        credential["exp"] = json!(end);
    }
    json!(sign_jws(&credential, &key.signing_key(), &key.own_key_id))
}

fn issuer_pids(store: &CredentialStore) -> Vec<String> {
    store.all().into_iter().map(|b| b.issuer_pid).collect()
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

#[test]
fn a_full_store_deletes_first_what_can_no_longer_be_presented() {
    let disk = Disk::default();
    let (valid, expired) = (jws(Some(now_secs() + 3600)), jws(Some(now_secs() - 1)));
    let rejected = StoredCredentialBatch {
        status: "REJECTED".to_string(),
        ..batch(20, valid.clone())
    };
    let mut batches: Vec<_> = (0..MAX_CREDENTIAL_BATCHES)
        .map(|number| batch(number, valid.clone()))
        .collect();
    batches[10] = batch(10, expired);
    batches[20] = rejected;
    for (number, batch) in batches.iter().enumerate() {
        let record = serde_json::to_vec(batch).unwrap();
        let records = &mut disk.records.lock().unwrap();
        records.push((format!("id-{number}"), record));
    }
    let store = load(&disk);
    let is_kept = |number: usize| issuer_pids(&store).contains(&number.to_string());
    for (new, gone) in [(9001, 10), (9002, 20), (9003, 0)] {
        assert!(is_kept(gone));
        store.store(batch(new, valid.clone())).unwrap();
        assert!(!is_kept(gone) && is_kept(new), "{new} replaces {gone}");
        assert_eq!(store.all().len(), MAX_CREDENTIAL_BATCHES);
    }
    assert_eq!(content(&load(&disk)), content(&store));
}

#[test]
fn a_purge_deletes_the_deliveries_whose_credentials_all_expired() {
    let disk = Disk::default();
    let store = load(&disk);
    let mut both = batch(3, jws(Some(100)));
    both.credentials
        .extend(batch(3, jws(Some(300))).credentials);
    for batch in [
        batch(0, jws(Some(100))),
        batch(1, jws(Some(200))),
        batch(2, jws(None)),
        both,
        batch(4, json!("not a JWS")),
    ] {
        store.store(batch).unwrap();
    }
    assert_eq!(store.purge_expired(100).unwrap(), 0);
    assert_eq!(store.purge_expired(101).unwrap(), 1);
    assert_eq!(issuer_pids(&store), ["1", "2", "3", "4"]);
    assert_eq!(store.purge_expired(u64::MAX).unwrap(), 2);
    assert_eq!(issuer_pids(&store), ["2", "4"]);
    assert_eq!(content(&load(&disk)), content(&store));
}

#[test]
fn a_purge_that_cannot_be_saved_changes_nothing() {
    let disk = Disk::default();
    load(&disk).store(batch(0, jws(Some(100)))).unwrap();
    let store = load(&Disk { full: true, ..disk });
    assert!(store.purge_expired(u64::MAX).is_err());
    assert_eq!(issuer_pids(&store), ["0"]);
}
