//! Identity keys and service state kept across restarts, encrypted at rest in a
//! [contreforts-oxdb](https://github.com/contreforts-ai/contreforts-oxdb) vault.
//!
//! The whole store is encrypted under a 32-byte key read from a file: without
//! it only the sizes and dates of the files are visible. Each DID has its own
//! graph, named after it:
//!
//! | Subject | Predicate | Object |
//! |---|---|---|
//! | the DID | `urn:identity-hub:key:p256` | its private key |
//! | `urn:identity-hub:record:<table>:<number>` | `urn:identity-hub:record:<table>:id` | the id of a record |
//! | the same | `urn:identity-hub:record:<table>:value` | the record |
//!
//! Keys and records are `xsd:base64Binary`. `contreforts-oxdb-convert` writes
//! this layout too, from the vaults of earlier versions: change both together.
//!
//! ## What it protects
//!
//! The vault directory or a backup of it, without the key file: nothing can be
//! read, and what was altered is refused. **Keep the key file out of the
//! vault's backups.** It doesn't protect against whoever can read this
//! process's memory, or both the directory and the key file. An older copy of
//! the directory opens normally, as does one whose last changes were cut off:
//! **restoring a backup undoes the revocations made since.**
//!
//! Losing the key file loses the identities: there is no recovery.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use contreforts_oxdb::model::vocab::xsd;
use contreforts_oxdb::model::{
    GraphNameRef, Literal, NamedNode, NamedNodeRef, NamedOrBlankNode, Quad, Term,
};
use contreforts_oxdb::{StorageError, Store, Transaction, VaultKey, VaultPolicy};
use dcp_core::DcpKeyPair;
use identity_hub_core::keys::{KeyStore, KeyStoreError, key_pair_from_secret};
use identity_hub_core::records::{Change, RecordStore, StoreError, Table, Vault};
use zeroize::Zeroizing;

const P256: NamedNodeRef<'_> = NamedNodeRef::new_unchecked("urn:identity-hub:key:p256");
const RECORD: &str = "urn:identity-hub:record:";

/// A [`Vault`] in an encrypted directory. Only one process can have it
/// open at a time.
pub struct OxdbVault {
    store: Store,
    /// Makes "read, else create" one step.
    create: Mutex<()>,
}

impl OxdbVault {
    /// Opens the vault at `path`, or creates it, with the key in `key_file`:
    /// exactly 32 random bytes, not accessible to "others".
    pub fn open(path: &Path, key_file: &Path) -> Result<Self, KeyStoreError> {
        // First, so that a refused key file leaves no vault behind.
        let key = read_key_file(key_file)?;
        if path.join("OXNATIVE").exists() {
            let (path, key_file) = (path.display(), key_file.display());
            return Err(KeyStoreError(format!(
                "vault {path}: written by an earlier version. Convert it once with \
                 `contreforts-oxdb-convert hub-vault {path} <new vault> --key {key_file}`, \
                 then use the new vault"
            )));
        }
        let store = Store::open_with_vault(path, &key, &VaultPolicy::everything())
            .map_err(|e| KeyStoreError(format!("vault {}: {e}", path.display())))?;
        if let Some(file) = store.stats().rejected_log {
            tracing::warn!(
                file = %file.display(),
                "the vault's last change could not be read, and was put in this file. After a \
                 crash it was never confirmed: remove the file. Without one, the disk damaged it: \
                 restore a backup"
            );
        }
        Ok(Self {
            store,
            create: Mutex::new(()),
        })
    }
}

impl KeyStore for OxdbVault {
    fn load_or_create(&self, did: &str) -> Result<DcpKeyPair, KeyStoreError> {
        let error = |e: &dyn std::fmt::Display| KeyStoreError(format!("key of {did}: {e}"));
        let node = NamedNode::new(did).map_err(|e| error(&e))?;
        let _create = self
            .create
            .lock()
            .map_err(|_| KeyStoreError("a thread panicked while creating a key".into()))?;
        let mut keys = self.store.quads_for_pattern(
            Some((&node).into()),
            Some(P256),
            None,
            Some((&node).into()),
        );
        if let Some(key) = keys.next() {
            let secret = bytes(&key.map_err(|e| error(&e))?.object).map(Zeroizing::new);
            let secret = secret.as_ref().and_then(|s| s.as_slice().try_into().ok());
            let secret = secret.ok_or_else(|| error(&"unknown record format"))?;
            return key_pair_from_secret(did, secret);
        }
        // It may be there: another key would silently be another identity.
        if let Some(file) = self.store.stats().rejected_log {
            return Err(error(&format!(
                "not found, but the vault lost its last change: restore a backup. If this \
                 identity never started, remove {} instead",
                file.display()
            )));
        }
        let key_pair = DcpKeyPair::generate(did.to_string());
        let secret = literal(&key_pair.signing_key_bytes);
        // Durable before anything is signed with it or publishes it.
        self.store
            .insert(&Quad::new(node.clone(), P256, secret, node))
            // Out of the log, whose last change is the one that damage can lose.
            .and_then(|()| self.store.optimize())
            .map_err(|e| error(&e))?;
        Ok(key_pair)
    }
}

impl Vault for OxdbVault {
    fn records(&self, did: &str) -> Result<Box<dyn RecordStore>, StoreError> {
        let graph =
            NamedNode::new(did).map_err(|e| StoreError(format!("not a DID: {did:?}: {e}")))?;
        let store = OxdbRecords {
            store: self.store.clone(),
            graph,
            rows: Mutex::default(),
        };
        let mut rows = Rows::default();
        for table in Table::ALL {
            let mut records = Vec::new();
            for (number, (id, record)) in store.read(table)? {
                rows.next = rows.next.max(number + 1);
                if rows.numbers.insert((table, id.clone()), number).is_some() {
                    return Err(StoreError(format!("{did}: two {table:?} have the same id")));
                }
                records.push((id, record));
            }
            rows.unread.insert(table, records);
        }
        *store.rows.lock().unwrap_or_else(PoisonError::into_inner) = rows;
        Ok(Box::new(store))
    }

    fn forget(&self, did: &str) -> Result<bool, StoreError> {
        let error = |e: &dyn std::fmt::Display| StoreError(format!("{did}: {e}"));
        let graph = NamedNode::new(did).map_err(|e| error(&e))?;
        let _create = self.create.lock().unwrap_or_else(PoisonError::into_inner);
        if !self
            .store
            .contains_named_graph(&graph)
            .map_err(|e| error(&e))?
        {
            return Ok(false);
        }
        self.store
            .remove_named_graph(&graph)
            // Out of the files too, which would keep it for a day.
            .and_then(|()| self.store.optimize())
            .map_err(|e| error(&e))?;
        Ok(true)
    }
}

/// The records of one service. Their numbers keep them in order.
struct OxdbRecords {
    store: Store,
    /// Named after the DID.
    graph: NamedNode,
    rows: Mutex<Rows>,
}

#[derive(Default)]
struct Rows {
    numbers: HashMap<(Table, String), u64>,
    next: u64,
    /// What `records` read, until it is loaded or something changes: a
    /// startup reads each record once.
    unread: HashMap<Table, Vec<(String, Vec<u8>)>>,
    /// A commit failed: what is on disk is no longer known.
    failed: bool,
}

impl OxdbRecords {
    /// The ids and the records of `table`, by number.
    fn read(&self, table: Table) -> Result<BTreeMap<u64, (String, Vec<u8>)>, StoreError> {
        let error = |e: StorageError| StoreError(format!("{table:?}: {e}"));
        let invalid = || StoreError(format!("{table:?}: unknown record format"));
        let prefix = subject_prefix(table);
        // One predicate at a time: they are read in one go, not by lookups.
        let read = |field: &str| {
            let predicate = predicate(table, field);
            let mut found = BTreeMap::new();
            for quad in self.store.quads_for_pattern(
                None,
                Some((&predicate).into()),
                None,
                Some((&self.graph).into()),
            ) {
                let quad = quad.map_err(error)?;
                let number = match &quad.subject {
                    NamedOrBlankNode::NamedNode(n) => n.as_str().strip_prefix(&prefix),
                    NamedOrBlankNode::BlankNode(_) => None,
                };
                let number = number.and_then(|n| n.parse().ok()).ok_or_else(invalid)?;
                if found.insert(number, quad.object).is_some() {
                    return Err(invalid());
                }
            }
            Ok(found)
        };
        let ids = read("id")?;
        let mut records = read("value")?;
        let mut rows = BTreeMap::new();
        for (number, id) in ids {
            let (Term::Literal(id), Some(record)) = (id, records.remove(&number)) else {
                return Err(invalid());
            };
            let record = bytes(&record).ok_or_else(invalid)?;
            rows.insert(number, (id.value().to_owned(), record));
        }
        if !records.is_empty() {
            return Err(invalid());
        }
        Ok(rows)
    }

    fn write(&self, rows: &mut Rows, changes: &[Change]) -> Result<(), StorageError> {
        let mut transaction = self.store.start_transaction()?;
        for change in changes {
            match change {
                Change::Put { table, id, record } => {
                    let known = rows.numbers.get(&(*table, id.clone())).copied();
                    let number = known.unwrap_or(rows.next);
                    let subject = subject(*table, number);
                    let value = predicate(*table, "value");
                    if known.is_some() {
                        self.remove(&mut transaction, &subject, Some(&value))?;
                    } else {
                        rows.next += 1;
                        rows.numbers.insert((*table, id.clone()), number);
                        transaction.insert(&Quad::new(
                            subject.clone(),
                            predicate(*table, "id"),
                            Literal::new_simple_literal(id),
                            self.graph.clone(),
                        ))?;
                    }
                    let record = literal(record);
                    transaction.insert(&Quad::new(subject, value, record, self.graph.clone()))?;
                }
                Change::Delete { table, id } => {
                    if let Some(number) = rows.numbers.remove(&(*table, id.clone())) {
                        self.remove(&mut transaction, &subject(*table, number), None)?;
                    }
                }
            }
        }
        transaction.commit()
    }

    fn remove(
        &self,
        transaction: &mut Transaction<'_>,
        subject: &NamedNode,
        predicate: Option<&NamedNode>,
    ) -> Result<(), StorageError> {
        let graph = GraphNameRef::from(&self.graph);
        let predicate = predicate.map(Into::into);
        let quads = transaction
            .quads_for_pattern(Some(subject.into()), predicate, None, Some(graph))?
            .collect::<Result<Vec<_>, _>>()?;
        quads.iter().try_for_each(|quad| transaction.remove(quad))
    }
}

impl RecordStore for OxdbRecords {
    fn load(&self, table: Table) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(records) = rows.unread.remove(&table) {
            return Ok(records);
        }
        drop(rows);
        Ok(self.read(table)?.into_values().collect())
    }

    fn commit(&self, changes: &[Change]) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        if rows.failed {
            return Err(StoreError(
                "an earlier change could not be saved: restart the hub".into(),
            ));
        }
        // Until the end: a panic on the way counts as a failure.
        rows.failed = true;
        rows.unread.clear();
        self.write(&mut rows, changes)
            .map_err(|e| StoreError(e.to_string()))?;
        rows.failed = false;
        Ok(())
    }
}

fn subject_prefix(table: Table) -> String {
    format!("{RECORD}{}:", table as u8)
}

fn subject(table: Table, number: u64) -> NamedNode {
    NamedNode::new_unchecked(format!("{}{number}", subject_prefix(table)))
}

fn predicate(table: Table, field: &str) -> NamedNode {
    NamedNode::new_unchecked(format!("{}{field}", subject_prefix(table)))
}

fn literal(bytes: &[u8]) -> Literal {
    Literal::new_typed_literal(BASE64.encode(bytes), xsd::BASE_64_BINARY)
}

fn bytes(term: &Term) -> Option<Vec<u8>> {
    match term {
        Term::Literal(l) if l.datatype() == xsd::BASE_64_BINARY => BASE64.decode(l.value()).ok(),
        _ => None,
    }
}

fn read_key_file(path: &Path) -> Result<VaultKey, KeyStoreError> {
    let error = |e: &dyn std::fmt::Display| {
        KeyStoreError(format!("vault key file {}: {e}", path.display()))
    };
    let mut file = File::open(path).map_err(|e| error(&e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(|e| error(&e))?.permissions().mode();
        if mode & 0o007 != 0 {
            return Err(error(&format!(
                "permissions {:03o} give access to everyone, use 600 or 440",
                mode & 0o777
            )));
        }
    }
    // One byte more than a key, to notice a longer file.
    let mut bytes = Zeroizing::new([0; 33]);
    let mut len = 0;
    while len < bytes.len() {
        match file.read(&mut bytes[len..]).map_err(|e| error(&e))? {
            0 => break,
            n => len += n,
        }
    }
    if len != 32 {
        return Err(error(
            &"must hold exactly 32 bytes (head -c 32 /dev/urandom)",
        ));
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes[..32]);
    Ok(VaultKey::new(*key))
}
