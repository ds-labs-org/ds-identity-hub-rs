//! Identity keys and service state kept across restarts, encrypted at rest in a
//! [contreforts-oxdb](https://github.com/contreforts-ai/contreforts-oxdb) vault.
//!
//! The whole store is encrypted under a 32-byte key read from a file: without
//! it only the sizes and dates of the files are visible. Each DID has its own
//! graph, named after it:
//!
//! | Subject | Predicate | Object |
//! |---|---|---|
//! | the DID | `urn:identity-hub:key:p256` | its private key, 32 bytes; after 8 bytes with its number if it is not the first |
//! | `urn:identity-hub:key:<number>` | `urn:identity-hub:key:public` | what is left of a replaced key |
//! | the same | `urn:identity-hub:key:stopped` | when it stopped signing, in Unix seconds |
//! | `urn:identity-hub:record:<table>:<number>` | `urn:identity-hub:record:<table>:id` | the id of a record |
//! | the same | `urn:identity-hub:record:<table>:value` | the record |
//!
//! Keys and records are `xsd:base64Binary`, the time an `xsd:integer`. `contreforts-oxdb-convert` writes
//! this layout too, from the vaults of earlier versions: change both together.
//!
//! An earlier version knows keys of 32 bytes only. So it refuses to start with another key than the
//! first, which it would publish under the name of the first.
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
use identity_hub_core::keys::{
    KeyChange, KeyStore, KeyStoreError, RetiredKey, key_id, key_pair_from_secret,
};
use identity_hub_core::records::{Change, RecordStore, StoreError, Table, Vault};
use zeroize::Zeroizing;

const P256: NamedNodeRef<'_> = NamedNodeRef::new_unchecked("urn:identity-hub:key:p256");
const PUBLIC: NamedNodeRef<'_> = NamedNodeRef::new_unchecked("urn:identity-hub:key:public");
const STOPPED: NamedNodeRef<'_> = NamedNodeRef::new_unchecked("urn:identity-hub:key:stopped");
const KEY: &str = "urn:identity-hub:key:";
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

    /// The object of `predicate` for `subject`, in the graph of `did`.
    fn object(
        &self,
        did: &NamedNode,
        subject: &NamedNode,
        predicate: NamedNodeRef<'_>,
    ) -> Result<Option<Term>, StorageError> {
        let (subject, graph) = (subject.into(), did.into());
        let mut quads =
            self.store
                .quads_for_pattern(Some(subject), Some(predicate), None, Some(graph));
        Ok(quads.next().transpose()?.map(|quad| quad.object))
    }

    /// The key of `did`, with its number.
    fn key_pair(&self, did: &NamedNode) -> Result<Option<(u64, DcpKeyPair)>, String> {
        let Some(key) = self.object(did, did, P256).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let key = bytes(&key).map(Zeroizing::new);
        let key = key.as_ref().and_then(|key| numbered(key));
        let (number, secret) = key.ok_or("unknown record format")?;
        let key_pair = key_pair_from_secret(did.as_str(), number, secret);
        Ok(Some((number, key_pair.map_err(|e| e.to_string())?)))
    }

    /// Takes what was just erased out of the files too. It is erased whether this works or not.
    fn compact(&self, did: &str) {
        if let Err(e) = self.store.optimize() {
            tracing::warn!(
                %did,
                error = %e,
                "erased, but the files of the vault still have it, encrypted, as they could not be \
                 written again: the hub tries again within a day, while it runs"
            );
        }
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
        if let Some((_, key_pair)) = self.key_pair(&node).map_err(|e| error(&e))? {
            return Ok(key_pair);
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

    fn retired(&self, did: &str, now: u64) -> Result<Vec<RetiredKey>, KeyStoreError> {
        let error = |e: &dyn std::fmt::Display| KeyStoreError(format!("old keys of {did}: {e}"));
        let node = NamedNode::new(did).map_err(|e| error(&e))?;
        let _create = self.create.lock().unwrap_or_else(PoisonError::into_inner);
        let current = self.key_pair(&node).map_err(|e| error(&e))?;
        let mut keys = Vec::new();
        for number in 1..current.map_or(1, |(number, _)| number) {
            let subject = retired(number);
            let object = |predicate| self.object(&node, &subject, predicate);
            // Of a key that was compromised, nothing is left.
            let Some(public) = object(PUBLIC).map_err(|e| error(&e))? else {
                continue;
            };
            let public = bytes(&public).and_then(|public| {
                let (x, y) = public.split_at_checked(32)?;
                Some((x.try_into().ok()?, y.try_into().ok()?))
            });
            let public_key_xy = public.ok_or_else(|| error(&"unknown record format"))?;
            let stopped_at = match object(STOPPED).map_err(|e| error(&e))? {
                Some(at) => integer(&at).ok_or_else(|| error(&"unknown record format"))?,
                None => {
                    let at = Literal::from(now);
                    self.store
                        .insert(&Quad::new(subject, STOPPED, at, node.clone()))
                        .map_err(|e| error(&e))?;
                    now
                }
            };
            keys.push(RetiredKey {
                key_id: key_id(did, number),
                public_key_xy,
                stopped_at,
            });
        }
        Ok(keys)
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
            .map_err(|e| error(&e))?;
        self.compact(did);
        Ok(true)
    }

    fn change_key(&self, did: &str, change: KeyChange) -> Result<Option<String>, StoreError> {
        let error = |e: &dyn std::fmt::Display| StoreError(format!("key of {did}: {e}"));
        let node = NamedNode::new(did).map_err(|e| error(&e))?;
        let _create = self.create.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((number, old)) = self.key_pair(&node).map_err(|e| error(&e))? else {
            return Ok(None);
        };
        let next = number + 1;
        let new = DcpKeyPair::generate(did.to_string());
        // All of it or nothing: a DID with no key, or with two, would be lost.
        let changed = || -> Result<(), StorageError> {
            let mut transaction = self.store.start_transaction()?;
            let graph = GraphNameRef::from(&node);
            let mut replaced = vec![(node.clone(), P256.into_owned())];
            if change == KeyChange::Compromised {
                for number in 1..number {
                    replaced.push((retired(number), PUBLIC.into_owned()));
                    replaced.push((retired(number), STOPPED.into_owned()));
                }
            }
            for (subject, predicate) in &replaced {
                let (subject, predicate) = (subject.into(), predicate.into());
                let quads = transaction
                    .quads_for_pattern(Some(subject), Some(predicate), None, Some(graph))?
                    .collect::<Result<Vec<_>, _>>()?;
                quads.iter().try_for_each(|quad| transaction.remove(quad))?;
            }
            if change == KeyChange::Planned {
                let (x, y) = &old.public_key_xy;
                let public = literal(&[x.as_slice(), y].concat());
                transaction.insert(&Quad::new(retired(number), PUBLIC, public, node.clone()))?;
            }
            let secret = [&next.to_be_bytes(), new.signing_key_bytes.as_slice()].concat();
            let secret = literal(&Zeroizing::new(secret));
            transaction.insert(&Quad::new(node.clone(), P256, secret, node.clone()))?;
            transaction.commit()
        };
        changed().map_err(|e| error(&e))?;
        self.compact(did);
        Ok(Some(key_id(did, next)))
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

/// The number of a key and its private part, from what is kept of it.
fn numbered(key: &[u8]) -> Option<(u64, &[u8; 32])> {
    let (number, secret) = key.split_last_chunk::<32>()?;
    match number {
        [] => Some((1, secret)),
        number => Some((u64::from_be_bytes(number.try_into().ok()?), secret)),
    }
}

/// The subject of what is left of a replaced key.
fn retired(number: u64) -> NamedNode {
    NamedNode::new_unchecked(format!("{KEY}{number}"))
}

fn integer(term: &Term) -> Option<u64> {
    match term {
        Term::Literal(l) if l.datatype() == xsd::INTEGER => l.value().parse().ok(),
        _ => None,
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
