//! Identity keys and service state kept across restarts, encrypted at rest in
//! an [oxnative](https://github.com/ds-labs-org/oxnative) vault.
//!
//! Values are sealed with XChaCha20-Poly1305 under a 32-byte vault key read
//! from a file. Keys are in clear, so they only say what is public:
//!
//! | Key | Value |
//! |---|---|
//! | the DID | its P-256 private key |
//! | `records`, the DID, the table, a sequence number | a record and its id |
//!
//! Both are in one column family, because oxnative fixes the set of encrypted
//! ones when a vault is created: another would lock out existing vaults.
//!
//! ## What it protects
//!
//! The vault directory or a backup of it, without the key file: the values
//! can't be read, and an altered one is refused. **Keep the key file
//! out of the vault's backups.** It doesn't protect against whoever can read
//! this process's memory, or both the directory and the key file. An older
//! copy of the directory opens normally, and a deleted record isn't noticed
//! (oxnative has no replay protection): **restoring a backup undoes the
//! revocations made since.**
//!
//! Losing the key file loses the identities: there is no recovery.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use dcp_core::DcpKeyPair;
use identity_hub_core::keys::{KeyStore, KeyStoreError, key_pair_from_secret};
use identity_hub_core::records::{Change, RecordStore, StoreError, Table, Vault};
use oxnative::{ColumnFamily, ColumnFamilyDefinition, Db, DbOptions, VaultKey, VaultOptions};
use zeroize::Zeroizing;

const KEYS_CF: &str = "identity_keys";
/// First byte of a record: a P-256 private scalar (32 bytes) follows.
const P256_RECORD: u8 = 1;
/// First bytes of the key of a service's record. No DID starts like this.
const RECORDS: &[u8] = b"records\0";
/// First byte of a service's record: the length of its id (4 bytes, big
/// endian), the id and the record follow.
const RECORD_V1: u8 = 1;

/// A [`Vault`] in an encrypted directory. Only one process can have it
/// open at a time.
pub struct OxnativeVault {
    db: Db,
    keys: ColumnFamily,
    /// Makes "read, else create" one step.
    create: Mutex<()>,
}

impl OxnativeVault {
    /// Opens the vault at `path`, or creates it, with the key in `key_file`:
    /// exactly 32 random bytes, not accessible to "others".
    pub fn open(path: &Path, key_file: &Path) -> Result<Self, KeyStoreError> {
        // First, so that a refused key file leaves no vault behind.
        let key = read_key_file(key_file)?;
        let error = |e: oxnative::KvError| KeyStoreError(format!("vault {}: {e}", path.display()));
        let open = || {
            let db = Db::open_read_write_with_vault(
                path,
                vec![ColumnFamilyDefinition {
                    name: KEYS_CF,
                    use_iter: false,
                    min_prefix_size: 0,
                    unordered_writes: false,
                }],
                DbOptions::default(),
                VaultOptions {
                    key: key.clone(),
                    vault_column_families: vec![KEYS_CF],
                },
            )?;
            let keys = db.column_family(KEYS_CF)?;
            Ok((db, keys))
        };
        let (mut db, mut keys) = open().map_err(error)?;
        // Reads are 10 to 20 times slower from tables that were never compacted:
        // fjall can't always cache their filter, and then reads all of it for
        // each key.
        if has_room_to_compact(path) {
            // Only speed is lost if this fails: `records` refuses damage.
            let _ = db.compact(&keys);
            // Opening deletes the files that are no longer used: the former
            // tables, or those of a compaction that failed, which can have
            // filled the disk.
            drop((db, keys));
            (db, keys) = open().map_err(error)?;
        }
        Ok(Self {
            db,
            keys,
            create: Mutex::new(()),
        })
    }
}

impl KeyStore for OxnativeVault {
    fn load_or_create(&self, did: &str) -> Result<DcpKeyPair, KeyStoreError> {
        let error = |e| KeyStoreError(format!("key of {did}: {e}"));
        let _create = self
            .create
            .lock()
            .map_err(|_| KeyStoreError("a thread panicked while creating a key".into()))?;
        if let Some(record) = self.db.get(&self.keys, did.as_bytes()).map_err(error)? {
            let secret = match &*record {
                [P256_RECORD, secret @ ..] => <&[u8; 32]>::try_from(secret).ok(),
                _ => None,
            }
            .ok_or_else(|| KeyStoreError(format!("key of {did}: unknown record format")))?;
            return key_pair_from_secret(did, secret);
        }
        let key_pair = DcpKeyPair::generate(did.to_string());
        let mut record = Zeroizing::new([P256_RECORD; 33]);
        record[1..].copy_from_slice(&key_pair.signing_key_bytes);
        self.db
            .insert(&self.keys, did.as_bytes(), &*record)
            .map_err(error)?;
        // Durable before anything is signed with it or publishes it.
        self.db.flush().map_err(error)?;
        Ok(key_pair)
    }
}

impl Vault for OxnativeVault {
    fn records(&self, did: &str) -> Result<Box<dyn RecordStore>, StoreError> {
        if did.contains('\0') {
            return Err(StoreError(format!("not a DID: {did:?}")));
        }
        let store = OxnativeRecords {
            db: self.db.clone(),
            cf: self.keys.clone(),
            prefix: [RECORDS, did.as_bytes(), b"\0"].concat(),
            rows: Mutex::default(),
        };
        let mut rows = Rows::default();
        for table in Table::ALL {
            let mut records = Vec::new();
            for row in store.read(table)? {
                rows.next = rows.next.max(row.number + 1);
                let id = row.id.clone();
                if rows.numbers.insert((table, id), row.number).is_some() {
                    return Err(StoreError(format!("{did}: two {table:?} have the same id")));
                }
                records.push((row.id, row.record));
            }
            rows.unread.insert(table, records);
        }
        *store.rows.lock().unwrap_or_else(PoisonError::into_inner) = rows;
        Ok(Box::new(store))
    }
}

/// The records of one service. Their numbers, which never say more than their
/// order, stand for their ids in the clear part of the vault.
struct OxnativeRecords {
    db: Db,
    cf: ColumnFamily,
    prefix: Vec<u8>,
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

struct Row {
    number: u64,
    id: String,
    record: Vec<u8>,
}

impl OxnativeRecords {
    fn table_prefix(&self, table: Table) -> Vec<u8> {
        [&self.prefix[..], &[table as u8]].concat()
    }

    fn key(&self, table: Table, number: u64) -> Vec<u8> {
        [&self.table_prefix(table)[..], &number.to_be_bytes()].concat()
    }

    /// The rows of `table`, by number.
    fn read(&self, table: Table) -> Result<Vec<Row>, StoreError> {
        let error = |e| StoreError(format!("{table:?}: {e}"));
        let invalid = || StoreError(format!("{table:?}: unknown record format"));
        let prefix = self.table_prefix(table);
        let snapshot = self.db.snapshot();
        let mut iter = snapshot.scan_prefix(&self.cf, &prefix);
        let mut rows = Vec::new();
        while let Some(key) = iter.key() {
            let number = <[u8; 8]>::try_from(&key[prefix.len()..]).map_err(|_| invalid())?;
            let value = snapshot.get(&self.cf, key).map_err(error)?;
            let (id, record) = value.as_deref().and_then(decode).ok_or_else(invalid)?;
            rows.push(Row {
                number: u64::from_be_bytes(number),
                id,
                record,
            });
            iter.next();
        }
        iter.status().map_err(error)?;
        Ok(rows)
    }

    fn write(&self, rows: &mut Rows, changes: &[Change]) -> Result<(), oxnative::KvError> {
        let mut transaction = self.db.start_transaction()?;
        for change in changes {
            match change {
                Change::Put { table, id, record } => {
                    let number = *rows.numbers.entry((*table, id.clone())).or_insert_with(|| {
                        rows.next += 1;
                        rows.next - 1
                    });
                    transaction.insert(&self.cf, &self.key(*table, number), &encode(id, record));
                }
                Change::Delete { table, id } => {
                    if let Some(number) = rows.numbers.remove(&(*table, id.clone())) {
                        transaction.remove(&self.cf, &self.key(*table, number));
                    }
                }
            }
        }
        transaction.commit()?;
        self.db.flush()
    }
}

impl RecordStore for OxnativeRecords {
    fn load(&self, table: Table) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let mut rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(records) = rows.unread.remove(&table) {
            return Ok(records);
        }
        drop(rows);
        let rows = self.read(table)?;
        Ok(rows.into_iter().map(|row| (row.id, row.record)).collect())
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

fn encode(id: &str, record: &[u8]) -> Vec<u8> {
    let length = u32::try_from(id.len()).expect("an id is shorter than 4 GiB");
    [
        &[RECORD_V1],
        &length.to_be_bytes()[..],
        id.as_bytes(),
        record,
    ]
    .concat()
}

fn decode(value: &[u8]) -> Option<(String, Vec<u8>)> {
    let (&RECORD_V1, rest) = value.split_first()? else {
        return None;
    };
    let (length, rest) = rest.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let (id, record) = rest.split_at_checked(length)?;
    Some((String::from_utf8(id.to_vec()).ok()?, record.to_vec()))
}

/// Whether the disk has twice the size of the vault free: compacting writes its
/// tables again before the former ones are deleted. `false` if unknown.
#[cfg(unix)]
fn has_room_to_compact(vault: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    /// On disk: a journal is mostly a hole.
    fn size(dir: &Path) -> std::io::Result<u64> {
        let mut total = 0;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            total += if metadata.is_dir() {
                size(&entry.path())?
            } else {
                metadata.blocks() * 512
            };
        }
        Ok(total)
    }

    let (Ok(size), Ok(disk)) = (size(vault), rustix::fs::statvfs(vault)) else {
        return false;
    };
    disk.f_bavail.saturating_mul(disk.f_frsize) >= size.saturating_mul(2)
}

#[cfg(not(unix))]
fn has_room_to_compact(_vault: &Path) -> bool {
    false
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
    VaultKey::try_from(&bytes[..32]).map_err(|e| error(&e))
}
