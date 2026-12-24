//! Identity keys kept across restarts, encrypted at rest in an
//! [oxnative](https://github.com/ds-labs-org/oxnative) vault.
//!
//! One record per DID: the DID is the record key, in clear (it is public),
//! and the P-256 private key is the value, sealed with XChaCha20-Poly1305
//! under a 32-byte vault key read from a file.
//!
//! ## What it protects
//!
//! The vault directory or a backup of it, without the key file: the private
//! keys can't be read, and an altered record is refused. **Keep the key file
//! out of the vault's backups.** It doesn't protect against whoever can read
//! this process's memory, or both the directory and the key file. An older
//! copy of the directory opens normally (oxnative has no replay protection).
//!
//! Losing the key file loses the identities: there is no recovery.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

use dcp_core::DcpKeyPair;
use identity_hub_core::keys::{KeyStore, KeyStoreError, key_pair_from_secret};
use oxnative::{ColumnFamily, ColumnFamilyDefinition, Db, DbOptions, VaultKey, VaultOptions};
use zeroize::Zeroizing;

const KEYS_CF: &str = "identity_keys";
/// First byte of a record: a P-256 private scalar (32 bytes) follows.
const P256_RECORD: u8 = 1;

/// A [`KeyStore`] in an encrypted directory. Only one process can have it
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
        let error = |e| KeyStoreError(format!("vault {}: {e}", path.display()));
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
                key,
                vault_column_families: vec![KEYS_CF],
            },
        )
        .map_err(error)?;
        let keys = db.column_family(KEYS_CF).map_err(error)?;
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
