use std::fs;
use std::path::{Path, PathBuf};

use identity_hub_core::keys::KeyStore;
use identity_hub_core::records::{Change, RecordStore, Table, Vault};
use identity_hub_vault_oxnative::OxnativeVault;
use tempfile::TempDir;

const DID: &str = "did:web:hub.example:issuer-service";
const OTHER: &str = "did:web:hub.example:erp";

struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        write_key(&fixture.key_file(), &[7; 32], 0o600);
        fixture
    }
    fn vault(&self) -> PathBuf {
        self.dir.path().join("vault")
    }
    fn key_file(&self) -> PathBuf {
        self.dir.path().join("vault.key")
    }
    fn open(&self) -> OxnativeVault {
        OxnativeVault::open(&self.vault(), &self.key_file()).unwrap()
    }
    fn open_error(&self) -> String {
        match OxnativeVault::open(&self.vault(), &self.key_file()) {
            Ok(_) => panic!("the vault opened"),
            Err(e) => e.to_string(),
        }
    }
}

fn write_key(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

fn on_disk(dir: &Path, needle: &[u8]) -> bool {
    files(dir).iter().any(|f| {
        fs::read(f)
            .unwrap()
            .windows(needle.len())
            .any(|w| w == needle)
    })
}

#[test]
fn a_key_survives_a_restart() {
    let fixture = Fixture::new();
    let first = fixture.open().load_or_create(DID).unwrap();
    let second = fixture.open().load_or_create(DID).unwrap();
    assert_eq!(first.signing_key_bytes, second.signing_key_bytes);
    assert_eq!(first.public_key_xy, second.public_key_xy);
    assert_eq!(second.own_did, DID);
}

#[test]
fn each_did_has_its_own_key_in_one_vault() {
    let fixture = Fixture::new();
    let (a, b) = {
        let vault = fixture.open();
        (
            vault.load_or_create(DID).unwrap(),
            vault.load_or_create(OTHER).unwrap(),
        )
    };
    assert_ne!(a.signing_key_bytes, b.signing_key_bytes);
    let vault = fixture.open();
    assert_eq!(
        vault.load_or_create(OTHER).unwrap().signing_key_bytes,
        b.signing_key_bytes
    );
    assert_eq!(
        vault.load_or_create(DID).unwrap().signing_key_bytes,
        a.signing_key_bytes
    );
}

#[test]
fn concurrent_first_uses_agree_on_one_key() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    let keys: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| s.spawn(|| vault.load_or_create(DID).unwrap().signing_key_bytes))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(keys.iter().all(|k| *k == keys[0]));
}

#[test]
fn the_private_key_is_not_on_disk_in_clear() {
    let fixture = Fixture::new();
    let secret = fixture
        .open()
        .load_or_create(DID)
        .unwrap()
        .signing_key_bytes;
    // Positive control: the DID is a record key, which oxnative leaves in
    // clear, so the search does look where the record is.
    assert!(on_disk(&fixture.vault(), DID.as_bytes()));
    assert!(!on_disk(&fixture.vault(), &secret));
}

#[test]
fn a_wrong_vault_key_is_refused_and_leaves_the_vault_usable() {
    let fixture = Fixture::new();
    let secret = fixture
        .open()
        .load_or_create(DID)
        .unwrap()
        .signing_key_bytes;
    write_key(&fixture.key_file(), &[8; 32], 0o600);
    fixture.open_error();
    write_key(&fixture.key_file(), &[7; 32], 0o600);
    assert_eq!(
        fixture
            .open()
            .load_or_create(DID)
            .unwrap()
            .signing_key_bytes,
        secret
    );
}

#[test]
fn a_second_process_cannot_open_the_same_vault() {
    let fixture = Fixture::new();
    let _first = fixture.open();
    fixture.open_error();
}

#[test]
fn a_key_file_must_hold_exactly_32_bytes() {
    let fixture = Fixture::new();
    for bytes in [&[][..], &[7; 31], &[7; 33], &[b'a'; 64]] {
        write_key(&fixture.key_file(), bytes, 0o600);
        let error = fixture.open_error();
        assert!(error.contains("32 bytes"), "{error}");
    }
    assert!(!fixture.vault().exists(), "a refused key creates no vault");
}

#[test]
fn a_missing_key_file_is_an_error_that_names_it() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.key_file()).unwrap();
    let error = fixture.open_error();
    assert!(error.contains("vault.key"), "{error}");
    assert!(!fixture.vault().exists());
}

#[cfg(unix)]
#[test]
fn a_key_file_open_to_everyone_is_refused() {
    let fixture = Fixture::new();
    for mode in [0o604, 0o602, 0o644] {
        write_key(&fixture.key_file(), &[7; 32], mode);
        let error = fixture.open_error();
        assert!(error.contains("permissions"), "{error}");
    }
    // A group may read it: how an orchestrator hands a secret to a non-root
    // process.
    write_key(&fixture.key_file(), &[7; 32], 0o440);
    fixture.open();
}

fn put(table: Table, id: &str, record: &str) -> Change {
    Change::Put {
        table,
        id: id.into(),
        record: record.into(),
    }
}

fn delete(table: Table, id: &str) -> Change {
    Change::Delete {
        table,
        id: id.into(),
    }
}

fn loaded(records: &dyn RecordStore, table: Table) -> Vec<(String, String)> {
    let records = records.load(table).unwrap().into_iter();
    records
        .map(|(id, record)| (id, String::from_utf8(record).unwrap()))
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let expected = expected.iter();
    expected
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn records_survive_a_restart_in_the_order_they_were_created() {
    let fixture = Fixture::new();
    {
        // As a vault from before there were records: with a key only.
        let vault = fixture.open();
        vault.load_or_create(DID).unwrap();
    }
    {
        let records = fixture.open().records(DID).unwrap();
        records
            .commit(&[
                put(Table::Holders, "z", "1"),
                put(Table::Holders, "a", "2"),
                put(Table::Credentials, "a", "other table"),
            ])
            .unwrap();
        records
            .commit(&[put(Table::Holders, "m", "3"), put(Table::Holders, "z", "4")])
            .unwrap();
        records
            .commit(&[delete(Table::Holders, "a"), delete(Table::Holders, "none")])
            .unwrap();
    }
    {
        let records = fixture.open().records(DID).unwrap();
        let expected = pairs(&[("z", "4"), ("m", "3")]);
        assert_eq!(loaded(&*records, Table::Holders), expected);
        // Numbering goes on where it was.
        records.commit(&[put(Table::Holders, "b", "5")]).unwrap();
    }
    let vault = fixture.open();
    let records = vault.records(DID).unwrap();
    let expected = pairs(&[("z", "4"), ("m", "3"), ("b", "5")]);
    assert_eq!(loaded(&*records, Table::Holders), expected);
    let expected = pairs(&[("a", "other table")]);
    assert_eq!(loaded(&*records, Table::Credentials), expected);
    vault.load_or_create(DID).unwrap();
}

#[test]
fn each_did_has_its_own_records() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    let mine = vault.records(DID).unwrap();
    // A DID that starts with another one.
    let longer = vault.records(&format!("{DID}2")).unwrap();
    mine.commit(&[put(Table::Holders, "a", "mine")]).unwrap();
    longer
        .commit(&[put(Table::Holders, "a", "longer")])
        .unwrap();
    assert_eq!(loaded(&*mine, Table::Holders), pairs(&[("a", "mine")]));
    assert_eq!(loaded(&*longer, Table::Holders), pairs(&[("a", "longer")]));
}

#[test]
fn neither_records_nor_their_ids_are_on_disk_in_clear() {
    let fixture = Fixture::new();
    let records = fixture.open().records(DID).unwrap();
    records
        .commit(&[put(Table::Holders, "jane-doe", "did:web:jane.example")])
        .unwrap();
    drop(records);
    assert!(on_disk(&fixture.vault(), DID.as_bytes()), "control");
    assert!(!on_disk(&fixture.vault(), b"jane"));
}

#[test]
fn loading_again_or_after_a_commit_gives_what_is_saved() {
    let fixture = Fixture::new();
    let records = fixture.open().records(DID).unwrap();
    let changes = [
        put(Table::Holders, "a", "1"),
        put(Table::Credentials, "c", "1"),
    ];
    records.commit(&changes).unwrap();
    drop(records);

    let records = fixture.open().records(DID).unwrap();
    for _ in 0..2 {
        assert_eq!(loaded(&*records, Table::Holders), pairs(&[("a", "1")]));
    }
    // Credentials were read at startup, but not loaded yet.
    let changes = [
        put(Table::Holders, "a", "2"),
        put(Table::Credentials, "c", "2"),
    ];
    records.commit(&changes).unwrap();
    assert_eq!(loaded(&*records, Table::Holders), pairs(&[("a", "2")]));
    assert_eq!(loaded(&*records, Table::Credentials), pairs(&[("c", "2")]));
}
