use std::fs;
use std::path::{Path, PathBuf};

use identity_hub_core::keys::KeyStore;
use identity_hub_core::records::{Change, RecordStore, Table, Vault};
use identity_hub_vault_oxnative::OxnativeVault;
use oxnative::{ColumnFamily, ColumnFamilyDefinition, Db, DbOptions, VaultKey, VaultOptions};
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

/// The vault without this crate, to write in it what this crate never does.
fn raw(fixture: &Fixture) -> (Db, ColumnFamily) {
    const KEYS_CF: &str = "identity_keys";
    let db = Db::open_read_write_with_vault(
        &fixture.vault(),
        vec![ColumnFamilyDefinition {
            name: KEYS_CF,
            use_iter: false,
            min_prefix_size: 0,
            unordered_writes: false,
        }],
        DbOptions::default(),
        VaultOptions {
            key: VaultKey::new([7; 32]),
            vault_column_families: vec![KEYS_CF],
            authenticated_column_families: Vec::new(),
        },
    )
    .unwrap();
    let keys = db.column_family(KEYS_CF).unwrap();
    (db, keys)
}

fn raw_key(table: Table, number: &[u8]) -> Vec<u8> {
    [b"records\0", DID.as_bytes(), b"\0", &[table as u8], number].concat()
}

fn records_error(fixture: &Fixture) -> String {
    match fixture.open().records(DID) {
        Ok(_) => panic!("the records were read"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_record_of_an_unknown_format_is_refused() {
    let number = &[0; 8][..];
    let cases: [(&[u8], &[u8]); 5] = [
        (number, b""),
        // Another version.
        (number, b"\x02\0\0\0\x01a1"),
        // An id longer than the value, and one that isn't text.
        (number, b"\x01\0\0\0\x09a1"),
        (number, b"\x01\0\0\0\x01\xff1"),
        (&[0; 7], b"\x01\0\0\0\x01a1"),
    ];
    for (number, value) in cases {
        let fixture = Fixture::new();
        let records = fixture.open().records(DID).unwrap();
        records.commit(&[put(Table::Holders, "a", "1")]).unwrap();
        drop(records);
        let (db, keys) = raw(&fixture);
        db.insert(&keys, &raw_key(Table::Credentials, number), value)
            .unwrap();
        db.flush().unwrap();
        drop((db, keys));
        let error = records_error(&fixture);
        assert!(
            error.contains("Credentials: unknown record format"),
            "{error}"
        );
    }
}

#[test]
fn a_record_altered_on_disk_is_refused() {
    let fixture = Fixture::new();
    let key = raw_key(Table::Credentials, &[0; 8]);
    {
        // In a table file, where most records of a large vault are.
        let (db, keys) = raw(&fixture);
        let mut file = db.new_sst_file_for(&keys).unwrap();
        file.insert(&key, b"\x01\0\0\0\x01a1").unwrap();
        let file = file.finish().unwrap();
        db.insert_stt_files(&[(keys, file)]).unwrap();
    }
    let records = fixture.open().records(DID).unwrap();
    assert_eq!(loaded(&*records, Table::Credentials), pairs(&[("a", "1")]));
    drop(records);

    let mut altered = 0;
    for path in files(&fixture.vault().join("fjall")) {
        let mut bytes = fs::read(&path).unwrap();
        // The sealed value follows its key, whose zeros are compressed.
        let start = raw_key(Table::Credentials, &[]);
        if let Some(at) = bytes.windows(start.len()).position(|w| w == start) {
            bytes[at + start.len() + 30] ^= 1;
            fs::write(&path, bytes).unwrap();
            altered += 1;
        }
    }
    assert_eq!(altered, 1);
    let error = records_error(&fixture);
    assert!(error.contains("Credentials: "), "{error}");
}

/// All of a small vault is in the engine's journal, which is cut at the first
/// damaged entry. An empty vault would give the hub another identity.
#[test]
fn a_vault_whose_journal_is_damaged_is_not_taken_for_a_new_one() {
    let fixture = Fixture::new();
    drop(fixture.open().load_or_create(DID).unwrap());
    let mut damaged = 0;
    for path in files(&fixture.vault().join("fjall")) {
        if path.extension().is_some_and(|e| e == "jnl") {
            let mut bytes = fs::read(&path).unwrap();
            bytes[..64].fill(0xff);
            fs::write(&path, bytes).unwrap();
            damaged += 1;
        }
    }
    assert_eq!(damaged, 1);
    for _ in 0..2 {
        fixture.open_error();
    }
}

/// Unlike an altered file, this has valid checksums: only decrypting tells.
#[test]
fn a_record_moved_to_another_number_is_refused() {
    let fixture = Fixture::new();
    let records = fixture.open().records(DID).unwrap();
    records
        .commit(&[
            put(Table::Credentials, "a", "1"),
            put(Table::Credentials, "b", "2"),
        ])
        .unwrap();
    drop(records);
    {
        let db = fjall::Database::builder(fixture.vault().join("fjall"))
            .open()
            .unwrap();
        let keys = db
            .keyspace("identity_keys", fjall::KeyspaceCreateOptions::default)
            .unwrap();
        let [a, b] = [0_u64, 1].map(|n| raw_key(Table::Credentials, &n.to_be_bytes()));
        let sealed = keys.get(&a).unwrap().unwrap();
        assert!(keys.get(&b).unwrap().is_some());
        keys.insert(&b, sealed).unwrap();
        db.persist(fjall::PersistMode::SyncAll).unwrap();
    }
    let error = records_error(&fixture);
    assert!(error.contains("Credentials: "), "{error}");
    assert!(error.contains("cannot be decrypted"), "{error}");
}

#[test]
fn records_in_several_tables_and_in_the_journal_are_read() {
    let fixture = Fixture::new();
    let ids: Vec<String> = (0..4).map(|n| format!("a{n}")).collect();
    {
        let (db, keys) = raw(&fixture);
        for (number, id) in (0_u64..).zip(&ids) {
            let mut file = db.new_sst_file_for(&keys).unwrap();
            let value = [b"\x01\0\0\0\x02", id.as_bytes(), b"1"].concat();
            file.insert(&raw_key(Table::Credentials, &number.to_be_bytes()), &value)
                .unwrap();
            let file = file.finish().unwrap();
            db.insert_stt_files(&[(keys.clone(), file)]).unwrap();
        }
    }
    let records = fixture.open().records(DID).unwrap();
    records
        .commit(&[
            put(Table::Credentials, "a1", "2"),
            delete(Table::Credentials, "a2"),
        ])
        .unwrap();
    drop(records);

    let records = fixture.open().records(DID).unwrap();
    assert_eq!(
        loaded(&*records, Table::Credentials),
        pairs(&[("a0", "1"), ("a1", "2"), ("a3", "1")])
    );
}

/// The disk refuses a write (as when it is full) in a process of its own: the
/// limit on the size of files is for a whole process.
#[cfg(target_os = "linux")]
#[test]
fn after_a_failed_commit_every_change_is_refused_until_a_restart() {
    use rustix::process::{Resource, getrlimit, setrlimit};

    const CHILD: &str = "VAULT_TEST_FAILED_COMMIT";
    let saved = pairs(&[("a", "1"), ("b", "2")]);

    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = PathBuf::from(dir);
        let vault = OxnativeVault::open(&dir.join("vault"), &dir.join("vault.key")).unwrap();
        let records = vault.records(DID).unwrap();
        records.commit(&[put(Table::Holders, "b", "2")]).unwrap();

        let unlimited = getrlimit(Resource::Fsize);
        let mut limited = unlimited;
        limited.current = Some(256 << 10);
        setrlimit(Resource::Fsize, limited).unwrap();
        // Part of it can be written.
        let large = "x".repeat(1 << 20);
        let failed = records.commit(&[
            put(Table::Holders, "a", "lost"),
            put(Table::Holders, "c", &large),
        ]);
        setrlimit(Resource::Fsize, unlimited).unwrap();
        let error = failed.unwrap_err().to_string();
        assert!(error.contains("File too large"), "{error}");

        for _ in 0..2 {
            let refused = records.commit(&[put(Table::Holders, "d", "4")]);
            let error = refused.unwrap_err().to_string();
            assert!(error.contains("restart the hub"), "{error}");
        }
        assert_eq!(loaded(&*records, Table::Holders), saved);
        return;
    }

    let fixture = Fixture::new();
    let records = fixture.open().records(DID).unwrap();
    records.commit(&[put(Table::Holders, "a", "1")]).unwrap();
    drop(records);

    // Ignored, the signal of the limit doesn't kill: the write fails.
    let output = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; exec \"$@\"", "sh"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("after_a_failed_commit_every_change_is_refused_until_a_restart")
        .env(CHILD, fixture.dir.path())
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && log.contains("1 passed"), "{log}");

    let records = fixture.open().records(DID).unwrap();
    assert_eq!(loaded(&*records, Table::Holders), saved);
    records.commit(&[put(Table::Holders, "d", "4")]).unwrap();
    drop(records);
    let records = fixture.open().records(DID).unwrap();
    let expected = pairs(&[("a", "1"), ("b", "2"), ("d", "4")]);
    assert_eq!(loaded(&*records, Table::Holders), expected);
}
