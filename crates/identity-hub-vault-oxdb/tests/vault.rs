use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use contreforts_oxdb::model::vocab::xsd;
use contreforts_oxdb::model::{Literal, NamedNode, Quad, Term};
use contreforts_oxdb::{Store, VaultKey, VaultPolicy};
use identity_hub_core::keys::{KeyChange, KeyStore};
use identity_hub_core::records::{Change, RecordStore, Table, Vault};
use identity_hub_vault_oxdb::OxdbVault;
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
    fn open(&self) -> OxdbVault {
        OxdbVault::open(&self.vault(), &self.key_file()).unwrap()
    }
    fn open_error(&self) -> String {
        match OxdbVault::open(&self.vault(), &self.key_file()) {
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
fn nothing_is_on_disk_in_clear() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    let secret = vault.load_or_create(DID).unwrap().signing_key_bytes;
    let records = vault.records(DID).unwrap();
    records
        .commit(&[put(Table::Holders, "jane-doe", "did:web:jane.example")])
        .unwrap();
    drop((records, vault));
    let encoded = STANDARD.encode(secret);
    let record = STANDARD.encode("did:web:jane.example");
    let hidden: [&[u8]; 5] = [
        &secret,
        encoded.as_bytes(),
        record.as_bytes(),
        b"jane",
        DID.as_bytes(),
    ];
    for needle in hidden {
        assert!(!on_disk(&fixture.vault(), needle));
    }
    // Positive control: the search finds them where nothing is encrypted.
    let plain = fixture.dir.path().join("plain");
    let store = Store::open(&plain).unwrap();
    store
        .extend(raw(&fixture).iter().map(Result::unwrap))
        .unwrap();
    drop(store);
    assert!(hidden[1..].iter().all(|needle| on_disk(&plain, needle)));
}

/// It would look like a new vault, and the hub would get another identity.
#[test]
fn a_vault_of_an_earlier_version_is_refused() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.vault()).unwrap();
    fs::write(fixture.vault().join("OXNATIVE"), "").unwrap();
    let error = fixture.open_error();
    assert!(
        error.contains("contreforts-oxdb-convert hub-vault"),
        "{error}"
    );
    assert_eq!(files(&fixture.vault()).len(), 1);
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
fn raw(fixture: &Fixture) -> Store {
    let key = VaultKey::new([7; 32]);
    Store::open_with_vault(fixture.vault(), &key, &VaultPolicy::everything()).unwrap()
}

fn quad(subject: &str, predicate: &str, object: impl Into<Term>) -> Quad {
    let node = |iri: &str| NamedNode::new(iri).unwrap();
    Quad::new(node(subject), node(predicate), object, node(DID))
}

fn binary(value: &str) -> Literal {
    Literal::new_typed_literal(value, xsd::BASE_64_BINARY)
}

fn records_error(fixture: &Fixture) -> String {
    match fixture.open().records(DID) {
        Ok(_) => panic!("the records were read"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_record_of_an_unknown_format_is_refused() {
    const S: &str = "urn:identity-hub:record:4:0";
    const ID: &str = "urn:identity-hub:record:4:id";
    const VALUE: &str = "urn:identity-hub:record:4:value";
    let id = || Literal::new_simple_literal("a");
    let good = || vec![quad(S, ID, id()), quad(S, VALUE, binary("MQ=="))];
    let cases = [
        // Without its value, or its id.
        vec![quad(S, ID, id())],
        vec![quad(S, VALUE, binary("MQ=="))],
        // With two.
        [good(), vec![quad(S, VALUE, binary("Mg=="))]].concat(),
        // Not binary.
        vec![quad(S, ID, id()), quad(S, VALUE, binary("%"))],
        vec![quad(S, ID, id()), quad(S, VALUE, id())],
        // Without a number.
        vec![quad("urn:identity-hub:record:4:x", ID, id())],
        vec![quad(DID, ID, id())],
    ];
    for quads in cases {
        let fixture = Fixture::new();
        raw(&fixture).extend(quads).unwrap();
        let error = records_error(&fixture);
        assert!(
            error.contains("Credentials: unknown record format"),
            "{error}"
        );
    }
    let fixture = Fixture::new();
    raw(&fixture).extend(good()).unwrap();
    let records = fixture.open().records(DID).unwrap();
    assert_eq!(loaded(&*records, Table::Credentials), pairs(&[("a", "1")]));
}

#[test]
fn a_key_of_an_unknown_format_is_refused_and_not_replaced() {
    let fixture = Fixture::new();
    let short = STANDARD.encode([1; 31]);
    let key = quad(DID, "urn:identity-hub:key:p256", binary(&short));
    raw(&fixture).insert(&key).unwrap();
    let error = fixture.open().load_or_create(DID).unwrap_err().to_string();
    assert!(error.contains("unknown record format"), "{error}");
    assert_eq!(raw(&fixture).len(), 1);
}

/// Each data file, altered in its middle: an error, never a wrong result.
#[test]
fn an_altered_vault_is_refused() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    vault.load_or_create(DID).unwrap();
    let records = vault.records(DID).unwrap();
    records.commit(&[put(Table::Holders, "a", "1")]).unwrap();
    drop((records, vault));
    raw(&fixture).optimize().unwrap();
    let mut altered = 0;
    for path in files(&fixture.vault()) {
        let bytes = fs::read(&path).unwrap();
        let name = path.file_name().unwrap().to_str().unwrap();
        if bytes.is_empty() || !(name == "MANIFEST" || name.starts_with("vault-")) {
            continue;
        }
        let mut changed = bytes.clone();
        changed[bytes.len() / 2] ^= 1;
        fs::write(&path, changed).unwrap();
        if let Ok(vault) = OxdbVault::open(&fixture.vault(), &fixture.key_file()) {
            // Some indexes are not used here: those give the right answer.
            if let (Ok(_), Ok(records)) = (vault.load_or_create(DID), vault.records(DID)) {
                assert_eq!(loaded(&*records, Table::Holders), pairs(&[("a", "1")]));
            } else {
                altered += 1;
            }
        } else {
            altered += 1;
        }
        fs::write(&path, bytes).unwrap();
    }
    assert!(altered >= 2, "{altered}");
    let vault = fixture.open();
    assert_eq!(raw_len(&vault), 1);
}

fn raw_len(vault: &OxdbVault) -> usize {
    let records = vault.records(DID).unwrap();
    records.load(Table::Holders).unwrap().len()
}

fn damage_log(fixture: &Fixture) {
    let mut damaged = 0;
    for path in files(&fixture.vault()) {
        let mut bytes = fs::read(&path).unwrap();
        if path.extension().is_some_and(|e| e == "log") && !bytes.is_empty() {
            bytes[..16].fill(0xff);
            fs::write(&path, bytes).unwrap();
            damaged += 1;
        }
    }
    assert_eq!(damaged, 1);
}

/// The log is all there is of a vault that is new: when its only change is
/// damaged, the vault opens without it.
#[test]
fn a_vault_that_lost_its_last_change_gives_no_new_identity() {
    let fixture = Fixture::new();
    let key = quad(DID, "urn:identity-hub:key:p256", binary("AAAA"));
    raw(&fixture).insert(&key).unwrap();
    damage_log(&fixture);
    for _ in 0..2 {
        let error = fixture.open().load_or_create(DID).unwrap_err().to_string();
        assert!(error.contains("restore a backup"), "{error}");
    }
}

#[test]
fn a_key_is_not_lost_with_the_last_change() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    let secret = vault.load_or_create(DID).unwrap().signing_key_bytes;
    let records = vault.records(DID).unwrap();
    records.commit(&[put(Table::Holders, "a", "1")]).unwrap();
    drop((records, vault));
    damage_log(&fixture);
    let key = fixture.open().load_or_create(DID).unwrap();
    assert_eq!(key.signing_key_bytes, secret);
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
        let vault = OxdbVault::open(&dir.join("vault"), &dir.join("vault.key")).unwrap();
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

#[test]
fn a_planned_change_keeps_the_public_part_of_the_key_only() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    let first = vault.load_or_create(DID).unwrap();
    let other = vault.load_or_create(OTHER).unwrap();
    assert!(vault.retired(DID, 100).unwrap().is_empty());

    let id = vault.change_key(DID, KeyChange::Planned).unwrap();
    assert_eq!(id, Some(format!("{DID}#dsp-key-2")));
    drop(vault);

    let vault = fixture.open();
    let second = vault.load_or_create(DID).unwrap();
    assert_eq!(second.own_key_id, format!("{DID}#dsp-key-2"));
    assert_ne!(second.signing_key_bytes, first.signing_key_bytes);
    let retired = vault.retired(DID, 200).unwrap();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].key_id, first.own_key_id);
    assert_eq!(retired[0].public_key_xy, first.public_key_xy);
    // The first start with the new key is when the old one stopped, for good.
    assert_eq!(retired[0].stopped_at, 200);
    assert_eq!(vault.retired(DID, 300).unwrap()[0].stopped_at, 200);
    // Nobody else's.
    assert_eq!(
        vault.load_or_create(OTHER).unwrap().signing_key_bytes,
        other.signing_key_bytes
    );
    assert!(vault.retired(OTHER, 200).unwrap().is_empty());
    drop(vault);

    // The private key is nowhere, even for who has the key of the vault.
    let store = Store::open_with_vault(
        fixture.vault(),
        &VaultKey::new([7; 32]),
        &VaultPolicy::everything(),
    )
    .unwrap();
    let secret = STANDARD.encode(first.signing_key_bytes);
    let quads = store.quads_for_pattern(None, None, None, None);
    let mut objects = quads.map(|q| q.unwrap().object.to_string());
    assert!(!objects.any(|o| o.contains(&secret)));
}

#[test]
fn several_planned_changes_keep_each_key_and_never_use_an_id_again() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    vault.load_or_create(DID).unwrap();
    vault.change_key(DID, KeyChange::Planned).unwrap();
    let id = vault.change_key(DID, KeyChange::Planned).unwrap();
    assert_eq!(id, Some(format!("{DID}#dsp-key-3")));
    let retired = vault.retired(DID, 1).unwrap();
    let ids: Vec<_> = retired.iter().map(|k| k.key_id.as_str()).collect();
    assert_eq!(ids, [format!("{DID}#dsp-key"), format!("{DID}#dsp-key-2")]);

    // After a theft, only the new key counts.
    let id = vault.change_key(DID, KeyChange::Compromised).unwrap();
    assert_eq!(id, Some(format!("{DID}#dsp-key-4")));
    assert!(vault.retired(DID, 1).unwrap().is_empty());
    assert_eq!(
        vault.load_or_create(DID).unwrap().own_key_id,
        format!("{DID}#dsp-key-4")
    );
}

#[test]
fn a_change_makes_no_identity_and_keeps_the_records() {
    let fixture = Fixture::new();
    let vault = fixture.open();
    assert_eq!(vault.change_key(DID, KeyChange::Planned).unwrap(), None);
    let put = Change::Put {
        table: Table::Holders,
        id: "a".to_string(),
        record: b"kept".to_vec(),
    };
    vault.load_or_create(DID).unwrap();
    vault.records(DID).unwrap().commit(&[put]).unwrap();
    vault.change_key(DID, KeyChange::Compromised).unwrap();
    let records = vault.records(DID).unwrap().load(Table::Holders).unwrap();
    assert_eq!(records, [("a".to_string(), b"kept".to_vec())]);
    // And all of it goes with the DID.
    vault.change_key(DID, KeyChange::Planned).unwrap();
    assert!(vault.forget(DID).unwrap());
    assert!(vault.retired(DID, 1).unwrap().is_empty());
}

/// The first key is 32 bytes, all that an earlier version knows: it would publish any other under the
/// name of the first. It refuses to start with "unknown record format" instead.
#[test]
fn an_earlier_version_refuses_a_key_that_is_not_the_first() {
    let fixture = Fixture::new();
    let read = || {
        let node = |iri: &str| NamedNode::new(iri).unwrap();
        let store = raw(&fixture);
        let (did, key) = (node(DID), node("urn:identity-hub:key:p256"));
        let graph = (&did).into();
        let mut quads =
            store.quads_for_pattern(Some((&did).into()), Some((&key).into()), None, Some(graph));
        let Term::Literal(key) = quads.next().unwrap().unwrap().object else {
            panic!("not a literal")
        };
        assert!(quads.next().is_none());
        STANDARD.decode(key.value()).unwrap()
    };
    let first = fixture.open().load_or_create(DID).unwrap();
    assert_eq!(read(), first.signing_key_bytes);
    fixture.open().change_key(DID, KeyChange::Planned).unwrap();
    assert_ne!(read().len(), 32);
}

/// The change is there, but the files can't be written again without what it replaced: with a disk that is
/// almost full, there is room in the log only.
#[cfg(unix)]
#[test]
fn what_is_done_is_not_said_to_have_failed() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let vault = fixture.open();
    let first = vault.load_or_create(DID).unwrap();
    vault.load_or_create(OTHER).unwrap();
    let mode = |mode| {
        fs::set_permissions(fixture.vault(), fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o500);
    let changed = vault.change_key(DID, KeyChange::Compromised);
    let forgotten = vault.forget(OTHER);
    mode(0o700);
    assert_eq!(changed, Ok(Some(format!("{DID}#dsp-key-2"))));
    assert_eq!(forgotten, Ok(true));
    drop(vault);

    let vault = fixture.open();
    let second = vault.load_or_create(DID).unwrap();
    assert_eq!(second.own_key_id, format!("{DID}#dsp-key-2"));
    assert_ne!(second.signing_key_bytes, first.signing_key_bytes);
    assert_eq!(vault.forget(OTHER), Ok(false));
}
