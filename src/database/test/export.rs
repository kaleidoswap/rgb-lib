//! Exports of a PostgreSQL wallet database, checked on every table. The ones of wallets in use are
//! tested with the wallets stored in PostgreSQL.

use super::schema::{Dump, dump, execute, seed};
use super::store::TestDb;
use super::*;
use crate::database::export::{export_store, import_store};
use crate::database::postgres::{
    StoreIdentity, create_own_tables, data_tables, migrate, write_identity,
};
use crate::wallet::backup::ScryptParams;

const FINGERPRINT: &str = "aabbccdd";
const PASSWORD: &str = "password";

/// A database at the version of the schema given by the first `version` migrations, with rows in
/// every table.
fn seeded(version: usize) -> TestDb {
    let db = TestDb::new();
    let connection = db.config().connect().unwrap();
    if version == Migrator::migrations().len() {
        migrate(&connection, |_| Ok(())).unwrap();
    } else {
        block_on(Migrator::up(&connection, Some(version as u32))).unwrap();
        let txn = block_on(connection.begin()).unwrap();
        create_own_tables(&txn).unwrap();
        block_on(txn.commit()).unwrap();
    }
    seed(&connection);
    execute(
        &connection,
        "INSERT INTO rgb_lib_wallet_file (path, content, sha256) \
         SELECT 'transfers/' || i, decode(repeat(md5(i::text), 5000), 'hex'), i::text \
         FROM generate_series(1, 20) i",
    )
    .unwrap();
    execute(
        &connection,
        "INSERT INTO rgb_lib_wallet_operation (batch_transfer_idx, psbt, created_at) \
         SELECT idx, '\\x00ff', 1 FROM batch_transfer",
    )
    .unwrap();
    execute(
        &connection,
        "INSERT INTO rgb_lib_wallet_broadcast VALUES ('txid', '\\x00ff', 'attempted', 1)",
    )
    .unwrap();
    let identity = StoreIdentity {
        bitcoin_network: BitcoinNetwork::Regtest,
        master_fingerprint: FINGERPRINT.to_string(),
        account_xpub_vanilla: s!("xpub_vanilla"),
        account_xpub_colored: s!("xpub_colored"),
    };
    assert!(write_identity(&connection, &identity, None).unwrap());
    block_on(connection.close()).unwrap();
    db
}

fn export(db: &TestDb, path: &Path) -> Result<(), Error> {
    export_store(
        &db.config(),
        FINGERPRINT,
        path,
        PASSWORD,
        ScryptParams::new(Some(2), None, None),
    )
}

fn import(db: &TestDb, path: &Path) -> Result<(), Error> {
    import_store(&db.config(), FINGERPRINT, path, PASSWORD)
}

/// The rows of all the tables and the state of the sequences.
fn content(db: &TestDb) -> (Dump, BTreeMap<String, Vec<String>>, Vec<String>) {
    let connection = db.config().connect().unwrap();
    let texts = |sql: String| -> Vec<String> {
        block_on(connection.query_all_raw(Statement::from_string(DatabaseBackend::Postgres, sql)))
            .unwrap()
            .iter()
            .map(|r| r.try_get("", "content").unwrap())
            .collect()
    };
    let own = data_tables()
        .into_iter()
        .filter(|t| t.starts_with("rgb_lib_wallet_"))
        .map(|t| {
            let rows = texts(format!("SELECT t::text AS content FROM {t} t ORDER BY 1"));
            assert!(!rows.is_empty(), "{t}");
            (t, rows)
        })
        .collect();
    let sequences = texts(s!(
        "SELECT sequencename || ' ' || COALESCE(last_value, 0) AS content \
         FROM pg_sequences WHERE schemaname = current_schema() ORDER BY 1"
    ));
    let res = (dump(&connection), own, sequences);
    block_on(connection.close()).unwrap();
    res
}

fn is_empty(db: &TestDb) -> bool {
    let connection = db.config().connect().unwrap();
    let tables = block_on(connection.query_all_raw(Statement::from_string(
        DatabaseBackend::Postgres,
        "SELECT 1 FROM pg_tables WHERE schemaname = current_schema()",
    )))
    .unwrap();
    block_on(connection.close()).unwrap();
    tables.is_empty()
}

#[test]
fn every_table_is_exported() {
    let db = seeded(Migrator::migrations().len());
    let connection = db.config().connect().unwrap();
    let mut tables: Vec<String> = block_on(connection.query_all_raw(Statement::from_string(
        DatabaseBackend::Postgres,
        "SELECT tablename::text AS name FROM pg_tables WHERE schemaname = current_schema()",
    )))
    .unwrap()
    .iter()
    .map(|r| r.try_get("", "name").unwrap())
    .filter(|t| !["seaql_migrations", "rgb_lib_wallet_lease"].contains(&String::as_str(t)))
    .collect();
    block_on(connection.close()).unwrap();
    let mut exported = data_tables();
    tables.sort();
    exported.sort();
    assert_eq!(exported, tables);
}

#[test]
fn round_trip() {
    let db = seeded(Migrator::migrations().len());
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("new").join("export");
    export(&db, &path).unwrap();
    // nothing else is left, nor can anything be read
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    let bytes = fs::read(&path).unwrap();
    for cleartext in [FINGERPRINT, "rgb:asset", "batch_transfer"] {
        assert!(
            !bytes
                .windows(cleartext.len())
                .any(|w| w == cleartext.as_bytes())
        );
    }

    let other = TestDb::new();
    import(&other, &path).unwrap();
    assert_eq!(content(&other), content(&db));

    // neither the file nor the database are overwritten
    assert!(matches!(
        export(&db, &path),
        Err(Error::FileAlreadyExists { .. })
    ));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert!(matches!(
        import(&other, &path),
        Err(Error::DatabaseAlreadyInitialized)
    ));
    assert_eq!(content(&other), content(&db));
}

/// An export made with an earlier version of the schema gives what upgrading the database does.
#[test]
fn earlier_schema_versions() {
    let latest = Migrator::migrations().len();
    for version in [latest - 5, latest - 1] {
        let db = seeded(version);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("export");
        export(&db, &path).unwrap();
        let other = TestDb::new();
        import(&other, &path).unwrap();
        let connection = db.config().connect().unwrap();
        migrate(&connection, |_| Ok(())).unwrap();
        block_on(connection.close()).unwrap();
        assert_eq!(content(&other), content(&db), "version {version}");
    }

    // a later version is refused
    let db = seeded(latest);
    let connection = db.config().connect().unwrap();
    execute(
        &connection,
        "INSERT INTO seaql_migrations (version, applied_at) VALUES ('m99990101_000000_new', 0)",
    )
    .unwrap();
    block_on(connection.close()).unwrap();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("export");
    export(&db, &path).unwrap();
    let other = TestDb::new();
    assert!(matches!(
        import(&other, &path),
        Err(Error::UnsupportedBackupVersion { version }) if version == "m99990101_000000_new"
    ));
    assert!(is_empty(&other));
}

/// The export with the nonce cut short in its public parameters.
fn short_nonce(export: &[u8]) -> Vec<u8> {
    let (start, rest) = export.split_at(9);
    let (len, rest) = rest.split_at(4);
    let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
    let (pub_data, rest) = rest.split_at(len);
    let mut pub_data: serde_json::Value = serde_json::from_slice(pub_data).unwrap();
    pub_data["nonce"] = "short".into();
    let pub_data = serde_json::to_vec(&pub_data).unwrap();
    let len = (pub_data.len() as u32).to_be_bytes();
    [start, &len, &pub_data, rest].concat()
}

#[test]
fn refused_exports_import_nothing() {
    let db = seeded(Migrator::migrations().len());
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("export");
    export(&db, &path).unwrap();
    let other = TestDb::new();
    let config = other.config();

    let err = import_store(&config, FINGERPRINT, &path, "wrong").unwrap_err();
    assert!(matches!(err, Error::WrongPassword));
    let err = import_store(&config, "00112233", &path, PASSWORD).unwrap_err();
    assert!(matches!(err, Error::FingerprintMismatch));

    // damaged in the middle, cut short at any point or with something added
    let bytes = fs::read(&path).unwrap();
    let chunk = 64 * 1024 + 16;
    assert!(bytes.len() > 4 * chunk);
    let mut damaged = bytes.clone();
    damaged[2 * chunk] ^= 1;
    let start = bytes.len() % chunk;
    for wrong in [
        damaged,
        bytes[..bytes.len() - 1].to_vec(),
        bytes[..3 * chunk].to_vec(),
        // whole chunks only
        bytes[..start + 2 * chunk].to_vec(),
        [bytes.clone(), vec![0]].concat(),
        bytes[..10].to_vec(),
        // a nonce that's too short
        short_nonce(&bytes),
        b"something else entirely".to_vec(),
        vec![],
    ] {
        let path = dir.path().join("wrong");
        fs::write(&path, wrong).unwrap();
        let err = import(&other, &path).unwrap_err();
        assert!(matches!(err, Error::InvalidPostgresExport { .. }), "{err}");
        assert!(is_empty(&other));
    }

    // a database with something else in it
    let connection = config.connect().unwrap();
    execute(&connection, "CREATE TABLE something (id INT)").unwrap();
    assert!(matches!(
        import(&other, &path),
        Err(Error::DatabaseNotEmpty)
    ));
    execute(&connection, "DROP TABLE something").unwrap();
    block_on(connection.close()).unwrap();
    // nothing prevents importing it later
    import(&other, &path).unwrap();

    // there must be a wallet to export, and the right one
    let missing = dir.path().join("missing");
    assert!(matches!(
        export(&TestDb::new(), &missing),
        Err(Error::DatabaseNotInitialized)
    ));
    let params = ScryptParams::new(Some(2), None, None);
    assert!(matches!(
        export_store(&db.config(), "00112233", &missing, PASSWORD, params),
        Err(Error::FingerprintMismatch)
    ));
    assert!(!missing.exists());
}
