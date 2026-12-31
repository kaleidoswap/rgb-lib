//! Opening wallets stored in PostgreSQL.
//!
//! These tests need a PostgreSQL server: the one started by `tests/regtest.sh`, or the one at the
//! URL in the `RGB_LIB_TEST_POSTGRES_URL` env var. Each test gets a database of its own, dropped
//! at the end.

use sea_orm::ConnectionTrait;
use url::Url;

use super::*;
use crate::database::postgres::{IDENTITY_TABLE, StoreIdentity, write_identity};
use crate::keys::restore_keys;
use crate::wallet::WalletManifest;

const POSTGRES_URL_ENV: &str = "RGB_LIB_TEST_POSTGRES_URL";
const DEFAULT_POSTGRES_URL: &str = "postgres://postgres:postgres@127.0.0.1:5433/postgres";

/// A database of its own for a test, dropped when this goes out of scope.
struct TestDb {
    server_url: String,
    name: String,
    config: PostgresConfig,
}

impl TestDb {
    fn new() -> Self {
        let server_url = match std::env::var(POSTGRES_URL_ENV) {
            Ok(url) => url,
            Err(_) => {
                // the server is one of the test services
                #[cfg(feature = "_online")]
                initialize();
                DEFAULT_POSTGRES_URL.to_string()
            }
        };
        let name = format!(
            "rgb_lib_test_{}",
            hex::encode(rand::rng().random::<[u8; 8]>())
        );
        let server = block_on(Database::connect(&server_url)).unwrap_or_else(|e| {
            panic!("cannot reach the test PostgreSQL server (see {POSTGRES_URL_ENV}): {e}")
        });
        block_on(server.execute_unprepared(&format!("CREATE DATABASE \"{name}\""))).unwrap();
        block_on(server.close()).unwrap();
        let mut url = Url::parse(&server_url).unwrap();
        url.set_path(&name);
        Self {
            server_url,
            name,
            config: PostgresConfig::new(url.to_string()).unwrap(),
        }
    }

    fn config(&self) -> PostgresConfig {
        self.config.clone()
    }

    /// The tables in the database.
    fn tables(&self) -> Vec<String> {
        let connection = self.config.connect().unwrap();
        let rows = block_on(connection.query_all_raw(sea_orm::Statement::from_string(
            sea_orm::DatabaseBackend::Postgres,
            "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY 1",
        )))
        .unwrap();
        block_on(connection.close()).unwrap();
        rows.iter()
            .map(|r| r.try_get::<String>("", "tablename").unwrap())
            .collect()
    }

    /// Record `identity` in the database, as initializing it does, without creating the schema.
    fn write_identity(&self, identity: &StoreIdentity) {
        let connection = self.config.connect().unwrap();
        assert!(write_identity(&connection, identity).unwrap());
        block_on(connection.close()).unwrap();
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if let Ok(server) = block_on(Database::connect(&self.server_url)) {
            let _ = block_on(server.execute_unprepared(&format!(
                "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
                self.name
            )));
            let _ = block_on(server.close());
        }
    }
}

fn pg_wallet_data(data_dir: &PrivateDataDir) -> WalletData {
    WalletData {
        database_type: DatabaseType::Postgres,
        ..data_dir.wallet_data()
    }
}

fn identity_of(wallet_data: &WalletData, keys: &SinglesigKeys) -> StoreIdentity {
    (&WalletManifest::new(wallet_data, keys)).into()
}

/// A config whose server can't be reached, to show a check fails before connecting.
fn unreachable_config() -> PostgresConfig {
    PostgresConfig::new("postgres://user:pass@127.0.0.1:1/none").unwrap()
}

fn assert_database_type_mismatch(err: Error) {
    assert_matches!(err, Error::WalletSettingMismatch { setting, .. } if setting == "database_type");
}

#[test]
#[parallel]
fn open_needs_an_initialized_database() {
    let db = TestDb::new();
    let data_dir = PrivateDataDir::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let keys = SinglesigKeys::from_keys(&keys, None);

    let err = Wallet::new_postgres(pg_wallet_data(&data_dir), keys.clone(), db.config())
        .err()
        .unwrap();
    assert_matches!(err, Error::DatabaseNotInitialized);
    // opening created nothing
    assert!(db.tables().is_empty());

    // nor does loading, once the wallet directory has a manifest
    WalletManifest::new(&pg_wallet_data(&data_dir), &keys)
        .write(&data_dir.sub_path(&keys.master_fingerprint))
        .unwrap();
    let err = Wallet::load_postgres(
        &data_dir.string(),
        &keys.master_fingerprint,
        None,
        db.config(),
    )
    .err()
    .unwrap();
    assert_matches!(err, Error::DatabaseNotInitialized);
    assert!(db.tables().is_empty());
}

#[test]
#[parallel]
fn open_checks_the_wallet_identity() {
    let db = TestDb::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let wallet_keys = SinglesigKeys::from_keys(&keys, None);
    let data_dir = PrivateDataDir::new();
    db.write_identity(&identity_of(&pg_wallet_data(&data_dir), &wallet_keys));
    let tables = db.tables();
    assert_eq!(tables, vec![IDENTITY_TABLE.to_string()]);

    // another wallet
    let other_keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let err = Wallet::new_postgres(
        pg_wallet_data(&PrivateDataDir::new()),
        SinglesigKeys::from_keys(&other_keys, None),
        db.config(),
    )
    .err()
    .unwrap();
    assert_matches!(err, Error::FingerprintMismatch);

    // the same wallet on another network
    let signet_keys = restore_keys(
        BitcoinNetwork::Signet,
        keys.mnemonic.clone(),
        WitnessVersion::Taproot,
    )
    .unwrap();
    let err = Wallet::new_postgres(
        WalletData {
            bitcoin_network: BitcoinNetwork::Signet,
            ..pg_wallet_data(&PrivateDataDir::new())
        },
        SinglesigKeys::from_keys(&signet_keys, None),
        db.config(),
    )
    .err()
    .unwrap();
    assert_matches!(err, Error::BitcoinNetworkMismatch);

    // the same mnemonic with other account xpubs
    let segwit_keys = restore_keys(
        BitcoinNetwork::Regtest,
        keys.mnemonic.clone(),
        WitnessVersion::SegWitV0,
    )
    .unwrap();
    let err = Wallet::new_postgres(
        pg_wallet_data(&PrivateDataDir::new()),
        SinglesigKeys::from_keys(&segwit_keys, None),
        db.config(),
    )
    .err()
    .unwrap();
    assert_matches!(err, Error::WalletSettingMismatch { setting, .. } if setting == "account_xpub_colored");

    // initializing again checks the identity too, and changes nothing
    let err = Wallet::create_postgres_store(
        &pg_wallet_data(&PrivateDataDir::new()),
        &SinglesigKeys::from_keys(&other_keys, None),
        &db.config(),
    )
    .unwrap_err();
    assert_matches!(err, Error::FingerprintMismatch);
    let err = Wallet::create_postgres_store(&pg_wallet_data(&data_dir), &wallet_keys, &db.config())
        .unwrap_err();
    assert_matches!(err, Error::DatabaseAlreadyInitialized);

    // the checks ran before any migration
    assert_eq!(db.tables(), tables);
}

#[test]
#[parallel]
fn sqlite_wallet_not_opened_on_postgres() {
    let data_dir = PrivateDataDir::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let keys = SinglesigKeys::from_keys(&keys, None);
    drop(Wallet::new(data_dir.wallet_data(), keys.clone()).unwrap());

    // the server isn't even reached
    let err = Wallet::new_postgres(
        pg_wallet_data(&data_dir),
        keys.clone(),
        unreachable_config(),
    )
    .err()
    .unwrap();
    assert_database_type_mismatch(err);
    let err = Wallet::load_postgres(
        &data_dir.string(),
        &keys.master_fingerprint,
        None,
        unreachable_config(),
    )
    .err()
    .unwrap();
    assert_database_type_mismatch(err);

    // nor without a manifest, as the SQLite DB is there
    fs::remove_file(
        data_dir
            .sub_path(&keys.master_fingerprint)
            .join(WALLET_MANIFEST_FILE),
    )
    .unwrap();
    let err = Wallet::new_postgres(
        pg_wallet_data(&data_dir),
        keys.clone(),
        unreachable_config(),
    )
    .err()
    .unwrap();
    assert_database_type_mismatch(err);

    // the wallet still opens on SQLite
    drop(Wallet::new(data_dir.wallet_data(), keys).unwrap());
}

#[test]
#[parallel]
fn postgres_wallet_not_opened_on_sqlite() {
    let data_dir = PrivateDataDir::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let keys = SinglesigKeys::from_keys(&keys, None);
    let wallet_dir = data_dir.sub_path(&keys.master_fingerprint);
    // the wallet directory of a wallet stored in PostgreSQL
    fs::create_dir_all(&wallet_dir).unwrap();
    WalletManifest::new(&pg_wallet_data(&data_dir), &keys)
        .write(&wallet_dir)
        .unwrap();

    let err = Wallet::new(data_dir.wallet_data(), keys.clone())
        .err()
        .unwrap();
    assert_database_type_mismatch(err);
    let err = Wallet::load(&data_dir.string(), &keys.master_fingerprint, None)
        .err()
        .unwrap();
    assert_matches!(err, Error::UnsupportedDatabaseOperation { .. });
    // no SQLite DB was created
    assert!(!db_exists(&wallet_dir));
}

#[test]
#[parallel]
fn database_type_and_settings_must_agree() {
    let data_dir = PrivateDataDir::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let keys = SinglesigKeys::from_keys(&keys, None);

    // the PostgreSQL settings are missing
    let err = Wallet::new(pg_wallet_data(&data_dir), keys.clone())
        .err()
        .unwrap();
    assert_matches!(err, Error::UnsupportedDatabaseOperation { .. });

    // the wallet data asks for SQLite
    let err = Wallet::new_postgres(data_dir.wallet_data(), keys.clone(), unreachable_config())
        .err()
        .unwrap();
    assert_matches!(err, Error::UnsupportedDatabaseOperation { .. });
    let err = Wallet::create_postgres_store(&data_dir.wallet_data(), &keys, &unreachable_config())
        .unwrap_err();
    assert_matches!(err, Error::UnsupportedDatabaseOperation { .. });

    // multisig wallets stay on SQLite
    let cosigners = (0..2)
        .map(|_| {
            Cosigner::from_keys(
                &generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot),
                None,
            )
        })
        .collect();
    let err = MultisigWallet::new(
        pg_wallet_data(&data_dir),
        MultisigKeys::new(cosigners, 2, 2),
    )
    .err()
    .unwrap();
    assert_matches!(err, Error::UnsupportedDatabaseOperation { .. });

    // nothing was written to the wallet directory
    assert!(!data_dir.sub_path(&keys.master_fingerprint).exists());
}

#[test]
#[parallel]
#[ignore = "the schema migrations don't run on PostgreSQL yet"]
fn create_open_and_reopen() {
    let db = TestDb::new();
    let data_dir = PrivateDataDir::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let keys = SinglesigKeys::from_keys(&keys, None);
    let wallet_data = pg_wallet_data(&data_dir);

    Wallet::create_postgres_store(&wallet_data, &keys, &db.config()).unwrap();
    assert_matches!(
        Wallet::create_postgres_store(&wallet_data, &keys, &db.config()).unwrap_err(),
        Error::DatabaseAlreadyInitialized
    );

    let mut wallet = Wallet::new_postgres(wallet_data.clone(), keys.clone(), db.config()).unwrap();
    let address = wallet.get_address().unwrap();
    // the file and VSS backups copy the wallet directory, which doesn't hold the data
    let err = wallet
        .backup(&data_dir.sub_path("backup").to_string_lossy(), PASSWORD)
        .unwrap_err();
    assert_matches!(err, Error::UnsupportedDatabaseOperation { .. });
    drop(wallet);
    // the settings aren't stored in the wallet directory
    let wallet_dir = data_dir.sub_path(&keys.master_fingerprint);
    for entry in walkdir::WalkDir::new(&wallet_dir) {
        let entry = entry.unwrap();
        if entry.file_type().is_file() {
            let content = fs::read(entry.path()).unwrap();
            assert!(
                !content
                    .windows(db.name.len())
                    .any(|w| w == db.name.as_bytes()),
                "{:?} holds the database settings",
                entry.path()
            );
        }
    }
    assert!(!db_exists(&wallet_dir));

    let mut wallet = Wallet::load_postgres(
        &data_dir.string(),
        &keys.master_fingerprint,
        None,
        db.config(),
    )
    .unwrap();
    assert_ne!(wallet.get_address().unwrap(), address);
}
