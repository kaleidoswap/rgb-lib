//! Opening wallets stored in PostgreSQL.
//!
//! These tests need a PostgreSQL server: the one started by `tests/regtest.sh`, or the one at the
//! URL in the `RGB_LIB_TEST_POSTGRES_URL` env var. Each test gets a database of its own, dropped
//! at the end.
//!
//! The tests of the other modules can run on wallets stored in PostgreSQL too, see
//! `RGB_LIB_TEST_DATABASE`.

use sea_orm::ConnectionTrait;

use super::*;
use crate::database::postgres::{IDENTITY_TABLE, StoreIdentity, write_identity};
use crate::database::test::store::TestDb;
use crate::keys::restore_keys;
use crate::utils::atomic_write;
use crate::wallet::WalletManifest;

/// The tables in the database.
fn list_tables(db: &TestDb) -> Vec<String> {
    let connection = db.config().connect().unwrap();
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
fn record_identity(db: &TestDb, identity: &StoreIdentity) {
    let connection = db.config().connect().unwrap();
    assert!(write_identity(&connection, identity, None).unwrap());
    block_on(connection.close()).unwrap();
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

/// The keys of a new wallet, whose database has been initialized.
fn create_store(db: &TestDb) -> SinglesigKeys {
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let keys = SinglesigKeys::from_keys(&keys, None);
    Wallet::create_postgres_store(&pg_wallet_data(&PrivateDataDir::new()), &keys, &db.config())
        .unwrap();
    keys
}

/// Load the wallet with the given keys, in `data_dir`.
fn load_result(
    db: &TestDb,
    data_dir: &PrivateDataDir,
    keys: &SinglesigKeys,
) -> Result<Wallet, Error> {
    Wallet::load_postgres(
        &data_dir.string(),
        &keys.master_fingerprint,
        keys.mnemonic.clone(),
        db.config(),
    )
}

fn load(db: &TestDb, data_dir: &PrivateDataDir, keys: &SinglesigKeys) -> Wallet {
    load_result(db, data_dir, keys).unwrap()
}

/// Run `sql` in the database.
fn execute(db: &TestDb, sql: &str) {
    let connection = db.config().connect().unwrap();
    block_on(connection.execute_unprepared(sql)).unwrap();
    block_on(connection.close()).unwrap();
}

/// The files in the database.
fn stored_files(db: &TestDb) -> BTreeMap<String, Vec<u8>> {
    let connection = db.config().connect().unwrap();
    let rows = block_on(connection.query_all_raw(sea_orm::Statement::from_string(
        sea_orm::DatabaseBackend::Postgres,
        "SELECT path, content FROM rgb_lib_wallet_file",
    )))
    .unwrap();
    block_on(connection.close()).unwrap();
    rows.iter()
        .map(|r| {
            (
                r.try_get("", "path").unwrap(),
                r.try_get("", "content").unwrap(),
            )
        })
        .collect()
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
    assert!(list_tables(&db).is_empty());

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
    assert!(list_tables(&db).is_empty());
}

#[test]
#[parallel]
fn open_checks_the_wallet_identity() {
    let db = TestDb::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let wallet_keys = SinglesigKeys::from_keys(&keys, None);
    let data_dir = PrivateDataDir::new();
    record_identity(&db, &identity_of(&pg_wallet_data(&data_dir), &wallet_keys));
    let tables = list_tables(&db);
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
    assert_eq!(list_tables(&db), tables);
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

#[test]
#[parallel]
fn open_with_an_empty_wallet_dir() {
    let db = TestDb::new();
    let keys = create_store(&db);
    assert_eq!(
        stored_files(&db).into_keys().collect::<Vec<_>>(),
        vec![WALLET_MANIFEST_FILE]
    );

    // the fingerprint and the database are all that's needed
    let host_1 = PrivateDataDir::new();
    let mut wallet = load(&db, &host_1, &keys);
    let address = wallet.get_address().unwrap();
    drop(wallet);

    // the host is lost, with the wallet directory
    let host_2 = PrivateDataDir::new();
    let mut wallet = load(&db, &host_2, &keys);
    assert_ne!(wallet.get_address().unwrap(), address);
    drop(wallet);

    // the settings are still checked against the ones the wallet was created with
    let err = Wallet::new_postgres(
        WalletData {
            address_reuse_vanilla: true,
            ..pg_wallet_data(&PrivateDataDir::new())
        },
        keys.clone(),
        db.config(),
    )
    .err()
    .unwrap();
    assert_matches!(err, Error::WalletSettingMismatch { setting, .. } if setting == "address_reuse_vanilla");

    // another wallet can't be loaded from the database
    let other = SinglesigKeys::from_keys(
        &generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot),
        None,
    );
    let err = load_result(&db, &PrivateDataDir::new(), &other)
        .err()
        .unwrap();
    assert_matches!(err, Error::FingerprintMismatch);
}

#[test]
#[parallel]
fn files_are_saved_with_the_transaction() {
    let db = TestDb::new();
    let keys = create_store(&db);
    let data_dir = PrivateDataDir::new();
    let wallet = load(&db, &data_dir, &keys);
    let file = wallet.get_wallet_dir().join("transfers").join("a");
    let stored = || stored_files(&db).remove("transfers/a");

    // not without a commit
    let txn = wallet.database().begin_transaction().unwrap();
    atomic_write(&file, b"1").unwrap();
    assert_eq!(stored(), None);
    drop(txn);
    assert_eq!(stored(), None);

    // the change is saved by the next commit, as it's what the directory has
    let txn = wallet.database().begin_transaction().unwrap();
    txn.commit().unwrap();
    assert_eq!(stored().unwrap(), b"1");

    // or without one if it's not to wait, even with a transaction in progress
    let txn = wallet.database().begin_transaction().unwrap();
    atomic_write(&file, b"2").unwrap();
    wallet.database().flush_files().unwrap();
    assert_eq!(stored().unwrap(), b"2");
    drop(txn);
    assert_eq!(stored().unwrap(), b"2");

    // a failed commit saves nothing and the change is not forgotten
    let txn = wallet.database().begin_transaction().unwrap();
    atomic_write(&file, b"3").unwrap();
    execute(
        &db,
        "ALTER TABLE rgb_lib_wallet_file ADD CONSTRAINT refuse CHECK (content <> '3')",
    );
    txn.commit().unwrap_err();
    assert_eq!(stored().unwrap(), b"2");
    execute(
        &db,
        "ALTER TABLE rgb_lib_wallet_file DROP CONSTRAINT refuse",
    );
    wallet
        .database()
        .begin_transaction()
        .unwrap()
        .commit()
        .unwrap();
    assert_eq!(stored().unwrap(), b"3");
}

#[cfg(feature = "_online")]
#[test]
#[parallel]
fn renamed_and_removed_files() {
    let db = TestDb::new();
    let keys = create_store(&db);
    let data_dir = PrivateDataDir::new();
    let wallet = load(&db, &data_dir, &keys);
    let dir = wallet.get_wallet_dir().join("transfers");
    let file = dir.join("a");
    atomic_write(&file, b"1").unwrap();
    let dir = data_dir
        .sub_path(&keys.master_fingerprint)
        .join("transfers");
    let (from, to) = (dir.join("from"), dir.join("to"));
    fs::create_dir(&from).unwrap();
    atomic_write(&from.join("b"), b"4").unwrap();
    wallet.database().flush_files().unwrap();
    assert!(stored_files(&db).contains_key("transfers/from/b"));
    files::rename_dir(&from, &to).unwrap();
    files::remove_file(&file).unwrap();
    wallet.database().flush_files().unwrap();
    let files_now = stored_files(&db);
    assert!(!files_now.contains_key("transfers/from/b"));
    assert!(!files_now.contains_key("transfers/a"));
    assert_eq!(files_now["transfers/to/b"], b"4");
    files::remove_dir_all(&to).unwrap();
    wallet.database().flush_files().unwrap();
    assert_eq!(
        stored_files(&db).into_keys().collect::<Vec<_>>(),
        vec![WALLET_MANIFEST_FILE]
    );
}

#[test]
#[parallel]
fn local_files_not_in_the_database_are_set_aside() {
    let db = TestDb::new();
    let keys = create_store(&db);
    let data_dir = PrivateDataDir::new();
    let wallet = load(&db, &data_dir, &keys);
    let wallet_dir = wallet.get_wallet_dir();
    let transfers = wallet_dir.join("transfers");
    atomic_write(&transfers.join("a"), b"right").unwrap();
    atomic_write(&transfers.join("b"), b"missing").unwrap();
    wallet.database().flush_files().unwrap();
    drop(wallet);

    // the directory of a host that went on without the database, or of an older copy
    fs::write(transfers.join("a"), b"wrong").unwrap();
    fs::remove_file(transfers.join("b")).unwrap();
    fs::write(transfers.join("c"), b"unknown").unwrap();
    // a media file may have been provided by the user
    let media = wallet_dir.join(MEDIA_DIR).join("media");
    fs::write(&media, b"media").unwrap();
    drop(load(&db, &data_dir, &keys));

    assert_eq!(fs::read(transfers.join("a")).unwrap(), b"right");
    assert_eq!(fs::read(transfers.join("b")).unwrap(), b"missing");
    assert!(!transfers.join("c").exists());
    assert!(media.exists());
    let mut set_aside: Vec<_> = walkdir::WalkDir::new(wallet_dir.join("superseded_files"))
        .into_iter()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().is_file())
        .map(|e| fs::read(e.path()).unwrap())
        .collect();
    set_aside.sort();
    assert_eq!(set_aside, vec![b"unknown".to_vec(), b"wrong".to_vec()]);

    // they aren't picked up by a later opening
    drop(load(&db, &data_dir, &keys));
    assert!(!transfers.join("c").exists());
}

#[test]
#[parallel]
fn damaged_files_are_refused() {
    let db = TestDb::new();
    let keys = create_store(&db);
    let wallet = load(&db, &PrivateDataDir::new(), &keys);
    atomic_write(
        &wallet.get_wallet_dir().join("transfers").join("a"),
        b"right",
    )
    .unwrap();
    wallet.database().flush_files().unwrap();
    drop(wallet);

    let refused = |sql: &str| {
        execute(&db, sql);
        let err = load_result(&db, &PrivateDataDir::new(), &keys)
            .err()
            .unwrap();
        assert_matches!(err, Error::Database { .. });
    };
    refused("UPDATE rgb_lib_wallet_file SET content = 'wrong' WHERE path = 'transfers/a'");
    // a file can't be written out of the wallet directory
    refused("UPDATE rgb_lib_wallet_file SET path = '../a' WHERE path = 'transfers/a'");
    execute(&db, "DELETE FROM rgb_lib_wallet_file WHERE path = '../a'");
    refused("DELETE FROM rgb_lib_wallet_file");
}

#[test]
#[parallel]
fn operations_need_a_postgres_wallet() {
    let data_dir = PrivateDataDir::new();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let wallet = Wallet::new(
        data_dir.wallet_data(),
        SinglesigKeys::from_keys(&keys, None),
    )
    .unwrap();
    assert_matches!(
        wallet.list_wallet_operations(),
        Err(Error::UnsupportedDatabaseOperation { .. })
    );
    assert_matches!(
        wallet.get_wallet_operation(s!("id")),
        Err(Error::UnsupportedDatabaseOperation { .. })
    );

    let db = TestDb::new();
    let wallet = load(&db, &PrivateDataDir::new(), &create_store(&db));
    assert_eq!(wallet.list_wallet_operations().unwrap(), vec![]);
    assert_matches!(
        wallet.get_wallet_operation(s!("id")),
        Err(Error::UnknownWalletOperation { operation_id }) if operation_id == "id"
    );
}

#[cfg(feature = "electrum")]
mod online {
    use super::*;

    /// A wallet that loses its host.
    struct Host {
        db: TestDb,
        keys: SinglesigKeys,
        data_dir: PrivateDataDir,
        party: SinglesigParty,
    }

    impl Host {
        fn party(db: &TestDb, data_dir: &PrivateDataDir, keys: &SinglesigKeys) -> SinglesigParty {
            let mut wallet = load(db, data_dir, keys);
            let online = wallet.go_online(test_go_online_options(None)).unwrap();
            party!(wallet, online)
        }

        fn funded() -> Self {
            initialize();
            let db = TestDb::new();
            let keys = create_store(&db);
            let data_dir = PrivateDataDir::new();
            let mut party = Self::party(&db, &data_dir, &keys);
            fund_wallet(party.get_address());
            party.create_utxos_default();
            Self {
                db,
                keys,
                data_dir,
                party,
            }
        }

        /// Go on from the database only, on another host.
        fn lose(self) -> Self {
            let Self {
                db,
                keys,
                data_dir,
                party,
            } = self;
            drop(party);
            drop(data_dir);
            let data_dir = PrivateDataDir::new();
            let party = Self::party(&db, &data_dir, &keys);
            Self {
                db,
                keys,
                data_dir,
                party,
            }
        }

        fn operations(&self) -> Vec<WalletOperation> {
            self.party.wallet.list_wallet_operations().unwrap()
        }

        /// The only interrupted operation.
        fn interrupted(&self) -> WalletOperation {
            let mut operations = self.party.wallet.list_interrupted_operations().unwrap();
            assert_eq!(operations.len(), 1);
            operations.remove(0)
        }

        fn resume(&mut self, operation: &WalletOperation) -> WalletOperation {
            let res = self
                .party
                .wallet
                .resume_wallet_operation(self.party.online, operation.operation_id.clone())
                .unwrap();
            assert_eq!(res.operation_id, operation.operation_id);
            assert!(!res.interrupted);
            assert_eq!(
                self.party.wallet.list_interrupted_operations().unwrap(),
                vec![]
            );
            res
        }

        fn reserved(&self) -> usize {
            let txn = self.party.wallet.database().begin_transaction().unwrap();
            let reserved = txn.iter_reserved_txos().unwrap().len();
            txn.commit().unwrap();
            reserved
        }
    }

    fn assert_crashed<T: std::fmt::Debug>(res: Result<T, Error>) {
        assert_matches!(res, Err(Error::Internal { details }) if details.contains("simulated"));
    }

    fn crash_after_broadcast() {
        MOCK_CRASH_AFTER_BROADCAST.replace(true);
    }

    fn recipient_map(
        asset_id: &str,
        receive_data: &ReceiveData,
        amount: u64,
    ) -> HashMap<String, Vec<Recipient>> {
        HashMap::from([(
            asset_id.to_string(),
            vec![Recipient {
                assignment: Assignment::Fungible(amount),
                recipient_id: receive_data.recipient_id.clone(),
                public_key: Some(receive_data.public_key.clone()),
                expiration_timestamp: Some(receive_data.expiration_timestamp),
                encryption: Encryption::Optional,
                witness_data: None,
                transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
            }],
        )])
    }

    fn send(
        party: &mut SinglesigParty,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
    ) -> Result<OperationResult, Error> {
        party.wallet.send(
            party.online,
            recipient_map,
            donation,
            FEE_RATE,
            MIN_CONFIRMATIONS,
            default_send_expiration(),
            Some(PROXY_ENDPOINT.clone()),
            None,
        )
    }

    /// Both parties of a transfer lose their host at each step.
    #[test]
    #[parallel]
    fn transfer_survives_losing_the_hosts() {
        let mut sender = Host::funded();
        let mut receiver = Host::funded();
        let asset_id = sender.party.issue_asset_nia(None).asset_id;
        let issued = sender.party.get_asset_balance(&asset_id).settled;

        let receive_data = receiver.party.blind_receive();
        receiver = receiver.lose();
        let begin = sender
            .party
            .send_begin_result(&recipient_map(&asset_id, &receive_data, AMOUNT_SMALL))
            .unwrap();
        let begun = sender
            .operations()
            .into_iter()
            .find(|o| o.batch_transfer_idx == begin.batch_transfer_idx)
            .unwrap();
        assert_eq!(begun.transfer_status, Some(TransferStatus::Initiated));
        assert_eq!(begun.broadcast, OperationBroadcast::NotAttempted);
        assert!(!begun.interrupted);
        assert_eq!(
            Psbt::from_str(begun.psbt.as_ref().unwrap())
                .unwrap()
                .unsigned_tx,
            Psbt::from_str(&begin.psbt).unwrap().unsigned_tx
        );

        // the operation is ended on another host
        sender = sender.lose();
        let signed_psbt = sender.party.wallet.sign_psbt(begin.psbt, None).unwrap();
        let sent = sender
            .party
            .wallet
            .send_end(sender.party.online, signed_psbt)
            .unwrap();
        assert_eq!(Some(sent.batch_transfer_idx), begin.batch_transfer_idx);

        sender = sender.lose();
        receiver.party.wait_for_refresh(None);
        receiver = receiver.lose();
        sender.party.wait_for_refresh(Some(&asset_id));
        sender = sender.lose();
        let operation = sender
            .party
            .wallet
            .get_wallet_operation(begun.operation_id.clone())
            .unwrap();
        assert_eq!(operation.txid.as_ref(), Some(&sent.txid));
        assert_eq!(operation.broadcast, OperationBroadcast::Accepted);
        assert_eq!(
            operation.transfer_status,
            Some(TransferStatus::WaitingConfirmations)
        );

        mine(false);
        receiver.party.wait_for_refresh(None);
        sender.party.wait_for_refresh(Some(&asset_id));
        assert_eq!(
            receiver.party.get_asset_balance(&asset_id).settled,
            AMOUNT_SMALL
        );
        assert_eq!(
            sender.party.get_asset_balance(&asset_id).settled,
            issued - AMOUNT_SMALL
        );

        // the consignment is where it's expected to be, and as it was saved
        let consignment = sender
            .party
            .wallet
            .get_send_consignment_path(&asset_id, &sent.txid);
        RgbTransfer::load_file(consignment).unwrap();
        // the received assets can be spent from the restored wallet
        let mut receiver = receiver.lose();
        let receive_data = sender.party.blind_receive();
        send(
            &mut receiver.party,
            recipient_map(&asset_id, &receive_data, AMOUNT_SMALL),
            false,
        )
        .unwrap();
    }

    #[test]
    #[parallel]
    fn vanilla_operations_interrupted_after_broadcasting() {
        let mut host = Host::funded();
        let address = get_funded_noutxo_party!().get_address();
        let completed = host.operations();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].broadcast, OperationBroadcast::Accepted);
        assert_eq!(
            completed[0].vanilla_type,
            Some(WalletTransactionType::CreateUtxos)
        );

        for r#type in [
            WalletTransactionType::SendBtc,
            WalletTransactionType::CreateUtxos,
            WalletTransactionType::Drain,
        ] {
            crash_after_broadcast();
            match r#type {
                WalletTransactionType::SendBtc => {
                    assert_crashed(host.party.send_btc_result(&address, 1000))
                }
                WalletTransactionType::CreateUtxos => {
                    assert_crashed(host.party.wallet.create_utxos(
                        host.party.online,
                        false,
                        None,
                        None,
                        FEE_RATE,
                        false,
                    ))
                }
                WalletTransactionType::Drain => assert_crashed(host.party.wallet.drain_to(
                    host.party.online,
                    address.clone(),
                    FEE_RATE,
                )),
            }

            host = host.lose();
            let operation = host.interrupted();
            assert_eq!(operation.vanilla_type, Some(r#type));
            assert_eq!(operation.broadcast, OperationBroadcast::Attempted);
            let txid = operation.txid.clone().unwrap();
            // its inputs are not to be used by other operations
            assert_ne!(host.reserved(), 0);
            let res = host.party.wallet.abort_pending_vanilla_tx(txid.clone());
            assert_matches!(res, Err(Error::CannotAbortPendingVanillaTx));

            // the TX is on the network: trying to broadcast it would fail
            MOCK_BROADCAST_FAILURES.replace(1);
            let resumed = host.resume(&operation);
            assert_eq!(MOCK_BROADCAST_FAILURES.take(), 1);
            assert_eq!(resumed.broadcast, OperationBroadcast::Accepted);
            assert_eq!(host.reserved(), 0);
            // nothing left to do
            assert_eq!(host.resume(&operation), resumed);
            mine(false);
            assert!(
                host.party
                    .list_transactions()
                    .iter()
                    .any(|t| t.txid == txid)
            );
        }
        assert_eq!(host.operations().len(), 4);
    }

    #[test]
    #[parallel]
    fn donation_interrupted_after_broadcasting() {
        donation_interrupted(crash_after_broadcast, false);
    }

    #[test]
    #[parallel]
    fn donation_interrupted_before_committing() {
        donation_interrupted(
            || {
                MOCK_SEND_END_CRASH.replace(Some(()));
            },
            true,
        );
    }

    fn donation_interrupted(crash: impl FnOnce(), bdk_updated: bool) {
        let mut host = Host::funded();
        let mut rcv_party = get_funded_party!();
        let asset_id = host.party.issue_asset_nia(None).asset_id;
        let issued = host.party.get_asset_balance(&asset_id).settled;
        let receive_data = rcv_party.blind_receive();

        crash();
        assert_crashed(send(
            &mut host.party,
            recipient_map(&asset_id, &receive_data, AMOUNT_SMALL),
            true,
        ));
        // the changes BDK made on its own are not lost either
        let bdk_pending = "bdk_pending.json";
        assert_eq!(
            stored_files(&host.db).contains_key(bdk_pending),
            bdk_updated
        );
        host = host.lose();
        assert!(!stored_files(&host.db).contains_key(bdk_pending));
        let operation = host.interrupted();
        assert_eq!(operation.transfer_status, Some(TransferStatus::Initiated));
        // it can't be given up on
        let res = host.party.wallet.fail_transfers(
            host.party.online,
            operation.batch_transfer_idx,
            false,
            false,
        );
        assert_matches!(res, Err(Error::CannotFailBatchTransfer));

        let resumed = host.resume(&operation);
        assert_eq!(resumed.batch_transfer_idx, operation.batch_transfer_idx);
        assert_eq!(
            resumed.transfer_status,
            Some(TransferStatus::WaitingConfirmations)
        );
        rcv_party.wait_for_refresh(None);
        mine(false);
        rcv_party.wait_for_refresh(None);
        host.party.wait_for_refresh(Some(&asset_id));
        assert_eq!(rcv_party.get_asset_balance(&asset_id).settled, AMOUNT_SMALL);
        // the change was not lost
        assert_eq!(
            host.party.get_asset_balance(&asset_id).settled,
            issued - AMOUNT_SMALL
        );
    }

    #[test]
    #[parallel]
    fn send_interrupted_after_posting() {
        let mut host = Host::funded();
        let mut rcv_party = get_funded_party!();
        let asset_id = host.party.issue_asset_nia(None).asset_id;
        let receive_data = rcv_party.blind_receive();
        let begin = host
            .party
            .send_begin_result(&recipient_map(&asset_id, &receive_data, AMOUNT_SMALL))
            .unwrap();
        let signed_psbt = host.party.wallet.sign_psbt(begin.psbt, None).unwrap();

        MOCK_SEND_END_CRASH.replace(Some(()));
        assert_crashed(host.party.wallet.send_end(host.party.online, signed_psbt));
        host = host.lose();
        // the TX was not to be broadcast yet, but the recipient has got the consignment
        let operation = host.interrupted();
        assert_eq!(operation.broadcast, OperationBroadcast::NotAttempted);
        let resumed = host.resume(&operation);
        assert_eq!(
            resumed.transfer_status,
            Some(TransferStatus::WaitingCounterparty)
        );

        rcv_party.wait_for_refresh(None);
        host.party.wait_for_refresh(Some(&asset_id));
        mine(false);
        rcv_party.wait_for_refresh(None);
        assert_eq!(rcv_party.get_asset_balance(&asset_id).settled, AMOUNT_SMALL);
    }

    #[test]
    #[parallel]
    fn refused_operations_are_discarded() {
        let mut host = Host::funded();
        let mut rcv_party = get_funded_party!();
        let address = rcv_party.get_address();
        let asset_id = host.party.issue_asset_nia(None).asset_id;
        let receive_data = rcv_party.blind_receive();
        let operations = host.operations();
        let transfers = host.party.list_transfers(Some(&asset_id)).len();

        MOCK_BROADCAST_FAILURES.replace(1);
        let res = host.party.send_btc_result(&address, 1000);
        assert_matches!(res, Err(Error::FailedBroadcast { .. }));
        assert_eq!(host.operations(), operations);
        assert_eq!(host.reserved(), 0);

        let recipients = recipient_map(&asset_id, &receive_data, AMOUNT_SMALL);
        MOCK_BROADCAST_FAILURES.replace(1);
        let res = send(&mut host.party, recipients, true);
        assert_matches!(res, Err(Error::FailedBroadcast { .. }));
        assert_eq!(host.operations(), operations);
        assert_eq!(host.reserved(), 0);
        assert_eq!(host.party.list_transfers(Some(&asset_id)).len(), transfers);

        // the wallet can go on
        host = host.lose();
        host.party.send_btc(&address, 1000);
        assert_eq!(host.operations().len(), operations.len() + 1);
    }
}
