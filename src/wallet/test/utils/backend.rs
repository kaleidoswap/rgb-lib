//! Opening the test wallets on the backend chosen for the test run.
//!
//! The tests run on SQLite, or on PostgreSQL if `RGB_LIB_TEST_DATABASE` is `postgres`. The tests
//! needing SQLite, such as the ones on backups or multisig wallets, are not meant to run on
//! PostgreSQL.

use super::*;

/// Whether the test wallets are stored in PostgreSQL.
#[cfg(feature = "postgres")]
fn on_postgres() -> bool {
    match std::env::var("RGB_LIB_TEST_DATABASE").as_deref() {
        Ok("postgres") => true,
        Ok("sqlite") | Err(_) => false,
        Ok(other) => panic!("unknown test database {other}"),
    }
}

/// Close a wallet. If it's stored in PostgreSQL its directory is deleted too, as nothing in it is
/// needed to open the wallet again.
#[cfg(feature = "electrum")]
pub(crate) fn close_wallet(wallet: Wallet) {
    let _wallet_dir = wallet.get_wallet_dir();
    drop(wallet);
    #[cfg(feature = "postgres")]
    if on_postgres() {
        fs::remove_dir_all(_wallet_dir).unwrap();
    }
}

/// Open a wallet, creating it if its directory is new.
///
/// To be used by the tests in place of [`Wallet::new`], including to open a wallet again: the
/// database type in `wallet_data` is ignored.
pub(crate) fn open_wallet(
    #[cfg_attr(not(feature = "postgres"), allow(unused_mut))] mut wallet_data: WalletData,
    keys: SinglesigKeys,
) -> Result<Wallet, Error> {
    #[cfg(feature = "postgres")]
    if on_postgres() {
        wallet_data.database_type = DatabaseType::Postgres;
        let (config, created) = postgres::wallet_config(&wallet_data, &keys);
        if created {
            Wallet::create_postgres_store(&wallet_data, &keys, &config)?;
        }
        return Wallet::new_postgres(wallet_data, keys, config);
    }
    Wallet::new(wallet_data, keys)
}

#[cfg(feature = "postgres")]
mod postgres {
    use super::*;
    use crate::database::test::store::{postgres_execute, postgres_server_url};

    /// The database of this test run, where each wallet has a schema of its own: creating one is
    /// much faster than creating a database.
    static DATABASE_URL: Lazy<url::Url> = Lazy::new(|| {
        let server_url = postgres_server_url();
        let name = format!(
            "rgb_lib_test_wallets_{}",
            hex::encode(rand::rng().random::<[u8; 8]>())
        );
        postgres_execute(&server_url, &format!("CREATE DATABASE \"{name}\"")).unwrap();
        let mut url = url::Url::parse(&server_url).unwrap();
        url.set_path(&name);
        url
    });

    /// The schema of each wallet, by wallet directory.
    static SCHEMAS: Lazy<Mutex<HashMap<PathBuf, String>>> = Lazy::new(Default::default);

    /// The settings to connect to the database of a wallet, and whether it has just been created.
    pub(super) fn wallet_config(
        wallet_data: &WalletData,
        keys: &SinglesigKeys,
    ) -> (PostgresConfig, bool) {
        let wallet_dir = Path::new(&wallet_data.data_dir).join(&keys.master_fingerprint);
        let mut schemas = SCHEMAS.lock().unwrap_or_else(|e| e.into_inner());
        let next = format!("wallet_{}", schemas.len());
        let mut created = false;
        let schema = schemas.entry(wallet_dir).or_insert_with(|| {
            created = true;
            next
        });
        if created {
            postgres_execute(
                DATABASE_URL.as_str(),
                &format!("CREATE SCHEMA \"{schema}\""),
            )
            .unwrap();
        }
        let mut url = DATABASE_URL.clone();
        url.query_pairs_mut()
            .append_pair("options[search_path]", schema);
        (PostgresConfig::new(url.to_string()).unwrap(), created)
    }
}
