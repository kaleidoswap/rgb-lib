//! PostgreSQL wallet database.
//!
//! A PostgreSQL database holds the data of one wallet, whose identity (network, master
//! fingerprint and account xpubs) is recorded in it when the database is initialized. Opening the
//! wallet checks that identity before anything else touches the database, and an uninitialized
//! database is never set up implicitly:
//! [`Wallet::create_postgres_store`](crate::wallet::Wallet::create_postgres_store) does that
//! explicitly.
//!
//! The connection settings are only held in memory, never written to the wallet directory.

use std::fmt;

use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use url::Url;

use super::*;
use crate::wallet::WalletManifest;

/// Version of the [`IDENTITY_TABLE`] layout.
const IDENTITY_FORMAT_VERSION: i16 = 1;

/// The table recording which wallet the database belongs to. Its row is written last when the
/// database is initialized, so it also marks the initialization as complete.
pub(crate) const IDENTITY_TABLE: &str = "rgb_lib_wallet_identity";

/// Connection settings for a wallet whose database is in PostgreSQL.
///
/// The URL follows the libpq format accepted by sqlx (`postgres://user:password@host/database`,
/// with options such as `sslmode` in the query string). The wallet expects a database of its own:
/// its tables are created in the connection's default schema.
///
/// The settings are only held in memory: rgb-lib never writes them to the wallet directory or the
/// wallet manifest, and its [`Debug`] output hides the password.
#[derive(Clone)]
pub struct PostgresConfig {
    url: String,
}

impl PostgresConfig {
    /// Settings to connect to the database at `url`.
    ///
    /// Fails with [`Error::InvalidPostgresConfig`] if `url` isn't a PostgreSQL URL. The error never
    /// includes the URL, which can hold the password.
    pub fn new(url: impl Into<String>) -> Result<Self, Error> {
        let url = url.into();
        let parsed = Url::parse(&url).map_err(|e| Error::InvalidPostgresConfig {
            details: format!("cannot parse the URL: {e}"),
        })?;
        if !matches!(parsed.scheme(), "postgres" | "postgresql") {
            return Err(Error::InvalidPostgresConfig {
                details: s!("the URL scheme must be postgres or postgresql"),
            });
        }
        Ok(Self { url })
    }

    fn connect_options(&self) -> ConnectOptions {
        let mut opt = ConnectOptions::new(self.url.clone());
        // one connection, as with SQLite, so that the wallet's transactions keep running one at a
        // time
        opt.max_connections(1)
            .min_connections(0)
            .connect_timeout(Duration::from_secs(8))
            .idle_timeout(Duration::from_secs(60));
        opt
    }

    pub(crate) fn connect(&self) -> Result<DatabaseConnection, Error> {
        Ok(block_on(Database::connect(self.connect_options()))?)
    }
}

impl fmt::Debug for PostgresConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = match Url::parse(&self.url) {
            Ok(mut url) => {
                if url.password().is_some() {
                    // only fails for URLs that cannot have a password, and this one has
                    let _ = url.set_password(Some("***"));
                }
                url.to_string()
            }
            Err(_) => s!("<invalid>"),
        };
        f.debug_struct("PostgresConfig").field("url", &url).finish()
    }
}

/// The wallet a database belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoreIdentity {
    pub(crate) bitcoin_network: BitcoinNetwork,
    pub(crate) master_fingerprint: String,
    pub(crate) account_xpub_vanilla: String,
    pub(crate) account_xpub_colored: String,
}

impl From<&WalletManifest> for StoreIdentity {
    fn from(manifest: &WalletManifest) -> Self {
        Self {
            bitcoin_network: manifest.bitcoin_network,
            master_fingerprint: manifest.master_fingerprint.clone(),
            account_xpub_vanilla: manifest.account_xpub_vanilla.clone(),
            account_xpub_colored: manifest.account_xpub_colored.clone(),
        }
    }
}

impl StoreIdentity {
    /// Fail unless `stored`, the identity found in the database, is this one.
    ///
    /// A different fingerprint means another wallet altogether, so it's reported first.
    fn check_stored(&self, stored: &StoreIdentity) -> Result<(), Error> {
        if stored.master_fingerprint != self.master_fingerprint {
            return Err(Error::FingerprintMismatch);
        }
        if stored.bitcoin_network != self.bitcoin_network {
            return Err(Error::BitcoinNetworkMismatch);
        }
        for (setting, expected, provided) in [
            (
                "account_xpub_colored",
                &stored.account_xpub_colored,
                &self.account_xpub_colored,
            ),
            (
                "account_xpub_vanilla",
                &stored.account_xpub_vanilla,
                &self.account_xpub_vanilla,
            ),
        ] {
            if expected != provided {
                return Err(Error::WalletSettingMismatch {
                    setting: setting.to_string(),
                    expected: expected.clone(),
                    provided: provided.clone(),
                });
            }
        }
        Ok(())
    }
}

fn stmt(sql: &str, values: Vec<sea_orm::Value>) -> Statement {
    Statement::from_sql_and_values(DatabaseBackend::Postgres, sql, values)
}

/// Read the identity recorded in the database, if it has been initialized.
pub(crate) fn read_identity<C: ConnectionTrait>(
    connection: &C,
) -> Result<Option<StoreIdentity>, Error> {
    // `to_regclass` resolves the name in the connection's search path, as the queries below do
    let table = block_on(connection.query_one_raw(stmt(
        "SELECT to_regclass($1)::text AS name",
        vec![IDENTITY_TABLE.into()],
    )))?
    .and_then(|row| row.try_get::<Option<String>>("", "name").ok().flatten());
    if table.is_none() {
        return Ok(None);
    }
    let row = block_on(connection.query_one_raw(stmt(
        &format!(
            "SELECT bitcoin_network, master_fingerprint, account_xpub_vanilla, \
             account_xpub_colored, format_version FROM {IDENTITY_TABLE} WHERE id = 1"
        ),
        vec![],
    )))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let format_version: i16 = row.try_get("", "format_version")?;
    if format_version != IDENTITY_FORMAT_VERSION {
        return Err(Error::Database {
            details: format!("unsupported wallet identity format version {format_version}"),
        });
    }
    let bitcoin_network: String = row.try_get("", "bitcoin_network")?;
    Ok(Some(StoreIdentity {
        bitcoin_network: BitcoinNetwork::from_str(&bitcoin_network).map_err(|_| {
            Error::Database {
                details: format!("invalid bitcoin network {bitcoin_network:?} in the database"),
            }
        })?,
        master_fingerprint: row.try_get("", "master_fingerprint")?,
        account_xpub_vanilla: row.try_get("", "account_xpub_vanilla")?,
        account_xpub_colored: row.try_get("", "account_xpub_colored")?,
    }))
}

/// Record `identity` in the database, in a transaction of its own.
///
/// Returns whether it was written: it isn't when the database already holds an identity, written
/// by a concurrent initialization.
pub(crate) fn write_identity(
    connection: &DatabaseConnection,
    identity: &StoreIdentity,
) -> Result<bool, Error> {
    let txn = block_on(connection.begin())?;
    block_on(txn.execute_unprepared(&format!(
        "CREATE TABLE IF NOT EXISTS {IDENTITY_TABLE} (\
             id SMALLINT PRIMARY KEY CHECK (id = 1), \
             format_version SMALLINT NOT NULL, \
             bitcoin_network TEXT NOT NULL, \
             master_fingerprint TEXT NOT NULL, \
             account_xpub_vanilla TEXT NOT NULL, \
             account_xpub_colored TEXT NOT NULL\
         )"
    )))?;
    let res = block_on(txn.execute_raw(stmt(
        &format!(
            "INSERT INTO {IDENTITY_TABLE} (id, format_version, bitcoin_network, \
             master_fingerprint, account_xpub_vanilla, account_xpub_colored) \
             VALUES (1, $1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING"
        ),
        vec![
            IDENTITY_FORMAT_VERSION.into(),
            identity.bitcoin_network.to_string().into(),
            identity.master_fingerprint.clone().into(),
            identity.account_xpub_vanilla.clone().into(),
            identity.account_xpub_colored.clone().into(),
        ],
    )))?;
    block_on(txn.commit())?;
    Ok(res.rows_affected() == 1)
}

/// Initialize the database for the wallet `identity`: create the schema, then record the identity.
///
/// A database that already holds a wallet is left untouched. An initialization interrupted before
/// recording the identity is resumed, as the migrations already applied are skipped.
pub(crate) fn create_store(config: &PostgresConfig, identity: &StoreIdentity) -> Result<(), Error> {
    let connection = config.connect()?;
    let res = (|| {
        if let Some(stored) = read_identity(&connection)? {
            identity.check_stored(&stored)?;
            return Err(Error::DatabaseAlreadyInitialized);
        }
        block_on(Migrator::up(&connection, None))?;
        if !write_identity(&connection, identity)? {
            let stored = read_identity(&connection)?.expect("identity just found in the DB");
            identity.check_stored(&stored)?;
            return Err(Error::DatabaseAlreadyInitialized);
        }
        Ok(())
    })();
    block_on(connection.close())?;
    res
}

/// Connect to the database of the wallet `identity`, then bring its schema up to date.
///
/// Fails with [`Error::DatabaseNotInitialized`] if the database holds no wallet, and with a
/// mismatch error if it holds another one, in either case before changing anything in it.
pub(crate) fn open_store(
    config: &PostgresConfig,
    identity: &StoreIdentity,
) -> Result<DatabaseConnection, Error> {
    let connection = config.connect()?;
    let res = (|| {
        let Some(stored) = read_identity(&connection)? else {
            return Err(Error::DatabaseNotInitialized);
        };
        identity.check_stored(&stored)?;
        block_on(Migrator::up(&connection, None))?;
        Ok(())
    })();
    if let Err(e) = res {
        block_on(connection.close())?;
        return Err(e);
    }
    Ok(connection)
}

impl RgbLibDatabase {
    /// Fail if the wallet data is in PostgreSQL, where `operation` isn't available.
    pub(crate) fn ensure_not_postgres(&self, operation: &str) -> Result<(), Error> {
        if self.connection.get_database_backend() == DatabaseBackend::Postgres {
            return Err(Error::UnsupportedDatabaseOperation {
                details: format!("{operation} is not available for a wallet stored in PostgreSQL"),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;

    #[test]
    fn config_rejects_non_postgres_urls() {
        for url in [
            "sqlite://wallet.db",
            "not a url",
            "http://user:secret@host/db",
        ] {
            let err = PostgresConfig::new(url).unwrap_err();
            assert!(matches!(err, Error::InvalidPostgresConfig { .. }));
            assert!(!err.to_string().contains("secret"));
        }
        PostgresConfig::new("postgres://host/db").unwrap();
        PostgresConfig::new("postgresql://user:pass@host:5432/db?sslmode=require").unwrap();
    }

    #[test]
    fn config_debug_hides_the_password() {
        let config =
            PostgresConfig::new("postgres://wallet:s3cr3t@db.example:5432/rgb?sslmode=require")
                .unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains("s3cr3t"), "{debug}");
        assert!(debug.contains("wallet:***@db.example"), "{debug}");
        // nothing to hide
        let config = PostgresConfig::new("postgres://db.example/rgb").unwrap();
        assert!(format!("{config:?}").contains("postgres://db.example/rgb"));
    }

    fn identity() -> StoreIdentity {
        StoreIdentity {
            bitcoin_network: BitcoinNetwork::Regtest,
            master_fingerprint: s!("aabbccdd"),
            account_xpub_vanilla: s!("xpub_vanilla"),
            account_xpub_colored: s!("xpub_colored"),
        }
    }

    #[test]
    fn identity_check() {
        let stored = identity();
        stored.check_stored(&identity()).unwrap();

        let mut other = identity();
        other.master_fingerprint = s!("00112233");
        // also a different network: the fingerprint is reported first
        other.bitcoin_network = BitcoinNetwork::Mainnet;
        assert!(matches!(
            other.check_stored(&stored),
            Err(Error::FingerprintMismatch)
        ));

        let mut other = identity();
        other.bitcoin_network = BitcoinNetwork::Testnet;
        assert!(matches!(
            other.check_stored(&stored),
            Err(Error::BitcoinNetworkMismatch)
        ));

        let mut other = identity();
        other.account_xpub_vanilla = s!("another");
        assert!(matches!(
            other.check_stored(&stored),
            Err(Error::WalletSettingMismatch { setting, .. }) if setting == "account_xpub_vanilla"
        ));

        let mut other = identity();
        other.account_xpub_colored = s!("another");
        assert!(matches!(
            other.check_stored(&stored),
            Err(Error::WalletSettingMismatch { setting, .. }) if setting == "account_xpub_colored"
        ));
    }
}
