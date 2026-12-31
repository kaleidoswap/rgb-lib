//! Databases for the tests, on each backend.

use super::*;

/// The PostgreSQL server to run the tests against, the one started by `tests/regtest.sh` if unset.
#[cfg(feature = "postgres")]
pub(crate) const POSTGRES_URL_ENV: &str = "RGB_LIB_TEST_POSTGRES_URL";
#[cfg(feature = "postgres")]
const DEFAULT_POSTGRES_URL: &str = "postgres://postgres:postgres@127.0.0.1:5433/postgres";

/// The URL of the PostgreSQL server to run the tests against, starting it if needed.
#[cfg(feature = "postgres")]
pub(crate) fn postgres_server_url() -> String {
    std::env::var(POSTGRES_URL_ENV).unwrap_or_else(|_| {
        // the server is one of the test services
        #[cfg(feature = "_online")]
        crate::wallet::test::initialize();
        DEFAULT_POSTGRES_URL.to_string()
    })
}

/// Run `sql` on a connection of its own to the server at `url`.
#[cfg(feature = "postgres")]
pub(crate) fn postgres_execute(url: &str, sql: &str) -> Result<(), DbErr> {
    let connection = block_on(Database::connect(url))?;
    let res = block_on(connection.execute_unprepared(sql));
    block_on(connection.close())?;
    res.map(|_| ())
}

/// A PostgreSQL database of its own for a test, dropped when this goes out of scope.
#[cfg(feature = "postgres")]
pub(crate) struct TestDb {
    server_url: String,
    pub(crate) name: String,
    config: PostgresConfig,
}

#[cfg(feature = "postgres")]
impl TestDb {
    pub(crate) fn new() -> Self {
        let server_url = postgres_server_url();
        let name = format!(
            "rgb_lib_test_{}",
            hex::encode(rand::rng().random::<[u8; 8]>())
        );
        postgres_execute(&server_url, &format!("CREATE DATABASE \"{name}\"")).unwrap_or_else(|e| {
            panic!("cannot use the test PostgreSQL server (see {POSTGRES_URL_ENV}): {e}")
        });
        let mut url = url::Url::parse(&server_url).unwrap();
        url.set_path(&name);
        Self {
            server_url,
            name,
            config: PostgresConfig::new(url.to_string()).unwrap(),
        }
    }

    pub(crate) fn config(&self) -> PostgresConfig {
        self.config.clone()
    }
}

#[cfg(feature = "postgres")]
impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = postgres_execute(
            &self.server_url,
            &format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", self.name),
        );
    }
}

/// A database of its own for a test, on one of the backends, deleted when this goes out of scope.
pub(crate) enum TestStore {
    Sqlite(TempDir),
    #[cfg(feature = "postgres")]
    Postgres(TestDb),
}

impl TestStore {
    pub(crate) fn sqlite() -> Self {
        Self::Sqlite(TempDir::new().unwrap())
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn postgres() -> Self {
        Self::Postgres(TestDb::new())
    }

    /// Connect to the database, without changing its schema.
    pub(crate) fn connect(&self) -> DatabaseConnection {
        match self {
            Self::Sqlite(dir) => {
                let db_path = dir.path().join(crate::wallet::core::RGB_LIB_DB_NAME);
                let mut options =
                    ConnectOptions::new(format!("sqlite:{}?mode=rwc", db_path.display()));
                options.max_connections(1);
                block_on(Database::connect(options)).unwrap()
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.config.connect().unwrap(),
        }
    }

    /// Bring the schema up to date, as opening a wallet does.
    pub(crate) fn migrate(&self, connection: &DatabaseConnection) {
        match self {
            Self::Sqlite(_) => block_on(Migrator::up(connection, None)).unwrap(),
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => postgres::migrate(connection, |_| Ok(())).unwrap(),
        }
    }

    /// Open the database with an up to date schema. It can be opened again to check what persists.
    pub(crate) fn open(&self) -> RgbLibDatabase {
        let connection = self.connect();
        self.migrate(&connection);
        RgbLibDatabase::new(connection)
    }
}

/// Run each of the given functions, taking a [`TestStore`], as a test on each backend.
macro_rules! backend_tests {
    ($($(#[$attr:meta])* $name:ident),+ $(,)?) => {
        mod on_sqlite {
            $($(#[$attr])* #[test] fn $name() {
                super::$name($crate::database::test::store::TestStore::sqlite())
            })+
        }
        #[cfg(feature = "postgres")]
        mod on_postgres {
            $($(#[$attr])* #[test] fn $name() {
                super::$name($crate::database::test::store::TestStore::postgres())
            })+
        }
    };
}

pub(crate) use backend_tests;
