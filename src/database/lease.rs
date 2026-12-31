//! The lease of a wallet whose database is in PostgreSQL, which makes it the only writer.
//!
//! A row of the database tells which generation of the lease is the current one and until when it's
//! held. Opening the wallet starts a new generation, unless the lease is held. Each transaction
//! that writes to the database renews the lease just before committing, which only succeeds for the
//! current generation and locks the row until the end of the transaction: once a new generation has
//! started, nothing an earlier one does can be committed anymore.
//!
//! The expiration only tells when another instance can open the wallet without being asked to take
//! it over. An instance that couldn't renew the lease in time goes on if no other one has started a
//! new generation. Only the clock of the database is used.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;

use sea_orm::{ConnectionTrait, Statement};

use super::*;
use crate::database::postgres::stmt;

/// The table holding the lease, in its only row.
pub(crate) const LEASE_TABLE: &str = "rgb_lib_wallet_lease";

/// How long the lease is held after being renewed.
const LEASE_SECS: i64 = 60;

/// How often the lease is renewed when the wallet isn't writing to the database.
pub(crate) const RENEW_INTERVAL: Duration = Duration::from_secs(20);

/// How long to wait for the database when renewing or releasing the lease in the background.
const BACKGROUND_TIMEOUT: Duration = Duration::from_secs(10);

/// The statement creating [`LEASE_TABLE`].
pub(crate) fn create_table() -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {LEASE_TABLE} (\
             id SMALLINT PRIMARY KEY CHECK (id = 1), \
             generation BIGINT NOT NULL, \
             expires_at TIMESTAMPTZ\
         )"
    )
}

/// A generation of the lease, held by this instance of the wallet.
pub(crate) struct Lease {
    generation: i64,
    /// Whether another generation has started
    lost: AtomicBool,
}

impl Lease {
    /// Start a new generation, failing with [`Error::WalletLeaseHeld`] if the lease is held.
    pub(crate) fn acquire<C: ConnectionTrait>(connection: &C) -> Result<Self, Error> {
        block_on(connection.execute_unprepared(&create_table()))?;
        block_on(connection.execute_unprepared(&format!(
            "INSERT INTO {LEASE_TABLE} (id, generation) VALUES (1, 0) ON CONFLICT DO NOTHING"
        )))?;
        let row = block_on(connection.query_one_raw(stmt(
            &format!(
                "UPDATE {LEASE_TABLE} SET generation = generation + 1, \
                 expires_at = clock_timestamp() + make_interval(secs => {LEASE_SECS}) \
                 WHERE expires_at IS NULL OR expires_at <= clock_timestamp() \
                 RETURNING generation"
            ),
            vec![],
        )))?;
        if let Some(row) = row {
            return Ok(Self {
                generation: row.try_get("", "generation")?,
                lost: AtomicBool::new(false),
            });
        }
        let row = block_on(connection.query_one_raw(stmt(
            &format!(
                "SELECT COALESCE(CEIL(EXTRACT(EPOCH FROM expires_at - clock_timestamp())), 0)\
                 ::BIGINT AS secs FROM {LEASE_TABLE}"
            ),
            vec![],
        )))?;
        let secs: i64 = row.map_or(Ok(0), |r| r.try_get("", "secs"))?;
        Err(Error::WalletLeaseHeld {
            expires_in_secs: u64::try_from(secs).unwrap_or(0),
        })
    }

    /// Fail if the lease is known to be lost.
    pub(crate) fn check(&self) -> Result<(), Error> {
        if self.lost.load(Ordering::SeqCst) {
            return Err(Error::WalletLeaseLost);
        }
        Ok(())
    }

    /// Renew the lease, failing with [`Error::WalletLeaseLost`] if another generation has started.
    ///
    /// To be called on a transaction as its last statement: when this succeeds, no other generation
    /// can start before the transaction ends.
    pub(crate) fn renew<C: ConnectionTrait>(&self, connection: &C) -> Result<(), Error> {
        self.check()?;
        let res = block_on(connection.execute_raw(self.renewal()))?;
        self.renewed(res.rows_affected())
    }

    fn renewal(&self) -> Statement {
        stmt(
            &format!(
                "UPDATE {LEASE_TABLE} \
                 SET expires_at = clock_timestamp() + make_interval(secs => {LEASE_SECS}) \
                 WHERE generation = $1"
            ),
            vec![self.generation.into()],
        )
    }

    fn renewed(&self, rows: u64) -> Result<(), Error> {
        if rows == 0 {
            self.lost.store(true, Ordering::SeqCst);
        }
        self.check()
    }

    /// Let the wallet be opened again right away.
    fn release(&self) -> Statement {
        stmt(
            &format!("UPDATE {LEASE_TABLE} SET expires_at = NULL WHERE generation = $1"),
            vec![self.generation.into()],
        )
    }
}

/// End the current generation, whoever holds it, and leave the lease free.
pub(crate) fn take_over<C: ConnectionTrait>(connection: &C) -> Result<(), Error> {
    block_on(connection.execute_unprepared(&create_table()))?;
    block_on(connection.execute_unprepared(&format!(
        "INSERT INTO {LEASE_TABLE} (id, generation) VALUES (1, 1) \
         ON CONFLICT (id) DO UPDATE \
         SET generation = {LEASE_TABLE}.generation + 1, expires_at = NULL"
    )))?;
    Ok(())
}

/// Keeps a lease from expiring while the wallet is open, then releases it.
pub(crate) struct LeaseKeeper {
    lease: Arc<Lease>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LeaseKeeper {
    /// Keep `lease`, using `connection`, which must not be the one the wallet runs its
    /// transactions on as these can take long, every `interval`.
    pub(crate) fn start(
        lease: Lease,
        connection: DatabaseConnection,
        interval: Duration,
        logger: &Logger,
    ) -> Result<Self, Error> {
        let lease = Arc::new(lease);
        let (stop, stopped) = mpsc::channel();
        let (kept, logger) = (lease.clone(), logger.clone());
        let run = move |statement: Statement| {
            block_on(async {
                tokio::time::timeout(BACKGROUND_TIMEOUT, connection.execute_raw(statement)).await
            })
            .map_err(|_| s!("timed out"))
            .and_then(|res| res.map_err(|e| e.to_string()))
        };
        let thread = std::thread::Builder::new()
            .name(s!("rgb-lib-lease"))
            .spawn(move || {
                // nothing is ever sent: the channel is closed when it's time to stop
                while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(interval) {
                    match run(kept.renewal()) {
                        Ok(res) => {
                            if kept.renewed(res.rows_affected()).is_err() {
                                error!(logger, "The lease of the wallet has been lost");
                                return;
                            }
                        }
                        // whether it's still held will be known when the database is back
                        Err(e) => warn!(logger, "Cannot renew the lease of the wallet: {e}"),
                    }
                }
                if kept.check().is_ok()
                    && let Err(e) = run(kept.release())
                {
                    warn!(logger, "Cannot release the lease of the wallet: {e}");
                }
            })?;
        Ok(Self {
            lease,
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl std::ops::Deref for LeaseKeeper {
    type Target = Lease;

    fn deref(&self) -> &Lease {
        &self.lease
    }
}

impl Drop for LeaseKeeper {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            // so that the wallet can be opened again as soon as this returns
            let _ = thread.join();
        }
    }
}
