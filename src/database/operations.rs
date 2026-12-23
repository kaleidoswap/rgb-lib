//! The operations of a wallet whose database is in PostgreSQL.
//!
//! Each batch transfer and vanilla transaction the wallet saves gets an operation, with an ID that
//! never changes, in the same transaction. Before a TX of the wallet is broadcast, it's recorded in
//! a transaction of its own: the one with the changes to the wallet is only committed after, so if
//! that doesn't happen the operation is known to have been interrupted and can be resumed.

use sea_orm::{ActiveEnum, ConnectionTrait, DatabaseTransaction, QueryResult, TryGetable};

use super::*;
use crate::database::files::postgres::FILE_TABLE;
use crate::database::postgres::stmt;
use crate::wallet::{OperationBroadcast, WalletOperation};

/// The table holding the operations.
pub(crate) const OPERATION_TABLE: &str = "rgb_lib_wallet_operation";

/// The table holding the TXs that the wallet has broadcast, or has tried to.
pub(crate) const BROADCAST_TABLE: &str = "rgb_lib_wallet_broadcast";

/// What an operation was saved as.
#[derive(Clone, Copy)]
pub(crate) enum Record {
    BatchTransfer(i32),
    #[cfg(feature = "_online")]
    WalletTransaction(i32),
}

impl Record {
    /// The column referring to the record and its value.
    fn column(self) -> (&'static str, i32) {
        match self {
            Self::BatchTransfer(idx) => ("batch_transfer_idx", idx),
            #[cfg(feature = "_online")]
            Self::WalletTransaction(idx) => ("wallet_transaction_idx", idx),
        }
    }
}

/// An operation and, if there's one, its signed TX.
pub(crate) struct DbOperation {
    pub(crate) operation: WalletOperation,
    #[cfg(feature = "_online")]
    pub(crate) signed_tx: Option<Vec<u8>>,
}

fn broadcast_from_state(state: Option<String>) -> Result<OperationBroadcast, Error> {
    Ok(match state.as_deref() {
        None => OperationBroadcast::NotAttempted,
        Some("attempted") => OperationBroadcast::Attempted,
        Some("rejected") => OperationBroadcast::Rejected,
        Some("accepted") => OperationBroadcast::Accepted,
        Some(state) => {
            return Err(Error::Database {
                details: format!("invalid broadcast state {state:?} in the database"),
            });
        }
    })
}

/// Record that the network has accepted the TXs with the given IDs.
pub(crate) fn set_accepted(txn: &DatabaseTransaction, txids: &[String]) -> Result<(), Error> {
    for txid in txids {
        block_on(txn.execute_raw(stmt(
            &format!(
                "UPDATE {BROADCAST_TABLE} SET state = 'accepted', updated_at = $2 WHERE txid = $1"
            ),
            vec![txid.clone().into(), now().unix_timestamp().into()],
        )))?;
    }
    Ok(())
}

impl DbTxn {
    /// Save the operation of `record`, which has just been saved.
    pub(super) fn set_operation(&self, record: Record) -> Result<(), Error> {
        if self.files.is_none() {
            return Ok(());
        }
        let (column, idx) = record.column();
        block_on(self.inner().execute_raw(stmt(
            &format!("INSERT INTO {OPERATION_TABLE} ({column}, created_at) VALUES ($1, $2)"),
            vec![idx.into(), now().unix_timestamp().into()],
        )))?;
        Ok(())
    }

    /// Save the PSBT of the operation of `record`.
    #[cfg(feature = "_online")]
    pub(crate) fn set_operation_psbt(&self, record: Record, psbt: &Psbt) -> Result<(), Error> {
        self.update_operation(record, "psbt", psbt.serialize().into())
    }

    /// Have the operation of `record` use an ID given to it elsewhere.
    #[cfg(feature = "_online")]
    pub(crate) fn set_operation_id(&self, record: Record, operation_id: &str) -> Result<(), Error> {
        self.update_operation(record, "operation_id", operation_id.into())
    }

    #[cfg(feature = "_online")]
    fn update_operation(
        &self,
        record: Record,
        field: &str,
        value: sea_orm::Value,
    ) -> Result<(), Error> {
        if self.files.is_none() {
            return Ok(());
        }
        let (column, idx) = record.column();
        block_on(self.inner().execute_raw(stmt(
            &format!("UPDATE {OPERATION_TABLE} SET {field} = $2 WHERE {column} = $1"),
            vec![idx.into(), value],
        )))?;
        Ok(())
    }

    /// Record that the network has accepted the TX with ID `txid` once this transaction commits.
    #[cfg(feature = "_online")]
    pub(crate) fn broadcast_accepted(&self, txid: &str) {
        self.commit_work().accepted_txids.push(txid.to_string());
    }

    /// The operations, oldest first: all of them or the one with the given ID.
    pub(crate) fn get_operations(
        &self,
        operation_id: Option<&str>,
    ) -> Result<Vec<DbOperation>, Error> {
        let (filter, values) = match operation_id {
            Some(id) => ("WHERE o.operation_id = $1", vec![id.into()]),
            None => ("", vec![]),
        };
        // the TX of a send to the wallet itself is the one of both transfers, but only the outgoing
        // one broadcasts it
        block_on(self.inner().query_all_raw(stmt(
            &format!(
                "SELECT o.operation_id, o.batch_transfer_idx, o.psbt, o.created_at, \
                 COALESCE(b.txid, w.txid) AS txid, b.status, w.type AS vanilla_type, \
                 c.state, c.tx, \
                 COALESCE(b.status = {initiated} AND NOT b.incoming \
                     AND EXISTS (SELECT 1 FROM {FILE_TABLE} \
                         WHERE path = 'transfers/' || b.txid || '/signed.tx') \
                     AND NOT EXISTS (SELECT 1 FROM {FILE_TABLE} \
                         WHERE path = 'transfers/' || b.txid || '/send_cancelled'), \
                     false) AS end_started \
                 FROM {OPERATION_TABLE} o \
                 LEFT JOIN batch_transfer b ON b.idx = o.batch_transfer_idx \
                 LEFT JOIN wallet_transaction w ON w.idx = o.wallet_transaction_idx \
                 LEFT JOIN {BROADCAST_TABLE} c ON c.txid = COALESCE(b.txid, w.txid) \
                     AND NOT COALESCE(b.incoming, false) \
                 {filter} ORDER BY o.created_at, o.batch_transfer_idx, o.wallet_transaction_idx",
                initiated = TransferStatus::Initiated.to_value(),
            ),
            values,
        )))?
        .iter()
        .map(operation_from_row)
        .collect()
    }
}

fn operation_from_row(row: &QueryResult) -> Result<DbOperation, Error> {
    fn get<T: TryGetable>(row: &QueryResult, column: &str) -> Result<T, Error> {
        Ok(row.try_get("", column)?)
    }
    let transfer_status = get::<Option<i16>>(row, "status")?
        .map(|v| TransferStatus::try_from_value(&v))
        .transpose()?;
    let vanilla_type = get::<Option<i16>>(row, "vanilla_type")?
        .map(|v| WalletTransactionType::try_from_value(&v))
        .transpose()?;
    let broadcast = broadcast_from_state(get(row, "state")?)?;
    let failed = transfer_status == Some(TransferStatus::Failed);
    let interrupted =
        !failed && (broadcast == OperationBroadcast::Attempted || get::<bool>(row, "end_started")?);
    let psbt = get::<Option<Vec<u8>>>(row, "psbt")?
        .map(|bytes| Psbt::deserialize(&bytes))
        .transpose()
        .map_err(|e| Error::Database {
            details: format!("invalid PSBT in the database: {e}"),
        })?;
    Ok(DbOperation {
        operation: WalletOperation {
            operation_id: get(row, "operation_id")?,
            batch_transfer_idx: get(row, "batch_transfer_idx")?,
            vanilla_type,
            txid: get(row, "txid")?,
            psbt: psbt.map(|p| p.to_string()),
            transfer_status,
            broadcast,
            interrupted,
            created_at: get(row, "created_at")?,
        },
        #[cfg(feature = "_online")]
        signed_tx: get(row, "tx")?,
    })
}

#[cfg(feature = "_online")]
impl RgbLibDatabase {
    /// Commit the files that have changed and that the given TX is about to be broadcast, whatever
    /// happens to the transaction in progress.
    ///
    /// Returns how broadcasting it went the last time, [`OperationBroadcast::Attempted`] meaning
    /// that it's not known.
    pub(crate) fn begin_broadcast(&self, tx: &BdkTransaction) -> Result<OperationBroadcast, Error> {
        let Some(files) = &self.files else {
            return Ok(OperationBroadcast::NotAttempted);
        };
        let txid = tx.compute_txid().to_string();
        let tx_bytes = bdk_wallet::bitcoin::consensus::encode::serialize(tx);
        files.flush_with(|txn| {
            let previous = broadcast_state(txn, &txid)?;
            block_on(txn.execute_raw(stmt(
                &format!(
                    "INSERT INTO {BROADCAST_TABLE} (txid, tx, state, updated_at) \
                     VALUES ($1, $2, 'attempted', $3) ON CONFLICT (txid) DO UPDATE \
                     SET tx = excluded.tx, updated_at = excluded.updated_at, state = CASE \
                         WHEN {BROADCAST_TABLE}.state = 'accepted' THEN 'accepted' \
                         ELSE excluded.state END"
                ),
                vec![
                    txid.clone().into(),
                    tx_bytes.into(),
                    now().unix_timestamp().into(),
                ],
            )))?;
            Ok(previous)
        })
    }

    /// Commit that the TX with ID `txid` has been refused, so it's not on the network.
    pub(crate) fn broadcast_rejected(&self, txid: &str) -> Result<(), Error> {
        let Some(files) = &self.files else {
            return Ok(());
        };
        files.flush_with(|txn| {
            block_on(txn.execute_raw(stmt(
                &format!(
                    "UPDATE {BROADCAST_TABLE} SET state = 'rejected', updated_at = $2 \
                     WHERE txid = $1"
                ),
                vec![txid.into(), now().unix_timestamp().into()],
            )))?;
            Ok(())
        })
    }
}

impl RgbLibDatabase {
    /// How broadcasting the TX with ID `txid` went.
    pub(crate) fn get_broadcast(&self, txid: &str) -> Result<OperationBroadcast, Error> {
        match &self.files {
            Some(files) => broadcast_state(files.journal(), txid),
            None => Ok(OperationBroadcast::NotAttempted),
        }
    }
}

fn broadcast_state<C: ConnectionTrait>(
    connection: &C,
    txid: &str,
) -> Result<OperationBroadcast, Error> {
    let row = block_on(connection.query_one_raw(stmt(
        &format!("SELECT state FROM {BROADCAST_TABLE} WHERE txid = $1"),
        vec![txid.into()],
    )))?;
    broadcast_from_state(row.map(|r| r.try_get("", "state")).transpose()?)
}
