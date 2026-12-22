//! The operations the wallet relies on: indexes, upserts, reservations and rollbacks.

use super::*;

fn batch_transfer(status: TransferStatus) -> DbBatchTransferActMod {
    DbBatchTransferActMod {
        status: ActiveValue::Set(status),
        created_at: ActiveValue::Set(1),
        min_confirmations: ActiveValue::Set(1),
        incoming: ActiveValue::Set(false),
        ..Default::default()
    }
}

fn media(digest: &str) -> DbMediaActMod {
    DbMediaActMod {
        digest: ActiveValue::Set(digest.to_string()),
        mime: ActiveValue::Set(s!("text/plain")),
        ..Default::default()
    }
}

/// Indexes grow and are never reused, across reopenings too, and lists follow them.
fn indexes(store: TestStore) {
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    for idx in 1..=5 {
        let batch = batch_transfer(TransferStatus::Initiated);
        assert_eq!(txn.set_batch_transfer(batch).unwrap(), idx);
    }
    let last = txn.get_batch_transfer(5).unwrap().unwrap();
    txn.del_batch_transfer(&last).unwrap();
    txn.commit().unwrap();
    drop(db);

    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    let batch = batch_transfer(TransferStatus::Initiated);
    assert_eq!(txn.set_batch_transfer(batch).unwrap(), 6);
    // updating a row doesn't change its place in the lists
    #[cfg(feature = "_online")]
    {
        let mut first: DbBatchTransferActMod = txn.get_batch_transfer(1).unwrap().unwrap().into();
        first.status = ActiveValue::Set(TransferStatus::Failed);
        txn.update_batch_transfer(&mut first).unwrap();
    }
    txn.commit().unwrap();
    let txn = db.begin_transaction().unwrap();
    let batches = txn.iter_batch_transfers().unwrap();
    let idxs: Vec<_> = batches.iter().map(|b| b.idx).collect();
    assert_eq!(idxs, [1, 2, 3, 4, 6]);
    #[cfg(feature = "_online")]
    assert_eq!(batches[0].status, TransferStatus::Failed);
}

/// A TXO already stored keeps its index, and only its `exists` flag and amount are updated.
#[cfg(feature = "_online")]
fn txo_upserts(store: TestStore) {
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    let txo = |exists: bool, btc_amount: &str, spent: bool| DbTxoActMod {
        txid: ActiveValue::Set(s!("aa")),
        vout: ActiveValue::Set(u32::MAX),
        btc_amount: ActiveValue::Set(btc_amount.to_string()),
        spent: ActiveValue::Set(spent),
        exists: ActiveValue::Set(exists),
        pending_witness: ActiveValue::Set(false),
        ..Default::default()
    };
    let idx = txn.set_txo(txo(false, "0", false)).unwrap();
    for (update, exists, btc_amount) in [
        // nothing to update
        (txo(false, "0", true), false, "0"),
        (txo(false, "1000", true), false, "1000"),
        (txo(true, "0", true), true, "1000"),
        (txo(false, "0", true), true, "1000"),
        (txo(true, "2000", true), true, "2000"),
    ] {
        assert_eq!(txn.set_txo(update).unwrap(), idx);
        let stored = txn.iter_txos().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            (stored[0].exists, stored[0].btc_amount.as_str()),
            (exists, btc_amount)
        );
        assert!(!stored[0].spent);
    }
    txn.commit().unwrap();
}

/// Watching a script again is fine.
fn witness_script_upserts(store: TestStore) {
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    for _ in 0..2 {
        txn.set_pending_witness_script(DbPendingWitnessScriptActMod {
            script: ActiveValue::Set(s!("5120aa")),
            ..Default::default()
        })
        .unwrap();
    }
    let count = block_on(PendingWitnessScript::find().all(txn.inner())).unwrap();
    assert_eq!(count.len(), 1);
    txn.commit().unwrap();
}

#[cfg(feature = "_online")]
fn reserved(txid: &str, vout: u32, batch_transfer_idx: Option<i32>) -> DbReservedTxoActMod {
    DbReservedTxoActMod {
        txid: ActiveValue::Set(txid.to_string()),
        vout: ActiveValue::Set(vout),
        reserved_for_vanilla: ActiveValue::Set(None),
        reserved_for_colored: ActiveValue::Set(batch_transfer_idx),
        ..Default::default()
    }
}

/// A TXO is reserved once, for something, and released with what it's reserved for.
#[cfg(feature = "_online")]
fn reservations(store: TestStore) {
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    let idx = txn
        .set_batch_transfer(batch_transfer(TransferStatus::Initiated))
        .unwrap();
    let other_idx = txn
        .set_batch_transfer(batch_transfer(TransferStatus::Initiated))
        .unwrap();
    txn.set_reserved_txos(vec![
        reserved("aa", 0, Some(idx)),
        reserved("aa", u32::MAX, Some(idx)),
        reserved("bb", 0, Some(other_idx)),
    ])
    .unwrap();
    txn.commit().unwrap();
    drop(db);

    // the reservations are still there after a restart
    let db = store.open();
    // already reserved, reserved for nothing, reserved for a missing transfer
    for refused in [
        reserved("aa", u32::MAX, Some(other_idx)),
        reserved("cc", 0, None),
        reserved("cc", 0, Some(1000)),
    ] {
        let txn = db.begin_transaction().unwrap();
        let res = txn.set_reserved_txos(vec![refused]);
        assert_matches!(res, Err(Error::Database { .. }));
    }

    let txn = db.begin_transaction().unwrap();
    let vouts = |txn: &DbTxn| -> Vec<(String, u32)> {
        let reserved = txn.iter_reserved_txos().unwrap();
        reserved.into_iter().map(|r| (r.txid, r.vout)).collect()
    };
    assert_eq!(
        vouts(&txn),
        [(s!("aa"), 0), (s!("aa"), u32::MAX), (s!("bb"), 0)]
    );
    txn.del_colored_reserved_txos_by_outpoints(&[Outpoint {
        txid: s!("aa"),
        vout: u32::MAX,
    }])
    .unwrap();
    assert_eq!(vouts(&txn), [(s!("aa"), 0), (s!("bb"), 0)]);
    txn.del_reserved_txos_for_batch_transfer(idx).unwrap();
    assert_eq!(vouts(&txn), [(s!("bb"), 0)]);
    let batch = txn.get_batch_transfer(other_idx).unwrap().unwrap();
    txn.del_batch_transfer(&batch).unwrap();
    assert!(vouts(&txn).is_empty());
    txn.commit().unwrap();
}

/// Nothing is kept of a transaction that fails midway, and the database can still be used.
fn rollback_on_error(store: TestStore) {
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    txn.set_media(media("kept")).unwrap();
    txn.commit().unwrap();

    let failing = || -> Result<(), Error> {
        let txn = db.begin_transaction()?;
        txn.set_media(media("lost"))?;
        txn.set_batch_transfer(batch_transfer(TransferStatus::Initiated))?;
        // not unique
        txn.set_media(media("kept"))?;
        txn.commit()
    };
    let res = failing();
    assert_matches!(res, Err(Error::Database { .. }));

    for reopen in [false, true] {
        let reopened = reopen.then(|| store.open());
        let txn = reopened
            .as_ref()
            .unwrap_or(&db)
            .begin_transaction()
            .unwrap();
        let digests: Vec<_> = txn
            .iter_media()
            .unwrap()
            .into_iter()
            .map(|m| m.digest)
            .collect();
        assert_eq!(digests, ["kept"]);
        assert!(txn.iter_batch_transfers().unwrap().is_empty());
    }
}

/// Details chosen by an issuer never prevent an asset from being saved, even if they have a NUL,
/// which PostgreSQL can't store.
fn details_with_nul(store: TestStore) {
    #[cfg(feature = "postgres")]
    let expected = match store {
        TestStore::Sqlite(_) => "a\0b",
        TestStore::Postgres(_) => "a\u{FFFD}b",
    };
    #[cfg(not(feature = "postgres"))]
    let expected = "a\0b";
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    let asset_idx = txn
        .set_asset(DbAssetActMod {
            id: ActiveValue::Set(s!("rgb:asset")),
            schema: ActiveValue::Set(AssetSchema::Uda),
            added_at: ActiveValue::Set(1),
            details: ActiveValue::Set(Some(s!("a\0b"))),
            initial_supply: ActiveValue::Set(s!("1")),
            name: ActiveValue::Set(s!("name")),
            precision: ActiveValue::Set(0),
            timestamp: ActiveValue::Set(1),
            ..Default::default()
        })
        .unwrap();
    txn.set_token(DbTokenActMod {
        asset_idx: ActiveValue::Set(asset_idx),
        index: ActiveValue::Set(0),
        details: ActiveValue::Set(Some(s!("a\0b"))),
        embedded_media: ActiveValue::Set(false),
        reserves: ActiveValue::Set(false),
        ..Default::default()
    })
    .unwrap();
    txn.commit().unwrap();

    let txn = db.begin_transaction().unwrap();
    assert_eq!(
        txn.iter_assets().unwrap()[0].details.as_deref(),
        Some(expected)
    );
    assert_eq!(
        txn.iter_tokens().unwrap()[0].details.as_deref(),
        Some(expected)
    );
}

/// A savepoint that fails because of the database leaves the rest of the transaction usable.
#[cfg(feature = "_online")]
fn savepoint_database_error(store: TestStore) {
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    txn.set_media(media("kept")).unwrap();
    let res = txn.with_savepoint(|txn| {
        txn.set_media(media("lost"))?;
        txn.set_media(media("kept"))
    });
    assert_matches!(res, Err(Error::Database { .. }));
    txn.set_media(media("after")).unwrap();
    txn.commit().unwrap();

    let txn = db.begin_transaction().unwrap();
    let digests: Vec<_> = txn
        .iter_media()
        .unwrap()
        .into_iter()
        .map(|m| m.digest)
        .collect();
    assert_eq!(digests, ["kept", "after"]);
}

/// PostgreSQL rolls back a transaction with a failed statement even when it's committed: that must
/// not pass for a commit.
#[cfg(feature = "postgres")]
#[test]
fn commit_after_ignored_error_on_postgres() {
    let store = TestStore::postgres();
    let db = store.open();
    let txn = db.begin_transaction().unwrap();
    txn.set_media(media("lost")).unwrap();
    txn.set_media(media("lost")).unwrap_err();
    let committed = Arc::new(AtomicBool::new(false));
    let flag = committed.clone();
    txn.on_commit(move || flag.store(true, Ordering::Relaxed));
    let res = txn.commit();
    assert_matches!(res, Err(Error::Database { .. }));
    assert!(!committed.load(Ordering::Relaxed));

    // the connection is usable again
    let txn = db.begin_transaction().unwrap();
    assert!(txn.iter_media().unwrap().is_empty());
    txn.commit().unwrap();
}

backend_tests!(
    indexes,
    #[cfg(feature = "_online")]
    txo_upserts,
    witness_script_upserts,
    #[cfg(feature = "_online")]
    reservations,
    rollback_on_error,
    details_with_nul,
    #[cfg(feature = "_online")]
    savepoint_database_error,
);
