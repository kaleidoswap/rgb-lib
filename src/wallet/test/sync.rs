use super::*;

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn fail() {
    initialize();

    // === offline tests

    let mut offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };
    let result = offline_party.wallet.sync(
        Online { id: 0 },
        SyncOptions {
            keychain: SyncKeychain::Colored,
            strategy: SyncStrategy::FastSync,
        },
    );
    assert_matches!(result, Err(Error::Offline));

    // === online tests

    let sync_options = SyncOptions {
        keychain: SyncKeychain::Colored,
        strategy: SyncStrategy::FastSync,
    };

    // wallets
    let mut party = get_funded_party!();

    // sync input params
    // - check online is correct
    let wrong_online = Online { id: 1 };
    let good_online = party.online;
    party.online = wrong_online;
    let result = party.sync_result(sync_options);
    party.online = good_online;
    assert!(matches!(result, Err(Error::CannotChangeOnline)));
}

/// Sync reconciles rgb-lib's Txo table downward: a row that rgb-lib holds as
/// `exists=true && spent=false && pending_witness=false` but whose outpoint is
/// not in BDK's `list_unspent` after sync gets marked spent.
///
/// Simulates the divergence reported in production where an out-of-band
/// event (snapshot restore, manual edit, second process) left rgb-lib's DB
/// claiming a UTXO that BDK no longer indexes.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn sync_marks_orphan_txo_spent() {
    initialize();

    let mut wallet = get_test_wallet(false, None);
    let online = wallet.go_online(test_go_online_options(None)).unwrap();

    // Insert an orphan Txo row: rgb-lib's DB claims this outpoint is on-chain
    // and unspent, but BDK has no record of it. This is shape-equivalent to a
    // post-restore stale row.
    let orphan_outpoint = Outpoint {
        txid: FAKE_TXID.to_string(),
        vout: 0,
    };
    let orphan = DbTxoActMod {
        idx: ActiveValue::NotSet,
        txid: ActiveValue::Set(orphan_outpoint.txid.clone()),
        vout: ActiveValue::Set(orphan_outpoint.vout),
        btc_amount: ActiveValue::Set(s!("2000")),
        spent: ActiveValue::Set(false),
        exists: ActiveValue::Set(true),
        pending_witness: ActiveValue::Set(false),
    };
    let txn = wallet.database().begin_transaction().unwrap();
    txn.set_txo(orphan).unwrap();
    txn.commit().unwrap();

    // Sanity: row is present, unspent
    let txn = wallet.database().begin_transaction().unwrap();
    let before = txn.get_txo(&orphan_outpoint).unwrap().expect("orphan row");
    txn.commit().unwrap();
    assert!(!before.spent);
    assert!(before.exists);

    // Sync the colored keychain. The reconcile pass should detect the
    // disagreement and mark the orphan row spent.
    wallet
        .sync(
            online,
            SyncOptions {
                keychain: SyncKeychain::Colored,
                strategy: SyncStrategy::FastSync,
            },
        )
        .unwrap();

    let txn = wallet.database().begin_transaction().unwrap();
    let after = txn.get_txo(&orphan_outpoint).unwrap().expect("orphan row");
    txn.commit().unwrap();
    assert!(
        after.spent,
        "sync should mark Txo spent when BDK no longer holds it as unspent"
    );
}

/// A `pending_witness` row whose receive is no longer pending (here: none at
/// all) loses the flag in the pending witness reconcile, after which the orphan
/// reconcile marks it spent, as BDK doesn't hold it. Rows of pending receives
/// keep the flag and are skipped (covered by the witness receive tests).
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn sync_clears_orphan_pending_witness_txos() {
    initialize();

    let mut wallet = get_test_wallet(false, None);
    let online = wallet.go_online(test_go_online_options(None)).unwrap();

    let pending_outpoint = Outpoint {
        txid: FAKE_TXID.to_string(),
        vout: 1,
    };
    let pending = DbTxoActMod {
        idx: ActiveValue::NotSet,
        txid: ActiveValue::Set(pending_outpoint.txid.clone()),
        vout: ActiveValue::Set(pending_outpoint.vout),
        btc_amount: ActiveValue::Set(s!("2000")),
        spent: ActiveValue::Set(false),
        exists: ActiveValue::Set(true),
        pending_witness: ActiveValue::Set(true),
    };
    let txn = wallet.database().begin_transaction().unwrap();
    txn.set_txo(pending).unwrap();
    txn.commit().unwrap();

    wallet
        .sync(
            online,
            SyncOptions {
                keychain: SyncKeychain::Colored,
                strategy: SyncStrategy::FastSync,
            },
        )
        .unwrap();

    let txn = wallet.database().begin_transaction().unwrap();
    let after = txn
        .get_txo(&pending_outpoint)
        .unwrap()
        .expect("pending row");
    txn.commit().unwrap();
    assert!(
        !after.pending_witness,
        "the flag of a pending witness row without a pending receive must be cleared"
    );
    assert!(
        after.spent,
        "an orphan row BDK doesn't hold must be marked spent"
    );
}

/// `exists=false` rows represent UTXOs the wallet has issued (e.g. change of an
/// unconfirmed broadcast) but BDK has not yet observed on-chain. The reconcile
/// pass must skip these — they are not "missing", they are "not yet visible".
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn sync_skips_unobserved_txos() {
    initialize();

    let mut wallet = get_test_wallet(false, None);
    let online = wallet.go_online(test_go_online_options(None)).unwrap();

    let unobserved_outpoint = Outpoint {
        txid: FAKE_TXID.to_string(),
        vout: 2,
    };
    // exists=false placeholder
    let unobserved = DbTxoActMod {
        idx: ActiveValue::NotSet,
        txid: ActiveValue::Set(unobserved_outpoint.txid.clone()),
        vout: ActiveValue::Set(unobserved_outpoint.vout),
        btc_amount: ActiveValue::Set(s!("2000")),
        spent: ActiveValue::Set(false),
        exists: ActiveValue::Set(false),
        pending_witness: ActiveValue::Set(false),
    };
    let txn = wallet.database().begin_transaction().unwrap();
    txn.set_txo(unobserved).unwrap();
    txn.commit().unwrap();

    wallet
        .sync(
            online,
            SyncOptions {
                keychain: SyncKeychain::Colored,
                strategy: SyncStrategy::FastSync,
            },
        )
        .unwrap();

    let txn = wallet.database().begin_transaction().unwrap();
    let after = txn
        .get_txo(&unobserved_outpoint)
        .unwrap()
        .expect("unobserved row");
    txn.commit().unwrap();
    assert!(
        !after.spent,
        "exists=false rows must not be marked spent by the reconcile pass"
    );
}

/// End-to-end reproduction of the production divergence scenario.
///
/// Performs a real RGB issuance + send (so the consumed UTXO is observed by
/// both BDK and rgb-lib), then manually flips the input row's `spent` flag
/// back to false — the shape of the `apply-new-ifa-asset.sh` snapshot-restore
/// described in the bug report. The next `sync` call must heal the row.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn sync_reconciles_after_simulated_snapshot_restore() {
    initialize();

    let amount: u64 = 66;

    // sender + receiver
    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    // issue, then send
    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data.recipient_id.clone(),
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
        }],
    )]);
    party.send(recipient_map, FEE_RATE, None);

    // mine + refresh until settled, so BDK and rgb-lib agree on the spent set
    rcv_party.wait_for_refresh(None);
    party.wait_for_refresh(Some(&asset.asset_id));
    mine(false);
    rcv_party.wait_for_refresh(None);
    party.wait_for_refresh(Some(&asset.asset_id));

    // pick an input that was actually consumed by the send
    let spent_input = party
        .db_txos()
        .into_iter()
        .find(|t| t.spent && t.exists && !t.pending_witness)
        .expect("send should have produced at least one spent input");

    // simulate the snapshot-restore: reset spent=false in rgb-lib's DB while
    // BDK continues to know the UTXO is gone from list_unspent
    {
        let txn = party.wlt().database().begin_transaction().unwrap();
        let mut active: DbTxoActMod = spent_input.clone().into();
        active.spent = ActiveValue::Set(false);
        txn.update_txo(active).unwrap();
        txn.commit().unwrap();
    }
    let mid = party.db_txo(&spent_input.outpoint()).expect("row exists");
    assert!(
        !mid.spent,
        "precondition: rgb-lib's DB now lies about this UTXO being unspent"
    );

    // sync — reconcile pass should heal the row
    party.sync(SyncOptions {
        keychain: SyncKeychain::Colored,
        strategy: SyncStrategy::FastSync,
    });

    let healed = party
        .db_txo(&spent_input.outpoint())
        .expect("row still exists");
    assert!(
        healed.spent,
        "sync_wallet should re-mark the diverged Txo spent (production case)"
    );
}

/// The payer replaces (RBF) a TX paying a colored address after the wallet synced it, and the
/// replacement pays elsewhere: the wallet drops the output the replaced TX paid.
#[cfg(feature = "electrum")]
#[test]
#[serial]
fn receive_replaced_by_tx_paying_elsewhere() {
    let (mut party, received, _) = received_then_replaced(false);

    assert!(party.listed_utxo(&received).is_none());
    // the colored balance, which comes from the BDK wallet, does not count it either
    let listed_sats: u64 = party
        .list_unspents(false)
        .iter()
        .filter(|u| u.utxo.colorable && u.utxo.exists)
        .map(|u| u.utxo.btc_amount)
        .sum();
    assert_eq!(party.get_btc_balance().colored.future, listed_sats);
    party.go_online_result(false, None).unwrap();
}

/// The replacement pays the same colored address: the wallet drops the replaced output and keeps
/// the new one.
#[cfg(feature = "electrum")]
#[test]
#[serial]
fn receive_replaced_by_tx_paying_same_address() {
    let (mut party, received, replacement) = received_then_replaced(true);

    assert!(party.listed_utxo(&received).is_none());
    let new = Outpoint {
        txid: replacement,
        vout: 0,
    };
    let utxo = party.listed_utxo(&new).expect("the replacement's output");
    assert!(utxo.exists);
    party.go_online_result(false, None).unwrap();
}

/// A sync with an indexer not reporting an unconfirmed TX the wallet broadcast keeps the TX and
/// its UTXOs: only the unconfirmed TXs paying the wallet from outside are expected to be reported,
/// as a sync right after a broadcast can run before the indexer reports the TX.
#[cfg(feature = "electrum")]
#[test]
#[serial]
fn own_tx_not_reported_kept() {
    initialize();
    let mut party = get_funded_noutxo_party!();
    // a TX spending from the vanilla keychain and paying the colored one
    party.create_utxos_default();
    let created: Vec<Outpoint> = party
        .list_unspents(false)
        .into_iter()
        .filter(|u| u.utxo.colorable)
        .map(|u| u.utxo.outpoint)
        .collect();
    let txid = created.first().expect("the created UTXOs").txid.clone();

    // the wallet moves to an indexer whose node, relaying blocks only, never gets the TX
    assert_eq!(get_tx_confirmations(ELECTRUM_BLOCKSONLY_URL, &txid), None);
    party.online = party.go_online(false, Some(ELECTRUM_BLOCKSONLY_URL));
    party.sync_keychains(SyncStrategy::FastSync);
    party.sync_keychains(SyncStrategy::FullSync);
    assert!(party.list_transactions().iter().any(|t| t.txid == txid));
    for outpoint in created {
        assert!(party.listed_utxo(&outpoint).expect("still listed").exists);
    }
}

/// The TX of a witness receive is not reported by the indexer anymore before confirming, then is
/// reported again: a fast sync sees it again and its UTXO exists again.
#[cfg(feature = "electrum")]
#[test]
#[serial]
fn receive_tx_reported_again() {
    initialize();
    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();
    let asset = party.issue_asset_nia(None);

    // the recipient accepts the consignment and sees the unconfirmed TX paying the receive
    let receive_data = rcv_party.witness_receive();
    let txid = party.send_retry(&witness_recipient_map(
        &asset.asset_id,
        &receive_data,
        Assignment::Fungible(AMOUNT),
        1000,
    ));
    rcv_party.wait_for_refresh(None);
    let synced = || {
        rcv_party.sync_keychains(SyncStrategy::FastSync);
        rcv_party.listed_utxo_of_tx(&txid).unwrap().exists
    };
    assert!(wait_for_function(synced, 30, 500));

    // the wallet moves to an indexer whose node, relaying blocks only, never gets the TX. The
    // consistency check is skipped not to do its full scan, as the wallet fast syncs on its own
    assert_eq!(get_tx_confirmations(ELECTRUM_BLOCKSONLY_URL, &txid), None);
    rcv_party.online = rcv_party.go_online(true, Some(ELECTRUM_BLOCKSONLY_URL));
    rcv_party.sync_keychains(SyncStrategy::FastSync);
    assert!(!rcv_party.listed_utxo_of_tx(&txid).unwrap().exists);

    // back on the indexer reporting the TX
    rcv_party.online = rcv_party.go_online(true, None);
    let seen_again = || {
        rcv_party.sync_keychains(SyncStrategy::FastSync);
        rcv_party.listed_utxo_of_tx(&txid).unwrap().exists
    };
    assert!(wait_for_function(seen_again, 30, 1000));
}
