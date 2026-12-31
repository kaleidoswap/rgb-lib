use super::*;

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn success() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    // wallets
    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();

    // create 1 UTXO and send the rest
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);

    // issue
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    // prepare PSBT
    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let mut psbt_copy = psbt.clone();
    assert!(
        !psbt
            .unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
    );
    assert!(psbt.proprietary.is_empty());

    // color PSBT
    assert_eq!(psbt.unsigned_tx.input.len(), 1);
    let mut output_map = HashMap::new();
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    let vout = output.0 as u32;
    output_map.insert(vout, AMOUNT); // sending AMOUNT since color_psbt doesn't support change
    let asset_coloring_info = AssetColoringInfo {
        output_map,
        static_blinding: Some(blinding),
    };
    let asset_info_map: HashMap<ContractId, AssetColoringInfo> = HashMap::from_iter([(
        ContractId::from_str(&asset.asset_id).unwrap(),
        asset_coloring_info,
    )]);
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };
    let (fascia, beneficiaries) = party_send
        .wallet
        .color_psbt(&mut psbt, coloring_info.clone())
        .unwrap();

    // check PSBT
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
    );
    // unlike upstream, the fork keeps the RGB data once committed: a counterparty finalizing a
    // staged PSBT rebuilds the fascia from them
    assert!(!psbt.proprietary.is_empty());
    let vout = vout + 1;

    // check fascia
    assert_eq!(fascia.bundles().len(), 1);
    let (_cid, bundle) = fascia.bundles().iter().next().unwrap();
    let im_keys = bundle.input_map.keys();
    assert_eq!(im_keys.len(), 1);
    let mut transitions = bundle.known_transitions.iter().map(|kt| &kt.transition);
    assert_eq!(transitions.len(), 1);
    let transition = transitions.next().unwrap();
    let assignments = &transition.assignments;
    assert_eq!(assignments.len(), 1);
    let (_, fungible) = assignments.iter().next().unwrap();
    let fungible = fungible.as_fungible();
    assert_eq!(fungible.len(), 1);
    let fungible = fungible.first().unwrap();
    let (seal, state) = fungible.as_revealed().unwrap();
    assert_eq!(seal.txid, TxPtr::WitnessTx);
    assert_eq!(seal.vout.into_u32(), vout);
    assert_eq!(seal.blinding, blinding);
    assert_eq!(state.as_u64(), AMOUNT);

    // check beneficiaries
    assert_eq!(beneficiaries.len(), 1);
    let (_cid, seals) = beneficiaries.first_key_value().unwrap();
    let seal = match seals.first().unwrap() {
        BuilderSeal::Revealed(r) => r,
        BuilderSeal::Concealed(_) => panic!("revealed expected"),
    };
    assert_eq!(seal.txid, TxPtr::WitnessTx);
    assert_eq!(seal.vout.into_u32(), vout);
    assert_eq!(seal.blinding, blinding);

    // color PSBT and consume
    let transfers = party_send
        .wallet
        .color_psbt_and_consume(&mut psbt_copy, coloring_info)
        .unwrap();

    // check that the two color_psbt* methods produce matching PSBTs (no additional changes)
    assert_eq!(psbt, psbt_copy);

    // save consignment to file
    let txid = psbt_copy.unsigned_tx.compute_txid().to_string();
    let transfers_dir = party_send.wallet.get_transfers_dir().join(&txid);
    let consignment_path = transfers_dir.join(CONSIGNMENT_FILE.as_str());
    std::fs::create_dir_all(&transfers_dir).unwrap();
    assert_eq!(transfers.len(), 1);
    transfers
        .first()
        .unwrap()
        .save_file(&consignment_path)
        .unwrap();
    files::changed(&consignment_path);

    // the invoice must be reserved on the proxy before a consignment can be posted
    let recipient_pk = hex::encode(gen_ed25519().verifying_key().to_bytes());
    let proxy_client = get_proxy_client(Some(PROXY_URL));
    proxy_client
        .prepare_invoice(
            &invoice_id(&txid, &recipient_pk),
            &(now().unix_timestamp() + 3600).to_string(),
            &recipient_pk,
            1,
            None,
        )
        .unwrap();
    post_test_consignment(
        &proxy_client,
        &txid,
        &recipient_pk,
        &consignment_path,
        FAKE_HASH,
    );

    // accept transfer
    let (consignment, assignments, _) = recv_party
        .wallet
        .accept_transfer_consignment(
            recv_party.online,
            consignment_path,
            txid.clone(),
            vout,
            blinding,
        )
        .unwrap();
    assert_eq!(consignment.contract_id().to_string(), asset.asset_id);
    assert_eq!(assignments, vec![Assignment::Fungible(AMOUNT)]);

    // consume fascia
    party_send.wallet.consume_fascia(fascia, None).unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn list_unspents_vanilla_success() {
    initialize();

    // wallets
    let mut party = get_empty_party!();

    // no unspents
    let bak_info_before = party.db_backup_info_opt();
    assert!(bak_info_before.is_none());
    let unspent_list = party.list_unspents_vanilla(None);
    let bak_info_after = party.db_backup_info_opt();
    assert!(bak_info_after.is_none());
    assert_eq!(unspent_list.len(), 0);

    let _guard = stop_mining();

    send_to_address(party.get_address());

    // one unspent, no confirmations
    let unspent_list = party.list_unspents_vanilla(None);
    assert_eq!(unspent_list.len(), 0);
    let unspent_list = party.list_unspents_vanilla(Some(0));
    assert_eq!(unspent_list.len(), 1);

    drop(_guard);
    mine(false);

    // one unspent, 1 confirmation
    let unspent_list = party.list_unspents_vanilla(None);
    assert_eq!(unspent_list.len(), 1);
    let unspent_list = party.list_unspents_vanilla(Some(0));
    assert_eq!(unspent_list.len(), 1);

    party.create_utxos_default();

    // one unspent (change), colored unspents not listed
    mine(false);
    let unspent_list = party.list_unspents_vanilla(None);
    assert_eq!(unspent_list.len(), 1);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn list_unspents_vanilla_skip_sync() {
    initialize();

    let mut party = get_empty_party!();

    fund_wallet(party.get_address());

    // no unspents if skipping sync
    let unspents = party
        .wallet
        .list_unspents_vanilla(party.online, MIN_CONFIRMATIONS, true)
        .unwrap();
    assert_eq!(unspents.len(), 0);

    // 1 unspent after manually syncing
    party
        .wallet
        .sync(
            party.online,
            SyncOptions {
                keychain: SyncKeychain::Vanilla {
                    lookback: INDEXER_SYNC_LOOKBACK as u32,
                },
                strategy: SyncStrategy::FastSync,
            },
        )
        .unwrap();
    let unspents = party
        .wallet
        .list_unspents_vanilla(party.online, MIN_CONFIRMATIONS, true)
        .unwrap();
    assert_eq!(unspents.len(), 1);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn save_new_asset_success() {
    initialize();
    let asset_amount: u64 = 66;

    // wallets
    let mut party = get_funded_party!();
    let mut rcv_party = get_empty_party!();

    // NIA
    let nia_asset = party.issue_asset_nia(None);
    party.check_save_new_asset(
        &mut rcv_party,
        &nia_asset.asset_id,
        Assignment::Fungible(asset_amount),
    );
    assert!(rcv_party.db_check_asset_exists(&nia_asset.asset_id).is_ok());
    let asset_model = rcv_party.db_asset(&nia_asset.asset_id);
    assert_eq!(asset_model.id, nia_asset.asset_id);
    assert_eq!(asset_model.initial_supply, AMOUNT.to_string());
    assert_eq!(asset_model.name, NAME);
    assert_eq!(asset_model.precision, PRECISION);
    assert_eq!(asset_model.ticker.unwrap(), TICKER);
    assert_eq!(asset_model.schema, AssetSchema::Nia);

    // CFA
    let cfa_asset = party.issue_asset_cfa(None, None);
    party.check_save_new_asset(
        &mut rcv_party,
        &cfa_asset.asset_id,
        Assignment::Fungible(asset_amount),
    );
    assert!(rcv_party.db_check_asset_exists(&cfa_asset.asset_id).is_ok());
    let asset_model = rcv_party.db_asset(&cfa_asset.asset_id);
    assert_eq!(asset_model.id, cfa_asset.asset_id);
    assert_eq!(asset_model.initial_supply, AMOUNT.to_string());
    assert_eq!(asset_model.name, NAME);
    assert_eq!(asset_model.precision, PRECISION);
    assert!(asset_model.ticker.is_none());
    assert_eq!(asset_model.schema, AssetSchema::Cfa);

    // UDA
    let image_str = ["tests", "qrcode.png"].join(MAIN_SEPARATOR_STR);
    let uda_asset =
        party.issue_asset_uda(Some(DETAILS), Some(FILE_STR), vec![&image_str, FILE_STR]);
    party.create_utxos(false, None, None, FEE_RATE, None);
    party.check_save_new_asset(&mut rcv_party, &uda_asset.asset_id, Assignment::NonFungible);
    assert!(rcv_party.db_check_asset_exists(&uda_asset.asset_id).is_ok());
    let asset_model = rcv_party.db_asset(&uda_asset.asset_id);
    assert_eq!(asset_model.id, uda_asset.asset_id);
    assert_eq!(asset_model.initial_supply, 1.to_string());
    assert_eq!(asset_model.name, NAME);
    assert_eq!(asset_model.precision, PRECISION);
    assert_eq!(asset_model.ticker.unwrap(), TICKER);
    assert_eq!(asset_model.schema, AssetSchema::Uda);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_uda() {
    initialize();

    let nonce = 42u64;

    // wallets
    let mut party_send = get_funded_noutxo_party!();

    // create 1 UTXO and send the rest
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    let mut recv_party = get_empty_party!();
    party_send.send_btc(&recv_party.get_address(), 99_998_200);

    // issue
    let asset = party_send.issue_asset_uda(None, None, vec![]);

    // create a custom BDK wallet with p2wpkh descriptor to avoid p2tr outputs,
    // so that the OP_RETURN is appended at the end
    let mnemonic = Mnemonic::parse_in(
        Language::English,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    let xprv = Xpriv::new_master(BdkNetwork::Regtest, &mnemonic.to_seed("")).unwrap();
    let custom_bdk_wallet =
        BdkWallet::create(format!("wpkh({xprv}/0/*)"), format!("wpkh({xprv}/1/*)"))
            .network(BdkNetwork::Regtest)
            .create_wallet_no_persist()
            .unwrap();
    let p2wpkh_addr = custom_bdk_wallet
        .peek_address(KeychainKind::External, 0)
        .address;

    // prepare PSBT: drain all wallet UTXOs to the p2wpkh address (no p2tr outputs, no change)
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .drain_wallet()
        .drain_to(p2wpkh_addr.script_pubkey())
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    assert!(
        !psbt
            .unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
    );
    assert!(psbt.proprietary.is_empty());

    // color PSBT
    assert_eq!(psbt.unsigned_tx.input.len(), 1);
    let mut output_map = HashMap::new();
    output_map.insert(0u32, 1u64); // UDA: assign to vout 0, amount 1
    let asset_coloring_info = AssetColoringInfo {
        output_map,
        static_blinding: None,
    };
    let asset_info_map: HashMap<ContractId, AssetColoringInfo> = HashMap::from_iter([(
        ContractId::from_str(&asset.asset_id).unwrap(),
        asset_coloring_info,
    )]);
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: None,
        nonce: Some(nonce),
    };
    let (fascia, beneficiaries) = party_send
        .wallet
        .color_psbt(&mut psbt, coloring_info)
        .unwrap();

    // check PSBT: OP_RETURN is appended at the end
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
    );
    // unlike upstream, the fork keeps the RGB data once committed: a counterparty finalizing a
    // staged PSBT rebuilds the fascia from them
    assert!(!psbt.proprietary.is_empty());
    assert!(
        psbt.unsigned_tx
            .output
            .last()
            .unwrap()
            .script_pubkey
            .is_op_return()
    );

    // check fascia
    assert_eq!(fascia.bundles().len(), 1);
    let (_cid, bundle) = fascia.bundles().iter().next().unwrap();
    let im_keys = bundle.input_map.keys();
    assert_eq!(im_keys.len(), 1);
    let mut transitions = bundle.known_transitions.iter().map(|kt| &kt.transition);
    assert_eq!(transitions.len(), 1);
    let transition = transitions.next().unwrap();
    let assignments = &transition.assignments;
    assert_eq!(assignments.len(), 1);
    let (_, structured) = assignments.iter().next().unwrap();
    let structured = structured.as_structured();
    assert_eq!(structured.len(), 1);
    let seal = structured.first().unwrap().revealed_seal().unwrap();
    assert_eq!(seal.txid, TxPtr::WitnessTx);
    assert_eq!(seal.vout.into_u32(), 0);

    // check beneficiaries
    assert_eq!(beneficiaries.len(), 1);
    let (_cid, seals) = beneficiaries.first_key_value().unwrap();
    let seal = match seals.first().unwrap() {
        BuilderSeal::Revealed(r) => r,
        BuilderSeal::Concealed(_) => panic!("revealed expected"),
    };
    assert_eq!(seal.txid, TxPtr::WitnessTx);
    assert_eq!(seal.vout.into_u32(), 0);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_fail() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    // wallets
    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();

    // create 1 UTXO and send the rest
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);

    // issue
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    // prepare PSBT
    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();

    // prepare coloring data
    assert_eq!(psbt.unsigned_tx.input.len(), 1);
    let mut output_map = HashMap::new();
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    output_map.insert(output.0 as u32, AMOUNT);

    // wrong contract ID
    let fake_cid = "rgb:Ar4ouaLv-b7f7Dc_-z5EMvtu-FA5KNh1-nlae~jk-8xMBo7E";
    let asset_coloring_info = AssetColoringInfo {
        output_map: output_map.clone(),
        static_blinding: Some(blinding),
    };
    let asset_info_map: HashMap<ContractId, AssetColoringInfo> =
        HashMap::from_iter([(ContractId::from_str(fake_cid).unwrap(), asset_coloring_info)]);
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };
    let result = party_send.wallet.color_psbt(&mut psbt, coloring_info);
    assert!(matches!(result, Err(Error::AssetNotFound { asset_id }) if asset_id == fake_cid));

    // wrong output map vout
    let fake_o_map: HashMap<u32, u64> = HashMap::from_iter([(666, AMOUNT)]);
    let asset_coloring_info = AssetColoringInfo {
        output_map: fake_o_map,
        static_blinding: Some(blinding),
    };
    let asset_info_map: HashMap<ContractId, AssetColoringInfo> = HashMap::from_iter([(
        ContractId::from_str(&asset.asset_id).unwrap(),
        asset_coloring_info,
    )]);
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };
    let result = party_send.wallet.color_psbt(&mut psbt, coloring_info);
    let msg = "invalid vout in output_map, does not exist in the given PSBT";
    assert!(matches!(result, Err(Error::InvalidColoringInfo { details: m }) if m.starts_with(msg)));

    // wrong output map amount
    let fake_o_map = output_map.keys().map(|k| (*k, 999u64)).collect();
    let asset_coloring_info = AssetColoringInfo {
        output_map: fake_o_map,
        static_blinding: Some(blinding),
    };
    let asset_info_map: HashMap<ContractId, AssetColoringInfo> = HashMap::from_iter([(
        ContractId::from_str(&asset.asset_id).unwrap(),
        asset_coloring_info,
    )]);
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };
    let result = party_send
        .wallet
        .color_psbt(&mut psbt, coloring_info.clone());
    let msg = "total amount in output_map (999) greater than available (666)";
    assert!(matches!(result, Err(Error::InvalidColoringInfo { details: m }) if m == msg));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_overflow_fail() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    // wallets
    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();

    // create 1 UTXO and send the rest
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);

    // issue
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    // total amount in output_map overflows u64: two valid vouts whose amounts sum to
    // more than u64::MAX (the checked sum must error before reaching the available check)
    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let output_map: HashMap<u32, u64> = HashMap::from_iter([(0, u64::MAX), (1, 1)]);
    let asset_coloring_info = AssetColoringInfo {
        output_map,
        static_blinding: Some(blinding),
    };
    let asset_info_map: HashMap<ContractId, AssetColoringInfo> = HashMap::from_iter([(
        ContractId::from_str(&asset.asset_id).unwrap(),
        asset_coloring_info,
    )]);
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };
    let result = party_send.wallet.color_psbt(&mut psbt, coloring_info);
    let msg = "total amount in output_map exceeds u64::MAX";
    assert!(matches!(result, Err(Error::InvalidColoringInfo { details: m }) if m == msg));

    // vout in output_map overflows u32 when shifted by 1 for the OP_RETURN output
    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let output_map: HashMap<u32, u64> = HashMap::from_iter([(u32::MAX, AMOUNT)]);
    let asset_coloring_info = AssetColoringInfo {
        output_map,
        static_blinding: Some(blinding),
    };
    let asset_info_map: HashMap<ContractId, AssetColoringInfo> = HashMap::from_iter([(
        ContractId::from_str(&asset.asset_id).unwrap(),
        asset_coloring_info,
    )]);
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };
    let result = party_send.wallet.color_psbt(&mut psbt, coloring_info);
    let msg = "vout in output_map is too large";
    assert!(matches!(result, Err(Error::InvalidColoringInfo { details: m }) if m == msg));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn check_proxy_url_success() {
    initialize();

    assert!(check_proxy_url(PROXY_URL).is_ok());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn check_proxy_url_fail() {
    initialize();

    let result = check_proxy_url(PROXY_URL_MOD_PROTO);
    assert_matches!(result, Err(Error::InvalidProxyProtocol { version: _ }));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn accept_transfer_consignment_fail() {
    initialize();

    // === offline tests

    let mut offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };
    let result = offline_party.wallet.accept_transfer_consignment(
        Online { id: 0 },
        PathBuf::from(s!("anyConsignmentPath")),
        FAKE_TXID.to_string(),
        0,
        0,
    );
    assert_matches!(result, Err(Error::Offline));

    // === online tests

    let mut party = get_empty_party!();

    // invalid txid
    let consignment_path = party
        .wallet
        .get_transfers_dir()
        .join(CONSIGNMENT_FILE.as_str());
    let result = party.wallet.accept_transfer_consignment(
        party.online,
        consignment_path,
        s!("invalidTxid"),
        0,
        0,
    );
    assert_matches!(result, Err(Error::InvalidTxid));

    // invalid consignment path
    let result = party.wallet.accept_transfer_consignment(
        party.online,
        PathBuf::from(s!("invalidConsignmentPath")),
        FAKE_TXID.to_string(),
        0,
        0,
    );
    assert_matches!(result, Err(Error::InvalidFilePath { file_path: m }) if m == "invalidConsignmentPath");
}

/// Send the whole `amount` of the asset with ID `asset_id` held by `party_send` (on its only UTXO)
/// to an output of `recv_party`, paid with `color_psbt_and_consume` at a seal with the given
/// `blinding`. Returns the path of the saved consignment, the TXID and the vout of the colored TX
/// paying `recv_party`, as `accept_transfer_consignment` takes them.
#[cfg(feature = "electrum")]
fn color_psbt_and_save_consignment(
    party_send: &mut SinglesigParty,
    recv_party: &mut SinglesigParty,
    asset_id: &str,
    amount: u64,
    blinding: u64,
) -> (PathBuf, String, u32) {
    let amt_sat = 500;
    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.value.to_sat() == amt_sat)
        .unwrap() as u32;
    let coloring_info = ColoringInfo {
        asset_info_map: HashMap::from([(
            ContractId::from_str(asset_id).unwrap(),
            AssetColoringInfo {
                output_map: HashMap::from([(vout, amount)]),
                static_blinding: Some(blinding),
            },
        )]),
        static_blinding: Some(blinding),
        nonce: None,
    };
    let transfers = party_send
        .wallet
        .color_psbt_and_consume(&mut psbt, coloring_info)
        .unwrap();
    assert_eq!(transfers.len(), 1);
    // the OP_RETURN commitment is added as the first output
    let vout = vout + 1;
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let transfers_dir = party_send.wallet.get_transfers_dir().join(&txid);
    std::fs::create_dir_all(&transfers_dir).unwrap();
    let consignment_path = transfers_dir.join(CONSIGNMENT_FILE.as_str());
    transfers[0].save_file(&consignment_path).unwrap();
    files::changed(&consignment_path);
    (consignment_path, txid, vout)
}

/// Accepting a transfer consignment checks the assignments it receives against the reject list of
/// the asset, as a refresh does: an allowed assignment shields its history, even when the inputs
/// of the operation paying it are rejected (which the standalone validation refuses, see
/// `validate_consignment::reject_list`).
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn accept_transfer_consignment_reject_list() {
    initialize();

    let blinding = 777;
    let list_name = "accept_transfer_consignment.list";
    write_opouts_to_reject_list(list_name, &[]);

    // wallets
    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();

    // a single UTXO, holding the issued asset (with no inflation right)
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_ifa(
        Some(&[AMOUNT]),
        Some(&[]),
        Some(format!("http://localhost:8140/lists/{list_name}")),
    );

    let (consignment_path, txid, vout) = color_psbt_and_save_consignment(
        &mut party_send,
        &mut recv_party,
        &asset.asset_id,
        AMOUNT,
        blinding,
    );
    let consignment = RgbTransfer::load_file(&consignment_path).unwrap();
    let transfer = consignment
        .bundles
        .iter()
        .flat_map(|wb| wb.bundle.known_transitions.iter())
        .next()
        .unwrap();
    let issuance = transfer.transition.inputs().into_iter().next().unwrap();
    let received = Opout::new(transfer.opid, OS_ASSET, 0);

    let mut accept = || {
        recv_party.wallet.accept_transfer_consignment(
            recv_party.online,
            consignment_path.clone(),
            txid.clone(),
            vout,
            blinding,
        )
    };

    // the received assignment rejected
    write_opouts_to_reject_list(list_name, &[received.to_string()]);
    let result = accept();
    assert_matches!(result, Err(Error::ConsignmentRejected { opouts }) if opouts == vec![received.to_string()]);

    // a rejected ancestor taints the received assignment
    write_opouts_to_reject_list(list_name, &[issuance.to_string()]);
    let result = accept();
    assert_matches!(result, Err(Error::ConsignmentRejected { opouts }) if opouts == vec![received.to_string()]);

    // an allowed received assignment shields its rejected ancestor
    write_opouts_to_reject_list(list_name, &[issuance.to_string(), format!("!{received}")]);
    let (_, assignments, _) = accept().unwrap();
    assert_eq!(assignments, vec![Assignment::Fungible(AMOUNT)]);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn get_tx_height_success() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_empty_party!();

    let _guard = stop_mining();
    let txid = party.send_btc(&rcv_party.get_address(), 1000);

    // unconfirmed TX
    let result = party.wallet.get_tx_height(party.online, txid.clone());
    assert_matches!(result, Ok(None));

    drop(_guard);
    mine(false);

    // confirmed TX
    let result = party.wallet.get_tx_height(party.online, txid);
    assert_matches!(result, Ok(Some(height)) if height > 0);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn get_tx_height_fail() {
    initialize();

    // === offline tests

    let offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };
    let result = offline_party
        .wallet
        .get_tx_height(Online { id: 0 }, FAKE_TXID.to_string());
    assert_matches!(result, Err(Error::Offline));

    // === online tests

    let party = get_empty_party!();

    // invalid txid
    let result = party.wallet.get_tx_height(party.online, s!("invalidTxid"));
    assert_matches!(result, Err(Error::InvalidTxid));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn update_witnesses_fail() {
    initialize();

    let offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };
    let result = offline_party
        .wallet
        .update_witnesses(Online { id: 0 }, 0, vec![]);
    assert_matches!(result, Err(Error::Offline));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn update_witnesses_success() {
    initialize();

    let party = get_empty_party!();

    let result = party.wallet.update_witnesses(party.online, 0, vec![]);
    assert!(result.is_ok());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn save_new_asset_fail() {
    initialize();

    let offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };

    let mut party = get_funded_party!();
    let mut rcv_party = get_empty_party!();
    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.witness_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(10),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: Some(WitnessData {
                amount_sat: 1000,
                blinding: None,
            }),
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party.send_retry(&recipient_map);
    let consignment_path = party
        .wallet
        .get_send_consignment_path(&asset.asset_id, &txid);
    let consignment = RgbTransfer::load_file(consignment_path).unwrap();

    let result = offline_party
        .wallet
        .save_new_asset(Online { id: 0 }, consignment, txid);
    assert_matches!(result, Err(Error::Offline));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn send_end_db_update_only_fail() {
    initialize();

    let mut offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };
    let result = offline_party
        .wallet
        .send_end_db_update_only(Online { id: 0 }, s!(""));
    assert_matches!(result, Err(Error::Offline));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn send_end_db_update_only_success() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive_asset_expiry(None, None);
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(10),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let begin = party
        .wallet
        .send_begin(
            party.online,
            recipient_map,
            true,
            FEE_RATE,
            MIN_CONFIRMATIONS,
            default_send_expiration(),
            Some(PROXY_ENDPOINT.clone()),
            false,
            None,
        )
        .unwrap();
    let signed_psbt = party.wallet.sign_psbt(begin.psbt.clone(), None).unwrap();
    party.wallet.create_consignments(begin.psbt).unwrap();

    let result = party
        .wallet
        .send_end_db_update_only(party.online, signed_psbt.clone())
        .unwrap();

    assert!(!result.txid.is_empty());
    assert_eq!(result.batch_transfer_idx, begin.batch_transfer_idx.unwrap());
    assert_eq!(result.entropy, begin.details.entropy);
    assert!(
        party
            .check_test_transfer_status_sender(&result.txid, TransferStatus::WaitingConfirmations,)
    );

    // a donation that has already been ended cannot be ended again
    let result_again = party
        .wallet
        .send_end_db_update_only(party.online, signed_psbt);
    assert_matches!(result_again, Err(Error::CannotEndTransfer { txid }) if txid == result.txid);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn send_end_db_update_only_wrong_operation() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    // a non-donation send
    let asset = party.issue_asset_ifa(None, None, None);
    let receive_data = rcv_party.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(10),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let begin = party.send_begin_result(&recipient_map).unwrap();
    let signed_psbt = party.wallet.sign_psbt(begin.psbt, None).unwrap();
    let txid = Psbt::from_str(&signed_psbt)
        .unwrap()
        .unsigned_tx
        .compute_txid()
        .to_string();
    let result = party
        .wallet
        .send_end_db_update_only(party.online, signed_psbt);
    assert_matches!(result, Err(Error::WrongOperation { txid: t }) if t == txid);

    // another operation
    let asset = party.issue_asset_ifa(None, None, None);
    let unsigned_psbt = party.burn_begin(&asset.asset_id, 1, None);
    let signed_psbt = party.wallet.sign_psbt(unsigned_psbt, None).unwrap();
    let txid = Psbt::from_str(&signed_psbt)
        .unwrap()
        .unsigned_tx
        .compute_txid()
        .to_string();
    let result = party
        .wallet
        .send_end_db_update_only(party.online, signed_psbt);
    assert_matches!(result, Err(Error::WrongOperation { txid: t }) if t == txid);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn send_end_db_update_only_unknown_transfer() {
    initialize();

    let amount: u64 = 10;
    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();

    let asset = party_1.issue_asset_nia(None);
    let receive_data = party_1.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let unsigned_psbt = party_1.send_begin_result(&recipient_map).unwrap();
    let signed_psbt = party_1.wallet.sign_psbt(unsigned_psbt.psbt, None).unwrap();
    let psbt_txid = Psbt::from_str(&signed_psbt)
        .unwrap()
        .extract_tx()
        .unwrap()
        .compute_txid()
        .to_string();

    let result = party_2
        .wallet
        .send_end_db_update_only(party_2.online, signed_psbt);
    assert_matches!(result, Err(Error::UnknownTransfer { txid }) if txid == psbt_txid);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn upsert_witness_success() {
    initialize();

    let party = get_empty_party!();

    let result = party
        .wallet
        .upsert_witness(RgbTxid::from_str(FAKE_TXID).unwrap(), WitnessOrd::Tentative);
    assert!(result.is_ok());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn create_consignments_success() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive_asset_expiry(None, None);
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(10),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let psbt = party.send_begin_result(&recipient_map).unwrap().psbt;
    let result = party.wallet.create_consignments(psbt.clone());
    assert!(result.is_ok());
    let psbt = Psbt::from_str(&psbt).unwrap();
    let txid = psbt.extract_tx().unwrap().compute_txid().to_string();
    let consignment_path = party
        .wallet
        .get_asset_transfer_dir(party.wallet.get_transfers_dir().join(txid), &asset.asset_id)
        .join(CONSIGNMENT_FILE.as_str());
    assert!(consignment_path.is_file());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn offline() {
    initialize();

    let mut wallet = get_test_wallet(true, None);
    let result = wallet.list_unspents_vanilla(Online { id: 0 }, MIN_CONFIRMATIONS, false);
    assert_matches!(result, Err(Error::Offline));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn is_asset_known_success() {
    initialize();

    let mut party = get_funded_party!();
    let asset = party.issue_asset_nia(None);
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();

    assert!(party.wallet.is_asset_known(contract_id).unwrap());

    let unknown_cid =
        ContractId::from_str("rgb:Ar4ouaLv-b7f7Dc_-z5EMvtu-FA5KNh1-nlae~jk-8xMBo7E").unwrap();
    assert!(!party.wallet.is_asset_known(unknown_cid).unwrap());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn list_asset_media_success() {
    initialize();

    let mut party = get_funded_party!();

    let nia_asset = party.issue_asset_nia(None);
    let nia_medias = party
        .wallet
        .list_asset_media(nia_asset.asset_id.clone())
        .unwrap();
    assert!(nia_medias.is_empty());

    let cfa_asset = party
        .wallet
        .issue_asset_cfa(
            NAME.to_string(),
            None,
            PRECISION,
            vec![AMOUNT],
            Some(FILE_STR.to_string()),
        )
        .unwrap();
    let cfa_medias = party
        .wallet
        .list_asset_media(cfa_asset.asset_id.clone())
        .unwrap();
    assert_eq!(cfa_medias.len(), 1);
    assert_eq!(cfa_medias.iter().next().unwrap().mime, "text/plain");

    let image_str = ["tests", "qrcode.png"].join(MAIN_SEPARATOR_STR);
    let uda_asset =
        party.issue_asset_uda(Some(DETAILS), Some(FILE_STR), vec![&image_str, FILE_STR]);
    let uda_medias = party
        .wallet
        .list_asset_media(uda_asset.asset_id.clone())
        .unwrap();
    // the token media and the 2nd attachment are the same file, so they are returned once
    assert_eq!(uda_medias.len(), 2);
    let mimes: Vec<_> = uda_medias.iter().map(|m| m.mime.as_str()).collect();
    assert!(mimes.contains(&"text/plain"));
    assert!(mimes.contains(&"image/png"));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn list_asset_media_fail() {
    initialize();

    let party = get_empty_party!();
    let unknown_asset_id = "rgb:Ar4ouaLv-b7f7Dc_-z5EMvtu-FA5KNh1-nlae~jk-8xMBo7E".to_string();
    let result = party.wallet.list_asset_media(unknown_asset_id);
    assert!(matches!(result, Err(Error::AssetNotFound { asset_id: _ })));
}

/// Build a PSBT sending `amt_sat` to `address` from the wallet of `party`, returning it with the
/// index of the recipient output.
#[cfg(feature = "electrum")]
fn build_send_psbt(party: &mut SinglesigParty, address: &str, amt_sat: u64) -> (Psbt, u32) {
    let address = BdkAddress::from_str(address).unwrap();
    let mut tx_builder = party.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let psbt = tx_builder.finish().unwrap();
    let vout = output_index_with_value(&psbt, amt_sat);
    (psbt, vout)
}

#[cfg(feature = "electrum")]
fn output_index_with_value(psbt: &Psbt, amt_sat: u64) -> u32 {
    psbt.unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32
}

/// Whether the RGB stash of `wallet` holds assignments of `contract_id` on `outpoint`.
#[cfg(feature = "electrum")]
fn stash_has_assignments(wallet: &Wallet, contract_id: ContractId, outpoint: OutPoint) -> bool {
    let txn = wallet.database().begin_transaction().unwrap();
    let stock = wallet.rgb_stock(&txn).unwrap();
    stock
        .contract_assignments_for(contract_id, [outpoint])
        .unwrap()
        .values()
        .any(|assignments| !assignments.is_empty())
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_round_trip() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, vout) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let inserts_opreturn_at_front = psbt
        .unsigned_tx
        .output
        .iter()
        .any(|o| o.script_pubkey.is_p2tr());
    let final_vout = if inserts_opreturn_at_front {
        vout + 1
    } else {
        vout
    };
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let ColorPrepareResult {
        transfers,
        batch_transfer_idx,
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();
    assert_eq!(output_index_with_value(&psbt, amt_sat), final_vout);
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
    );
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let (_, _, batch_transfer) = party_send.get_test_transfer_sender(&txid);
    assert_eq!(batch_transfer.idx, batch_transfer_idx);
    assert_eq!(batch_transfer.status, TransferStatus::Initiated);
    let transfer_dir = party_send.wallet.get_transfer_dir(&txid);
    assert!(transfer_dir.join(FASCIA_FILE).exists());
    assert!(transfer_dir.join(UNSIGNED_PSBT_FILE).exists());

    assert_eq!(transfers.len(), 1);
    let mut consignment_bytes = vec![];
    transfers[0]
        .save(&mut consignment_bytes)
        .expect("serialize consignment");
    let loaded = RgbTransfer::load(&consignment_bytes[..]).expect("load consignment");
    assert_eq!(loaded.contract_id().to_string(), asset.asset_id);

    // the receiver accepts the consignment built before the stash update
    let consignment_dir = recv_party.wallet.get_transfers_dir().join(&txid);
    std::fs::create_dir_all(&consignment_dir).unwrap();
    let consignment_path = consignment_dir.join(CONSIGNMENT_FILE.as_str());
    loaded.save_file(&consignment_path).unwrap();
    files::changed(&consignment_path);
    let (_, assignments, _) = recv_party
        .wallet
        .accept_transfer_consignment(
            recv_party.online,
            consignment_path,
            txid.clone(),
            final_vout,
            blinding,
        )
        .unwrap();
    assert_eq!(assignments, vec![Assignment::Fungible(AMOUNT)]);

    // the sender applies the fascia once the TX is broadcast
    broadcast_wallet_psbt(&party_send.wallet, &psbt);
    party_send
        .wallet
        .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx)
        .unwrap();
    assert!(
        party_send.check_test_transfer_status_sender(&txid, TransferStatus::WaitingConfirmations)
    );
    assert!(!transfer_dir.join("stash_consumed").exists());
}

/// `color_psbt_and_prepare_consume` registers an Initiated batch without consuming the stash, so
/// `fail_transfers` can roll back if the tx is never broadcast.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_fail_transfers_rolls_back_without_broadcast() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();

    let (mut psbt, recipient_vout) =
        build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let input = psbt.unsigned_tx.input[0].previous_output;
    // Pre-OP_RETURN index for legacy color_psbt_and_prepare_consume shift when P2TR inserts OP_RETURN.
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();

    assert!(party_send.check_test_transfer_status_sender(
        &psbt.unsigned_tx.compute_txid().to_string(),
        TransferStatus::Initiated
    ));

    // Stash still holds the allocation (consume deferred).
    assert!(stash_has_assignments(
        &party_send.wallet,
        contract_id,
        input
    ));

    assert!(party_send.fail_transfers_single(batch_transfer_idx));
    assert!(party_send.check_test_transfer_status_sender(
        &psbt.unsigned_tx.compute_txid().to_string(),
        TransferStatus::Failed
    ));

    // After fail, allocations remain available in the stash for a new coloring.
    assert!(stash_has_assignments(
        &party_send.wallet,
        contract_id,
        input
    ));
}

/// Once the tx is broadcast the inputs are spent for good, so `fail_transfers` has to refuse the
/// still-Initiated batch instead of crediting those inputs back.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_fail_transfers_refused_after_broadcast() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, recipient_vout) =
        build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    broadcast_wallet_psbt(&party_send.wallet, &psbt);

    let result = party_send.fail_transfers(Some(batch_transfer_idx), false, false);
    assert!(matches!(result, Err(Error::CannotFailBatchTransfer)));

    // the batch stays untouched, so the deferred consume can still be completed
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));
    party_send
        .wallet
        .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx)
        .unwrap();
    assert!(
        party_send.check_test_transfer_status_sender(&txid, TransferStatus::WaitingConfirmations)
    );
}

/// The registered batch can only account for the destinations listed in `output_map`, so an
/// under-assignment, which would destroy the remainder, has to be rejected.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_rejects_partial_output_map() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, recipient_vout) =
        build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT / 2)]),
        blinding,
    );

    let result = party_send.wallet.color_psbt_and_prepare_consume(
        &mut psbt,
        coloring_info,
        MIN_CONFIRMATIONS,
        None,
    );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.contains("less than available") && m.contains("full allocation required")
    );
}

/// No transition would assign a contract missing from `coloring_info`, so spending an input that
/// carries one has to be refused instead of destroying those allocations.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_rejects_unlisted_input_contract() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let _unlisted = party_send.issue_asset_nia(Some(&[AMOUNT]));

    // spending every allocated UTXO puts the second asset on the inputs wherever it landed
    let allocated: Vec<OutPoint> = party_send
        .list_unspents(true)
        .into_iter()
        .filter(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .map(|u| u.utxo.outpoint.into())
        .collect();
    assert!(!allocated.is_empty());

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    for outpoint in &allocated {
        tx_builder.add_utxo(*outpoint).unwrap();
    }
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let outputs_before = psbt.unsigned_tx.output.len();
    let recipient_vout = output_index_with_value(&psbt, amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    let result = party_send.wallet.color_psbt_and_prepare_consume(
        &mut psbt,
        coloring_info,
        MIN_CONFIRMATIONS,
        None,
    );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.contains("contracts not listed in coloring_info")
    );
    // the rejection happens before the caller's PSBT gets an OP_RETURN
    assert_eq!(psbt.unsigned_tx.output.len(), outputs_before);
}

/// Only the asset-owner assignment is re-assigned by the coloring, so spending an input that also
/// carries an inflation right has to be refused: the right would be destroyed, and its amount would
/// be miscounted as spendable fungible value on the way there.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_rejects_input_carrying_inflation_right() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(3), None, FEE_RATE, None);
    let asset = party_send.issue_asset_ifa(Some(&[AMOUNT]), None, None);

    let inflation_utxo: OutPoint = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| {
            u.rgb_allocations
                .iter()
                .any(|a| matches!(a.assignment, Assignment::InflationRight(_)))
        })
        .expect("UTXO carrying the inflation right")
        .utxo
        .outpoint
        .into();

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(inflation_utxo).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let recipient_vout = output_index_with_value(&psbt, amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    let result = party_send.wallet.color_psbt_and_prepare_consume(
        &mut psbt,
        coloring_info,
        MIN_CONFIRMATIONS,
        None,
    );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m }) if m.contains("inflation right")
    );
}

/// The registered batch has to carry the caller's confirmation depth, which gates both settling and
/// the reorg-safety checks, and the caller's deadline, which gates the bulk `fail_transfers` sweep.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_registers_requested_batch_parameters() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;
    let min_confirmations: u8 = 3;
    let expiration_timestamp = default_send_expiration();

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, recipient_vout) =
        build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    #[cfg(feature = "vss")]
    let auto_backup = configure_color_backup_regression(&mut party_send.wallet);

    party_send
        .wallet
        .color_psbt_and_prepare_consume(
            &mut psbt,
            coloring_info,
            min_confirmations,
            Some(expiration_timestamp),
        )
        .unwrap();

    #[cfg(feature = "vss")]
    assert_color_backup_restores(&party_send.wallet, &auto_backup);

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let (_, _, batch_transfer) = party_send.get_test_transfer_sender(&txid);
    assert_eq!(batch_transfer.min_confirmations, min_confirmations);
    assert_eq!(batch_transfer.expiration, Some(expiration_timestamp as i64));
}

/// Preparing leaves the stash untouched and a static blinding makes the coloring deterministic, so
/// preparing the same PSBT twice commits to the same TXID: the second batch has to be refused.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_rejects_second_live_batch_for_same_txid() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, recipient_vout) =
        build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    let mut retried_psbt = psbt.clone();
    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info.clone(), MIN_CONFIRMATIONS, None)
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    let retried = party_send.wallet.color_psbt_and_prepare_consume(
        &mut retried_psbt,
        coloring_info,
        MIN_CONFIRMATIONS,
        None,
    );
    assert_matches!(
        retried,
        Err(Error::BatchTransferAlreadyExists { txid: ref t, idx }) if *t == txid && idx == batch_transfer_idx
    );
    assert_eq!(retried_psbt.unsigned_tx.compute_txid().to_string(), txid);
    let batch_transfers: Vec<_> = party_send
        .db_batch_transfers()
        .into_iter()
        .filter(|b| b.txid.as_deref() == Some(txid.as_str()))
        .collect();
    assert_eq!(batch_transfers.len(), 1);
}

/// A batch whose deadline passed without a broadcast is abandoned, so the bulk sweep has to reclaim
/// its reserved inputs.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_bulk_fail_transfers_reclaims_expired_batch() {
    initialize();
    // no sender proxy is involved: let the expiration take effect without the skew margin
    MOCK_CLOCK_SKEW_MARGIN.replace(Some(0));

    let amt_sat = 500;
    let blinding = 777;
    let expired = (now().unix_timestamp() - 1) as u64;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, recipient_vout) =
        build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, Some(expired))
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    assert!(party_send.fail_transfers_all());

    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Failed));
}

/// The same sweep must not touch an expired batch whose TX is already on-chain: crediting those
/// inputs back would let them be selected again.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_and_prepare_consume_bulk_fail_transfers_spares_broadcast_expired_batch() {
    initialize();
    // no sender proxy is involved: let the expiration take effect without the skew margin
    MOCK_CLOCK_SKEW_MARGIN.replace(Some(0));

    let amt_sat = 500;
    let blinding = 777;
    let expired = (now().unix_timestamp() - 1) as u64;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, recipient_vout) =
        build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );

    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, Some(expired))
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    broadcast_wallet_psbt(&party_send.wallet, &psbt);

    assert!(!party_send.fail_transfers_all());

    // the batch stays untouched, so the deferred consume can still be completed
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));
    party_send
        .wallet
        .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx)
        .unwrap();
    assert!(
        party_send.check_test_transfer_status_sender(&txid, TransferStatus::WaitingConfirmations)
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn consume_transfer_fascia_recovers_after_crash_between_stash_consume_and_db_commit() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, vout) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    broadcast_wallet_psbt(&party_send.wallet, &psbt);

    crate::wallet::rust_only::MOCK_FAIL_AFTER_STASH_CONSUME.with(|f| *f.borrow_mut() = true);
    assert!(matches!(
        party_send.wallet.consume_transfer_fascia(party_send.party_online(), batch_transfer_idx),
        Err(Error::Internal { details }) if details.contains("mock failure after stash consume")
    ));

    let marker = party_send
        .wallet
        .get_transfers_dir()
        .join(&txid)
        .join("stash_consumed");
    // the stash consume and the SQL side share one transaction: the failure rolls both back,
    // and the marker (written only on commit) is never left behind
    assert!(
        !marker.exists(),
        "no marker may survive a rolled back consume"
    );
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));

    // Retry consumes the fascia again and finishes the SQL side.
    party_send
        .wallet
        .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx)
        .unwrap();
    assert!(!marker.exists());
    assert!(
        party_send.check_test_transfer_status_sender(&txid, TransferStatus::WaitingConfirmations)
    );
}

/// A crash after the stock is persisted but before the marker is written leaves no marker, so the
/// retry has to consume the fascia again (rgb-ops merge-reveals) and complete the SQL side.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn consume_transfer_fascia_recovers_after_crash_between_stock_persist_and_marker() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, vout) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    broadcast_wallet_psbt(&party_send.wallet, &psbt);

    crate::wallet::rust_only::MOCK_FAIL_AFTER_STOCK_PERSIST.with(|f| *f.borrow_mut() = true);
    assert!(matches!(
        party_send.wallet.consume_transfer_fascia(party_send.party_online(), batch_transfer_idx),
        Err(Error::Internal { details }) if details.contains("stock persist before marker")
    ));

    let marker = party_send
        .wallet
        .get_transfers_dir()
        .join(&txid)
        .join("stash_consumed");
    assert!(
        !marker.exists(),
        "marker must not exist if we crashed after stock persist"
    );
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));

    party_send
        .wallet
        .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx)
        .unwrap();
    assert!(!marker.exists());
    assert!(
        party_send.check_test_transfer_status_sender(&txid, TransferStatus::WaitingConfirmations)
    );
}

/// Once the fascia is in the stash, only the SQL side is still rollable back, so failing the batch
/// would diverge the two. The consume path requires a broadcast first; the remaining crash window
/// is after `consume_fascia` and before the SQL commit, when both the indexer and the durable
/// marker tell `fail_transfers` to refuse.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn fail_transfers_refused_after_stash_consume_before_sql_commit() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, vout) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    broadcast_wallet_psbt(&party_send.wallet, &psbt);

    crate::wallet::rust_only::MOCK_FAIL_AFTER_STASH_CONSUME.with(|f| *f.borrow_mut() = true);
    assert!(matches!(
        party_send.wallet.consume_transfer_fascia(party_send.party_online(), batch_transfer_idx),
        Err(Error::Internal { details }) if details.contains("mock failure after stash consume")
    ));
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));

    let result = party_send.fail_transfers(Some(batch_transfer_idx), false, false);
    assert!(matches!(result, Err(Error::CannotFailBatchTransfer)));

    // the batch stays untouched, so the interrupted consume can still be completed
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));
    party_send
        .wallet
        .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx)
        .unwrap();
    assert!(
        party_send.check_test_transfer_status_sender(&txid, TransferStatus::WaitingConfirmations)
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_persist_projects_change_for_wallet_owned_output() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let allocated: OutPoint = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint
        .into();

    // Self-send: RGB destination is a wallet-owned script → Change coloring, not Burn.
    let self_address = BdkAddress::from_str(&party_send.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(allocated).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            self_address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let vout = output_index_with_value(&psbt, amt_sat);
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();
    let final_vout = output_index_with_value(&psbt, amt_sat);

    let transfers = party_send.list_transfers(Some(&asset.asset_id));
    let initiated = transfers
        .iter()
        .find(|t| t.status == TransferStatus::Initiated && t.kind == TransferKind::Send)
        .expect("self-send color transfer must be Send, not Burn");
    assert!(initiated.recipient_id.is_some());

    let asset_transfers = party_send.db_asset_transfers_filtered(batch_transfer_idx);
    assert_eq!(asset_transfers.len(), 1);
    let colorings = party_send.db_colorings_filtered(asset_transfers[0].idx);
    assert!(colorings.iter().any(|c| c.r#type == ColoringType::Input));
    let change = colorings
        .iter()
        .find(|c| c.r#type == ColoringType::Change)
        .expect("wallet-owned output_map vout must project Change");
    assert_eq!(change.assignment, Assignment::Fungible(AMOUNT));

    let change_txo = party_send
        .db_txos()
        .into_iter()
        .find(|t| t.idx == change.txo_idx)
        .unwrap();
    assert_eq!(change_txo.vout, final_vout);
    assert_eq!(change_txo.txid, psbt.unsigned_tx.compute_txid().to_string());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_persist_uda_change_is_non_fungible() {
    initialize();

    let amt_sat = 500;

    let mut party_send = get_funded_noutxo_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party_send.issue_asset_uda(None, None, vec![]);

    let allocated: OutPoint = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint
        .into();

    let self_address = BdkAddress::from_str(&party_send.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(allocated).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            self_address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let vout = output_index_with_value(&psbt, amt_sat);
    let coloring_info = coloring_info_for(&asset.asset_id, HashMap::from([(vout, 1)]), 777);

    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();

    let asset_transfers = party_send.db_asset_transfers_filtered(batch_transfer_idx);
    assert_eq!(asset_transfers.len(), 1);
    let colorings = party_send.db_colorings_filtered(asset_transfers[0].idx);
    let change = colorings
        .iter()
        .find(|c| c.r#type == ColoringType::Change)
        .expect("UDA self-send must project Change");
    assert_eq!(
        change.assignment,
        Assignment::NonFungible,
        "UDA Change must not be stored as Fungible(1)"
    );
    let xfers = party_send.db_transfers_filtered(asset_transfers[0].idx);
    assert_eq!(xfers.len(), 1);
    assert_eq!(xfers[0].requested_assignment, Some(Assignment::NonFungible));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_persist_multi_contract_inputs_and_send() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset_a = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let asset_b = party_send.issue_asset_cfa(Some(&[AMOUNT]), None);

    let allocated: Vec<OutPoint> = party_send
        .list_unspents(true)
        .into_iter()
        .filter(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .map(|u| u.utxo.outpoint.into())
        .collect();
    assert!(allocated.len() >= 2);

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(allocated[0]).unwrap();
    tx_builder.add_utxo(allocated[1]).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let vout = output_index_with_value(&psbt, amt_sat);

    let mut asset_info_map = HashMap::new();
    for asset_id in [&asset_a.asset_id, &asset_b.asset_id] {
        asset_info_map.insert(
            ContractId::from_str(asset_id).unwrap(),
            AssetColoringInfo {
                output_map: HashMap::from([(vout, AMOUNT)]),
                static_blinding: Some(blinding),
            },
        );
    }
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };

    let ColorPrepareResult {
        batch_transfer_idx,
        transfers,
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();
    assert_eq!(transfers.len(), 2);
    let final_vout = output_index_with_value(&psbt, amt_sat);

    let asset_transfers = party_send.db_asset_transfers_filtered(batch_transfer_idx);
    assert_eq!(asset_transfers.len(), 2);
    for at in &asset_transfers {
        let colorings = party_send.db_colorings_filtered(at.idx);
        assert!(
            colorings.iter().any(|c| c.r#type == ColoringType::Input),
            "each contract needs Input coloring"
        );
        assert!(!colorings.iter().any(|c| c.r#type == ColoringType::Change));
        let xfers = party_send.db_transfers_filtered(at.idx);
        assert_eq!(xfers.len(), 1);
        assert!(xfers[0].recipient_id.is_some());
    }

    for asset_id in [&asset_a.asset_id, &asset_b.asset_id] {
        let kind = party_send
            .list_transfers(Some(asset_id))
            .into_iter()
            .find(|t| t.status == TransferStatus::Initiated)
            .unwrap()
            .kind;
        assert_eq!(kind, TransferKind::Send);
    }

    assert_eq!(
        party_send
            .db_txos()
            .iter()
            .filter(
                |t| t.txid == psbt.unsigned_tx.compute_txid().to_string() && t.vout == final_vout
            )
            .count(),
        0,
        "foreign recipient output must not be inserted as wallet TXO"
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_persist_updates_backup_info() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, vout) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let bak_before = party_send.db_backup_info();
    party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();
    let bak_after = party_send.db_backup_info();
    assert!(
        bak_after.last_operation_timestamp.parse::<i128>().unwrap()
            > bak_before.last_operation_timestamp.parse::<i128>().unwrap()
    );
    assert!(party_send.wallet.backup_info().unwrap());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn consume_transfer_fascia_refused_before_broadcast() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, vout) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    assert!(matches!(
        party_send
            .wallet
            .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx),
        Err(Error::Internal { details })
            if details.contains("not known to the indexer")
    ));
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));

    // fail_transfers is still the way out: the stash was never consumed
    assert!(party_send.fail_transfers_single(batch_transfer_idx));
}

/// Missing or unreadable unsigned PSBT is operation corruption: consume must not advance stock or SQL.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn consume_transfer_fascia_rejects_missing_unsigned_psbt() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, vout) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let transfer_dir = party_send.wallet.get_transfer_dir(&txid);
    let psbt_path = transfer_dir.join("unsigned.psbt");
    std::fs::write(&psbt_path, b"not-a-psbt").unwrap();
    files::changed(&psbt_path);
    assert!(matches!(
        party_send
            .wallet
            .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx),
        Err(Error::Inconsistency { details })
            if details.contains("unsigned PSBT unreadable")
    ));
    std::fs::remove_file(&psbt_path).unwrap();
    assert!(matches!(
        party_send
            .wallet
            .consume_transfer_fascia(party_send.party_online(), batch_transfer_idx),
        Err(Error::Inconsistency { details })
            if details.contains("unsigned PSBT missing")
    ));
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));
    assert!(!transfer_dir.join("stash_consumed").exists());
    assert!(party_send.fail_transfers_single(batch_transfer_idx));
}

/// `consume_transfer_fascia` is only for batches created by `color_psbt_and_prepare_consume`.
/// A `send_begin` batch writes fascia to the same transfer dir but must still go through `send_end`.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn consume_transfer_fascia_rejects_send_begin_batch() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive_asset_expiry(None, None);
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(10),
            recipient_id: receive_data.recipient_id.clone(),
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
        }],
    )]);
    let begin = party.send_begin_result(&recipient_map).unwrap();
    let batch_transfer_idx = begin.batch_transfer_idx.unwrap();

    assert!(matches!(
        party
            .wallet
            .consume_transfer_fascia(party.party_online(), batch_transfer_idx),
        Err(Error::Internal { details })
            if details.contains("was not created by color_psbt_*_and_prepare_consume")
    ));
}

/// `rebuild_psbt_preserving_maps(.., false)`: no P2TR ⇒ OP_RETURN appended; original output maps
/// must stay at the same indices (unlike the P2TR front-insert / skip(1) path).
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_appends_opreturn_without_p2tr_preserves_output_maps() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    // Same funding shape as `success` (1 colored UTXO, BTC drained) but P2WPKH so color_psbt
    // takes the append path. Destination must also be P2WPKH — a taproot recipient would flip
    // onto the front-insert / +1-shift path.
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::SegWitV0);
    let wallet_keys = SinglesigKeys::from_keys(&keys, None);
    let mut wallet = get_test_wallet_raw(&wallet_keys, None, BitcoinNetwork::Regtest);
    let online = wallet.go_online(test_go_online_options(None)).unwrap();
    let mut party_send = party!(wallet, online);
    fund_wallet(party_send.get_address());
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);

    let mnemonic = Mnemonic::parse_in(
        Language::English,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    let xprv = Xpriv::new_master(BdkNetwork::Regtest, &mnemonic.to_seed("")).unwrap();
    let custom_bdk_wallet =
        BdkWallet::create(format!("wpkh({xprv}/0/*)"), format!("wpkh({xprv}/1/*)"))
            .network(BdkNetwork::Regtest)
            .create_wallet_no_persist()
            .unwrap();
    let p2wpkh_addr = custom_bdk_wallet
        .peek_address(KeychainKind::External, 0)
        .address;
    party_send.send_btc(&p2wpkh_addr.to_string(), 99_998_200);

    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(p2wpkh_addr.script_pubkey(), BdkAmount::from_sat(amt_sat))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    assert!(
        !psbt
            .unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_p2tr() || o.script_pubkey.is_op_return()),
        "fixture must be no-P2TR and no OP_RETURN so color_psbt takes the append rebuild branch"
    );

    let recipient_vout = output_index_with_value(&psbt, amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );
    stamp_output_map_sentinels(&mut psbt);
    let psbt_before = psbt.clone();
    party_send
        .wallet
        .color_psbt(&mut psbt, coloring_info)
        .unwrap();

    assert!(
        psbt.unsigned_tx
            .output
            .last()
            .unwrap()
            .script_pubkey
            .is_op_return()
    );
    assert_output_maps_preserved(&psbt_before, &psbt);
}

/// Legacy `color_psbt` P2TR / `OpretFirst` indexing: with a pre-inserted OP_RETURN at vout 0,
/// keys are still pre-OP_RETURN indices and get +1 (same as when this method inserts OP_RETURN).
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_existing_op_return_with_p2tr_uses_legacy_vout_shift() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, _) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_p2tr()),
        "test wallet must produce P2TR outputs"
    );
    let output_count_before = psbt.unsigned_tx.output.len();
    // Pre-existing OP_RETURN at vout 0 + P2TR: legacy still applies +1 to output_map keys.
    insert_op_return(&mut psbt, true);
    assert_eq!(psbt.unsigned_tx.output.len(), output_count_before + 1);
    assert!(psbt.unsigned_tx.output[0].script_pubkey.is_op_return());
    let witness_utxo_before = psbt.inputs[0].witness_utxo.clone();
    let tap_internal_key_before = psbt.inputs[0].tap_internal_key;
    assert!(witness_utxo_before.is_some());

    let final_recipient_vout = output_index_with_value(&psbt, amt_sat);
    assert_ne!(
        final_recipient_vout, 0,
        "recipient must not be the OP_RETURN vout"
    );
    let pre_opreturn_vout = final_recipient_vout - 1;

    // Passing a final index under the legacy +1 shift seals the next output (or fails OOB).
    let mut psbt_final = psbt.clone();
    let final_index_coloring = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(final_recipient_vout, AMOUNT)]),
        blinding,
    );
    match party_send
        .wallet
        .color_psbt(&mut psbt_final, final_index_coloring)
    {
        Err(Error::InvalidColoringInfo { .. }) => {}
        Ok((fascia, _)) => {
            let (_, bundle) = fascia.bundles().iter().next().unwrap();
            let seal = bundle
                .known_transitions
                .iter()
                .next()
                .unwrap()
                .transition
                .assignments
                .iter()
                .next()
                .unwrap()
                .1
                .as_fungible()
                .first()
                .unwrap()
                .revealed_seal()
                .unwrap();
            assert_eq!(seal.vout.into_u32(), final_recipient_vout + 1);
        }
        Err(e) => panic!("unexpected error: {e}"),
    }

    // Pre-OP_RETURN index (legacy): +1 lands on the recipient.
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(pre_opreturn_vout, AMOUNT)]),
        blinding,
    );
    let (fascia, beneficiaries) = party_send
        .wallet
        .color_psbt(&mut psbt, coloring_info)
        .unwrap();
    assert_eq!(
        psbt.unsigned_tx.output.len(),
        output_count_before + 1,
        "must not insert a second OP_RETURN"
    );
    assert_eq!(psbt.inputs[0].witness_utxo, witness_utxo_before);
    assert_eq!(psbt.inputs[0].tap_internal_key, tap_internal_key_before);

    let (_cid, bundle) = fascia.bundles().iter().next().unwrap();
    let transition = bundle
        .known_transitions
        .iter()
        .next()
        .unwrap()
        .transition
        .clone();
    let (_, fungible) = transition.assignments.iter().next().unwrap();
    let seal = fungible
        .as_fungible()
        .first()
        .unwrap()
        .revealed_seal()
        .unwrap();
    assert_eq!(seal.vout.into_u32(), final_recipient_vout);
    assert_eq!(seal.blinding, blinding);

    let (_cid, seals) = beneficiaries.first_key_value().unwrap();
    let seal = match seals.first().unwrap() {
        BuilderSeal::Revealed(r) => r,
        BuilderSeal::Concealed(_) => panic!("revealed expected"),
    };
    assert_eq!(seal.vout.into_u32(), final_recipient_vout);
}

/// With P2TR + pre-existing OP_RETURN at index > 0, legacy +1 would silently mis-seal.
/// Reject instead; do not change the vout-0 legacy path.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_rejects_opreturn_not_first_when_p2tr() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, _) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_p2tr()),
        "test wallet must produce P2TR outputs"
    );
    insert_op_return(&mut psbt, false);
    let op_return_vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.script_pubkey.is_op_return())
        .unwrap();
    assert_ne!(
        op_return_vout, 0,
        "fixture must place OP_RETURN after vout 0"
    );

    let recipient_vout = output_index_with_value(&psbt, amt_sat);
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );
    let result = party_send.wallet.color_psbt(&mut psbt, coloring_info);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "OP_RETURN must be the first PSBT output"
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_rejects_signed_psbt_with_existing_op_return() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let (mut psbt, _) = build_send_psbt(&mut party_send, &recv_party.get_address(), amt_sat);
    insert_op_return(&mut psbt, true);

    let output_map = HashMap::from([(output_index_with_value(&psbt, amt_sat), AMOUNT)]);
    let coloring_info = coloring_info_for(&asset.asset_id, output_map, blinding);

    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let mut signed_psbt = Psbt::from_str(&signed_psbt).unwrap();
    let result = party_send
        .wallet
        .color_psbt(&mut signed_psbt, coloring_info.clone());
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "cannot color a signed PSBT: RGB commitment rewrites the OP_RETURN output"
    );

    let result = party_send.wallet.color_psbt_and_prepare_consume(
        &mut signed_psbt,
        coloring_info,
        MIN_CONFIRMATIONS,
        None,
    );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "cannot color a signed PSBT: RGB commitment rewrites the OP_RETURN output"
    );
}

/// A UDA coloring on inputs without the token has to return a coloring error instead of
/// panicking.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_uda_missing_input_assignment_returns_coloring_error() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party_send.issue_asset_uda(None, None, vec![]);

    let vanilla: OutPoint = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && u.rgb_allocations.is_empty())
        .expect("uncolored colorable UTXO")
        .utxo
        .outpoint
        .into();

    let address = BdkAddress::from_str(&party_send.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(vanilla).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let vout = output_index_with_value(&psbt, amt_sat);
    let coloring_info = coloring_info_for(&asset.asset_id, HashMap::from([(vout, 1)]), blinding);

    let result = party_send.wallet.color_psbt(&mut psbt, coloring_info);
    assert!(
        matches!(
            result,
            Err(Error::InvalidColoringInfo { ref details })
                if details.contains("greater than available")
                    || details.contains("no token assignment")
        ),
        "color_psbt must return a coloring error, not panic; got {result:?}"
    );
}

#[cfg(feature = "electrum")]
fn broadcast_wallet_psbt(wallet: &Wallet, psbt: &Psbt) {
    let signed_psbt = wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    wallet.broadcast_tx(tx).unwrap();
}

/// The pre-OP_RETURN APIs (`color_psbt`, `color_psbt_stage`, `color_psbt_and_prepare_consume`)
/// must reject a final-vout `output_map` whenever the P2TR +1 shift lands on an output that
/// cannot carry a witness seal or past the last output.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn pre_opreturn_apis_reject_final_vout_output_map() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    // [OP_RETURN, .., recipient, bare multisig, ..]
    let recipient_vout = layout_index_mixup_psbt(&mut psbt, amt_sat);
    let base_psbt = psbt.clone();

    // final key shifted by +1 lands on the bare-multisig output
    let shifted_vout = recipient_vout + 1;
    let final_coloring = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );
    let result = party_send
        .wallet
        .color_psbt(&mut psbt, final_coloring.clone());
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.starts_with(&format!("output_map vout {shifted_vout} script cannot carry an RGB witness seal"))
                && m.contains("pre-OP_RETURN")
    );
    assert_eq!(psbt, base_psbt);
    let result = party_send
        .wallet
        .color_psbt_stage(&mut psbt, final_coloring.clone());
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.starts_with(&format!("output_map vout {shifted_vout} script cannot carry an RGB witness seal"))
                && m.contains("pre-OP_RETURN")
    );
    assert_eq!(psbt, base_psbt);
    let result = party_send.wallet.color_psbt_and_prepare_consume(
        &mut psbt,
        final_coloring,
        MIN_CONFIRMATIONS,
        None,
    );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.starts_with(&format!("output_map vout {shifted_vout} script cannot carry an RGB witness seal"))
                && m.contains("pre-OP_RETURN")
    );
    assert_eq!(
        psbt, base_psbt,
        "a rejected output_map must not color the PSBT"
    );

    // the last final vout shifted by +1 falls off the end of the PSBT
    let last_vout = psbt.unsigned_tx.output.len() as u32 - 1;
    let result = party_send.wallet.color_psbt(
        &mut psbt,
        coloring_info_for(
            &asset.asset_id,
            HashMap::from([(last_vout, AMOUNT)]),
            blinding,
        ),
    );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.starts_with("invalid vout in output_map, does not exist in the given PSBT")
                && m.contains("pre-OP_RETURN")
    );
    assert_eq!(psbt, base_psbt);

    // the pre-OP_RETURN index seals the recipient
    let (fascia, _) = party_send
        .wallet
        .color_psbt(
            &mut psbt,
            coloring_info_for(
                &asset.asset_id,
                HashMap::from([(recipient_vout - 1, AMOUNT)]),
                blinding,
            ),
        )
        .unwrap();
    assert_eq!(fascia_seal_vouts(&fascia), vec![recipient_vout]);
}

/// Lay out a P2TR PSBT for index-convention mix-up tests: put a bare-multisig output (which
/// cannot carry a witness seal) right after the `amt_sat` recipient, then an OP_RETURN at vout 0.
/// Returns the recipient's final vout.
#[cfg(feature = "electrum")]
fn layout_index_mixup_psbt(psbt: &mut Psbt, amt_sat: u64) -> u32 {
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_p2tr()),
        "test wallet must produce P2TR outputs"
    );
    let find_recipient = |psbt: &Psbt| {
        psbt.unsigned_tx
            .output
            .iter()
            .position(|o| o.value.to_sat() == amt_sat)
            .unwrap()
    };
    let at = find_recipient(psbt) + 1;
    psbt.unsigned_tx.output.insert(
        at,
        TxOut {
            value: BdkAmount::from_sat(amt_sat + 1),
            script_pubkey: bare_multisig_script(),
        },
    );
    psbt.outputs
        .insert(at, bdk_wallet::bitcoin::psbt::Output::default());
    insert_op_return(psbt, true);
    find_recipient(psbt) as u32
}

/// Vouts of the revealed seals assigned by every transition in `fascia`.
#[cfg(feature = "electrum")]
fn fascia_seal_vouts(fascia: &Fascia) -> Vec<u32> {
    let mut vouts = vec![];
    for bundle in fascia.bundles().values() {
        for known in bundle.known_transitions.iter() {
            for assignments in known.transition.assignments.values() {
                for assignment in assignments.as_fungible() {
                    vouts.push(assignment.revealed_seal().unwrap().vout.into_u32());
                }
            }
        }
    }
    vouts
}

/// A bare 1-of-1 multisig script: a standard output that cannot carry an RGB witness seal.
#[cfg(feature = "electrum")]
fn bare_multisig_script() -> ScriptBuf {
    let mut bytes = vec![0x51, 0x21, 0x02];
    bytes.extend([0x11u8; 32]);
    bytes.extend([0x51, 0xae]);
    ScriptBuf::from_bytes(bytes)
}

#[cfg(feature = "electrum")]
fn insert_op_return(psbt: &mut Psbt, at_front: bool) {
    let txout = TxOut {
        value: BdkAmount::ZERO,
        script_pubkey: ScriptBuf::new_op_return([]),
    };
    let map = bdk_wallet::bitcoin::psbt::Output::default();
    if at_front {
        psbt.unsigned_tx.output.insert(0, txout);
        psbt.outputs.insert(0, map);
    } else {
        psbt.unsigned_tx.output.push(txout);
        psbt.outputs.push(map);
    }
}

/// Proprietary marker used to verify `rebuild_psbt_preserving_maps` keeps per-output maps aligned.
/// Prefer this over bip32/tap origins: RGB coloring may touch those after the rebuild.
#[cfg(feature = "electrum")]
fn output_map_sentinel_key() -> bitcoin::psbt::raw::ProprietaryKey {
    bitcoin::psbt::raw::ProprietaryKey {
        prefix: b"rgb-lib-test".to_vec(),
        subtype: 0x7A,
        key: vec![0x01],
    }
}

#[cfg(feature = "electrum")]
fn stamp_output_map_sentinels(psbt: &mut Psbt) {
    let key = output_map_sentinel_key();
    for (i, out) in psbt.outputs.iter_mut().enumerate() {
        out.proprietary.insert(key.clone(), vec![i as u8]);
    }
}

/// Assert PSBT output maps survive a rebuild that appends outputs (`opreturn_first = false`).
#[cfg(feature = "electrum")]
fn assert_output_maps_preserved(before: &Psbt, after: &Psbt) {
    let key = output_map_sentinel_key();
    assert!(after.outputs.len() >= before.outputs.len());
    assert!(
        before
            .outputs
            .iter()
            .any(|o| o.proprietary.contains_key(&key)),
        "expected stamped output-map sentinels before coloring"
    );
    for (i, out_before) in before.outputs.iter().enumerate() {
        assert_eq!(
            after.outputs[i].proprietary.get(&key),
            out_before.proprietary.get(&key),
            "output-map sentinel mismatch at output {i}"
        );
    }
}

#[cfg(feature = "electrum")]
fn coloring_info_for(asset_id: &str, output_map: HashMap<u32, u64>, blinding: u64) -> ColoringInfo {
    let asset_coloring_info = AssetColoringInfo {
        output_map,
        static_blinding: Some(blinding),
    };
    let asset_info_map =
        HashMap::from_iter([(ContractId::from_str(asset_id).unwrap(), asset_coloring_info)]);
    ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    }
}

/// UniFFI `psbt_op_prepare` shares `color_psbt_with_prevouts_runtime`. A known UDA whose selected
/// inputs do not carry the token used to panic on `uda_state.unwrap()` before the insufficient
/// allocation check.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_prepare_uda_missing_input_assignment_returns_coloring_error() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party_send.issue_asset_uda(None, None, vec![]);

    let vanilla: OutPoint = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && u.rgb_allocations.is_empty())
        .expect("uncolored colorable UTXO")
        .utxo
        .outpoint
        .into();

    let address = BdkAddress::from_str(&party_send.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(vanilla).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info = coloring_info_for(&asset.asset_id, HashMap::from([(vout, 1)]), blinding);

    let result = party_send.wallet.psbt_op_prepare(
        &mut psbt,
        coloring_info,
        vec![vanilla],
        MIN_CONFIRMATIONS,
        None,
    );
    assert!(
        matches!(
            result,
            Err(Error::InvalidColoringInfo { ref details })
                if details.contains("greater than available")
                    || details.contains("no token assignment")
        ),
        "psbt_op_prepare must return a coloring error, not panic; got {result:?}"
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn uniffi_color_psbt_and_prepare_consume_round_trip() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let inserts_opreturn_at_front = psbt
        .unsigned_tx
        .output
        .iter()
        .any(|o| o.script_pubkey.is_p2tr());
    let final_vout = if inserts_opreturn_at_front {
        vout + 1
    } else {
        vout
    };

    // Mirror bindings/uniffi `to_rgb_coloring_info` + `color_psbt_and_prepare_consume` conversions.
    let ffi_assets = vec![(
        asset.asset_id.clone(),
        HashMap::from([(vout, AMOUNT)]),
        Some(blinding),
    )];
    let mut asset_info_map = HashMap::new();
    for (asset_id, output_map, static_blinding) in ffi_assets {
        let contract_id = ContractId::from_str(&asset_id).unwrap();
        asset_info_map.insert(
            contract_id,
            AssetColoringInfo {
                output_map,
                static_blinding,
            },
        );
    }
    let coloring_info = ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    };

    let psbt_string = psbt.to_string();
    psbt = Psbt::from_str(&psbt_string).unwrap();
    let ColorPrepareResult { transfers, .. } = party_send
        .wallet
        .color_psbt_and_prepare_consume(&mut psbt, coloring_info, MIN_CONFIRMATIONS, None)
        .unwrap();

    assert_eq!(transfers.len(), 1);
    let mut consignment_bytes = vec![];
    transfers[0]
        .save(&mut consignment_bytes)
        .expect("serialize consignment");
    let loaded = RgbTransfer::load(&consignment_bytes[..]).expect("load consignment");
    assert_eq!(loaded.contract_id().to_string(), asset.asset_id);
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
    );
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let recv_online = recv_party.party_online();
    recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            loaded,
            txid,
            final_vout,
            blinding,
            expected_nia(&asset.asset_id, AMOUNT),
        )
        .unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_prepare_with_expiry_never_sets_no_expiration() {
    initialize();

    let amt_sat = 500;
    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.value.to_sat() == amt_sat)
        .unwrap() as u32;
    let coloring_info = coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), 777);

    party_send
        .wallet
        .psbt_op_prepare_with_expiry(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            crate::wallet::rust_only::PsbtOpExpiry::Never,
        )
        .unwrap();
    let witness_txid = psbt.unsigned_tx.compute_txid().to_string();
    assert_eq!(
        party_send.db_batch_transfers_filtered(&witness_txid)[0].expiration,
        None
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_prepare_writes_op_dir_for_wallet_owned_input() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let txo_count_before = party_send.db_txos().len();
    let PsbtOpPrepareResult {
        operation_id,
        colored_psbt,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    assert!(!operation_id.is_empty());
    assert_eq!(colored_psbt, psbt.to_string());
    assert!(operation_dir.starts_with("psbt_ops/"));
    let witness_txid = psbt.unsigned_tx.compute_txid().to_string();
    let expiration = party_send.db_batch_transfers_filtered(&witness_txid)[0]
        .expiration
        .unwrap();
    let default_expiration =
        now().unix_timestamp() + crate::wallet::rust_only::PSBT_OP_DEFAULT_EXPIRATION_SECS as i64;
    assert!((default_expiration - expiration).abs() < 60);
    // External recipient: no new wallet TXO for the RGB destination.
    assert_eq!(party_send.db_txos().len(), txo_count_before);

    let op_dir = party_send.wallet.get_wallet_dir().join(&operation_dir);
    assert!(op_dir.join("meta.json").exists());
    assert!(op_dir.join("fascia").exists());
    assert!(op_dir.join("colored.psbt").exists());
    assert!(op_dir.join("foreign_inputs.json").exists());
    let consignment_count = std::fs::read_dir(op_dir.join("consignments"))
        .unwrap()
        .count();
    assert_eq!(consignment_count, 1);

    // Wallet-owned RGB input → empty escrow log (see foreign-escrow test for non-empty entries).
    let escrow_raw = std::fs::read_to_string(op_dir.join("foreign_inputs.json")).unwrap();
    let escrow: serde_json::Value = serde_json::from_str(&escrow_raw).unwrap();
    assert_eq!(escrow["entries"].as_array().unwrap().len(), 0);

    let meta_raw = std::fs::read_to_string(op_dir.join("meta.json")).unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_raw).unwrap();
    assert_eq!(meta["schema_version"], 1);
    assert!(meta["batch_transfer_idx"].as_i64().is_some());
    let hashes = meta["hashes"].as_object().expect("manifest hashes");
    for key in [
        "fascia",
        "colored_psbt",
        "foreign_inputs",
        "txid",
        "batch_transfer_idx",
    ] {
        assert_eq!(
            hashes[key].as_str().unwrap().len(),
            64,
            "sha256 hex for {key}"
        );
    }
    assert_eq!(hashes["consignments"].as_object().unwrap().len(), 1);

    let transfers = party_send.list_transfers(Some(&asset.asset_id));
    let initiated = transfers
        .iter()
        .find(|t| t.status == TransferStatus::Initiated)
        .expect("initiated color-consume transfer");
    assert_eq!(initiated.kind, TransferKind::Send);
    assert!(initiated.recipient_id.is_some());

    let asset_transfers = party_send.db_asset_transfers();
    let colorings = party_send.db_colorings_filtered(asset_transfers.last().unwrap().idx);
    assert!(colorings.iter().any(|c| c.r#type == ColoringType::Input));
    assert!(!colorings.iter().any(|c| c.r#type == ColoringType::Change));

    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Prepared
    );
}

// A deterministic Electrum fixture: startup/network checks succeed, but history lookup fails.
#[cfg(feature = "electrum")]
fn failing_history_indexer() -> (String, std::thread::JoinHandle<usize>) {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = listener.local_addr().unwrap().to_string();
    let header = hex::encode(bdk_wallet::bitcoin::consensus::serialize(
        &bdk_wallet::bitcoin::blockdata::constants::genesis_block(
            bdk_wallet::bitcoin::Network::Regtest,
        )
        .header,
    ));
    // indexer detection and resolution open several clients, some left idle: serve every client
    // that connects until none has for a while, ending a client on read timeout or EOF
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let mut clients = vec![];
        let mut last_accept = std::time::Instant::now();
        while last_accept.elapsed() < std::time::Duration::from_secs(10) {
            let (mut stream, _) = match listener.accept() {
                Ok(conn) => conn,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                Err(e) => panic!("accept failed: {e}"),
            };
            last_accept = std::time::Instant::now();
            stream.set_nonblocking(false).unwrap();
            let header = header.clone();
            clients.push(std::thread::spawn(move || {
                stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut failures = 0;
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let request: Value = serde_json::from_str(&line).unwrap();
                    let mut response = serde_json::json!({"jsonrpc":"2.0", "id":request["id"]});
                    match request["method"].as_str().unwrap() {
                        "server.version" => response["result"] = serde_json::json!(["test", "1.4"]),
                        "blockchain.block.header" => response["result"] = serde_json::json!(header),
                        "blockchain.transaction.get" => response["error"] = serde_json::json!({
                            "code": -1,
                            "message": "genesis block coinbase is not considered an ordinary transaction",
                        }),
                        "blockchain.headers.subscribe" => {
                            failures += 1;
                            response["error"] = serde_json::json!({
                                "code": -1, "message": "temporary indexer outage",
                            });
                        }
                        method => {
                            response["error"] = serde_json::json!({
                                "code": -1, "message": format!("unsupported method {method}"),
                            });
                        }
                    }
                    if writeln!(stream, "{response}").is_err() {
                        break;
                    }
                }
                failures
            }));
        }
        clients
            .into_iter()
            .map(|client| client.join().unwrap())
            .sum()
    });
    (url, server)
}

/// Central HTLC path: spend RGB sitting on a foreign escrow outpoint (not a wallet TXO),
/// claim onto a plain wallet-owned script (no `witness_receive`), and assert SQL accounting +
/// foreign_inputs.json. The issue #90 claim destination is covered by
/// `psbt_op_foreign_escrow_witness_receive_apply_refresh_balance`.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_prepare_foreign_escrow_input_persists_claim_change() {
    initialize();

    let amt_sat = 500;
    let blinding_fund = 777;
    let blinding_claim = 888;

    let mut party = get_funded_noutxo_party!();
    let mut escrow_party = get_empty_party!();
    // One colored UTXO + one uncolored for claim fees.
    party.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party.issue_asset_nia(Some(&[AMOUNT]));
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();

    let allocated: OutPoint = party
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint
        .into();

    // Fund escrow: move RGB onto a foreign script (no wallet TXO for that outpoint).
    let escrow_address = BdkAddress::from_str(&escrow_party.get_address()).unwrap();
    let escrow_script = escrow_address.assume_checked().script_pubkey();
    let mut fund_builder = party.wallet.bdk_wallet_mut().build_tx();
    fund_builder.add_utxo(allocated).unwrap();
    fund_builder.manually_selected_only();
    fund_builder
        .add_recipient(escrow_script.clone(), BdkAmount::from_sat(amt_sat))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut fund_psbt = fund_builder.finish().unwrap();
    let fund_input = fund_psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut fund_psbt, true);
    let escrow_vout = fund_psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let fund_coloring = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(escrow_vout, AMOUNT)]),
        blinding_fund,
    );
    let ColorPrepareResult {
        batch_transfer_idx: fund_batch_idx,
        ..
    } = party
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut fund_psbt,
            fund_coloring,
            vec![fund_input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    // Coloring defers the stash update: the escrow allocation only exists once the funding TX is
    // broadcast and its fascia consumed. Settling it too leaves the wallet owning nothing, so
    // whatever the claim contributes below is attributable to the claim alone.
    let escrow_txid = fund_psbt.unsigned_tx.compute_txid();
    let fund_signed = party.wallet.sign_psbt(fund_psbt.to_string(), None).unwrap();
    let fund_finalized = party.wallet.finalize_psbt(fund_signed, None).unwrap();
    let fund_tx = Psbt::from_str(&fund_finalized)
        .unwrap()
        .extract_tx()
        .expect("valid funding tx");
    party.wallet.broadcast_tx(fund_tx.clone()).unwrap();
    mine_tx(&escrow_txid.to_string());
    party
        .wallet
        .consume_transfer_fascia(party.party_online(), fund_batch_idx)
        .unwrap();
    party.wait_for_refresh(Some(&asset.asset_id));
    let balance_before_claim = party.get_asset_balance(&asset.asset_id);
    let escrow_outpoint = OutPoint {
        txid: escrow_txid,
        vout: escrow_vout,
    };
    let escrow_witness_utxo = fund_psbt.unsigned_tx.output[escrow_vout as usize].clone();

    assert_eq!(
        party
            .db_txos()
            .iter()
            .filter(|t| t.txid == escrow_txid.to_string() && t.vout == escrow_vout)
            .count(),
        0,
        "foreign escrow outpoint must not be a wallet TXO"
    );
    let stash_on_escrow = party
        .wallet
        .contract_assignments_for_outpoints(contract_id, vec![escrow_outpoint.into()])
        .unwrap();
    assert_eq!(stash_on_escrow.len(), 1);
    assert!(!stash_on_escrow[0].1.is_empty());

    // Claim: spend foreign escrow + uncolored fee UTXO → wallet-owned script.
    let fee_utxo: OutPoint = party
        .list_unspents(true)
        .into_iter()
        .find(|u| {
            u.rgb_allocations.is_empty()
                && OutPoint::from(u.utxo.outpoint.clone()) != allocated
                && OutPoint::from(u.utxo.outpoint.clone()) != escrow_outpoint
        })
        .expect("uncolored fee UTXO")
        .utxo
        .outpoint
        .into();
    let claim_address = BdkAddress::from_str(&party.get_address()).unwrap();
    let mut claim_builder = party.wallet.bdk_wallet_mut().build_tx();
    claim_builder.add_utxo(fee_utxo).unwrap();
    claim_builder.manually_selected_only();
    claim_builder
        .add_recipient(
            claim_address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut claim_psbt = claim_builder.finish().unwrap();
    // BDK 3.2 no longer fills in the previous TXs of the wallet inputs
    party.wallet.add_non_witness_utxos(&mut claim_psbt);
    prepend_psbt_input(
        &mut claim_psbt,
        escrow_outpoint,
        Some(escrow_witness_utxo),
        Some(fund_tx.clone()),
    );
    insert_op_return(&mut claim_psbt, true);
    let claim_vout = claim_psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let claim_coloring = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(claim_vout, AMOUNT)]),
        blinding_claim,
    );

    let txo_count_before = party.db_txos().len();
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party
        .wallet
        .psbt_op_prepare(
            &mut claim_psbt,
            claim_coloring,
            vec![escrow_outpoint],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    // The cooperative signer validates the colored transition without applying or reserving it.
    let txos_before_validation = party.db_txos();
    let allocations = party
        .wallet
        .validate_htlc_spend(
            &claim_psbt,
            contract_id,
            escrow_outpoint,
            AMOUNT,
            claim_vout,
            DEFAULT_INDEXER_URL,
        )
        .unwrap();
    assert_eq!(
        allocations,
        vec![PsbtOpAllocation {
            asset_id: asset.asset_id.clone(),
            vout: Some(claim_vout),
            assignment: Assignment::Fungible(AMOUNT)
        }]
    );
    assert_eq!(
        party.db_txos(),
        txos_before_validation,
        "verification is read-only"
    );
    assert_eq!(
        party.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Prepared
    );

    // The indexer connects and passes the network check, then fails while resolving history.
    // This must remain a retryable network error rather than an accusation of an invalid proof.
    let (indexer_url, indexer) = failing_history_indexer();
    let outage = party.wallet.validate_htlc_spend(
        &claim_psbt,
        contract_id,
        escrow_outpoint,
        AMOUNT,
        claim_vout,
        &indexer_url,
    );
    assert!(matches!(outage, Err(Error::Network { .. })), "{outage:?}");
    assert!(
        indexer.join().unwrap() > 0,
        "history resolution must reach the failing indexer"
    );
    assert_eq!(party.db_txos(), txos_before_validation);
    assert_eq!(
        party.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Prepared
    );
    // Retry the exact same PSBT against the recovered indexer.
    assert_eq!(
        party
            .wallet
            .validate_htlc_spend(
                &claim_psbt,
                contract_id,
                escrow_outpoint,
                AMOUNT,
                claim_vout,
                DEFAULT_INDEXER_URL,
            )
            .unwrap(),
        allocations
    );
    assert!(
        party
            .wallet
            .validate_htlc_spend(
                &claim_psbt,
                contract_id,
                escrow_outpoint,
                AMOUNT - 1,
                claim_vout,
                DEFAULT_INDEXER_URL
            )
            .is_err()
    );
    assert!(
        party
            .wallet
            .validate_htlc_spend(
                &claim_psbt,
                contract_id,
                fee_utxo,
                AMOUNT,
                claim_vout,
                DEFAULT_INDEXER_URL
            )
            .is_err()
    );
    let mut tampered = claim_psbt.clone();
    tampered.unsigned_tx.output[0].script_pubkey = bdk_wallet::bitcoin::ScriptBuf::from_bytes(
        vec![0x6a, 0x20].into_iter().chain([0u8; 32]).collect(),
    );
    assert!(
        matches!(
            party.wallet.validate_htlc_spend(
                &tampered,
                contract_id,
                escrow_outpoint,
                AMOUNT,
                claim_vout,
                DEFAULT_INDEXER_URL
            ),
            Err(Error::InvalidColoringInfo { .. })
        ),
        "a fabricated RGB commitment must remain an invalid proof"
    );
    let mut missing = claim_psbt.clone();
    missing.proprietary.clear();
    assert!(
        party
            .wallet
            .validate_htlc_spend(
                &missing,
                contract_id,
                escrow_outpoint,
                AMOUNT,
                claim_vout,
                DEFAULT_INDEXER_URL
            )
            .is_err()
    );

    let op_dir = party.wallet.get_wallet_dir().join(&operation_dir);
    let escrow_raw = std::fs::read_to_string(op_dir.join("foreign_inputs.json")).unwrap();
    let escrow: serde_json::Value = serde_json::from_str(&escrow_raw).unwrap();
    let entries = escrow["entries"].as_array().unwrap();
    assert_eq!(
        entries.len(),
        1,
        "foreign input must be logged in foreign_inputs.json"
    );
    assert_eq!(entries[0]["asset_id"], asset.asset_id);
    assert_eq!(entries[0]["outpoint"]["txid"], escrow_txid.to_string());
    assert_eq!(entries[0]["outpoint"]["vout"], escrow_vout);

    // Claim Change TXO may be inserted; escrow outpoint must still be absent.
    assert!(party.db_txos().len() >= txo_count_before);
    assert_eq!(
        party
            .db_txos()
            .iter()
            .filter(|t| t.txid == escrow_txid.to_string() && t.vout == escrow_vout)
            .count(),
        0
    );

    let meta_raw = std::fs::read_to_string(op_dir.join("meta.json")).unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_raw).unwrap();
    let batch_idx = meta["batch_transfer_idx"]
        .as_i64()
        .expect("batch always set") as i32;

    let asset_transfers = party.db_asset_transfers_filtered(batch_idx);
    assert_eq!(asset_transfers.len(), 1);
    let colorings = party.db_colorings_filtered(asset_transfers[0].idx);
    assert!(
        !colorings.iter().any(|c| c.r#type == ColoringType::Input),
        "foreign escrow must not get Input colorings"
    );
    let change = colorings
        .iter()
        .find(|c| c.r#type == ColoringType::Change)
        .expect("wallet claim output must project Change for balance APIs");
    assert_eq!(change.assignment, Assignment::Fungible(AMOUNT));

    // the claim tx is not broadcast: apply must refuse so RGB state stays abortable
    let apply = party
        .wallet
        .psbt_op_apply(party.party_online(), &operation_id);
    assert!(matches!(
        apply,
        Err(Error::InvalidPsbtOperationStatus { details })
            if details.contains("not known to the indexer")
    ));
    assert_eq!(
        party.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Prepared
    );

    // The claim batch is WaitingConfirmations, so its Change lands in `future` only. Asserting the
    // delta keeps this independent of how the funding transfer is accounted.
    let balance_after_claim = party.get_asset_balance(&asset.asset_id);
    assert_eq!(
        balance_after_claim.settled, balance_before_claim.settled,
        "unconfirmed claim must not move settled balance"
    );
    assert_eq!(
        balance_after_claim.future - balance_before_claim.future,
        AMOUNT,
        "Change projection must appear in future balance after foreign-escrow claim"
    );
}

/// Issue #90 claim: foreign HTLC UTXO spent to a `witness_receive` destination. Receive is the
/// sole allocation owner; color-prepare must not also project Change on that output.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_foreign_escrow_witness_receive_apply_refresh_balance() {
    initialize();

    let amt_sat = 500;
    let blinding_fund = 777;
    let blinding_claim = 888;

    let mut party = get_funded_noutxo_party!();
    let mut escrow_party = get_empty_party!();
    party.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party.issue_asset_nia(Some(&[AMOUNT]));
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();

    let allocated: OutPoint = party
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint
        .into();

    let escrow_address = BdkAddress::from_str(&escrow_party.get_address()).unwrap();
    let escrow_script = escrow_address.assume_checked().script_pubkey();
    let mut fund_builder = party.wallet.bdk_wallet_mut().build_tx();
    fund_builder.add_utxo(allocated).unwrap();
    fund_builder.manually_selected_only();
    fund_builder
        .add_recipient(escrow_script.clone(), BdkAmount::from_sat(amt_sat))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut fund_psbt = fund_builder.finish().unwrap();
    let fund_input = fund_psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut fund_psbt, true);
    let escrow_vout = fund_psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let fund_coloring = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(escrow_vout, AMOUNT)]),
        blinding_fund,
    );
    let ColorPrepareResult {
        batch_transfer_idx: fund_batch_idx,
        ..
    } = party
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut fund_psbt,
            fund_coloring,
            vec![fund_input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let escrow_txid = fund_psbt.unsigned_tx.compute_txid();
    let fund_signed = party.wallet.sign_psbt(fund_psbt.to_string(), None).unwrap();
    let fund_finalized = party.wallet.finalize_psbt(fund_signed, None).unwrap();
    let fund_tx = Psbt::from_str(&fund_finalized)
        .unwrap()
        .extract_tx()
        .expect("valid funding tx");
    party.wallet.broadcast_tx(fund_tx.clone()).unwrap();
    mine_tx(&escrow_txid.to_string());
    party
        .wallet
        .consume_transfer_fascia(party.party_online(), fund_batch_idx)
        .unwrap();
    party.wait_for_refresh(Some(&asset.asset_id));
    let balance_before_claim = party.get_asset_balance(&asset.asset_id);
    let escrow_outpoint = OutPoint {
        txid: escrow_txid,
        vout: escrow_vout,
    };
    let escrow_witness_utxo = fund_psbt.unsigned_tx.output[escrow_vout as usize].clone();

    assert_eq!(
        party
            .db_txos()
            .iter()
            .filter(|t| t.txid == escrow_txid.to_string() && t.vout == escrow_vout)
            .count(),
        0,
        "foreign escrow outpoint must not be a wallet TXO"
    );
    let stash_on_escrow = party
        .wallet
        .contract_assignments_for_outpoints(contract_id, vec![escrow_outpoint.into()])
        .unwrap();
    assert_eq!(stash_on_escrow.len(), 1);
    assert!(!stash_on_escrow[0].1.is_empty());

    let receive_data = party.witness_receive_out_of_band();
    let claim_script = script_buf_from_recipient_id(receive_data.recipient_id.clone())
        .unwrap()
        .expect("witness_receive yields a script");
    assert!(
        !party.db_pending_witness_scripts().is_empty(),
        "witness_receive must leave a pending witness script"
    );
    let incoming_before = party
        .list_transfers_filtered(AssetFilter::AnyOrNone, TransferScope::All)
        .into_iter()
        .find(|t| {
            t.kind == TransferKind::ReceiveWitness
                && t.recipient_id.as_deref() == Some(receive_data.recipient_id.as_str())
        })
        .expect("witness_receive must create an incoming transfer");
    assert_eq!(incoming_before.status, TransferStatus::WaitingCounterparty);

    let fee_utxo: OutPoint = party
        .list_unspents(true)
        .into_iter()
        .find(|u| {
            u.rgb_allocations.is_empty()
                && OutPoint::from(u.utxo.outpoint.clone()) != allocated
                && OutPoint::from(u.utxo.outpoint.clone()) != escrow_outpoint
        })
        .expect("uncolored fee UTXO")
        .utxo
        .outpoint
        .into();
    let mut claim_builder = party.wallet.bdk_wallet_mut().build_tx();
    claim_builder.add_utxo(fee_utxo).unwrap();
    claim_builder.manually_selected_only();
    claim_builder
        .add_recipient(claim_script.clone(), BdkAmount::from_sat(amt_sat))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut claim_psbt = claim_builder.finish().unwrap();
    // BDK 3.2 no longer fills in the previous TXs of the wallet inputs
    party.wallet.add_non_witness_utxos(&mut claim_psbt);
    prepend_psbt_input(
        &mut claim_psbt,
        escrow_outpoint,
        Some(escrow_witness_utxo),
        Some(fund_tx),
    );
    insert_op_return(&mut claim_psbt, true);
    let claim_vout = claim_psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let claim_coloring = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(claim_vout, AMOUNT)]),
        blinding_claim,
    );

    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party
        .wallet
        .psbt_op_prepare(
            &mut claim_psbt,
            claim_coloring,
            vec![escrow_outpoint],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let meta_raw = std::fs::read_to_string(
        party
            .wallet
            .get_wallet_dir()
            .join(&operation_dir)
            .join("meta.json"),
    )
    .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_raw).unwrap();
    let batch_idx = meta["batch_transfer_idx"]
        .as_i64()
        .expect("batch always set") as i32;
    let asset_transfers = party.db_asset_transfers_filtered(batch_idx);
    assert_eq!(asset_transfers.len(), 1);
    let colorings = party.db_colorings_filtered(asset_transfers[0].idx);
    assert!(
        !colorings.iter().any(|c| c.r#type == ColoringType::Change),
        "witness_receive destination must not be projected as Change"
    );
    assert!(
        !colorings.iter().any(|c| c.r#type == ColoringType::Input),
        "foreign escrow must not get Input colorings"
    );

    let incoming_after_prepare = party
        .list_transfers_filtered(AssetFilter::AnyOrNone, TransferScope::All)
        .into_iter()
        .find(|t| t.idx == incoming_before.idx)
        .unwrap();
    assert_eq!(
        incoming_after_prepare.status,
        TransferStatus::WaitingCounterparty,
        "prepare must not consume the open witness_receive"
    );
    let balance_after_prepare = party.get_asset_balance(&asset.asset_id);
    assert_eq!(
        balance_after_prepare.settled, balance_before_claim.settled,
        "prepare must not move settled balance"
    );
    assert_eq!(
        balance_after_prepare.future, balance_before_claim.future,
        "witness_receive owns the output: prepare must not add a Change future allocation"
    );

    // Claimant signs the fee input; escrow_party signs the foreign HTLC lock.
    let signed_by_claimant = party
        .wallet
        .sign_psbt(claim_psbt.to_string(), None)
        .unwrap();
    let signed_psbt = escrow_party
        .wallet
        .sign_psbt(signed_by_claimant, None)
        .unwrap();
    let finalized_psbt = escrow_party
        .wallet
        .finalize_psbt(signed_psbt, None)
        .unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    let claim_txid = tx.compute_txid().to_string();
    party.wallet.broadcast_tx(tx).unwrap();
    party
        .wallet
        .psbt_op_apply(party.party_online(), &operation_id)
        .unwrap();
    assert_eq!(
        party.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Applied
    );
    mine(false);

    let consignment_path = crate::wallet::rust_only::psbt_op_consignment_path(
        &party.wallet.get_wallet_dir().join(&operation_dir),
        &asset.asset_id,
    );
    party
        .wallet
        .provide_out_of_band_consignment(
            party.party_online(),
            consignment_path.to_string_lossy().to_string(),
            vec![],
        )
        .unwrap();
    mine(false);
    party.wait_for_refresh(None);

    let receive = party
        .list_transfers(Some(&asset.asset_id))
        .into_iter()
        .find(|t| t.kind == TransferKind::ReceiveWitness)
        .expect("incoming witness transfer");
    assert_eq!(receive.status, TransferStatus::Settled);
    assert_eq!(receive.assignments, vec![Assignment::Fungible(AMOUNT)]);
    assert_eq!(
        receive.recipient_id.as_deref(),
        Some(receive_data.recipient_id.as_str())
    );

    let claim_txo = party
        .db_txos()
        .into_iter()
        .find(|t| t.txid == claim_txid && t.vout == claim_vout)
        .expect("claim output must exist after receive processing");
    let claim_colorings: Vec<_> = party
        .db_colorings()
        .into_iter()
        .filter(|c| c.txo_idx == claim_txo.idx)
        .collect();
    assert!(
        claim_colorings
            .iter()
            .any(|c| c.r#type == ColoringType::Receive
                && c.assignment == Assignment::Fungible(AMOUNT)),
        "Receive must own the claimed allocation"
    );
    assert!(
        !claim_colorings
            .iter()
            .any(|c| c.r#type == ColoringType::Change),
        "Change + Receive on the same TXO would double-count balance"
    );

    let balance = party.get_asset_balance(&asset.asset_id);
    assert_eq!(balance.settled, AMOUNT);
    assert_eq!(balance.future, AMOUNT);
    assert_eq!(balance.spendable, AMOUNT);
}

/// An incoming accept of the same tx stores the witness but only its own contract's bundle:
/// `psbt_op_apply` must still consume the fascia.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_apply_consumes_fascia_after_incoming_accept_of_same_witness() {
    initialize();

    let amt_sat = 500;
    let blinding = 999;

    let mut party = get_funded_noutxo_party!();
    party.create_utxos(false, Some(2), Some(5000), FEE_RATE, None);
    let asset_a = party.issue_asset_nia(Some(&[AMOUNT]));
    let asset_b = party.issue_asset_nia(Some(&[AMOUNT]));
    let contract_a = ContractId::from_str(&asset_a.asset_id).unwrap();
    let contract_b = ContractId::from_str(&asset_b.asset_id).unwrap();

    let colored_inputs: Vec<OutPoint> = party
        .list_unspents(true)
        .into_iter()
        .filter(|u| !u.rgb_allocations.is_empty())
        .map(|u| u.utxo.outpoint.into())
        .collect();
    assert!(!colored_inputs.is_empty());

    let receive_data = party.witness_receive_out_of_band();
    let claim_script = script_buf_from_recipient_id(receive_data.recipient_id.clone())
        .unwrap()
        .expect("witness_receive yields a script");

    let mut builder = party.wallet.bdk_wallet_mut().build_tx();
    for outpoint in &colored_inputs {
        builder.add_utxo(*outpoint).unwrap();
    }
    builder.manually_selected_only();
    builder
        .add_recipient(claim_script.clone(), BdkAmount::from_sat(amt_sat))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = builder.finish().unwrap();
    insert_op_return(&mut psbt, true);
    let claim_vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.script_pubkey == claim_script)
        .unwrap() as u32;
    let change_vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| !o.script_pubkey.is_op_return() && o.script_pubkey != claim_script)
        .expect("BDK change output") as u32;

    let coloring_info = ColoringInfo {
        asset_info_map: HashMap::from([
            (
                contract_a,
                AssetColoringInfo {
                    output_map: HashMap::from([(claim_vout, AMOUNT)]),
                    static_blinding: Some(blinding),
                },
            ),
            (
                contract_b,
                AssetColoringInfo {
                    output_map: HashMap::from([(change_vout, AMOUNT)]),
                    static_blinding: Some(blinding),
                },
            ),
        ]),
        static_blinding: Some(blinding),
        nonce: None,
    };
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            colored_inputs.clone(),
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let signed_psbt = party.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = party.wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    let bitcoin_txid = tx.compute_txid();
    let txid = bitcoin_txid.to_string();
    party.wallet.broadcast_tx(tx).unwrap();
    mine_tx(&txid);

    let consignment_path = crate::wallet::rust_only::psbt_op_consignment_path(
        &party.wallet.get_wallet_dir().join(&operation_dir),
        &asset_a.asset_id,
    );
    party
        .wallet
        .provide_out_of_band_consignment(
            party.party_online(),
            consignment_path.to_string_lossy().to_string(),
            vec![],
        )
        .unwrap();
    let change_outpoint = OutPoint {
        txid: bitcoin_txid,
        vout: change_vout,
    };
    let stash_b_before_apply = party
        .wallet
        .contract_assignments_for_outpoints(contract_b, vec![change_outpoint.into()])
        .unwrap();
    assert!(
        stash_b_before_apply[0].1.is_empty(),
        "asset B bundle is only in the fascia, the incoming accept must not add it"
    );

    party
        .wallet
        .psbt_op_apply(party.party_online(), &operation_id)
        .unwrap();
    assert_eq!(
        party.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Applied
    );
    let stash_b_after_apply = party
        .wallet
        .contract_assignments_for_outpoints(contract_b, vec![change_outpoint.into()])
        .unwrap();
    assert_eq!(
        stash_b_after_apply[0].1,
        vec![Assignment::Fungible(AMOUNT)],
        "asset B change must be in the stash after psbt_op_apply"
    );

    mine(false);
    party.wait_for_refresh(None);
    let balance_b = party.get_asset_balance(&asset_b.asset_id);
    assert_eq!(balance_b.settled, AMOUNT);
    assert_eq!(balance_b.spendable, AMOUNT);
    let balance_a = party.get_asset_balance(&asset_a.asset_id);
    assert_eq!(balance_a.settled, AMOUNT);
    assert_eq!(balance_a.spendable, AMOUNT);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_status_errors_for_unknown_and_invalid_transition() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    // Too short / not 32 hex → rejected before path join.
    assert!(matches!(
        party_send.wallet.psbt_op_reconcile("deadbeefdeadbeef"),
        Err(Error::PsbtOperationNotFound { .. })
    ));
    assert!(matches!(
        party_send
            .wallet
            .psbt_op_apply(party_send.party_online(), "../escape"),
        Err(Error::PsbtOperationNotFound { .. })
    ));
    // Valid format, unknown id.
    assert!(matches!(
        party_send.wallet.psbt_op_apply(
            party_send.party_online(),
            "0123456789abcdef0123456789abcdef",
        ),
        Err(Error::PsbtOperationNotFound { .. })
    ));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    // Broadcast + apply once, then apply again must fail closed.
    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = party_send.wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    party_send.wallet.broadcast_tx(tx).unwrap();
    party_send
        .wallet
        .psbt_op_apply(party_send.party_online(), &operation_id)
        .unwrap();
    assert!(matches!(
        party_send
            .wallet
            .psbt_op_apply(party_send.party_online(), &operation_id),
        Err(Error::InvalidPsbtOperationStatus { .. })
    ));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_rejects_path_traversal_operation_id_and_tampered_meta() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let wallet_dir = party_send.wallet.get_wallet_dir();
    let sentinel = wallet_dir.join("sentinel_outside_psbt_ops.txt");
    std::fs::write(&sentinel, b"untouched").unwrap();
    files::changed(&sentinel);

    let online = party_send.party_online();
    for bad_id in [
        "../sentinel_outside_psbt_ops.txt",
        "..",
        "abc",
        "0123456789ABCDEF0123456789abcdef", // uppercase rejected
        "0123456789abcdef0123456789abcde/", // slash
    ] {
        assert!(
            matches!(
                party_send
                    .wallet
                    .psbt_op_apply(party_send.party_online(), bad_id),
                Err(Error::PsbtOperationNotFound { .. })
            ),
            "expected rejection for {bad_id:?}"
        );
        assert!(
            matches!(
                party_send.wallet.psbt_op_reconcile(bad_id),
                Err(Error::PsbtOperationNotFound { .. })
            ),
            "expected reconcile rejection for {bad_id:?}"
        );
        assert!(
            matches!(
                party_send.wallet.psbt_op_abort(online, bad_id),
                Err(Error::PsbtOperationNotFound { .. })
            ),
            "expected abort rejection for {bad_id:?}"
        );
    }
    assert_eq!(
        std::fs::read(&sentinel).unwrap(),
        b"untouched",
        "traversal must not touch files outside psbt_ops"
    );

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let meta_path = wallet_dir.join(&operation_dir).join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
    meta["schema_version"] = serde_json::json!(99);
    std::fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
    files::changed(&meta_path);
    assert!(matches!(
        party_send.wallet.psbt_op_reconcile(&operation_id),
        Err(Error::Inconsistency { details })
            if details.contains("unsupported schema version")
    ));

    meta["schema_version"] = serde_json::json!(1);
    meta["operation_id"] = serde_json::json!("../../sentinel_outside_psbt_ops.txt");
    std::fs::write(&meta_path, serde_json::to_string_pretty(&meta).unwrap()).unwrap();
    files::changed(&meta_path);

    assert!(matches!(
        party_send
            .wallet
            .psbt_op_apply(party_send.party_online(), &operation_id),
        Err(Error::Internal { .. })
    ));
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");
}

/// Recognized `psbt_ops/{id}` dirs with corrupt meta must fail closed on scan, not look like
/// NotFound. A dir with no `meta.json` is an unpublished prepare and is skipped.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_scan_fails_closed_on_corrupt_meta() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    assert_eq!(
        party_send
            .wallet
            .psbt_op_by_txid(&txid)
            .unwrap()
            .operation_id,
        operation_id
    );

    let ops_root = party_send.wallet.get_wallet_dir().join("psbt_ops");
    std::fs::create_dir_all(ops_root.join("not-an-operation-id")).unwrap();
    let unpublished = ops_root.join("0123456789abcdef0123456789abcdef");
    std::fs::create_dir_all(&unpublished).unwrap();
    assert_eq!(
        party_send
            .wallet
            .psbt_op_by_txid(&txid)
            .unwrap()
            .operation_id,
        operation_id,
        "missing meta.json is unpublished, scan must still find committed ops"
    );

    let extra_meta = unpublished.join("meta.json");
    std::fs::write(&extra_meta, b"{\"schema_version\":1,").unwrap();
    files::changed(&extra_meta);
    let truncated = party_send.wallet.psbt_op_by_txid(&txid);
    assert!(
        matches!(
            truncated,
            Err(Error::Inconsistency { ref details }) if details.contains("invalid meta.json")
        ),
        "truncated meta must not look like NotFound, got {truncated:?}"
    );

    std::fs::write(&extra_meta, b"not-json").unwrap();
    let malformed = party_send.wallet.psbt_op_by_txid(&txid);
    assert!(
        matches!(
            malformed,
            Err(Error::Inconsistency { ref details }) if details.contains("invalid meta.json")
        ),
        "malformed meta must not look like NotFound, got {malformed:?}"
    );

    let fail = party_send.fail_transfers(None, false, true);
    assert!(
        matches!(
            fail,
            Err(Error::Inconsistency { ref details }) if details.contains("invalid meta.json")
        ),
        "heal/scan during fail_transfers must not skip corrupt meta, got {fail:?}"
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_apply_recovers_after_crash_between_stash_consume_and_db_commit() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = party_send.wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    party_send.wallet.broadcast_tx(tx).unwrap();

    crate::wallet::rust_only::MOCK_FAIL_AFTER_STASH_CONSUME.with(|f| *f.borrow_mut() = true);
    assert!(matches!(
        party_send.wallet.psbt_op_apply(party_send.party_online(),&operation_id),
        Err(Error::Internal { details }) if details.contains("mock failure after HTLC stash consume")
    ));

    let op_dir = party_send.wallet.get_wallet_dir().join(&operation_dir);
    assert!(
        op_dir.join("stash_consumed").exists(),
        "durable marker must exist after stash consume"
    );
    let meta: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(op_dir.join("meta.json")).unwrap()).unwrap();
    assert_eq!(meta["status"], "prepared");

    // Aborting now would fail the batch while the stash keeps the consumed fascia.
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let online = party_send.party_online();
    assert!(matches!(
        party_send.wallet.psbt_op_abort(online, &operation_id),
        Err(Error::InvalidPsbtOperationStatus { details }) if details.contains("already consumed")
    ));
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));

    // Retry finishes without re-consuming.
    party_send
        .wallet
        .psbt_op_apply(party_send.party_online(), &operation_id)
        .unwrap();
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Applied
    );
    assert!(!op_dir.join("stash_consumed").exists());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_apply_recovers_after_crash_between_stock_persist_and_marker() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = party_send.wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    party_send.wallet.broadcast_tx(tx).unwrap();

    crate::wallet::rust_only::MOCK_FAIL_AFTER_STOCK_PERSIST.with(|f| *f.borrow_mut() = true);
    assert!(matches!(
        party_send.wallet.psbt_op_apply(party_send.party_online(), &operation_id),
        Err(Error::Internal { details }) if details.contains("stock persist before marker")
    ));

    let op_dir = party_send.wallet.get_wallet_dir().join(&operation_dir);
    assert!(
        !op_dir.join("stash_consumed").exists(),
        "marker must not exist if we crashed after stock persist"
    );

    party_send
        .wallet
        .psbt_op_apply(party_send.party_online(), &operation_id)
        .unwrap();
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Applied
    );
}

/// The accept paths reach the indexer/resolver, which unwrap the online data, so they have to
/// fail closed on an offline wallet instead of panicking.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn accept_paths_fail_when_offline() {
    initialize();

    let mut offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };
    let result = offline_party.wallet.accept_transfer_consignment(
        Online { id: 0 },
        PathBuf::from("not-checked-before-the-online-guard"),
        FAKE_TXID.to_string(),
        0,
        777,
    );
    assert_matches!(result, Err(Error::Offline));

    let result = offline_party.wallet.accept_htlc_consignment(
        Online { id: 0 },
        s!("not-checked-before-the-online-guard"),
        FAKE_TXID.to_string(),
        0,
        s!("bcrt:wvout:not-checked-before-the-online-guard"),
        777,
        MIN_CONFIRMATIONS,
        expected_nia(FAKE_TXID, AMOUNT),
    );
    assert_matches!(result, Err(Error::Offline));

    let result = offline_party
        .wallet
        .consume_transfer_fascia(Online { id: 0 }, 1);
    assert_matches!(result, Err(Error::Offline));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_abort_from_prepared_marks_failed() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));

    let online = party_send.party_online();
    party_send
        .wallet
        .psbt_op_abort(online, &operation_id)
        .unwrap();

    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Failed
    );
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Failed));

    let rows = party_send
        .wallet
        .contract_assignments_for_outpoints(contract_id, vec![input.into()])
        .unwrap();
    assert!(!rows[0].1.is_empty());

    party_send
        .wallet
        .psbt_op_abort(party_send.party_online(), &operation_id)
        .unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_abort_recovers_after_crash_between_sql_fail_and_journal() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    crate::wallet::rust_only::MOCK_FAIL_AFTER_PSBT_OP_SQL_FAIL.with(|f| *f.borrow_mut() = true);
    assert!(matches!(
        party_send.wallet.psbt_op_abort(party_send.party_online(), &operation_id),
        Err(Error::Internal { details }) if details.contains("SQL fail")
    ));
    let meta: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            party_send
                .wallet
                .get_wallet_dir()
                .join(&operation_dir)
                .join("meta.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(meta["status"], "prepared");
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Failed));
    party_send
        .wallet
        .psbt_op_abort(party_send.party_online(), &operation_id)
        .unwrap();
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Failed
    );
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Failed));
    assert!(!party_send.fail_transfers_all());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_fail_transfers_expiration_heals_meta() {
    initialize();
    // no sender proxy is involved: let the expiration take effect without the skew margin
    MOCK_CLOCK_SKEW_MARGIN.replace(Some(0));

    let amt_sat = 500;
    let blinding = 777;
    let expiration_secs: u64 = 1;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            Some((now().unix_timestamp() + expiration_secs as i64) as u64),
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    std::thread::sleep(std::time::Duration::from_millis(
        expiration_secs * 1000 + 2000,
    ));
    assert!(party_send.fail_transfers_all());
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Failed));
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Failed
    );
    let mark = party_send.wallet.psbt_op_mark_broadcast(&operation_id);
    assert!(
        matches!(mark, Err(Error::InvalidPsbtOperationStatus { .. })),
        "mark_broadcast must refuse a failed operation, got {mark:?}"
    );

    party_send
        .wallet
        .psbt_op_abort(party_send.party_online(), &operation_id)
        .unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_abort_refused_after_broadcast_attempt() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let batch_idx = {
        let meta: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                party_send
                    .wallet
                    .get_wallet_dir()
                    .join(&operation_dir)
                    .join("meta.json"),
            )
            .unwrap(),
        )
        .unwrap();
        meta["batch_transfer_idx"].as_i64().unwrap() as i32
    };

    party_send
        .wallet
        .psbt_op_mark_broadcast(&operation_id)
        .unwrap();
    let abort = party_send
        .wallet
        .psbt_op_abort(party_send.party_online(), &operation_id);
    assert!(
        matches!(
            abort,
            Err(Error::InvalidPsbtOperationStatus { ref details })
                if details.contains("automatic rollback is refused")
        ),
        "got {abort:?}"
    );
    let fail = party_send.fail_transfers(Some(batch_idx), false, false);
    assert!(
        matches!(fail, Err(Error::CannotFailBatchTransfer)),
        "fail_transfers must not bypass broadcast, got {fail:?}"
    );
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Prepared
    );
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_fail_transfers_bulk_releases_expired_attempted_batch() {
    initialize();
    // no sender proxy is involved: let the expiration take effect without the skew margin
    MOCK_CLOCK_SKEW_MARGIN.replace(Some(0));

    let amt_sat = 500;
    let blinding = 777;
    let expiration_secs: u64 = 1;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            Some((now().unix_timestamp() + expiration_secs as i64) as u64),
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    party_send
        .wallet
        .psbt_op_mark_broadcast(&operation_id)
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(
        expiration_secs * 1000 + 2000,
    ));
    assert!(
        party_send.fail_transfers_all(),
        "bulk expiry must release an Attempted batch the indexer never saw"
    );
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Failed));
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Failed
    );
}

/// A broadcast attempt blocks rollback only until expiration.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_abort_allowed_after_expiration_when_tx_unknown() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;
    let expiration_secs: u64 = 2;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            Some((now().unix_timestamp() + expiration_secs as i64) as u64),
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    party_send
        .wallet
        .psbt_op_mark_broadcast(&operation_id)
        .unwrap();
    let abort = party_send
        .wallet
        .psbt_op_abort(party_send.party_online(), &operation_id);
    assert!(
        matches!(
            abort,
            Err(Error::InvalidPsbtOperationStatus { ref details })
                if details.contains("refused until the batch transfer expires")
        ),
        "got {abort:?}"
    );
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Initiated));
    party_send
        .wallet
        .psbt_op_mark_broadcast(&operation_id)
        .unwrap();

    std::thread::sleep(std::time::Duration::from_millis(
        expiration_secs * 1000 + 2000,
    ));
    party_send
        .wallet
        .psbt_op_abort(party_send.party_online(), &operation_id)
        .unwrap();
    assert!(party_send.check_test_transfer_status_sender(&txid, TransferStatus::Failed));
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Failed
    );
}

#[cfg(feature = "_online")]
#[test]
fn psbt_op_consignment_path_is_windows_safe_and_creatable() {
    let tmp = tempfile::tempdir().unwrap();
    let asset_id = "rgb:lJFja2kw-h_azlEd-7CNPxwf-UsvIDhH-UD0Y1f9-8f26jLk";
    let path = crate::wallet::rust_only::psbt_op_consignment_path(tmp.path(), asset_id);
    for component in path.components() {
        let name = component.as_os_str().to_string_lossy();
        assert!(
            !name.contains(':'),
            "path component must not contain ':': {name}"
        );
    }
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"consignment").unwrap();
    assert!(path.is_file());
}

/// apply / get_by_txid must refuse a payload that no longer matches the manifest hashes.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_apply_rejects_tampered_fascia() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let fascia_path = party_send
        .wallet
        .get_wallet_dir()
        .join(&operation_dir)
        .join("fascia");
    let mut fascia = std::fs::read(&fascia_path).unwrap();
    fascia.push(b'x');
    std::fs::write(&fascia_path, fascia).unwrap();

    let apply = party_send
        .wallet
        .psbt_op_apply(party_send.party_online(), &operation_id);
    assert!(
        matches!(
            apply,
            Err(Error::Inconsistency { ref details }) if details.contains("fascia hash mismatch")
        ),
        "got {apply:?}"
    );
    let adopted = party_send
        .wallet
        .psbt_op_by_txid(&psbt.unsigned_tx.compute_txid().to_string());
    assert!(
        matches!(
            adopted,
            Err(Error::Inconsistency { ref details }) if details.contains("fascia hash mismatch")
        ),
        "got {adopted:?}"
    );
}

/// A second live batch for the same txid would reserve the same inputs twice and leave the
/// txid-based batch recovery ambiguous, so registering one has to be refused.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_prepare_rejects_second_live_batch_for_same_txid() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    // Preparing leaves the stash untouched and the coloring uses a static blinding, so the same
    // PSBT prepared twice commits to the same witness txid.
    let mut retried_psbt = psbt.clone();
    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info.clone(),
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();

    let adopted = party_send.wallet.psbt_op_by_txid(&txid).unwrap();
    assert_eq!(adopted.operation_id, operation_id);
    assert_eq!(adopted.txid, txid);
    assert_eq!(adopted.status, PsbtOperationStatus::Prepared);
    assert_eq!(adopted.colored_psbt, psbt.to_string());
    let retried = party_send.wallet.psbt_op_prepare(
        &mut retried_psbt,
        coloring_info.clone(),
        vec![input],
        MIN_CONFIRMATIONS,
        None,
    );
    assert_matches!(
        retried,
        Err(Error::BatchTransferAlreadyExists { txid: ref t, .. }) if *t == txid
    );
    let adopted_again = party_send.wallet.psbt_op_by_txid(&txid).unwrap();
    assert_eq!(adopted_again.operation_id, operation_id);
    assert_eq!(retried_psbt.unsigned_tx.compute_txid().to_string(), txid);
}

/// `psbt_op_apply` must not consume RGB state until the indexer can see the witness TX, otherwise
/// there is no safe abort path.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_apply_refused_before_broadcast() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let PsbtOpPrepareResult { operation_id, .. } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let online = party_send.party_online();
    assert!(matches!(
        party_send.wallet.psbt_op_apply(online, &operation_id),
        Err(Error::InvalidPsbtOperationStatus { details })
            if details.contains("not known to the indexer")
    ));
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Prepared
    );

    // abort is still the way out: the stash was never consumed
    party_send
        .wallet
        .psbt_op_abort(party_send.party_online(), &operation_id)
        .unwrap();
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Failed
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn psbt_op_prepare_apply_round_trip() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let PsbtOpPrepareResult {
        operation_id,
        operation_dir,
        ..
    } = party_send
        .wallet
        .psbt_op_prepare(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let op_dir = party_send.wallet.get_wallet_dir().join(&operation_dir);
    let consignment_path =
        crate::wallet::rust_only::psbt_op_consignment_path(&op_dir, &asset.asset_id);
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let consignment = general_purpose::STANDARD.encode(std::fs::read(consignment_path).unwrap());

    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = party_send.wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    party_send.wallet.broadcast_tx(tx).unwrap();

    party_send
        .wallet
        .psbt_op_apply(party_send.party_online(), &operation_id)
        .unwrap();
    assert_eq!(
        party_send.wallet.psbt_op_reconcile(&operation_id).unwrap(),
        PsbtOperationStatus::Applied
    );

    let recv_online = recv_party.party_online();
    let witness_recipient_id = recipient_id_from_script_buf(
        psbt.unsigned_tx.output[vout as usize].script_pubkey.clone(),
        BitcoinNetwork::Regtest,
    );
    recv_party
        .wallet
        .accept_htlc_consignment(
            recv_online,
            consignment,
            txid,
            vout,
            witness_recipient_id,
            blinding,
            0,
            expected_nia(&asset.asset_id, AMOUNT),
        )
        .unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_fail() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    let mut output_map = HashMap::new();
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    output_map.insert(output.0 as u32, AMOUNT);
    let coloring_info = coloring_info_for(&asset.asset_id, output_map, blinding);

    let result =
        party_send
            .wallet
            .color_psbt_for_outpoints(&mut psbt, coloring_info.clone(), vec![]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m }) if m == "input_outpoints is empty"
    );

    let missing = OutPoint::from_str(FAKE_OUTPOINT).unwrap();
    let result =
        party_send
            .wallet
            .color_psbt_for_outpoints(&mut psbt, coloring_info.clone(), vec![missing]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "input_outpoints must be a subset of PSBT inputs"
    );

    let result =
        party_send
            .wallet
            .color_psbt_for_outpoints(&mut psbt, coloring_info.clone(), vec![input]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "PSBT must include an OP_RETURN output"
    );

    insert_op_return(&mut psbt, false);
    assert!(
        psbt.unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_p2tr()),
        "test wallet must produce P2TR outputs for OpretFirst validation"
    );
    let result = party_send
        .wallet
        .color_psbt_for_outpoints(&mut psbt, coloring_info, vec![input]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "OP_RETURN must be the first PSBT output"
    );

    insert_op_return(&mut psbt, true);
    let op_return_vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.script_pubkey.is_op_return())
        .unwrap() as u32;
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(op_return_vout, AMOUNT)]),
        blinding,
    );
    let result = party_send
        .wallet
        .color_psbt_for_outpoints(&mut psbt, coloring_info, vec![input]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.starts_with(&format!("output_map vout {op_return_vout} points to the OP_RETURN output"))
    );
}

/// Persist has to encode a witness recipient ID for each destination, and a bare-multisig output
/// is not an AddressPayload: the output map check refuses it before anything is colored.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_and_prepare_consume_rejects_nonstandard_output_script() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    psbt.unsigned_tx.output[vout as usize].script_pubkey = bare_multisig_script();
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let result = party_send
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.starts_with(&format!("output_map vout {vout} script cannot carry an RGB witness seal"))
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_rejects_omitted_allocations() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_997_000);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT, AMOUNT]));

    let allocated: Vec<OutPoint> = party_send
        .list_unspents(true)
        .into_iter()
        .filter(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .map(|u| u.utxo.outpoint.into())
        .collect();
    assert!(allocated.len() >= 2);

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(allocated[0]).unwrap();
    tx_builder.add_utxo(allocated[1]).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    insert_op_return(&mut psbt, true);

    let mut output_map = HashMap::new();
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    output_map.insert(output.0 as u32, AMOUNT);
    let coloring_info = coloring_info_for(&asset.asset_id, output_map, blinding);

    let result =
        party_send
            .wallet
            .color_psbt_for_outpoints(&mut psbt, coloring_info, vec![allocated[0]]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.contains("PSBT inputs omitted from input_outpoints carry RGB allocations")
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_rejects_uncolored_allocations() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_997_000);
    let asset_a = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let asset_b = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let mut allocated: Vec<OutPoint> = party_send
        .list_unspents(true)
        .into_iter()
        .filter(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .map(|u| u.utxo.outpoint.into())
        .collect();
    allocated.sort_by_key(|o| (o.txid, o.vout));
    allocated.dedup();
    assert!(allocated.len() >= 2);

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(allocated[0]).unwrap();
    tx_builder.add_utxo(allocated[1]).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    insert_op_return(&mut psbt, true);

    let mut output_map = HashMap::new();
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    output_map.insert(output.0 as u32, AMOUNT);
    let coloring_info = coloring_info_for(&asset_a.asset_id, output_map, blinding);

    let result = party_send.wallet.color_psbt_for_outpoints(
        &mut psbt,
        coloring_info,
        vec![allocated[0], allocated[1]],
    );
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.contains("contracts not listed in coloring_info")
                && m.contains(&asset_b.asset_id)
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_rejects_signed_psbt_with_existing_op_return() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    insert_op_return(&mut psbt, true);

    let mut output_map = HashMap::new();
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    output_map.insert(output.0 as u32, AMOUNT);
    let coloring_info = coloring_info_for(&asset.asset_id, output_map, blinding);

    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let mut signed_psbt = Psbt::from_str(&signed_psbt).unwrap();
    let result = party_send
        .wallet
        .color_psbt(&mut signed_psbt, coloring_info.clone());
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "cannot color a signed PSBT: RGB commitment rewrites the OP_RETURN output"
    );

    let input = psbt.unsigned_tx.input[0].previous_output;
    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let mut signed_psbt = Psbt::from_str(&signed_psbt).unwrap();
    let result =
        party_send
            .wallet
            .color_psbt_for_outpoints(&mut signed_psbt, coloring_info, vec![input]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m == "cannot color a signed PSBT: RGB commitment rewrites the OP_RETURN output"
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_persist_projects_change_for_wallet_owned_output() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    party_send.create_utxos(false, Some(2), None, FEE_RATE, None);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let allocated: OutPoint = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint
        .into();

    // Self-send: RGB destination is a wallet-owned script → Change coloring, not Burn.
    let self_address = BdkAddress::from_str(&party_send.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder.add_utxo(allocated).unwrap();
    tx_builder.manually_selected_only();
    tx_builder
        .add_recipient(
            self_address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);

    let ColorPrepareResult {
        batch_transfer_idx, ..
    } = party_send
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let transfers = party_send.list_transfers(Some(&asset.asset_id));
    let initiated = transfers
        .iter()
        .find(|t| t.status == TransferStatus::Initiated && t.kind == TransferKind::Send)
        .expect("self-send color transfer must be Send, not Burn");
    assert!(initiated.recipient_id.is_some());

    let asset_transfers = party_send.db_asset_transfers_filtered(batch_transfer_idx);
    assert_eq!(asset_transfers.len(), 1);
    let colorings = party_send.db_colorings_filtered(asset_transfers[0].idx);
    assert!(colorings.iter().any(|c| c.r#type == ColoringType::Input));
    let change = colorings
        .iter()
        .find(|c| c.r#type == ColoringType::Change)
        .expect("wallet-owned output_map vout must project Change");
    assert_eq!(change.assignment, Assignment::Fungible(AMOUNT));

    let change_txo = party_send
        .db_txos()
        .into_iter()
        .find(|t| t.idx == change.txo_idx)
        .unwrap();
    assert_eq!(change_txo.vout, vout);
    assert_eq!(change_txo.txid, psbt.unsigned_tx.compute_txid().to_string());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_preserves_metadata_and_prepare_consume() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    insert_op_return(&mut psbt, true);
    let input = psbt.unsigned_tx.input[0].previous_output;
    let witness_utxo_before = psbt.inputs[0].witness_utxo.clone();
    let tap_internal_key_before = psbt.inputs[0].tap_internal_key;
    assert!(witness_utxo_before.is_some());

    let mut output_map = HashMap::new();
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    let vout = output.0 as u32;
    output_map.insert(vout, AMOUNT);
    let coloring_info = coloring_info_for(&asset.asset_id, output_map, blinding);

    #[cfg(feature = "vss")]
    let auto_backup = configure_color_backup_regression(&mut party_send.wallet);

    let ColorPrepareResult { transfers, .. } = party_send
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();
    #[cfg(feature = "vss")]
    assert_color_backup_restores(&party_send.wallet, &auto_backup);

    assert_eq!(psbt.inputs[0].witness_utxo, witness_utxo_before);
    assert_eq!(psbt.inputs[0].tap_internal_key, tap_internal_key_before);
    assert_eq!(transfers.len(), 1);

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let transfer = transfers.into_iter().next().unwrap();
    let recv_online = recv_party.party_online();
    recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer,
            txid,
            vout,
            blinding,
            expected_nia(&asset.asset_id, AMOUNT),
        )
        .unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_rejects_under_allocation() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    insert_op_return(&mut psbt, true);
    let input = psbt.unsigned_tx.input[0].previous_output;
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(output.0 as u32, AMOUNT / 2)]),
        blinding,
    );
    let result = party_send
        .wallet
        .color_psbt_for_outpoints(&mut psbt, coloring_info, vec![input]);
    assert_matches!(
        result,
        Err(Error::InvalidColoringInfo { details: m })
            if m.contains("less than available") && m.contains("full allocation required")
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn color_psbt_for_outpoints_allows_opreturn_at_end_without_p2tr() {
    initialize();

    let blinding = 777;

    // Fully P2WPKH + one colored UTXO (BTC drained) so the PSBT input carries the asset and
    // outputs stay non-P2TR even after we append OP_RETURN.
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::SegWitV0);
    let wallet_keys = SinglesigKeys::from_keys(&keys, None);
    let mut wallet = get_test_wallet_raw(&wallet_keys, None, BitcoinNetwork::Regtest);
    let online = wallet.go_online(test_go_online_options(None)).unwrap();
    let mut party_send = party!(wallet, online);
    fund_wallet(party_send.get_address());
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);

    let mnemonic = Mnemonic::parse_in(
        Language::English,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    let xprv = Xpriv::new_master(BdkNetwork::Regtest, &mnemonic.to_seed("")).unwrap();
    let custom_bdk_wallet =
        BdkWallet::create(format!("wpkh({xprv}/0/*)"), format!("wpkh({xprv}/1/*)"))
            .network(BdkNetwork::Regtest)
            .create_wallet_no_persist()
            .unwrap();
    let p2wpkh_addr = custom_bdk_wallet
        .peek_address(KeychainKind::External, 0)
        .address;
    party_send.send_btc(&p2wpkh_addr.to_string(), 99_998_200);

    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .drain_wallet()
        .drain_to(p2wpkh_addr.script_pubkey())
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    assert!(
        !psbt
            .unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_p2tr())
    );
    insert_op_return(&mut psbt, false);
    let input = psbt.unsigned_tx.input[0].previous_output;
    let recipient_vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| !o.script_pubkey.is_op_return())
        .unwrap() as u32;
    assert!(
        psbt.unsigned_tx.output[recipient_vout as usize]
            .script_pubkey
            .is_p2wpkh()
    );
    let op_return_vout = psbt
        .unsigned_tx
        .output
        .iter()
        .position(|o| o.script_pubkey.is_op_return())
        .unwrap() as u32;
    assert_ne!(op_return_vout, 0);

    let coloring_info = coloring_info_for(
        &asset.asset_id,
        HashMap::from([(recipient_vout, AMOUNT)]),
        blinding,
    );
    party_send
        .wallet
        .color_psbt_for_outpoints(&mut psbt, coloring_info, vec![input])
        .unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn contract_assignments_for_outpoints_includes_empty() {
    initialize();

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let allocated = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint;
    let empty = Outpoint {
        txid: FAKE_TXID.to_string(),
        vout: 0,
    };
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();
    let rows = party_send
        .wallet
        .contract_assignments_for_outpoints(contract_id, vec![allocated.clone(), empty.clone()])
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, allocated);
    assert!(!rows[0].1.is_empty());
    assert_eq!(rows[1].0, empty);
    assert!(rows[1].1.is_empty());

    let mut uppercase = allocated.clone();
    uppercase.txid = uppercase.txid.to_uppercase();
    let rows = party_send
        .wallet
        .contract_assignments_for_outpoints(contract_id, vec![uppercase.clone()])
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, uppercase);
    assert!(!rows[0].1.is_empty());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn contract_assignments_for_outpoints_unknown_contract() {
    initialize();

    let mut party_send = get_funded_noutxo_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let allocated = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint;
    let fake_cid =
        ContractId::from_str("rgb:Ar4ouaLv-b7f7Dc_-z5EMvtu-FA5KNh1-nlae~jk-8xMBo7E").unwrap();
    let result = party_send.wallet.contract_assignments_for_outpoints(
        fake_cid,
        vec![Outpoint {
            txid: allocated.txid,
            vout: allocated.vout,
        }],
    );
    assert_matches!(
        result,
        Err(Error::AssetNotFound { asset_id }) if asset_id == fake_cid.to_string()
    );

    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();
    let result = party_send.wallet.contract_assignments_for_outpoints(
        contract_id,
        vec![Outpoint {
            txid: "not-a-txid".into(),
            vout: 0,
        }],
    );
    assert_matches!(result, Err(Error::InvalidTxid));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn contract_assignments_for_outpoints_preserves_order_and_duplicates() {
    initialize();

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));
    let allocated = party_send
        .list_unspents(true)
        .into_iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .unwrap()
        .utxo
        .outpoint;
    let empty = Outpoint {
        txid: FAKE_TXID.to_string(),
        vout: 0,
    };
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();
    let rows = party_send
        .wallet
        .contract_assignments_for_outpoints(
            contract_id,
            vec![allocated.clone(), allocated.clone(), empty.clone()],
        )
        .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].0, allocated);
    assert!(!rows[0].1.is_empty());
    assert_eq!(rows[1].0, allocated);
    assert!(!rows[1].1.is_empty());
    assert_eq!(rows[2].0, empty);
    assert!(rows[2].1.is_empty());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn received_consignment_from_base64_success() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let recipient_script = address.assume_checked().script_pubkey();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(recipient_script.clone(), BdkAmount::from_sat(amt_sat))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let output = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap();
    let vout = output.0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult { transfers, .. } = party_send
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let transfers_dir = party_send.wallet.get_transfers_dir().join(&txid);
    let consignment_path = transfers_dir.join(CONSIGNMENT_FILE.as_str());
    std::fs::create_dir_all(&transfers_dir).unwrap();
    transfers
        .first()
        .unwrap()
        .save_file(&consignment_path)
        .unwrap();
    files::changed(&consignment_path);
    let consignment = general_purpose::STANDARD.encode(std::fs::read(&consignment_path).unwrap());

    let ReceivedConsignment {
        consignment: transfer,
        txid: received_txid,
        vout: received_vout,
    } = ReceivedConsignment::from_base64(&consignment, txid.clone(), vout).unwrap();
    assert_eq!(received_txid, txid);
    assert_eq!(received_vout, vout);
    let mut expected_bytes = vec![];
    transfers
        .first()
        .unwrap()
        .save(&mut expected_bytes)
        .unwrap();
    let mut fetched_bytes = vec![];
    transfer.save(&mut fetched_bytes).unwrap();
    assert_eq!(expected_bytes, fetched_bytes);

    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = party_send.wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    party_send.wallet.broadcast_tx(tx).unwrap();
    mine(false);

    let witness_recipient_id =
        recipient_id_from_script_buf(recipient_script, BitcoinNetwork::Regtest);
    let recv_online = recv_party.party_online();
    let (_accepted, assignments) = recv_party
        .wallet
        .accept_htlc_consignment(
            recv_online,
            consignment,
            txid.clone(),
            vout,
            witness_recipient_id,
            blinding,
            MIN_CONFIRMATIONS,
            expected_nia(&asset.asset_id, AMOUNT),
        )
        .unwrap();
    assert_eq!(assignments, vec![Assignment::Fungible(AMOUNT)]);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn accept_htlc_consignment_pin_rejects_mismatch_blinded_and_oor_vout() {
    initialize();

    let (
        mut party_send,
        mut recv_party,
        asset_id,
        txid,
        recipient_script,
        consignment,
        vout,
        blinding,
    ) = setup_accept_pin_fixture(true);

    let expected = expected_nia(&asset_id, AMOUNT);
    let recv_online = recv_party.party_online();
    let correct_witness_recipient_id =
        recipient_id_from_script_buf(recipient_script.clone(), BitcoinNetwork::Regtest);

    // Wrong chain-net prefix (mainnet ID, regtest wallet) even if script bytes would match
    let mainnet_witness_recipient_id =
        recipient_id_from_script_buf(recipient_script.clone(), BitcoinNetwork::Mainnet);
    let result = recv_party.wallet.accept_htlc_consignment(
        recv_online,
        consignment.clone(),
        txid.clone(),
        vout,
        mainnet_witness_recipient_id,
        blinding,
        MIN_CONFIRMATIONS,
        expected.clone(),
    );
    assert_matches!(result, Err(Error::InvalidRecipientNetwork));

    // (a) malicious proxy / wrong script: another party's address does not match output[vout]
    let wrong_script = BdkAddress::from_str(&party_send.get_address())
        .unwrap()
        .assume_checked()
        .script_pubkey();
    let wrong_witness_recipient_id =
        recipient_id_from_script_buf(wrong_script, BitcoinNetwork::Regtest);
    let result = recv_party.wallet.accept_htlc_consignment(
        recv_online,
        consignment.clone(),
        txid.clone(),
        vout,
        wrong_witness_recipient_id,
        blinding,
        MIN_CONFIRMATIONS,
        expected.clone(),
    );
    assert_matches!(
        result,
        Err(Error::WitnessOutputMismatch { details: m })
            if m.contains("witness output script does not match")
    );

    // (b) blinded recipient IDs cannot be pinned
    let blinded_recipient_id =
        "bcrt:utxob:tjVmHbI2-U0_umHn-bU4cmP6-l3VW00H-ewoi2uz-XZG6O3i-wUFBW".to_string();
    assert!(
        script_buf_from_recipient_id(blinded_recipient_id.clone())
            .unwrap()
            .is_none()
    );
    let result = recv_party.wallet.accept_htlc_consignment(
        recv_online,
        consignment.clone(),
        txid.clone(),
        vout,
        blinded_recipient_id,
        blinding,
        MIN_CONFIRMATIONS,
        expected.clone(),
    );
    assert_matches!(result, Err(Error::InvalidRecipientID));

    // (d) the counterparty declares a vout past the end of the witness TX
    let result = recv_party.wallet.accept_htlc_consignment(
        recv_online,
        consignment,
        txid,
        999,
        correct_witness_recipient_id,
        blinding,
        MIN_CONFIRMATIONS,
        expected,
    );
    assert_matches!(
        result,
        Err(Error::WitnessOutputMismatch { details: m })
            if m.contains("out of range")
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn accept_htlc_consignment_rejects_unconfirmed_then_accepts_after_mine() {
    initialize();

    let (
        _party_send,
        mut recv_party,
        asset_id,
        txid,
        recipient_script,
        consignment,
        vout,
        blinding,
    ) = setup_accept_pin_fixture(false);
    let witness_recipient_id =
        recipient_id_from_script_buf(recipient_script, BitcoinNetwork::Regtest);
    let expected = expected_nia(&asset_id, AMOUNT);
    let recv_online = recv_party.party_online();

    let result = recv_party.wallet.accept_htlc_consignment(
        recv_online,
        consignment.clone(),
        txid.clone(),
        vout,
        witness_recipient_id.clone(),
        blinding,
        1,
        expected.clone(),
    );
    assert_matches!(
        result,
        Err(Error::InsufficientConfirmations { needed: 1, got: 0 })
    );

    mine(false);

    let (_accepted, assignments) = recv_party
        .wallet
        .accept_htlc_consignment(
            recv_online,
            consignment.clone(),
            txid,
            vout,
            witness_recipient_id,
            blinding,
            1,
            expected,
        )
        .unwrap();
    assert_eq!(assignments, vec![Assignment::Fungible(AMOUNT)]);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn accept_htlc_consignment_allows_mempool_when_min_confirmations_zero() {
    initialize();

    let (
        _party_send,
        mut recv_party,
        asset_id,
        txid,
        recipient_script,
        consignment,
        vout,
        blinding,
    ) = setup_accept_pin_fixture(false);
    let witness_recipient_id =
        recipient_id_from_script_buf(recipient_script, BitcoinNetwork::Regtest);
    let recv_online = recv_party.party_online();

    let (_accepted, assignments) = recv_party
        .wallet
        .accept_htlc_consignment(
            recv_online,
            consignment.clone(),
            txid,
            vout,
            witness_recipient_id,
            blinding,
            0,
            expected_nia(&asset_id, AMOUNT),
        )
        .unwrap();
    assert_eq!(assignments, vec![Assignment::Fungible(AMOUNT)]);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn accept_transfer_from_consignment_unchecked_rejects_wrong_witness() {
    initialize();

    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(
            address.assume_checked().script_pubkey(),
            BdkAmount::from_sat(amt_sat),
        )
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    insert_op_return(&mut psbt, true);
    let input = psbt.unsigned_tx.input[0].previous_output;
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult { transfers, .. } = party_send
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();
    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let transfer = transfers.into_iter().next().unwrap();
    let expected = expected_nia(&asset.asset_id, AMOUNT);
    let recv_online = recv_party.party_online();

    let result = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer.clone(),
            s!("not-a-txid"),
            vout,
            blinding,
            expected.clone(),
        );
    assert_matches!(result, Err(Error::InvalidTxid));

    let result = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer.clone(),
            FAKE_TXID.to_string(),
            vout,
            blinding,
            expected.clone(),
        );
    assert_matches!(result, Err(Error::InvalidConsignment));

    // Wrong vout yields no seal assignments — rejected as unexpected transfer.
    let result = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer.clone(),
            txid.clone(),
            999,
            blinding,
            expected.clone(),
        );
    assert_matches!(
        result,
        Err(Error::UnexpectedTransfer { details: m }) if m.contains("no assignments")
    );

    // Wrong amount is rejected even when the consignment is otherwise valid.
    let result = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer.clone(),
            txid.clone(),
            vout,
            blinding,
            expected_nia(&asset.asset_id, AMOUNT - 1),
        );
    assert_matches!(
        result,
        Err(Error::UnexpectedTransfer { details: m }) if m.contains("assignment mismatch")
    );

    // Wrong contract id is rejected before accept.
    let result = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer.clone(),
            txid.clone(),
            vout,
            blinding,
            ExpectedTransfer {
                asset_id: FAKE_TXID.to_string(),
                asset_schema: AssetSchema::Nia,
                assignment: Assignment::Fungible(AMOUNT),
            },
        );
    assert_matches!(
        result,
        Err(Error::UnexpectedTransfer { details: m }) if m.contains("contract id mismatch")
    );

    // Wrong schema is rejected before accept.
    let result = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer.clone(),
            txid.clone(),
            vout,
            blinding,
            ExpectedTransfer {
                asset_id: asset.asset_id.clone(),
                asset_schema: AssetSchema::Cfa,
                assignment: Assignment::Fungible(AMOUNT),
            },
        );
    assert_matches!(
        result,
        Err(Error::UnexpectedTransfer { details: m }) if m.contains("schema mismatch")
    );

    // Assignment::Any is not a valid caller intent.
    let result = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer.clone(),
            txid.clone(),
            vout,
            blinding,
            ExpectedTransfer {
                asset_id: asset.asset_id.clone(),
                asset_schema: AssetSchema::Nia,
                assignment: Assignment::Any,
            },
        );
    assert_matches!(result, Err(Error::InvalidAssignment));

    let (_consignment, assignments) = recv_party
        .wallet
        .accept_transfer_from_consignment_unchecked(
            recv_online,
            transfer,
            txid,
            vout,
            blinding,
            expected,
        )
        .unwrap();
    assert_eq!(assignments, vec![Assignment::Fungible(AMOUNT)]);
}

/// Prepend a non-wallet (e.g. HTLC escrow) input to an already-built PSBT.
///
/// `non_witness_utxo` is the full previous transaction. BDK's default `SignOptions` reject
/// signing when a non-taproot (or taproot without `tap_internal_key`) input has only
/// `witness_utxo`.
#[cfg(feature = "electrum")]
fn prepend_psbt_input(
    psbt: &mut Psbt,
    previous_output: OutPoint,
    witness_utxo: Option<TxOut>,
    non_witness_utxo: Option<bitcoin::Transaction>,
) {
    psbt.unsigned_tx.input.insert(
        0,
        bitcoin::TxIn {
            previous_output,
            script_sig: Default::default(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Default::default(),
        },
    );
    let input = bdk_wallet::bitcoin::psbt::Input {
        witness_utxo,
        non_witness_utxo,
        ..Default::default()
    };
    psbt.inputs.insert(0, input);
}

#[cfg(feature = "electrum")]
fn expected_nia(asset_id: &str, amount: u64) -> ExpectedTransfer {
    ExpectedTransfer {
        asset_id: asset_id.to_string(),
        asset_schema: AssetSchema::Nia,
        assignment: Assignment::Fungible(amount),
    }
}

/// Broadcast (and optionally mine) a colored witness transfer posted to the proxy under `txid`.
#[cfg(feature = "electrum")]
fn setup_accept_pin_fixture(
    mine_after: bool,
) -> (
    SinglesigParty,
    SinglesigParty,
    String,
    String,
    ScriptBuf,
    String,
    u32,
    u64,
) {
    let amt_sat = 500;
    let blinding = 777;

    let mut party_send = get_funded_noutxo_party!();
    let mut recv_party = get_empty_party!();
    party_send.create_utxos(false, Some(1), None, FEE_RATE, None);
    party_send.send_btc(&recv_party.get_address(), 99_998_200);
    let asset = party_send.issue_asset_nia(Some(&[AMOUNT]));

    let address = BdkAddress::from_str(&recv_party.get_address()).unwrap();
    let recipient_script = address.assume_checked().script_pubkey();
    let mut tx_builder = party_send.wallet.bdk_wallet_mut().build_tx();
    tx_builder
        .add_recipient(recipient_script.clone(), BdkAmount::from_sat(amt_sat))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    let mut psbt = tx_builder.finish().unwrap();
    let input = psbt.unsigned_tx.input[0].previous_output;
    insert_op_return(&mut psbt, true);
    let vout = psbt
        .unsigned_tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.value.to_sat() == amt_sat)
        .unwrap()
        .0 as u32;
    let coloring_info =
        coloring_info_for(&asset.asset_id, HashMap::from([(vout, AMOUNT)]), blinding);
    let ColorPrepareResult { transfers, .. } = party_send
        .wallet
        .color_psbt_for_outpoints_and_prepare_consume(
            &mut psbt,
            coloring_info,
            vec![input],
            MIN_CONFIRMATIONS,
            None,
        )
        .unwrap();

    let txid = psbt.unsigned_tx.compute_txid().to_string();
    let transfers_dir = party_send.wallet.get_transfers_dir().join(&txid);
    let consignment_path = transfers_dir.join(CONSIGNMENT_FILE.as_str());
    std::fs::create_dir_all(&transfers_dir).unwrap();
    transfers
        .first()
        .unwrap()
        .save_file(&consignment_path)
        .unwrap();
    files::changed(&consignment_path);
    let consignment = general_purpose::STANDARD.encode(std::fs::read(&consignment_path).unwrap());

    let signed_psbt = party_send.wallet.sign_psbt(psbt.to_string(), None).unwrap();
    let finalized_psbt = party_send.wallet.finalize_psbt(signed_psbt, None).unwrap();
    let tx = Psbt::from_str(&finalized_psbt)
        .unwrap()
        .extract_tx()
        .expect("valid tx");
    party_send.wallet.broadcast_tx(tx).unwrap();
    if mine_after {
        mine(false);
    }

    (
        party_send,
        recv_party,
        asset.asset_id,
        txid,
        recipient_script,
        consignment,
        vout,
        blinding,
    )
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn import_asset_contract_success() {
    initialize();

    let mut issuer = get_funded_party!();
    let recipient = get_empty_party!();
    let assets = [
        (issuer.issue_asset_nia(None).asset_id, AssetSchema::Nia),
        (
            issuer.issue_asset_cfa(None, None).asset_id,
            AssetSchema::Cfa,
        ),
        (
            issuer.issue_asset_ifa(None, None, None).asset_id,
            AssetSchema::Ifa,
        ),
        (
            issuer.issue_asset_uda(None, None, vec![]).asset_id,
            AssetSchema::Uda,
        ),
    ];

    for (asset_id, asset_schema) in assets {
        let contract = issuer
            .wallet
            .export_asset_contract(asset_id.clone())
            .unwrap();
        let imported = recipient
            .wallet
            .import_asset_contract(contract.clone())
            .unwrap();
        assert_eq!(imported.asset_id, asset_id);
        assert!(!imported.already_imported);
        assert_eq!(imported.metadata.asset_schema, asset_schema);
        assert_eq!(imported.metadata.name, NAME);
        assert_eq!(imported.metadata.precision, PRECISION);
        assert_eq!(
            recipient
                .wallet
                .get_asset_balance(asset_id.clone())
                .unwrap(),
            Balance::default()
        );

        let repeated = recipient.wallet.import_asset_contract(contract).unwrap();
        assert_eq!(repeated.asset_id, asset_id);
        assert!(repeated.already_imported);
        assert_eq!(repeated.metadata, imported.metadata);
    }
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn import_asset_contract_rejects_missing_attachments() {
    initialize();

    let mut issuer = get_funded_party!();
    let recipient = get_empty_party!();
    let asset = issuer.issue_asset_cfa(None, Some(FILE_STR.to_string()));
    let contract = issuer.wallet.export_asset_contract(asset.asset_id).unwrap();

    let result = recipient.wallet.import_asset_contract(contract);
    assert_matches!(result, Err(Error::InvalidAttachments { .. }));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn import_asset_contract_repairs_partial_persistence() {
    initialize();

    let mut issuer = get_funded_party!();
    let stock_only_recipient = get_empty_party!();
    let database_only_recipient = get_empty_party!();
    let asset = issuer.issue_asset_nia(None);
    let contract = issuer
        .wallet
        .export_asset_contract(asset.asset_id.clone())
        .unwrap();
    let validation_config = ValidationConfig {
        chain_net: stock_only_recipient.wallet.chain_net(),
        ..Default::default()
    };
    let valid_contract = contract
        .clone()
        .validate(
            &AssetSchema::Nia.schema_rules(),
            &DumbResolver,
            &validation_config,
        )
        .unwrap();
    let contract_id = valid_contract.contract_id();

    {
        let txn = stock_only_recipient
            .wallet
            .database()
            .begin_transaction()
            .unwrap();
        let mut stock = stock_only_recipient.wallet.rgb_stock(&txn).unwrap();
        stock
            .import_contract(valid_contract.clone(), &DumbResolver)
            .unwrap();
        drop(stock);
        txn.commit().unwrap();
    }
    assert_matches!(
        stock_only_recipient
            .wallet
            .get_asset_metadata(asset.asset_id.clone()),
        Err(Error::AssetNotFound { .. })
    );
    let repaired = stock_only_recipient
        .wallet
        .import_asset_contract(contract.clone())
        .unwrap();
    assert!(!repaired.already_imported);

    {
        // Read metadata from the issuer's stock so the recipient's stock remains untouched. This
        // deterministically models a database commit that completed before the stock write.
        let issuer_txn = issuer.wallet.database().begin_transaction().unwrap();
        let mut issuer_stock = issuer.wallet.rgb_stock(&issuer_txn).unwrap();
        let txn = database_only_recipient
            .wallet
            .database()
            .begin_transaction()
            .unwrap();
        database_only_recipient
            .wallet
            .save_new_asset_internal(
                &txn,
                &mut issuer_stock,
                AssetSchema::Nia,
                valid_contract,
                None,
            )
            .unwrap();
        txn.commit().unwrap();
    }
    {
        let txn = database_only_recipient
            .wallet
            .database()
            .begin_transaction()
            .unwrap();
        let stock = database_only_recipient.wallet.rgb_stock(&txn).unwrap();
        assert!(stock.export_contract(contract_id).is_err());
    }
    let repaired = database_only_recipient
        .wallet
        .import_asset_contract(contract)
        .unwrap();
    assert!(!repaired.already_imported);
    assert_eq!(repaired.metadata.asset_schema, AssetSchema::Nia);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn import_asset_contract_refuses_a_second_instance() {
    initialize();

    let mut issuer = get_funded_party!();
    let recipient = get_empty_party!();
    let asset = issuer.issue_asset_nia(None);
    let contract = issuer
        .wallet
        .export_asset_contract(asset.asset_id.clone())
        .unwrap();
    let wallet_data = recipient.wallet.wallet_data().clone();
    let keys = recipient.wallet.get_keys();
    // the directory lock keeps a second instance from importing concurrently on the same
    // wallet, so the imports of the only instance there can be run one after the other
    assert!(matches!(
        open_wallet(wallet_data.clone(), keys.clone()),
        Err(Error::WalletAlreadyOpen { .. })
    ));
    let first = recipient
        .wallet
        .import_asset_contract(contract.clone())
        .unwrap();
    let second = recipient.wallet.import_asset_contract(contract).unwrap();
    drop(recipient);

    assert_eq!(first.asset_id, asset.asset_id);
    assert_eq!(second.asset_id, asset.asset_id);
    assert!(!first.already_imported);
    assert!(second.already_imported);
    let wallet = open_wallet(wallet_data, keys).unwrap();
    assert_eq!(
        wallet.get_asset_balance(asset.asset_id).unwrap(),
        Balance::default()
    );
}

// The send consignment is derived from begin-time data (fascia, beneficiaries
// and the unsigned witness txid), so it must be byte-identical whether built
// from the unsigned or the signed PSBT.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn send_consignment_stable_across_signing() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive_asset_expiry(None, None);
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(10),
            recipient_id: receive_data.recipient_id.clone(),
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
        }],
    )]);

    let unsigned_psbt = party.send_begin_result(&recipient_map).unwrap().psbt;

    let txid = Psbt::from_str(&unsigned_psbt)
        .unwrap()
        .unsigned_tx
        .compute_txid()
        .to_string();
    let consignment_path = party
        .wallet
        .get_send_consignment_path(&asset.asset_id, &txid);

    // consignment from the unsigned PSBT
    party
        .wallet
        .create_consignments(unsigned_psbt.clone())
        .unwrap();
    let consignment_from_unsigned = std::fs::read(&consignment_path).unwrap();
    assert!(!consignment_from_unsigned.is_empty());

    // consignment regenerated from the signed PSBT
    let signed_psbt = party.wallet.sign_psbt(unsigned_psbt, None).unwrap();
    party.wallet.create_consignments(signed_psbt).unwrap();
    let consignment_from_signed = std::fs::read(&consignment_path).unwrap();

    assert_eq!(consignment_from_unsigned, consignment_from_signed);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn create_consignments_return_path_success() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive_asset_expiry(None, None);
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(10),
            recipient_id: receive_data.recipient_id.clone(),
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
        }],
    )]);
    let psbt = party.send_begin_result(&recipient_map).unwrap().psbt;

    let txid = Psbt::from_str(&psbt)
        .unwrap()
        .extract_tx()
        .unwrap()
        .compute_txid()
        .to_string();
    let expected_path = party
        .wallet
        .get_asset_transfer_dir(
            party.wallet.get_transfers_dir().join(&txid),
            &asset.asset_id,
        )
        .join(CONSIGNMENT_FILE.as_str());
    let public_path = party
        .wallet
        .get_send_consignment_path(&asset.asset_id, &txid);
    assert_eq!(public_path, expected_path);

    let returned_path = party
        .wallet
        .create_consignments_return_path(psbt.clone())
        .unwrap();

    assert_eq!(returned_path, expected_path.to_string_lossy());
    assert!(expected_path.is_file());

    assert!(party.wallet.create_consignments(psbt).is_ok());
    assert!(expected_path.is_file());
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn create_consignments_return_path_multi_asset_fails() {
    initialize();

    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

    let asset_nia = party.issue_asset_nia(None);
    let asset_cfa = party.issue_asset_cfa(Some(&[AMOUNT * 2]), Some(FILE_STR.to_string()));
    let receive_data_nia = rcv_party.blind_receive();
    let receive_data_cfa = rcv_party.blind_receive();
    let recipient_map = HashMap::from([
        (
            asset_nia.asset_id.clone(),
            vec![Recipient {
                assignment: Assignment::Fungible(10),
                recipient_id: receive_data_nia.recipient_id.clone(),
                witness_data: None,
                transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
                public_key: Some(receive_data_nia.public_key.clone()),
                expiration_timestamp: Some(receive_data_nia.expiration_timestamp),
                encryption: Encryption::Optional,
            }],
        ),
        (
            asset_cfa.asset_id.clone(),
            vec![Recipient {
                assignment: Assignment::Fungible(10),
                recipient_id: receive_data_cfa.recipient_id.clone(),
                witness_data: None,
                transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
                public_key: Some(receive_data_cfa.public_key.clone()),
                expiration_timestamp: Some(receive_data_cfa.expiration_timestamp),
                encryption: Encryption::Optional,
            }],
        ),
    ]);
    let psbt = party.send_begin_result(&recipient_map).unwrap().psbt;

    assert!(party.wallet.create_consignments(psbt.clone()).is_ok());

    let result = party.wallet.create_consignments_return_path(psbt);
    assert_matches!(result, Err(Error::Internal { details: _ }));
}

#[cfg(feature = "_online")]
#[test]
#[parallel]
fn validate_consignment_offchain_success() {
    initialize();

    let amount: u64 = 66;
    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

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

    let send_result = party.send_result(&recipient_map).unwrap();
    let txid = send_result.txid;
    assert!(!txid.is_empty());

    let (_, asset_transfer, _) = party.get_test_transfer_sender(&txid);
    let asset_id = asset_transfer.asset_id.clone().unwrap();
    let consignment_pathbuf = party.wallet.get_send_consignment_path(&asset_id, &txid);
    let consignment_path = consignment_pathbuf.to_string_lossy();

    let result = validate_consignment_offchain(
        consignment_path.as_ref(),
        &txid,
        DEFAULT_INDEXER_URL,
        BitcoinNetwork::Regtest,
    )
    .unwrap();

    assert!(
        result.valid,
        "offchain validation should succeed for consignment with bundled witness"
    );
    assert!(result.error.is_none());
    assert!(result.details.is_none());
}

#[cfg(feature = "_online")]
#[test]
#[parallel]
fn validate_consignment_offchain_invalid_txid() {
    initialize();

    let amount: u64 = 66;
    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();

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

    let send_result = party.send_result(&recipient_map).unwrap();
    let txid = send_result.txid;
    let (_, asset_transfer, _) = party.get_test_transfer_sender(&txid);
    let asset_id = asset_transfer.asset_id.clone().unwrap();
    let consignment_pathbuf = party.wallet.get_send_consignment_path(&asset_id, &txid);
    let consignment_path = consignment_pathbuf.to_string_lossy();

    let result = validate_consignment_offchain(
        consignment_path.as_ref(),
        "not-a-valid-txid",
        DEFAULT_INDEXER_URL,
        BitcoinNetwork::Regtest,
    );

    assert_matches!(result, Err(Error::InvalidTxid));
}

#[cfg(feature = "_online")]
#[test]
#[parallel]
fn validate_consignment_offchain_file_not_found() {
    initialize();

    let result = validate_consignment_offchain(
        "/nonexistent/path/consignment.rgb",
        "e5a3e577309df31bd606f48049049d2e1e02b048206ba232944fcc053a176ccb",
        DEFAULT_INDEXER_URL,
        BitcoinNetwork::Regtest,
    );

    assert_matches!(result, Err(Error::Internal { details: _ }));
}

#[cfg(feature = "vss")]
fn configure_color_backup_regression(
    wallet: &mut Wallet,
) -> (crate::wallet::vss::publication_tests::MockVss, i64) {
    let server = crate::wallet::vss::publication_tests::MockVss::new();
    wallet
        .configure_vss_backup(
            server
                .config
                .clone()
                .with_auto_backup(true)
                .with_backup_mode(crate::wallet::vss::VssBackupMode::Blocking),
        )
        .unwrap();
    let version = server
        .client
        .handle()
        .block_on(server.client.get_backup_version())
        .unwrap()
        .unwrap();
    (server, version)
}

#[cfg(feature = "vss")]
fn assert_color_backup_restores(
    wallet: &Wallet,
    backup: &(crate::wallet::vss::publication_tests::MockVss, i64),
) {
    let (server, before) = backup;
    assert!(
        wallet
            .vss_client()
            .as_ref()
            .unwrap()
            .last_auto_backup_error()
            .is_none()
    );
    let version = server
        .client
        .handle()
        .block_on(server.client.get_backup_version())
        .unwrap()
        .unwrap();
    assert!(
        version > *before,
        "the coloring operation must publish a new automatic backup"
    );
    let bytes = server
        .client
        .handle()
        .block_on(server.client.download_backup())
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .unwrap()
        .extract(dir.path())
        .unwrap();
    let keys = wallet.get_keys();
    let restored = Wallet::load(
        dir.path().to_str().unwrap(),
        &keys.master_fingerprint,
        keys.mnemonic,
    )
    .unwrap();
    assert!(!restored.get_wallet_dir().join("rgb_runtime.lock").exists());
}
