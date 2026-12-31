use std::str::FromStr;

#[cfg(feature = "electrum")]
use base64::{Engine as _, engine::general_purpose};
use bdk_wallet::bitcoin::psbt::Psbt;

#[cfg(feature = "electrum")]
use super::*;
use crate::wallet::offline::{
    SWAP_OUTGOING_FILE, SwapOutgoingState, swap_build_input, swap_save_state, swap_state_path,
};
use crate::wallet::online::swap_ensure_inputs_unspent;

const SWAP_RGB_AMOUNT: u64 = 1_000;
const SWAP_BTC_PRICE: u64 = 100_000;
const SWAP_FEE: u64 = 2_000;

#[derive(Debug, Clone, Copy)]
struct ExpectedBtcDelta {
    maker: i64,
    taker: i64,
}

#[derive(Debug, Clone, Copy)]
struct ExpectedAssetBalance<'a> {
    asset_id: &'a str,
    maker: u64,
    taker: u64,
}

fn btc(amount: u64) -> OnchainSwapLeg {
    OnchainSwapLeg {
        kind: OnchainSwapLegKind::Btc,
        asset_id: None,
        amount,
    }
}

fn rgb(asset_id: &str, amount: u64) -> OnchainSwapLeg {
    OnchainSwapLeg {
        kind: OnchainSwapLegKind::Rgb,
        asset_id: Some(asset_id.to_string()),
        amount,
    }
}

// The public BFA scenario E has one mint secured by an Ethereum lock. A wallet receiving
// that history in a swap must verify the lock before adding the contract to its stock.
#[cfg(feature = "esplora")]
#[test]
fn swap_history_checks_finalized_mint_lock() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let bytes = include_bytes!("../../../tests/fixtures/bfa-swap/consignment.rgb");
    let consignment = RgbTransfer::load(&bytes[..]).unwrap();
    let asset_id = consignment.contract_id().to_string();
    let history = OnchainSwapAssetHistory {
        asset_id: asset_id.clone(),
        consignment: general_purpose::STANDARD.encode(bytes),
        recipient_id: "swap-history-test".to_string(),
    };
    MOCK_CHAIN_TXS.with_borrow_mut(|txs| {
        for bundle in consignment.bundled_witnesses() {
            txs.insert(bundle.witness_id().to_string(), (bundle.tx.clone(), 1));
        }
    });
    let mut server = mockito::Server::new();
    let genesis_hash = bdk_wallet::bitcoin::blockdata::constants::genesis_block(
        bdk_wallet::bitcoin::Network::Regtest,
    )
    .block_hash();
    let _genesis = server
        .mock("GET", "/block-height/0")
        .with_body(genesis_hash.to_string())
        .create();
    let locked = Arc::new(AtomicBool::new(false));
    let rpc_locked = Arc::clone(&locked);
    let _rpc = server
        .mock("POST", "/")
        .with_body_from_request(move |req| {
            let request: serde_json::Value = serde_json::from_slice(req.body().unwrap()).unwrap();
            let result = match request["method"].as_str().unwrap() {
                "eth_chainId" => serde_json::json!("0x1"),
                "eth_getBlockByNumber" => {
                    assert_eq!(request["params"][0], "finalized");
                    serde_json::json!({"number": "0x10"})
                }
                "eth_call" => {
                    assert_eq!(request["params"][1], "0x10");
                    let block_plus_one = u8::from(rpc_locked.load(Ordering::SeqCst)) * 2;
                    serde_json::json!(format!("0x{block_plus_one:064x}"))
                }
                method => panic!("unexpected RPC method {method}"),
            };
            serde_json::to_vec(
                &serde_json::json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
            )
            .unwrap()
        })
        .create();

    let dir = tempfile::tempdir().unwrap();
    let keys = generate_keys(BitcoinNetwork::Regtest, WitnessVersion::Taproot);
    let mut wallet = open_wallet(
        get_test_wallet_data(dir.path().to_str().unwrap()),
        SinglesigKeys::from_keys(&keys, None),
    )
    .unwrap();
    let mut options = test_go_online_options(None);
    options.indexer_config = IndexerConfig::Esplora { url: server.url() };
    options.evm_chains.clear();
    wallet.go_online(options.clone()).unwrap();
    let import = |wallet: &Wallet| -> Result<(), Error> {
        let txn = wallet.database().begin_transaction()?;
        super::super::online::swap_import_asset_history(
            wallet,
            &txn,
            &history,
            &rgb(&asset_id, 1),
        )?;
        txn.commit()?;
        Ok(())
    };
    assert_matches!(import(&wallet), Err(Error::NoEvmRpcUrl { chain_id: 1 }));
    options.evm_chains = test_evm_chains(HashMap::from([(1, server.url())]));
    wallet.go_online(options).unwrap();
    assert_matches!(import(&wallet), Err(Error::MintLockNotFound { .. }));
    assert!(
        wallet
            .list_assets(vec![AssetSchema::Bfa])
            .unwrap()
            .bfa
            .unwrap()
            .is_empty()
    );

    locked.store(true, Ordering::SeqCst);
    import(&wallet).unwrap();
    assert_eq!(
        wallet
            .list_assets(vec![AssetSchema::Bfa])
            .unwrap()
            .bfa
            .unwrap()[0]
            .asset_id,
        asset_id
    );
    MOCK_CHAIN_TXS.with_borrow_mut(|txs| txs.clear());
}

#[test]
#[parallel]
fn maker_taker_rgb_for_btc_balances() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);

    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SRGB",
        "Swap RGB For BTC",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );

    assert_btc_delta(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: SWAP_BTC_PRICE as i64,
            taker: -((SWAP_BTC_PRICE + SWAP_FEE) as i64),
        },
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[ExpectedAssetBalance {
            asset_id: &asset_id,
            maker: 0,
            taker: SWAP_RGB_AMOUNT,
        }],
    );
}

#[test]
#[parallel]
fn swap_refuses_counterparty_inputs_that_belong_to_this_wallet() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SOWN",
        "Swap Own Inputs",
        SWAP_RGB_AMOUNT,
    );

    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();

    // a taker that declares a coin of the maker's as its own input: the maker would sign it
    let maker_address = maker.get_address().unwrap();
    let maker_script = maker.get_script_pubkey(&maker_address).unwrap();
    let mut smuggled_request = request.clone();
    smuggled_request.taker_inputs[0].script_pubkey_hex = maker_script.to_hex_string();
    let err = maker
        .accept_swap_request(maker_online, smuggled_request, 0, false, vec![])
        .unwrap_err();
    assert!(err.to_string().contains("belongs to this wallet"), "{err}");

    // and a maker that declares one of the taker's coins as its own input
    let proposal = maker
        .accept_swap_request(maker_online, request.clone(), 0, false, vec![])
        .unwrap();
    let smuggled_proposal = smuggle_maker_input(&proposal, request.taker_inputs[0].clone());
    let err = taker
        .complete_swap_proposal(taker_online, smuggled_proposal, 0, false)
        .unwrap_err();
    assert!(err.to_string().contains("belongs to this wallet"), "{err}");
    taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
}

/// A maker that lists one of the taker's coins the taker did not declare (not a duplicate of a
/// taker input), with a PSBT rebuilt to match so the shape checks pass. Covers an uncolored coin
/// and a colored one holding another asset.
#[test]
#[parallel]
fn taker_refuses_undeclared_own_coins_as_maker_inputs() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SUND",
        "Swap Undeclared",
        SWAP_RGB_AMOUNT,
    );
    // a second colored coin carrying another asset, which the swap must not touch
    issue_swap_asset(&mut taker, taker_online, "SOTH", "Swap Other", 500);

    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request.clone(), 0, false, vec![])
        .unwrap();

    let declared = request
        .taker_inputs
        .iter()
        .map(|i| i.outpoint.clone())
        .collect::<Vec<_>>();
    let undeclared = taker
        .list_unspents(Some(taker_online), false, false)
        .unwrap()
        .into_iter()
        .filter(|u| !declared.contains(&u.utxo.outpoint))
        .collect::<Vec<_>>();
    let uncolored = undeclared
        .iter()
        .find(|u| !u.utxo.colorable)
        .expect("taker has an undeclared uncolored coin");
    let colored = undeclared
        .iter()
        .find(|u| u.utxo.colorable && !u.rgb_allocations.is_empty())
        .expect("taker has an undeclared colored coin");

    for unspent in [uncolored, colored] {
        let local_output = taker
            .bdk_wallet()
            .get_utxo(unspent.utxo.outpoint.clone().into())
            .unwrap();
        let smuggled = smuggle_maker_input(&proposal, swap_build_input(&local_output));
        let err = taker
            .complete_swap_proposal(taker_online, smuggled, 0, false)
            .unwrap_err();
        assert!(
            err.to_string().contains("belongs to this wallet"),
            "{}: {err}",
            unspent.utxo.outpoint
        );
    }

    // the refusals left nothing behind: the honest proposal still completes and settles
    let completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
}

/// Add `input` to the maker inputs (its value goes to the maker's change) and rebuild the PSBT
/// and txid to match, as a malicious maker would.
fn smuggle_maker_input(
    proposal: &OnchainSwapProposal,
    input: OnchainSwapInput,
) -> OnchainSwapProposal {
    let mut smuggled = proposal.clone();
    smuggled.maker_inputs.push(input);
    let (psbt, _, _) = swap_build_psbt(&smuggled).unwrap();
    smuggled.txid = psbt.unsigned_tx.compute_txid().to_string();
    smuggled.psbt = psbt.to_string();
    smuggled
}

#[test]
#[parallel]
fn refresh_after_swap_settles_transfers_without_panicking() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);

    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SREF",
        "Swap Refresh",
        SWAP_RGB_AMOUNT,
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );

    // Before the fix, the batch transfer `swap_record_outgoing`/`swap_record_incoming` create for
    // a swap leg left `incoming` unset, which fell back to the schema's `DEFAULT true`. For the
    // maker's outgoing leg that wrongly routed refresh() into the branch built for the ordinary
    // (non-swap) receive flow, which expects a `DbTransfer` row and a consignment file this
    // recording path never creates -- panicking on the very first refresh() after a swap send.
    maker
        .refresh(maker_online, None, vec![], false)
        .expect("refresh should not panic after a swap send");
    taker
        .refresh(taker_online, None, vec![], false)
        .expect("refresh should not panic after a swap receive");

    // The maker's asset balance should settle to zero -- not stay stuck showing the pre-swap
    // amount because its batch transfer can never reconcile from `WaitingConfirmations`.
    let maker_balance = maker.get_asset_balance(asset_id.clone()).unwrap();
    assert_eq!(maker_balance.settled, 0);
    assert_eq!(maker_balance.future, 0);
    assert_eq!(maker_balance.spendable, 0);

    let taker_balance = taker.get_asset_balance(asset_id).unwrap();
    assert_eq!(taker_balance.settled, SWAP_RGB_AMOUNT);
    assert_eq!(taker_balance.future, SWAP_RGB_AMOUNT);
    assert_eq!(taker_balance.spendable, SWAP_RGB_AMOUNT);
}

#[test]
#[parallel]
fn taker_funded_extra_output() {
    initialize();

    const PLATFORM_FEE: u64 = 500;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let (mut fee_wallet, fee_online) = get_funded_noutxo_wallet(true, None);

    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SFEE",
        "Swap Platform Fee",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);
    let fee_btc_before = total_btc(&mut fee_wallet, fee_online);
    let fee_recipient = fee_wallet.get_address().unwrap();

    execute_swap_with_extra_outputs(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        vec![OnchainSwapExtraOutput {
            address: fee_recipient,
            amount_sat: PLATFORM_FEE,
            funded_by: OnchainSwapRole::Taker,
        }],
    );

    assert_btc_delta_with_extra_outputs(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: SWAP_BTC_PRICE as i64,
            taker: -((SWAP_BTC_PRICE + SWAP_FEE + PLATFORM_FEE) as i64),
        },
        PLATFORM_FEE,
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[ExpectedAssetBalance {
            asset_id: &asset_id,
            maker: 0,
            taker: SWAP_RGB_AMOUNT,
        }],
    );
    let fee_btc_after = total_btc(&mut fee_wallet, fee_online);
    assert_eq!(
        fee_btc_after as i64 - fee_btc_before as i64,
        PLATFORM_FEE as i64,
        "the extra output recipient should have received exactly its amount"
    );
}

#[test]
#[parallel]
fn maker_taker_btc_for_rgb_balances() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);

    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SBTC",
        "Swap BTC For RGB",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        btc(SWAP_BTC_PRICE),
        rgb(&asset_id, SWAP_RGB_AMOUNT),
    );

    assert_btc_delta(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: -(SWAP_BTC_PRICE as i64),
            taker: (SWAP_BTC_PRICE as i64) - (SWAP_FEE as i64),
        },
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[ExpectedAssetBalance {
            asset_id: &asset_id,
            maker: SWAP_RGB_AMOUNT,
            taker: 0,
        }],
    );
}

#[test]
#[parallel]
fn maker_taker_rgb_for_rgb_balances() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);

    let maker_asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SRGA",
        "Maker RGB Swap Asset",
        SWAP_RGB_AMOUNT,
    );
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SRGB",
        "Taker RGB Swap Asset",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, SWAP_RGB_AMOUNT),
        rgb(&taker_asset_id, SWAP_RGB_AMOUNT),
    );

    assert_btc_delta(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: 0,
            taker: -(SWAP_FEE as i64),
        },
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[
            ExpectedAssetBalance {
                asset_id: &maker_asset_id,
                maker: 0,
                taker: SWAP_RGB_AMOUNT,
            },
            ExpectedAssetBalance {
                asset_id: &taker_asset_id,
                maker: SWAP_RGB_AMOUNT,
                taker: 0,
            },
        ],
    );
}

#[test]
#[parallel]
fn maker_gives_received_asset_for_btc() {
    initialize();

    let (maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let mut issuer = get_funded_party!();
    // the maker only received the asset: it has no issuance contract file
    let (mut maker, asset_id) = receive_swap_asset(
        &mut issuer,
        maker,
        maker_online,
        "SRCB",
        "Swap Received For BTC",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );

    assert_btc_delta(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: SWAP_BTC_PRICE as i64,
            taker: -((SWAP_BTC_PRICE + SWAP_FEE) as i64),
        },
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[ExpectedAssetBalance {
            asset_id: &asset_id,
            maker: 0,
            taker: SWAP_RGB_AMOUNT,
        }],
    );

    // an asset received through a swap can be given in a swap too
    refresh_settled(&mut taker, taker_online);
    execute_swap(
        &mut taker,
        taker_online,
        &mut maker,
        maker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );
    assert_asset_balances(
        &taker,
        &maker,
        &[ExpectedAssetBalance {
            asset_id: &asset_id,
            maker: 0,
            taker: SWAP_RGB_AMOUNT,
        }],
    );
}

#[test]
#[parallel]
fn maker_and_taker_give_received_assets_rgb_for_rgb() {
    initialize();

    let (maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let mut issuer = get_funded_party!();
    // neither party issued the asset it gives
    let (mut maker, maker_asset_id) = receive_swap_asset(
        &mut issuer,
        maker,
        maker_online,
        "SRRA",
        "Swap Received Maker Asset",
        SWAP_RGB_AMOUNT,
    );
    let (mut taker, taker_asset_id) = receive_swap_asset(
        &mut issuer,
        taker,
        taker_online,
        "SRRB",
        "Swap Received Taker Asset",
        SWAP_RGB_AMOUNT,
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, SWAP_RGB_AMOUNT),
        rgb(&taker_asset_id, SWAP_RGB_AMOUNT),
    );

    assert_asset_balances(
        &maker,
        &taker,
        &[
            ExpectedAssetBalance {
                asset_id: &maker_asset_id,
                maker: 0,
                taker: SWAP_RGB_AMOUNT,
            },
            ExpectedAssetBalance {
                asset_id: &taker_asset_id,
                maker: SWAP_RGB_AMOUNT,
                taker: 0,
            },
        ],
    );
}

#[test]
#[parallel]
fn maker_rejects_request_with_mutated_offer() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SMOF",
        "Swap Mutated Offer",
        SWAP_RGB_AMOUNT,
    );

    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let mut request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    request.offer.network_fee_sat += 1;

    assert!(
        maker
            .accept_swap_request(maker_online, request, 0, false, vec![])
            .is_err()
    );
}

#[test]
#[parallel]
fn taker_refuses_a_maker_input_declared_with_the_wrong_amount() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SPRV",
        "Swap Prevout",
        SWAP_RGB_AMOUNT,
    );

    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let mut proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    // the maker claims a bigger coin than it has, and builds a consistent PSBT on that claim
    proposal.maker_inputs[0].amount_sat += 1_000;
    let (psbt, _, _) = crate::wallet::offline::swap_build_psbt(&proposal).unwrap();
    proposal.txid = psbt.unsigned_tx.compute_txid().to_string();
    proposal.psbt = psbt.to_string();

    let err = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap_err();
    // the unspent check before coloring catches it first, the prevout check before signing
    // would otherwise
    let err = err.to_string();
    assert!(
        err.contains("amount mismatch") || err.contains("does not match its previous output"),
        "{err}"
    );
}

#[test]
#[parallel]
fn taker_rejects_proposal_with_mutated_request() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SMRQ",
        "Swap Mutated Request",
        SWAP_RGB_AMOUNT,
    );

    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let mut proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    proposal.request.taker_change_script_pubkey_hex = "00".to_string();

    assert!(
        taker
            .complete_swap_proposal(taker_online, proposal, 0, false)
            .is_err()
    );
}

#[test]
#[parallel]
fn maker_rejects_tampered_rgb_consignment_before_signing_btc() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SMCS",
        "Swap Mutated Consignment",
        SWAP_RGB_AMOUNT,
    );

    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    assert_eq!(signature_count(&proposal.psbt), 0);

    let completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    let mut tampered_completion = completion.clone();
    tampered_completion.consignments[0].blinding += 1;
    assert!(
        maker
            .process_swap_completion(maker_online, tampered_completion)
            .is_err()
    );

    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    assert!(completion.finalized_psbt.is_some());
    assert!(signature_count(&completion.psbt) > 0);
}

#[test]
#[parallel]
fn partial_rgb_for_btc_keeps_change_spendable() {
    initialize();

    const PARTIAL: u64 = 400;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SPRT",
        "Swap Partial",
        SWAP_RGB_AMOUNT,
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, PARTIAL),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, SWAP_RGB_AMOUNT - PARTIAL);
    assert_settled_balance(&taker, &asset_id, PARTIAL);

    // the change is spendable in a second swap
    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT - PARTIAL),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, 0);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);
}

#[test]
#[parallel]
fn partial_rgb_for_rgb_keeps_change_on_both_sides() {
    initialize();

    const MAKER_PARTIAL: u64 = 300;
    const TAKER_PARTIAL: u64 = 700;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let maker_asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SPMA",
        "Swap Partial Maker",
        SWAP_RGB_AMOUNT,
    );
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SPTA",
        "Swap Partial Taker",
        SWAP_RGB_AMOUNT,
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, MAKER_PARTIAL),
        rgb(&taker_asset_id, TAKER_PARTIAL),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &maker_asset_id, SWAP_RGB_AMOUNT - MAKER_PARTIAL);
    assert_settled_balance(&taker, &maker_asset_id, MAKER_PARTIAL);
    assert_settled_balance(&taker, &taker_asset_id, SWAP_RGB_AMOUNT - TAKER_PARTIAL);
    assert_settled_balance(&maker, &taker_asset_id, TAKER_PARTIAL);
}

/// The taker sells RGB from a default-size colored UTXO, so plain BTC must pay its fees.
#[test]
#[parallel]
fn default_utxo_btc_for_rgb_balances() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_default_utxo_swap_asset(
        &mut taker,
        taker_online,
        "SDBR",
        "Swap Default BTC For RGB",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);

    // the top-up never spends an excluded coin
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let uncolored = taker
        .list_unspents(Some(taker_online), false, false)
        .unwrap()
        .into_iter()
        .filter(|u| !u.utxo.colorable)
        .map(|u| u.utxo.outpoint)
        .collect::<Vec<_>>();
    assert!(!uncolored.is_empty());
    let result = taker.accept_swap_offer(taker_online, offer.clone(), 0, false, uncolored.clone());
    assert!(
        matches!(result, Err(Error::InsufficientBitcoins { .. })),
        "{result:?}"
    );
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    assert!(
        request
            .taker_inputs
            .iter()
            .any(|i| uncolored.contains(&i.outpoint)),
        "the taker should add a plain BTC input"
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        btc(SWAP_BTC_PRICE),
        rgb(&asset_id, SWAP_RGB_AMOUNT),
    );

    assert_btc_delta(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: -(SWAP_BTC_PRICE as i64),
            taker: (SWAP_BTC_PRICE as i64) - (SWAP_FEE as i64),
        },
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[ExpectedAssetBalance {
            asset_id: &asset_id,
            maker: SWAP_RGB_AMOUNT,
            taker: 0,
        }],
    );
}

#[test]
#[parallel]
fn default_utxo_rgb_for_btc_balances() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_default_utxo_swap_asset(
        &mut maker,
        maker_online,
        "SDRB",
        "Swap Default RGB For BTC",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );

    assert_btc_delta(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: SWAP_BTC_PRICE as i64,
            taker: -((SWAP_BTC_PRICE + SWAP_FEE) as i64),
        },
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[ExpectedAssetBalance {
            asset_id: &asset_id,
            maker: 0,
            taker: SWAP_RGB_AMOUNT,
        }],
    );
}

#[test]
#[parallel]
fn default_utxo_rgb_for_rgb_balances() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let maker_asset_id = issue_default_utxo_swap_asset(
        &mut maker,
        maker_online,
        "SDMA",
        "Swap Default Maker",
        SWAP_RGB_AMOUNT,
    );
    let taker_asset_id = issue_default_utxo_swap_asset(
        &mut taker,
        taker_online,
        "SDTA",
        "Swap Default Taker",
        SWAP_RGB_AMOUNT,
    );
    let maker_btc_before = total_btc(&mut maker, maker_online);
    let taker_btc_before = total_btc(&mut taker, taker_online);

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, SWAP_RGB_AMOUNT),
        rgb(&taker_asset_id, SWAP_RGB_AMOUNT),
    );

    assert_btc_delta(
        &mut maker,
        maker_online,
        maker_btc_before,
        &mut taker,
        taker_online,
        taker_btc_before,
        ExpectedBtcDelta {
            maker: 0,
            taker: -(SWAP_FEE as i64),
        },
    );
    assert_asset_balances(
        &maker,
        &taker,
        &[
            ExpectedAssetBalance {
                asset_id: &maker_asset_id,
                maker: 0,
                taker: SWAP_RGB_AMOUNT,
            },
            ExpectedAssetBalance {
                asset_id: &taker_asset_id,
                maker: SWAP_RGB_AMOUNT,
                taker: 0,
            },
        ],
    );
}

/// The maker's default-size colored UTXO exactly pays for its RGB receive output, leaving no
/// sats for the change output its RGB change needs. The taker's large UTXO isolates the maker.
#[test]
#[parallel]
fn default_utxo_partial_rgb_for_rgb_keeps_maker_change() {
    initialize();

    const MAKER_PARTIAL: u64 = 300;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let maker_asset_id = issue_default_utxo_swap_asset(
        &mut maker,
        maker_online,
        "SDPM",
        "Swap Default Partial Maker",
        SWAP_RGB_AMOUNT,
    );
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SDPT",
        "Swap Default Partial Taker",
        SWAP_RGB_AMOUNT,
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, MAKER_PARTIAL),
        rgb(&taker_asset_id, SWAP_RGB_AMOUNT),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &maker_asset_id, SWAP_RGB_AMOUNT - MAKER_PARTIAL);
    assert_settled_balance(&taker, &maker_asset_id, MAKER_PARTIAL);
    assert_settled_balance(&taker, &taker_asset_id, 0);
    assert_settled_balance(&maker, &taker_asset_id, SWAP_RGB_AMOUNT);

    // the maker's change is spendable in a second swap
    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, SWAP_RGB_AMOUNT - MAKER_PARTIAL),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &maker_asset_id, 0);
    assert_settled_balance(&taker, &maker_asset_id, SWAP_RGB_AMOUNT);
}

/// The taker sells all its RGB from a default-size colored UTXO, topped up by a large plain
/// coin. With no RGB change the leftover goes back to the vanilla wallet, where `send_btc` can
/// spend it, instead of being stranded on a colored UTXO.
#[test]
#[parallel]
fn default_utxo_full_sale_returns_btc_change_to_vanilla() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_default_utxo_swap_asset(
        &mut taker,
        taker_online,
        "SDFS",
        "Swap Default Full Sale",
        SWAP_RGB_AMOUNT,
    );
    // confirm the new colored UTXO so the balances below count it as settled
    mine(false);
    let before = taker.get_btc_balance(Some(taker_online), false).unwrap();

    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let colored_input_sat = colored_input_sat(&mut taker, taker_online, &request.taker_inputs);
    assert!(colored_input_sat > 0);
    assert!(
        request.taker_inputs.len() > 1,
        "the taker should add a plain BTC input"
    );
    assert_eq!(
        change_keychain(&taker, &request.taker_change_script_pubkey_hex),
        KeychainKind::Internal,
        "a side without RGB change should get a vanilla change"
    );
    swap_from_request(&mut maker, maker_online, &mut taker, taker_online, request);
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&taker, &asset_id, 0);
    assert_settled_balance(&maker, &asset_id, SWAP_RGB_AMOUNT);

    // vanilla and colored are checked apart: their sum would hide sats moved between them
    let after = taker.get_btc_balance(Some(taker_online), false).unwrap();
    assert_eq!(
        after.colored.settled,
        before.colored.settled - colored_input_sat,
        "nothing should be left on the colored keychain"
    );
    assert_eq!(
        after.vanilla.settled,
        before.vanilla.settled + colored_input_sat + SWAP_BTC_PRICE - SWAP_FEE,
        "the change should be vanilla"
    );
    assert_eq!(after.vanilla.spendable, after.vanilla.settled);

    // the change is spendable by a plain BTC send: more than the swap paid in
    let amount = after.vanilla.spendable - 10_000;
    assert!(amount > SWAP_BTC_PRICE);
    taker
        .send_btc(
            taker_online,
            maker.get_address().unwrap(),
            amount,
            FEE_RATE,
            false,
            None,
        )
        .unwrap();
}

/// When the taker keeps RGB change, the change is colored, so its sats can only move with RGB:
/// the top-up then picks the smallest plain coin that covers the shortfall.
#[test]
#[parallel]
fn default_utxo_partial_sale_colors_change_with_smallest_top_up() {
    initialize();

    const PARTIAL: u64 = 400;
    const SMALL_COIN: u64 = 5_000;
    const MEDIUM_COIN: u64 = 50_000;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_default_utxo_swap_asset(
        &mut taker,
        taker_online,
        "SDPS",
        "Swap Default Partial Sale",
        SWAP_RGB_AMOUNT,
    );
    send_sats_to_address(taker.get_address().unwrap(), Some(MEDIUM_COIN));
    send_sats_to_address(taker.get_address().unwrap(), Some(SMALL_COIN));
    mine(false);
    let plain_coins = taker
        .list_unspents(Some(taker_online), false, false)
        .unwrap()
        .into_iter()
        .filter(|u| !u.utxo.colorable)
        .collect::<Vec<_>>();
    assert!(plain_coins.len() >= 3, "a large, a medium and a small coin");
    let small_coin = plain_coins
        .iter()
        .find(|u| u.utxo.btc_amount == SMALL_COIN)
        .unwrap()
        .utxo
        .outpoint
        .clone();
    let before = taker.get_btc_balance(Some(taker_online), false).unwrap();

    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, PARTIAL),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let colored_input_sat = colored_input_sat(&mut taker, taker_online, &request.taker_inputs);
    let plain_inputs = request
        .taker_inputs
        .iter()
        .filter(|i| plain_coins.iter().any(|u| u.utxo.outpoint == i.outpoint))
        .map(|i| i.outpoint.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        plain_inputs,
        vec![small_coin],
        "the top-up should be the smallest coin covering the shortfall"
    );
    assert_eq!(
        change_keychain(&taker, &request.taker_change_script_pubkey_hex),
        KeychainKind::External,
        "RGB change needs a colored change"
    );
    let rgb_output_sat = request.offer.rgb_output_sat;
    swap_from_request(&mut maker, maker_online, &mut taker, taker_online, request);
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT - PARTIAL);
    assert_settled_balance(&maker, &asset_id, PARTIAL);

    // the RGB change keeps an RGB output's worth of sats, the leftover of the small coin is plain
    let btc_change_sat = colored_input_sat + SMALL_COIN - SWAP_FEE - rgb_output_sat;
    let unspents = taker
        .list_unspents(Some(taker_online), false, false)
        .unwrap();
    let change = unspents
        .iter()
        .find(|u| {
            u.rgb_allocations
                .iter()
                .any(|a| a.asset_id.as_deref() == Some(asset_id.as_str()))
        })
        .expect("the RGB change sits on a colored UTXO");
    assert!(change.utxo.colorable);
    assert_eq!(change.utxo.btc_amount, rgb_output_sat);
    let after = taker.get_btc_balance(Some(taker_online), false).unwrap();
    assert_eq!(
        after.colored.settled,
        before.colored.settled - colored_input_sat + rgb_output_sat
    );
    assert_eq!(
        after.vanilla.settled,
        before.vanilla.settled - SMALL_COIN + SWAP_BTC_PRICE + btc_change_sat
    );
}

/// The RGB change keeps an RGB output's worth of sats and the rest of the top-up comes back as plain
/// BTC.
#[test]
#[parallel]
fn partial_sale_splits_btc_from_rgb_change() {
    initialize();

    const PARTIAL: u64 = 400;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_default_utxo_swap_asset(
        &mut taker,
        taker_online,
        "SSPL",
        "Swap Split Change",
        SWAP_RGB_AMOUNT,
    );
    mine(false);
    let before = taker.get_btc_balance(Some(taker_online), false).unwrap();
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, PARTIAL),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let rgb_output_sat = offer.rgb_output_sat;
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    assert_eq!(
        change_keychain(&taker, &request.taker_change_script_pubkey_hex),
        KeychainKind::External
    );
    assert_eq!(
        change_keychain(
            &taker,
            request
                .taker_btc_change_script_pubkey_hex
                .as_deref()
                .unwrap()
        ),
        KeychainKind::Internal
    );
    let colored_input_sat = colored_input_sat(&mut taker, taker_online, &request.taker_inputs);
    swap_from_request(&mut maker, maker_online, &mut taker, taker_online, request);
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT - PARTIAL);
    assert_settled_balance(&maker, &asset_id, PARTIAL);
    let after = taker.get_btc_balance(Some(taker_online), false).unwrap();
    assert_eq!(
        after.colored.settled,
        before.colored.settled - colored_input_sat + rgb_output_sat
    );
    assert_eq!(
        after.vanilla.settled + after.colored.settled,
        before.vanilla.settled + before.colored.settled + SWAP_BTC_PRICE - SWAP_FEE
    );

    // the RGB change is spendable, and selling all of it needs no RGB change
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT - PARTIAL),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    assert_eq!(request.taker_btc_change_script_pubkey_hex, None);
    swap_from_request(&mut maker, maker_online, &mut taker, taker_online, request);
    refresh_settled(&mut maker, maker_online);
    assert_settled_balance(&maker, &asset_id, SWAP_RGB_AMOUNT);
}

/// A maker from before the split change builds another transaction, which the taker refuses before
/// anything is signed.
#[test]
#[parallel]
fn partial_sale_is_refused_with_an_outdated_maker() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_default_utxo_swap_asset(
        &mut taker,
        taker_online,
        "SSOM",
        "Swap Split Old Maker",
        SWAP_RGB_AMOUNT,
    );
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, 400),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let mut request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    // what a maker that ignores the unknown field reads
    request.taker_btc_change_script_pubkey_hex = None;
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    let result = taker.complete_swap_proposal(taker_online, proposal, 0, false);
    assert!(result.is_err(), "{result:?}");
}

/// A coin reserved by an unbroadcast `send_btc_begin` is never used to top up a swap.
#[test]
#[parallel]
fn swap_top_up_skips_reserved_coins() {
    initialize();

    const FREE_COIN: u64 = 50_000;

    let (mut maker, _maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_default_utxo_swap_asset(
        &mut taker,
        taker_online,
        "SDRS",
        "Swap Default Reserved",
        SWAP_RGB_AMOUNT,
    );
    // reserve the taker's only plain coin
    let pending_psbt = taker
        .send_btc_begin(
            taker_online,
            maker.get_address().unwrap(),
            1_000,
            FEE_RATE,
            false,
            false,
            None,
        )
        .unwrap();
    let reserved = Psbt::from_str(&pending_psbt)
        .unwrap()
        .unsigned_tx
        .input
        .iter()
        .map(|i| Outpoint::from(i.previous_output))
        .collect::<Vec<_>>();
    assert!(!reserved.is_empty());

    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let result = taker.accept_swap_offer(taker_online, offer.clone(), 0, false, vec![]);
    assert!(
        matches!(result, Err(Error::InsufficientBitcoins { .. })),
        "{result:?}"
    );

    // a free coin is picked instead of the reserved one
    send_sats_to_address(taker.get_address().unwrap(), Some(FREE_COIN));
    mine(false);
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    assert!(
        request
            .taker_inputs
            .iter()
            .all(|i| !reserved.contains(&i.outpoint)),
        "the swap should not spend a reserved coin"
    );
    assert!(
        request
            .taker_inputs
            .iter()
            .any(|i| i.amount_sat == FREE_COIN)
    );
    assert_eq!(taker.list_pending_vanilla_txs().unwrap().len(), 1);
}

/// A coin reserved by an unbroadcast `send_btc_begin` is never used to pay a swap's BTC leg.
#[test]
#[parallel]
fn swap_btc_leg_skips_reserved_coins() {
    initialize();

    const FREE_COIN: u64 = 500_000;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SBRS",
        "Swap BTC Reserved",
        SWAP_RGB_AMOUNT,
    );
    // reserve the taker's only plain coin
    let pending_psbt = taker
        .send_btc_begin(
            taker_online,
            maker.get_address().unwrap(),
            1_000,
            FEE_RATE,
            false,
            false,
            None,
        )
        .unwrap();
    let reserved = Psbt::from_str(&pending_psbt)
        .unwrap()
        .unsigned_tx
        .input
        .iter()
        .map(|i| Outpoint::from(i.previous_output))
        .collect::<Vec<_>>();
    assert!(!reserved.is_empty());

    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let result = taker.accept_swap_offer(taker_online, offer.clone(), 0, false, vec![]);
    assert!(
        matches!(result, Err(Error::InsufficientBitcoins { .. })),
        "{result:?}"
    );

    // a free coin is picked instead of the reserved one
    send_sats_to_address(taker.get_address().unwrap(), Some(FREE_COIN));
    mine(false);
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    assert_eq!(
        request
            .taker_inputs
            .iter()
            .map(|i| i.amount_sat)
            .collect::<Vec<_>>(),
        vec![FREE_COIN],
        "the swap should only spend the free coin"
    );
    assert!(
        request
            .taker_inputs
            .iter()
            .all(|i| !reserved.contains(&i.outpoint))
    );
    assert_eq!(taker.list_pending_vanilla_txs().unwrap().len(), 1);
}

#[test]
#[parallel]
fn second_asset_on_swap_input_survives() {
    initialize();

    const OTHER_AMOUNT: u64 = 500;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SCOA",
        "Swap Co-located A",
        SWAP_RGB_AMOUNT,
    );
    let other_asset_id = maker
        .issue_asset_nia(
            "SCOB".to_string(),
            "Swap Co-located B".to_string(),
            0,
            vec![OTHER_AMOUNT],
        )
        .unwrap()
        .asset_id;
    let unspents = maker
        .list_unspents(Some(maker_online), false, false)
        .unwrap();
    assert!(
        unspents.iter().any(|u| {
            let ids = u
                .rgb_allocations
                .iter()
                .filter_map(|a| a.asset_id.clone())
                .collect::<Vec<_>>();
            ids.contains(&asset_id) && ids.contains(&other_asset_id)
        }),
        "both assets should sit on the same UTXO"
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, 0);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);
    assert_settled_balance(&maker, &other_asset_id, OTHER_AMOUNT);

    // the carried-over asset can still be sent
    let mut maker = party!(maker, maker_online);
    let mut rcv = get_funded_party!();
    normal_send(&mut maker, &mut rcv, &other_asset_id, OTHER_AMOUNT);
    assert_eq!(rcv.get_asset_balance(&other_asset_id).settled, OTHER_AMOUNT);
    assert_eq!(maker.get_asset_balance(&other_asset_id).settled, 0);
}

#[test]
#[parallel]
fn swap_received_utxo_is_spendable() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SRSP",
        "Swap Received Spend",
        SWAP_RGB_AMOUNT,
    );

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);

    let mut taker = party!(taker, taker_online);
    let mut rcv = get_funded_party!();
    normal_send(&mut taker, &mut rcv, &asset_id, SWAP_RGB_AMOUNT);
    assert_eq!(rcv.get_asset_balance(&asset_id).settled, SWAP_RGB_AMOUNT);
    assert_eq!(taker.get_asset_balance(&asset_id).settled, 0);
}

#[test]
#[parallel]
fn cancel_before_broadcast_leaves_state_unchanged() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SCNL",
        "Swap Cancel",
        SWAP_RGB_AMOUNT,
    );
    let db_before = settled_unspents(&mut maker, maker_online);
    let stash_before = stash_assignments(&mut maker, maker_online, &asset_id);
    let balance_before = maker.get_asset_balance(asset_id.clone()).unwrap();

    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    // coloring prepared the leg without touching the stash
    assert_eq!(
        stash_assignments(&mut maker, maker_online, &asset_id),
        stash_before
    );
    let _completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();

    maker.cancel_swap(maker_online, swap_id.clone()).unwrap();
    taker.cancel_swap(taker_online, swap_id.clone()).unwrap();
    for wallet in [&maker, &taker] {
        let transfers_dir = wallet.get_wallet_dir().join("transfers");
        assert!(!transfers_dir.join(format!("swap-{swap_id}")).exists());
        assert!(
            transfers_dir
                .join(format!("swap-{swap_id}.cancelled"))
                .exists()
        );
    }
    assert!(maker.cancel_swap(maker_online, swap_id).is_err());

    assert_eq!(settled_unspents(&mut maker, maker_online), db_before);
    assert_eq!(
        stash_assignments(&mut maker, maker_online, &asset_id),
        stash_before
    );
    let balance_after = maker.get_asset_balance(asset_id.clone()).unwrap();
    assert_eq!(balance_after.settled, balance_before.settled);
    assert_eq!(balance_after.spendable, balance_before.spendable);
    assert!(
        maker
            .list_transfers(AssetFilter::Id(asset_id.clone()), TransferScope::All)
            .unwrap()
            .iter()
            .any(|t| t.status == TransferStatus::Failed)
    );

    // the released UTXO can be swapped again
    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, 0);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);
}

fn sell_offer(maker: &mut Wallet, asset_id: &str) -> OnchainSwapOffer {
    maker
        .create_swap_offer(
            rgb(asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap()
}

fn last_revealed_vanilla(wallet: &Wallet) -> Option<u32> {
    wallet
        .bdk_wallet()
        .spk_index()
        .last_revealed_index(KeychainKind::Internal)
}

#[test]
#[parallel]
fn freed_offer_address_is_handed_out_once() {
    create_test_data_dir();
    let mut maker = get_test_wallet(true, None);
    let asset_id = "rgb:9giqbeZi-Cs6oZhu-V9SoNP~-c90osSp-1Ebv0G5-Mv~4CY0";

    let first = sell_offer(&mut maker, asset_id);
    let second = sell_offer(&mut maker, asset_id);
    assert_ne!(first.maker_btc_address, second.maker_btc_address);
    let revealed = last_revealed_vanilla(&maker);

    // freeing twice must not hand it out twice
    maker.swap_free_btc_address(&first).unwrap();
    maker.swap_free_btc_address(&first).unwrap();
    let third = sell_offer(&mut maker, asset_id);
    assert_eq!(third.maker_btc_address, first.maker_btc_address);
    assert_eq!(last_revealed_vanilla(&maker), revealed);
    let fourth = sell_offer(&mut maker, asset_id);
    assert_ne!(fourth.maker_btc_address, third.maker_btc_address);
    assert_ne!(fourth.maker_btc_address, second.maker_btc_address);
    assert_eq!(last_revealed_vanilla(&maker), revealed.map(|r| r + 1));

    // the address of someone else's offer is ignored
    let mut other = get_test_wallet(true, None);
    let foreign = sell_offer(&mut other, asset_id);
    maker.swap_free_btc_address(&foreign).unwrap();
    let fifth = sell_offer(&mut maker, asset_id);
    assert_ne!(fifth.maker_btc_address, foreign.maker_btc_address);

    // only a swap that never went past its offer counts as bare
    let swap_dir = swap_consignment_dir(maker.wallet_dir(), &fifth.swap_id);
    assert!(swap_is_bare_offer(&swap_dir).unwrap());
    fs::write(swap_dir.join("proposal.json"), "{}").unwrap();
    assert!(!swap_is_bare_offer(&swap_dir).unwrap());
}

#[test]
#[parallel]
fn cancelled_offer_address_is_reused() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SREU",
        "Swap Reuse",
        SWAP_RGB_AMOUNT,
    );

    // renewing offers does not reveal new addresses, and live offers never share one
    let mut live = [
        sell_offer(&mut maker, &asset_id),
        sell_offer(&mut maker, &asset_id),
    ];
    let revealed = last_revealed_vanilla(&maker);
    for i in 0..10 {
        let slot = i % live.len();
        maker
            .cancel_swap(maker_online, live[slot].swap_id.clone())
            .unwrap();
        live[slot] = sell_offer(&mut maker, &asset_id);
        assert_ne!(live[0].maker_btc_address, live[1].maker_btc_address);
        assert_eq!(last_revealed_vanilla(&maker), revealed);
    }

    // an offer that got to a proposal keeps its address
    let taken = live[0].clone();
    let request = taker
        .accept_swap_offer(taker_online, taken.clone(), 0, false, vec![])
        .unwrap();
    maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    maker
        .cancel_swap(maker_online, taken.swap_id.clone())
        .unwrap();
    let next = sell_offer(&mut maker, &asset_id);
    assert_ne!(next.maker_btc_address, taken.maker_btc_address);
    assert_ne!(next.maker_btc_address, live[1].maker_btc_address);

    // a freed address behind the last used one is not handed out again
    maker
        .cancel_swap(maker_online, live[1].swap_id.clone())
        .unwrap();
    let deposit = maker.get_address().unwrap();
    fund_wallet(deposit);
    mine(false);
    maker.get_btc_balance(Some(maker_online), false).unwrap();
    let after_deposit = sell_offer(&mut maker, &asset_id);
    assert_ne!(after_deposit.maker_btc_address, live[1].maker_btc_address);
    assert_ne!(after_deposit.maker_btc_address, next.maker_btc_address);
}

#[test]
#[parallel]
fn expired_unbroadcast_swap_is_cancelled() {
    initialize();

    const EXPIRY_SECS: i64 = 30;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SEXP",
        "Swap Expired",
        SWAP_RGB_AMOUNT,
    );
    let db_before = settled_unspents(&mut taker, taker_online);
    let stash_before = stash_assignments(&mut taker, taker_online, &asset_id);

    let expiration = now().unix_timestamp() + EXPIRY_SECS;
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            Some(expiration as u64),
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    let completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    let _completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    // the taker's RGB leg is prepared but the transaction is never broadcast
    assert!(maker.cancel_expired_swaps(maker_online).unwrap().is_empty());
    assert!(taker.cancel_expired_swaps(taker_online).unwrap().is_empty());

    while now().unix_timestamp() <= expiration {
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(
        taker.cancel_expired_swaps(taker_online).unwrap(),
        vec![swap_id.clone()]
    );
    assert_eq!(
        maker.cancel_expired_swaps(maker_online).unwrap(),
        vec![swap_id]
    );
    assert!(taker.cancel_expired_swaps(taker_online).unwrap().is_empty());
    assert_eq!(settled_unspents(&mut taker, taker_online), db_before);
    assert_eq!(
        stash_assignments(&mut taker, taker_online, &asset_id),
        stash_before
    );
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);

    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        btc(SWAP_BTC_PRICE),
        rgb(&asset_id, SWAP_RGB_AMOUNT),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, SWAP_RGB_AMOUNT);
    assert_settled_balance(&taker, &asset_id, 0);
}

#[test]
#[parallel]
fn exclude_outpoints_and_list_swaps() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SXCL",
        "Swap Exclude",
        SWAP_RGB_AMOUNT,
    );
    let outpoints = |wallet: &mut Wallet, online: Online, colorable: bool| {
        wallet
            .list_unspents(Some(online), false, false)
            .unwrap()
            .into_iter()
            .filter(|u| u.utxo.colorable == colorable)
            .map(|u| u.utxo.outpoint)
            .collect::<Vec<_>>()
    };
    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            Some(now().unix_timestamp() as u64 + 3600),
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();

    // excluded inputs are never selected: excluding all of them leaves nothing to pay with
    let taker_btc = outpoints(&mut taker, taker_online, false);
    assert!(matches!(
        taker.accept_swap_offer(taker_online, offer.clone(), 0, false, taker_btc),
        Err(Error::InsufficientBitcoins { .. })
    ));
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let maker_colored = outpoints(&mut maker, maker_online, true);
    assert!(
        maker
            .accept_swap_request(maker_online, request.clone(), 0, false, maker_colored)
            .is_err()
    );
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();

    let summary = |wallet: &Wallet| {
        wallet
            .list_swaps()
            .unwrap()
            .into_iter()
            .find(|s| s.swap_id == swap_id)
            .unwrap()
    };
    let maker_summary = summary(&maker);
    assert_eq!(maker_summary.role, OnchainSwapRole::Maker);
    assert_eq!(maker_summary.stage, OnchainSwapStage::Proposed);
    assert_eq!(maker_summary.txid.as_deref(), Some(proposal.txid.as_str()));
    let taker_summary = summary(&taker);
    assert_eq!(taker_summary.role, OnchainSwapRole::Taker);
    assert_eq!(taker_summary.stage, OnchainSwapStage::Requested);

    let completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    let txid = completion.txid.clone();
    let outgoing_expiration = |wallet: &Wallet| {
        let txn = wallet.database().begin_transaction().unwrap();
        let db_data = txn.get_db_data(false).unwrap();
        db_data
            .batch_transfers
            .iter()
            .find(|b| !b.incoming && b.txid.as_deref() == Some(txid.as_str()))
            .unwrap()
            .expiration
    };
    assert!(outgoing_expiration(&maker).is_some());
    maker
        .broadcast_swap_completion(maker_online, completion.clone())
        .unwrap();
    // a broadcast leg can't be failed by the expiry sweep any more
    assert_eq!(outgoing_expiration(&maker), None);
    assert_eq!(summary(&maker).stage, OnchainSwapStage::Broadcast);

    mine(false);
    maker
        .accept_swap_transfers(
            maker_online,
            completion.clone(),
            OnchainSwapRole::Maker,
            false,
        )
        .unwrap();
    taker
        .accept_swap_transfers(taker_online, completion, OnchainSwapRole::Taker, false)
        .unwrap();
    assert_eq!(summary(&maker).stage, OnchainSwapStage::Accepted);
    assert_eq!(summary(&taker).stage, OnchainSwapStage::Accepted);

    let cancelled = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    maker
        .cancel_swap(maker_online, cancelled.swap_id.clone())
        .unwrap();
    let cancelled_summary = maker
        .list_swaps()
        .unwrap()
        .into_iter()
        .find(|s| s.swap_id == cancelled.swap_id)
        .unwrap();
    assert_eq!(cancelled_summary.stage, OnchainSwapStage::Cancelled);
    assert_eq!(cancelled_summary.txid, None);
}

/// Run a swap from the taker's request to both sides accepting their transfers.
fn swap_from_request(
    maker: &mut Wallet,
    maker_online: Online,
    taker: &mut Wallet,
    taker_online: Online,
    request: OnchainSwapRequest,
) {
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    let completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    maker
        .broadcast_swap_completion(maker_online, completion.clone())
        .unwrap();
    mine(false);
    maker
        .accept_swap_transfers(
            maker_online,
            completion.clone(),
            OnchainSwapRole::Maker,
            false,
        )
        .unwrap();
    taker
        .accept_swap_transfers(taker_online, completion, OnchainSwapRole::Taker, false)
        .unwrap();
}

/// Sats of the given swap inputs that sit on colored UTXOs.
fn colored_input_sat(wallet: &mut Wallet, online: Online, inputs: &[OnchainSwapInput]) -> u64 {
    let colored = wallet
        .list_unspents(Some(online), false, false)
        .unwrap()
        .into_iter()
        .filter(|u| u.utxo.colorable)
        .map(|u| u.utxo.outpoint)
        .collect::<Vec<_>>();
    inputs
        .iter()
        .filter(|i| colored.contains(&i.outpoint))
        .map(|i| i.amount_sat)
        .sum()
}

/// Keychain of one of the wallet's own change scripts.
fn change_keychain(wallet: &Wallet, script_hex: &str) -> KeychainKind {
    wallet
        .bdk_wallet()
        .derivation_of_spk(ScriptBuf::from_hex(script_hex).unwrap())
        .expect("the change script belongs to the wallet")
        .0
}

/// Run a swap up to the taker's completion, with the offer expiring at `expiration`.
#[allow(clippy::too_many_arguments)]
fn swap_to_completion(
    maker: &mut Wallet,
    maker_online: Online,
    taker: &mut Wallet,
    taker_online: Online,
    maker_gives: OnchainSwapLeg,
    maker_receives: OnchainSwapLeg,
    expiration: Option<u64>,
) -> OnchainSwapCompletion {
    let offer = maker
        .create_swap_offer(maker_gives, maker_receives, SWAP_FEE, expiration, vec![])
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap()
}

#[test]
#[parallel]
fn maker_refuses_to_sign_after_offer_expiry() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SEXP",
        "Swap Expiry",
        SWAP_RGB_AMOUNT,
    );
    let expiration = now().unix_timestamp() as u64 + 20;
    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        Some(expiration),
    );
    while (now().unix_timestamp() as u64) <= expiration {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert!(
        maker
            .process_swap_completion(maker_online, completion)
            .is_err()
    );
}

#[test]
#[parallel]
fn maker_refuses_a_completion_missing_taker_signatures() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SSIG",
        "Swap Signatures",
        SWAP_RGB_AMOUNT,
    );
    let mut completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        btc(SWAP_BTC_PRICE),
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        None,
    );
    let taker_inputs = completion
        .proposal
        .request
        .taker_inputs
        .iter()
        .map(|i| i.outpoint.clone())
        .collect::<Vec<_>>();
    let mut psbt = Psbt::from_str(&completion.psbt).unwrap();
    for (txin, input) in psbt.unsigned_tx.input.iter().zip(psbt.inputs.iter_mut()) {
        let outpoint = Outpoint {
            txid: txin.previous_output.txid.to_string(),
            vout: txin.previous_output.vout,
        };
        if taker_inputs.contains(&outpoint) {
            input.tap_key_sig = None;
            input.tap_script_sigs.clear();
            input.partial_sigs.clear();
            input.final_script_witness = None;
        }
    }
    completion.psbt = psbt.to_string();
    assert!(
        maker
            .process_swap_completion(maker_online, completion)
            .is_err()
    );
}

/// Spend all of `wallet`'s coins to itself and mine, double-spending any swap input it declared.
fn double_spend_own_coins(wallet: &mut Wallet, online: Online, esplora: bool) {
    let address = wallet.get_address().unwrap();
    wallet.drain_to(online, address, FEE_RATE).unwrap();
    mine(esplora);
}

/// The taker spends its declared input after sending the request: the maker refuses to build a
/// proposal over it.
fn maker_refuses_request_with_spent_taker_input(indexer_url: Option<String>, esplora: bool) {
    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, indexer_url.clone());
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, indexer_url);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SDSR",
        "Swap Spent Request",
        SWAP_RGB_AMOUNT,
    );
    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    double_spend_own_coins(&mut taker, taker_online, esplora);
    let err = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap_err();
    assert!(err.to_string().contains("already spent"), "{err}");
}

/// The maker spends its declared input after sending the proposal: the taker refuses to sign.
fn taker_refuses_proposal_with_spent_maker_input(indexer_url: Option<String>, esplora: bool) {
    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, indexer_url.clone());
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, indexer_url);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SDSP",
        "Swap Spent Proposal",
        SWAP_RGB_AMOUNT,
    );
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let swap_id = request.offer.swap_id.clone();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    double_spend_own_coins(&mut maker, maker_online, esplora);
    let taker_before = rgb_state(&mut taker, taker_online, &asset_id);
    let err = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap_err();
    assert!(err.to_string().contains("already spent"), "{err}");
    // refused before coloring: the taker's RGB leg was never prepared
    assert!(!swap_outgoing_path(&taker, &swap_id).exists());
    assert_eq!(rgb_state(&mut taker, taker_online, &asset_id), taker_before);

    // a refusal after the leg was prepared (a spend between the early check and the one before
    // signing) leaves a record of a batch that was rolled back: it must not block the cancel
    write_stale_outgoing(&taker, &swap_id, i32::MAX);
    taker.cancel_swap(taker_online, swap_id.clone()).unwrap();
    maker.cancel_swap(maker_online, swap_id).unwrap();
    assert_eq!(rgb_state(&mut taker, taker_online, &asset_id), taker_before);
}

/// The maker spends its declared input after sending the proposal: the taker's refusal leaves the
/// swap to the expiry sweep, which must not abort over it.
#[test]
#[parallel]
fn refused_proposal_is_swept_on_expiry() {
    initialize();

    const EXPIRY_SECS: i64 = 40;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SDSX",
        "Swap Spent Expiry",
        SWAP_RGB_AMOUNT,
    );
    let expiration = now().unix_timestamp() + EXPIRY_SECS;
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            Some(expiration as u64),
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    double_spend_own_coins(&mut maker, maker_online, false);
    let taker_before = rgb_state(&mut taker, taker_online, &asset_id);
    let err = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap_err();
    assert!(err.to_string().contains("already spent"), "{err}");
    assert!(!swap_outgoing_path(&taker, &swap_id).exists());
    // a stale record pointing at an existing batch of another transfer must not be failed
    let other_batch_idx = taker
        .list_transfers(AssetFilter::Id(asset_id.clone()), TransferScope::All)
        .unwrap()
        .first()
        .unwrap()
        .batch_transfer_idx;
    write_stale_outgoing(&taker, &swap_id, other_batch_idx);

    while now().unix_timestamp() <= expiration {
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(
        taker.cancel_expired_swaps(taker_online).unwrap(),
        vec![swap_id.clone()]
    );
    assert_eq!(
        maker.cancel_expired_swaps(maker_online).unwrap(),
        vec![swap_id]
    );
    assert_eq!(rgb_state(&mut taker, taker_online, &asset_id), taker_before);
}

/// The taker spends its declared input after sending the completion of an RGB-for-RGB swap: the
/// maker refuses before preparing its leg, and the swap stays cancellable.
fn maker_refuses_rgb_completion_with_spent_taker_input(indexer_url: Option<String>, esplora: bool) {
    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, indexer_url.clone());
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, indexer_url);
    let maker_asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SDRM",
        "Swap Spent RGB Maker",
        SWAP_RGB_AMOUNT,
    );
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SDRT",
        "Swap Spent RGB Taker",
        SWAP_RGB_AMOUNT,
    );
    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, SWAP_RGB_AMOUNT),
        rgb(&taker_asset_id, SWAP_RGB_AMOUNT),
        None,
    );
    let swap_id = completion.proposal.request.offer.swap_id.clone();
    double_spend_own_coins(&mut taker, taker_online, esplora);
    let maker_before = rgb_state(&mut maker, maker_online, &maker_asset_id);
    let err = maker
        .process_swap_completion(maker_online, completion)
        .unwrap_err();
    assert!(err.to_string().contains("already spent"), "{err}");
    assert!(!swap_outgoing_path(&maker, &swap_id).exists());
    assert_eq!(
        rgb_state(&mut maker, maker_online, &maker_asset_id),
        maker_before
    );
    write_stale_outgoing(&maker, &swap_id, i32::MAX);
    maker.cancel_swap(maker_online, swap_id).unwrap();
    assert_eq!(
        rgb_state(&mut maker, maker_online, &maker_asset_id),
        maker_before
    );
}

/// The taker declares one of its inputs with the wrong amount: signing over it would make every
/// taproot signature of the swap invalid, so the maker refuses the request.
fn maker_refuses_request_with_wrong_taker_amount(indexer_url: Option<String>) {
    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, indexer_url.clone());
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, indexer_url);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SDWA",
        "Swap Wrong Amount",
        SWAP_RGB_AMOUNT,
    );
    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    for delta in [-1i64, 1] {
        let mut wrong = request.clone();
        let input = wrong.taker_inputs.first_mut().unwrap();
        input.amount_sat = input.amount_sat.checked_add_signed(delta).unwrap();
        let err = maker
            .accept_swap_request(maker_online, wrong, 0, false, vec![])
            .unwrap_err();
        assert!(err.to_string().contains("amount mismatch"), "{err}");
    }
    let mut duplicated = request.clone();
    duplicated
        .taker_inputs
        .push(duplicated.taker_inputs[0].clone());
    let err = maker
        .accept_swap_request(maker_online, duplicated, 0, false, vec![])
        .unwrap_err();
    assert!(err.to_string().contains("more than once"), "{err}");
    // the refusals left nothing behind: the genuine request still goes through
    maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
}

fn swap_outgoing_path(wallet: &Wallet, swap_id: &str) -> PathBuf {
    swap_state_path(wallet.wallet_dir(), swap_id, SWAP_OUTGOING_FILE)
}

/// Record an RGB leg as prepared in the batch `batch_transfer_idx`, which doesn't hold it.
fn write_stale_outgoing(wallet: &Wallet, swap_id: &str, batch_transfer_idx: i32) {
    swap_save_state(
        wallet.wallet_dir(),
        swap_id,
        SWAP_OUTGOING_FILE,
        &SwapOutgoingState {
            txid: "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
            batch_transfer_idx,
        },
    )
    .unwrap();
}

/// The wallet's transfers, unspents, stash and balance for `asset_id`.
fn rgb_state(wallet: &mut Wallet, online: Online, asset_id: &str) -> Vec<String> {
    let mut state = wallet
        .list_transfers(AssetFilter::AnyOrNone, TransferScope::All)
        .unwrap()
        .iter()
        .map(|t| format!("{t:?}"))
        .collect::<Vec<_>>();
    state.extend(settled_unspents(wallet, online));
    state.push(format!("{:?}", stash_assignments(wallet, online, asset_id)));
    state.push(format!(
        "{:?}",
        wallet.get_asset_balance(asset_id.to_string()).unwrap()
    ));
    state
}

/// The taker spends its declared input after sending the completion: the maker refuses to sign.
fn maker_refuses_completion_with_spent_taker_input(indexer_url: Option<String>, esplora: bool) {
    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, indexer_url.clone());
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, indexer_url);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SDSC",
        "Swap Spent Completion",
        SWAP_RGB_AMOUNT,
    );
    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        None,
    );
    double_spend_own_coins(&mut taker, taker_online, esplora);
    let err = maker
        .process_swap_completion(maker_online, completion)
        .unwrap_err();
    assert!(err.to_string().contains("already spent"), "{err}");
}

/// The indexer reports a coin as spent as soon as the spend is in the mempool, refuses a coin
/// declared with the wrong script or that does not exist, and reports the amount of an unspent one
/// so that a swap input declared with the wrong amount is refused.
fn indexer_reports_spent_txos(indexer_url: Option<String>, esplora: bool) {
    let (mut wallet, online) = get_funded_noutxo_wallet(true, indexer_url);
    wallet.get_btc_balance(Some(online), false).unwrap();
    let utxo = wallet.bdk_wallet().list_unspent().next().unwrap();
    let script = utxo.txout.script_pubkey.clone();
    let amount = utxo.txout.value.to_sat();
    let indexer = wallet.indexer();
    assert_eq!(
        indexer.unspent_txo_amount(&utxo.outpoint, &script).unwrap(),
        Some(amount)
    );
    assert_eq!(
        indexer
            .unspent_txo_amount(&utxo.outpoint, &ScriptBuf::new())
            .unwrap(),
        None
    );
    let unknown = BdkOutPoint {
        vout: utxo.outpoint.vout + 100,
        ..utxo.outpoint
    };
    assert_eq!(indexer.unspent_txo_amount(&unknown, &script).unwrap(), None);
    let input = swap_build_input(&utxo);
    swap_ensure_inputs_unspent(&wallet, &[], std::slice::from_ref(&input)).unwrap();
    for wrong_amount in [amount - 1, amount + 1] {
        let wrong = OnchainSwapInput {
            amount_sat: wrong_amount,
            ..input.clone()
        };
        let err = swap_ensure_inputs_unspent(&wallet, &[], &[wrong]).unwrap_err();
        assert!(err.to_string().contains("amount mismatch"), "{err}");
    }

    let address = wallet.get_address().unwrap();
    wallet.drain_to(online, address, FEE_RATE).unwrap();
    let indexer = wallet.indexer();
    assert!(wait_for_function(
        || indexer
            .unspent_txo_amount(&utxo.outpoint, &script)
            .unwrap()
            .is_none(),
        10,
        200,
    ));
    mine(esplora);
    assert_eq!(
        indexer.unspent_txo_amount(&utxo.outpoint, &script).unwrap(),
        None
    );
}

#[test]
#[parallel]
fn indexer_reports_spent_txos_electrum() {
    initialize();

    indexer_reports_spent_txos(None, false);
}

#[cfg(feature = "esplora")]
#[test]
#[parallel]
fn indexer_reports_spent_txos_esplora() {
    initialize();

    indexer_reports_spent_txos(Some(ESPLORA_URL.to_string()), true);
}

#[test]
#[parallel]
fn maker_refuses_request_with_spent_taker_input_electrum() {
    initialize();

    maker_refuses_request_with_spent_taker_input(None, false);
}

#[cfg(feature = "esplora")]
#[test]
#[parallel]
fn maker_refuses_request_with_spent_taker_input_esplora() {
    initialize();

    maker_refuses_request_with_spent_taker_input(Some(ESPLORA_URL.to_string()), true);
}

#[test]
#[parallel]
fn taker_refuses_proposal_with_spent_maker_input_electrum() {
    initialize();

    taker_refuses_proposal_with_spent_maker_input(None, false);
}

#[cfg(feature = "esplora")]
#[test]
#[parallel]
fn taker_refuses_proposal_with_spent_maker_input_esplora() {
    initialize();

    taker_refuses_proposal_with_spent_maker_input(Some(ESPLORA_URL.to_string()), true);
}

#[test]
#[parallel]
fn maker_refuses_rgb_completion_with_spent_taker_input_electrum() {
    initialize();

    maker_refuses_rgb_completion_with_spent_taker_input(None, false);
}

#[cfg(feature = "esplora")]
#[test]
#[parallel]
fn maker_refuses_rgb_completion_with_spent_taker_input_esplora() {
    initialize();

    maker_refuses_rgb_completion_with_spent_taker_input(Some(ESPLORA_URL.to_string()), true);
}

#[test]
#[parallel]
fn maker_refuses_request_with_wrong_taker_amount_electrum() {
    initialize();

    maker_refuses_request_with_wrong_taker_amount(None);
}

#[cfg(feature = "esplora")]
#[test]
#[parallel]
fn maker_refuses_request_with_wrong_taker_amount_esplora() {
    initialize();

    maker_refuses_request_with_wrong_taker_amount(Some(ESPLORA_URL.to_string()));
}

#[test]
#[parallel]
fn maker_refuses_completion_with_spent_taker_input_electrum() {
    initialize();

    maker_refuses_completion_with_spent_taker_input(None, false);
}

#[cfg(feature = "esplora")]
#[test]
#[parallel]
fn maker_refuses_completion_with_spent_taker_input_esplora() {
    initialize();

    maker_refuses_completion_with_spent_taker_input(Some(ESPLORA_URL.to_string()), true);
}

#[test]
#[parallel]
fn refused_rebroadcast_keeps_swap_uncancellable() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SRBC",
        "Swap Rebroadcast",
        SWAP_RGB_AMOUNT,
    );
    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        None,
    );
    let swap_id = completion.proposal.request.offer.swap_id.clone();
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    maker
        .broadcast_swap_completion(maker_online, completion.clone())
        .unwrap();
    // re-broadcasting a swap already out (in the mempool, then mined) must never reopen it. The
    // electrum backend used here accepts a known tx; esplora refuses it, which is the path the
    // marker guard in broadcast_swap_completion covers
    let _ = maker.broadcast_swap_completion(maker_online, completion.clone());
    mine(false);
    let _ = maker.broadcast_swap_completion(maker_online, completion);
    let stage = maker
        .list_swaps()
        .unwrap()
        .into_iter()
        .find(|s| s.swap_id == swap_id)
        .unwrap()
        .stage;
    assert_eq!(stage, OnchainSwapStage::Broadcast);
    assert!(matches!(
        maker.cancel_swap(maker_online, swap_id),
        Err(Error::CannotFailBatchTransfer)
    ));
}

#[test]
#[parallel]
fn taker_invalidates_a_withheld_swap() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SINV",
        "Swap Invalidate",
        SWAP_RGB_AMOUNT,
    );
    // an asset the taker holds outside the swap must not be touched by the invalidation
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SOWN",
        "Swap Own",
        SWAP_RGB_AMOUNT,
    );
    let taker_btc_before = total_btc(&mut taker, taker_online);
    let taker_unspents_before = settled_unspents(&mut taker, taker_online);

    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        None,
    );
    let swap_id = completion.proposal.request.offer.swap_id.clone();
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Proposed);
    // the maker holds a fully signed swap transaction and withholds it
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    assert!(completion.finalized_psbt.is_some());

    let invalidation_txid = taker
        .invalidate_swap(taker_online, swap_id.clone(), FEE_RATE)
        .unwrap();
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Invalidating);
    // a retry re-broadcasts the same invalidation
    assert_eq!(
        taker
            .invalidate_swap(taker_online, swap_id.clone(), FEE_RATE)
            .unwrap(),
        invalidation_txid
    );
    // the swap transaction may still win until the invalidation confirms
    assert!(matches!(
        taker.cancel_swap(taker_online, swap_id.clone()),
        Err(Error::InvalidDetails { .. })
    ));
    assert!(taker.cancel_expired_swaps(taker_online).unwrap().is_empty());

    // the invalidation only spends the uncolored inputs the taker declared, paying at least the
    // swap transaction's fee so the swap transaction can't replace it
    let invalidation_tx = taker
        .bdk_wallet()
        .get_tx(Txid::from_str(&invalidation_txid).unwrap())
        .unwrap()
        .tx_node
        .tx
        .clone();
    let declared = completion
        .proposal
        .request
        .taker_inputs
        .iter()
        .map(|i| i.outpoint.clone())
        .collect::<Vec<_>>();
    for input in &invalidation_tx.input {
        assert!(declared.contains(&Outpoint {
            txid: input.previous_output.txid.to_string(),
            vout: input.previous_output.vout,
        }));
    }
    let invalidation_fee = taker
        .bdk_wallet()
        .calculate_fee(&invalidation_tx)
        .unwrap()
        .to_sat();
    assert!(invalidation_fee >= SWAP_FEE);

    mine(false);
    assert!(
        maker
            .broadcast_swap_completion(maker_online, completion)
            .is_err()
    );
    assert_eq!(
        taker.cancel_expired_swaps(taker_online).unwrap(),
        vec![swap_id.clone()]
    );
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Cancelled);
    assert!(taker.cancel_expired_swaps(taker_online).unwrap().is_empty());
    // invalidating an invalidated swap is a no-op
    assert_eq!(
        taker
            .invalidate_swap(taker_online, swap_id.clone(), FEE_RATE)
            .unwrap(),
        invalidation_txid
    );
    // the rejected broadcast left the maker's swap cancellable, releasing its RGB leg
    maker.cancel_swap(maker_online, swap_id).unwrap();

    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, SWAP_RGB_AMOUNT);
    assert_settled_balance(&taker, &taker_asset_id, SWAP_RGB_AMOUNT);
    assert_eq!(asset_amount(&taker, &asset_id), 0);
    assert_eq!(
        settled_unspents(&mut taker, taker_online)
            .into_iter()
            .filter(|u| !u.ends_with("[]"))
            .collect::<Vec<_>>(),
        taker_unspents_before
            .into_iter()
            .filter(|u| !u.ends_with("[]"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        total_btc(&mut taker, taker_online),
        taker_btc_before - invalidation_fee
    );

    // the maker's released UTXO can be swapped again
    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, 0);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);
}

#[test]
#[parallel]
fn invalidating_swap_is_recovered_after_restart() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SRST",
        "Swap Restart",
        SWAP_RGB_AMOUNT,
    );
    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        None,
    );
    let swap_id = completion.proposal.request.offer.swap_id.clone();
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    let invalidation_txid = taker
        .invalidate_swap(taker_online, swap_id.clone(), FEE_RATE)
        .unwrap();

    // the taker restarts before the invalidation confirms
    let (mut taker, taker_online) = reopen_wallet(taker);
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Invalidating);
    assert!(taker.cancel_expired_swaps(taker_online).unwrap().is_empty());
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Invalidating);

    mine(false);
    assert_eq!(
        taker.cancel_expired_swaps(taker_online).unwrap(),
        vec![swap_id.clone()]
    );
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Cancelled);
    assert_eq!(
        taker
            .invalidate_swap(taker_online, swap_id.clone(), FEE_RATE)
            .unwrap(),
        invalidation_txid
    );
    assert!(
        maker
            .broadcast_swap_completion(maker_online, completion)
            .is_err()
    );
    maker.cancel_swap(maker_online, swap_id).unwrap();
    refresh_settled(&mut maker, maker_online);
    assert_settled_balance(&maker, &asset_id, SWAP_RGB_AMOUNT);
}

#[test]
#[parallel]
fn cancelled_signed_swap_can_still_be_invalidated() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SCIV",
        "Swap Cancel Invalidate",
        SWAP_RGB_AMOUNT,
    );
    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        None,
    );
    let swap_id = completion.proposal.request.offer.swap_id.clone();
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    // cancelling only drops the taker's local state, the maker can still broadcast
    taker.cancel_swap(taker_online, swap_id.clone()).unwrap();
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Cancelled);

    taker
        .invalidate_swap(taker_online, swap_id.clone(), FEE_RATE)
        .unwrap();
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Invalidating);
    mine(false);
    assert!(
        maker
            .broadcast_swap_completion(maker_online, completion)
            .is_err()
    );
    assert_eq!(
        taker.cancel_expired_swaps(taker_online).unwrap(),
        vec![swap_id.clone()]
    );
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Cancelled);
}

#[test]
#[parallel]
fn maker_broadcast_wins_over_invalidation() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SRCE",
        "Swap Race",
        SWAP_RGB_AMOUNT,
    );
    let completion = swap_to_completion(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
        None,
    );
    let swap_id = completion.proposal.request.offer.swap_id.clone();
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    maker
        .broadcast_swap_completion(maker_online, completion.clone())
        .unwrap();

    // the swap transaction is out: the swap settles instead
    assert!(matches!(
        taker.invalidate_swap(taker_online, swap_id.clone(), FEE_RATE),
        Err(Error::CannotFailBatchTransfer)
    ));
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Broadcast);
    assert!(matches!(
        taker.cancel_swap(taker_online, swap_id.clone()),
        Err(Error::CannotFailBatchTransfer)
    ));
    assert!(taker.cancel_expired_swaps(taker_online).unwrap().is_empty());

    mine(false);
    maker
        .accept_swap_transfers(
            maker_online,
            completion.clone(),
            OnchainSwapRole::Maker,
            false,
        )
        .unwrap();
    taker
        .accept_swap_transfers(taker_online, completion, OnchainSwapRole::Taker, false)
        .unwrap();
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Accepted);
    assert!(matches!(
        taker.invalidate_swap(taker_online, swap_id, FEE_RATE),
        Err(Error::CannotFailBatchTransfer)
    ));
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, 0);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);
}

#[test]
#[parallel]
fn invalidate_swap_rejects_invalid_calls() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SIVC",
        "Swap Invalid Calls",
        SWAP_RGB_AMOUNT,
    );
    let invalid_details = |res: Result<String, Error>| {
        assert!(
            matches!(res, Err(Error::InvalidDetails { .. })),
            "unexpected result {res:?}"
        )
    };

    // unknown or malformed swap IDs
    invalid_details(taker.invalidate_swap(taker_online, s!("unknown"), FEE_RATE));
    invalid_details(taker.invalidate_swap(taker_online, s!("../swap"), FEE_RATE));
    invalid_details(taker.invalidate_swap(taker_online, s!(""), FEE_RATE));

    // the taker sends the RGB leg: it only declared colored inputs
    let offer = maker
        .create_swap_offer(
            btc(SWAP_BTC_PRICE),
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    // the maker side can't invalidate
    invalid_details(maker.invalidate_swap(maker_online, swap_id.clone(), FEE_RATE));
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    // nothing to invalidate before the taker signed
    invalid_details(taker.invalidate_swap(taker_online, swap_id.clone(), FEE_RATE));
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    invalid_details(maker.invalidate_swap(maker_online, swap_id.clone(), FEE_RATE));
    let _completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    // spending a colored input outside the swap would destroy its allocations
    let stash_before = stash_assignments(&mut taker, taker_online, &asset_id);
    invalid_details(taker.invalidate_swap(taker_online, swap_id.clone(), FEE_RATE));
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Proposed);
    assert_eq!(
        stash_assignments(&mut taker, taker_online, &asset_id),
        stash_before
    );
    // a refused invalidation of a cancelled swap leaves it cancelled
    taker.cancel_swap(taker_online, swap_id.clone()).unwrap();
    invalid_details(taker.invalidate_swap(taker_online, swap_id.clone(), FEE_RATE));
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Cancelled);
    maker.cancel_swap(maker_online, swap_id).unwrap();
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT);
}

/// Drop a wallet and open it again from the same directory, as after a restart.
fn reopen_wallet(wallet: Wallet) -> (Wallet, Online) {
    let wallet_data = wallet.get_wallet_data();
    let keys = wallet.get_keys();
    close_wallet(wallet);
    let mut wallet = open_wallet(wallet_data, keys).unwrap();
    let online = wallet.go_online(test_go_online_options(None)).unwrap();
    (wallet, online)
}

fn swap_stage(wallet: &Wallet, swap_id: &str) -> OnchainSwapStage {
    wallet
        .list_swaps()
        .unwrap()
        .into_iter()
        .find(|s| s.swap_id == swap_id)
        .unwrap()
        .stage
}

fn refresh_settled(wallet: &mut Wallet, online: Online) {
    wallet.refresh(online, None, vec![], false).unwrap();
}

fn assert_settled_balance(wallet: &Wallet, asset_id: &str, expected: u64) {
    let balance = wallet.get_asset_balance(asset_id.to_string()).unwrap();
    assert_eq!(balance.settled, expected, "settled balance of {asset_id}");
    assert_eq!(
        balance.spendable, expected,
        "spendable balance of {asset_id}"
    );
}

fn settled_unspents(wallet: &mut Wallet, online: Online) -> Vec<String> {
    let mut unspents = wallet
        .list_unspents(Some(online), true, false)
        .unwrap()
        .into_iter()
        .map(|u| format!("{} {:?}", u.utxo.outpoint, u.rgb_allocations))
        .collect::<Vec<_>>();
    unspents.sort();
    unspents
}

fn stash_assignments(
    wallet: &mut Wallet,
    online: Online,
    asset_id: &str,
) -> Vec<(Outpoint, Vec<Assignment>)> {
    let outpoints = wallet
        .list_unspents(Some(online), false, false)
        .unwrap()
        .into_iter()
        .map(|u| u.utxo.outpoint)
        .collect::<Vec<_>>();
    // read straight from the RGB stash, not from the DB
    let contract_id = ContractId::from_str(asset_id).unwrap();
    let txn = wallet.database().begin_transaction().unwrap();
    let stock = wallet.rgb_stock(&txn).unwrap();
    let mut by_outpoint: HashMap<Outpoint, Vec<Assignment>> = HashMap::new();
    for (seal, opout_state_map) in stock
        .contract_assignments_for(
            contract_id,
            outpoints.iter().cloned().map(BdkOutPoint::from),
        )
        .unwrap()
    {
        let assignments = by_outpoint.entry(seal.to_outpoint().into()).or_default();
        for (opout, state) in opout_state_map {
            assignments.push(Assignment::from_opout_and_state(opout, &state));
        }
    }
    let mut assignments = outpoints
        .into_iter()
        .map(|outpoint| {
            let assignments = by_outpoint.get(&outpoint).cloned().unwrap_or_default();
            (outpoint, assignments)
        })
        .collect::<Vec<_>>();
    assignments.sort_by_key(|(outpoint, _)| outpoint.to_string());
    assignments
}

fn normal_send(sender: &mut SinglesigParty, rcv: &mut SinglesigParty, asset_id: &str, amount: u64) {
    let receive_data = rcv.blind_receive();
    let recipient_map = HashMap::from([(
        asset_id.to_string(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data.recipient_id,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
        }],
    )]);
    sender.send(recipient_map, FEE_RATE, None);
    rcv.wait_for_refresh(None);
    sender.wait_for_refresh(Some(asset_id));
    mine(false);
    rcv.wait_for_refresh(None);
    sender.wait_for_refresh(Some(asset_id));
}

fn issue_swap_asset(
    wallet: &mut Wallet,
    online: Online,
    ticker: &str,
    name: &str,
    amount: u64,
) -> String {
    wallet
        .create_utxos(online, false, Some(1), Some(10_000), FEE_RATE, false)
        .unwrap();
    let asset = wallet
        .issue_asset_nia(ticker.to_string(), name.to_string(), 0, vec![amount])
        .unwrap();
    assert_eq!(asset_amount(wallet, &asset.asset_id), amount);
    asset.asset_id
}

/// Issue an asset from `issuer` and send `amount` of it to `wallet` with a normal transfer, so
/// that `wallet` holds it without having issued it.
fn receive_swap_asset(
    issuer: &mut SinglesigParty,
    mut wallet: Wallet,
    online: Online,
    ticker: &str,
    name: &str,
    amount: u64,
) -> (Wallet, String) {
    let asset_id = issuer
        .wallet
        .issue_asset_nia(ticker.to_string(), name.to_string(), 0, vec![amount])
        .unwrap()
        .asset_id;
    wallet
        .create_utxos(online, false, Some(1), Some(10_000), FEE_RATE, false)
        .unwrap();
    let mut rcv = party!(wallet, online);
    normal_send(issuer, &mut rcv, &asset_id, amount);
    assert_eq!(asset_amount(&rcv.wallet, &asset_id), amount);
    (rcv.wallet, asset_id)
}

/// Like [`issue_swap_asset`], on a colored UTXO of the default size, whose sats can't cover the
/// swap fees on their own.
fn issue_default_utxo_swap_asset(
    wallet: &mut Wallet,
    online: Online,
    ticker: &str,
    name: &str,
    amount: u64,
) -> String {
    wallet
        .create_utxos(online, false, Some(1), None, FEE_RATE, false)
        .unwrap();
    let asset = wallet
        .issue_asset_nia(ticker.to_string(), name.to_string(), 0, vec![amount])
        .unwrap();
    assert_eq!(asset_amount(wallet, &asset.asset_id), amount);
    asset.asset_id
}

fn execute_swap(
    maker: &mut Wallet,
    maker_online: Online,
    taker: &mut Wallet,
    taker_online: Online,
    maker_gives: OnchainSwapLeg,
    maker_receives: OnchainSwapLeg,
) -> OnchainSwapCompletion {
    execute_swap_with_extra_outputs(
        maker,
        maker_online,
        taker,
        taker_online,
        maker_gives,
        maker_receives,
        vec![],
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_swap_with_extra_outputs(
    maker: &mut Wallet,
    maker_online: Online,
    taker: &mut Wallet,
    taker_online: Online,
    maker_gives: OnchainSwapLeg,
    maker_receives: OnchainSwapLeg,
    extra_outputs: Vec<OnchainSwapExtraOutput>,
) -> OnchainSwapCompletion {
    let maker_receives_rgb = matches!(maker_receives.kind, OnchainSwapLegKind::Rgb);
    let taker_receives_rgb = matches!(maker_gives.kind, OnchainSwapLegKind::Rgb);
    let rgb_for_rgb = maker_receives_rgb && taker_receives_rgb;
    let maker_gives_asset_id = maker_gives.asset_id.clone();
    let maker_receives_asset_id = maker_receives.asset_id.clone();

    let offer = maker
        .create_swap_offer(maker_gives, maker_receives, SWAP_FEE, None, extra_outputs)
        .unwrap();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    // the maker signs last in every direction: its proposal carries no signature
    assert_eq!(signature_count(&proposal.psbt), 0);
    // locked to the maker's chain tip, like an ordinary wallet transaction
    assert!(proposal.lock_time > 0);
    assert_eq!(
        Psbt::from_str(&proposal.psbt)
            .unwrap()
            .unsigned_tx
            .lock_time
            .to_consensus_u32(),
        proposal.lock_time
    );
    assert_consignment_transport(&proposal.consignments);
    if taker_receives_rgb {
        assert!(
            proposal.maker_history.is_some(),
            "maker RGB history should be exposed as a high-level history ref"
        );
        assert_asset_history_transport(proposal.maker_history.as_ref());
    }
    let completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    assert!(
        completion.finalized_psbt.is_none(),
        "the taker must never hold a broadcastable swap transaction"
    );
    assert!(signature_count(&completion.psbt) > 0);
    if rgb_for_rgb {
        assert!(
            completion.taker_history.is_some(),
            "taker RGB history should be exposed as a high-level history ref"
        );
        assert_asset_history_transport(completion.taker_history.as_ref());
        let mut missing_history = completion.clone();
        missing_history.taker_history.as_mut().unwrap().consignment = String::new();
        assert!(
            maker
                .process_swap_completion(maker_online, missing_history)
                .is_err()
        );
        let mut tampered_completion = completion.clone();
        tampered_completion.txid =
            "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        assert!(
            maker
                .process_swap_completion(maker_online, tampered_completion)
                .is_err()
        );
    }
    // the maker validates the taker's leg, signs last and finalizes
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    assert!(completion.finalized_psbt.is_some());
    assert_consignment_transport(&completion.consignments);

    let broadcast_txid = maker
        .broadcast_swap_completion(maker_online, completion.clone())
        .unwrap();
    assert_eq!(broadcast_txid, completion.txid);
    mine(false);

    if taker_receives_rgb {
        let mut bad_consignment = completion.clone();
        bad_consignment
            .consignments
            .iter_mut()
            .filter(|c| Some(c.asset_id.as_str()) == maker_gives_asset_id.as_deref())
            .for_each(|c| c.consignment = general_purpose::STANDARD.encode(b"not a consignment"));
        assert!(
            taker
                .accept_swap_transfers(taker_online, bad_consignment, OnchainSwapRole::Taker, false)
                .is_err()
        );

        let mut missing_consignment_data = completion.clone();
        missing_consignment_data
            .consignments
            .iter_mut()
            .filter(|c| Some(c.asset_id.as_str()) == maker_gives_asset_id.as_deref())
            .for_each(|c| c.consignment = String::new());
        assert!(
            taker
                .accept_swap_transfers(
                    taker_online,
                    missing_consignment_data,
                    OnchainSwapRole::Taker,
                    false,
                )
                .is_err()
        );

        let mut wrong_recipient = completion.clone();
        let wrong_id = alternate_swap_recipient_id(taker);
        wrong_recipient
            .consignments
            .iter_mut()
            .filter(|c| Some(c.asset_id.as_str()) == maker_gives_asset_id.as_deref())
            .for_each(|c| c.recipient_id = wrong_id.clone());
        assert!(
            taker
                .accept_swap_transfers(taker_online, wrong_recipient, OnchainSwapRole::Taker, false)
                .is_err()
        );

        let mut missing_consignment = completion.clone();
        missing_consignment
            .consignments
            .retain(|c| Some(c.asset_id.as_str()) != maker_gives_asset_id.as_deref());
        assert!(
            taker
                .accept_swap_transfers(
                    taker_online,
                    missing_consignment,
                    OnchainSwapRole::Taker,
                    false,
                )
                .is_err()
        );
        let receive_result = taker
            .accept_swap_transfers(
                taker_online,
                completion.clone(),
                OnchainSwapRole::Taker,
                false,
            )
            .unwrap();
        assert!(!receive_result.assignments.is_empty());
    }
    if maker_receives_rgb {
        let mut bad_consignment = completion.clone();
        bad_consignment
            .consignments
            .iter_mut()
            .filter(|c| Some(c.asset_id.as_str()) == maker_receives_asset_id.as_deref())
            .for_each(|c| c.consignment = general_purpose::STANDARD.encode(b"not a consignment"));
        assert!(
            maker
                .accept_swap_transfers(maker_online, bad_consignment, OnchainSwapRole::Maker, false)
                .is_err()
        );

        let mut missing_consignment_data = completion.clone();
        missing_consignment_data
            .consignments
            .iter_mut()
            .filter(|c| Some(c.asset_id.as_str()) == maker_receives_asset_id.as_deref())
            .for_each(|c| c.consignment = String::new());
        assert!(
            maker
                .accept_swap_transfers(
                    maker_online,
                    missing_consignment_data,
                    OnchainSwapRole::Maker,
                    false,
                )
                .is_err()
        );

        let mut wrong_recipient = completion.clone();
        let wrong_id = alternate_swap_recipient_id(maker);
        wrong_recipient
            .consignments
            .iter_mut()
            .filter(|c| Some(c.asset_id.as_str()) == maker_receives_asset_id.as_deref())
            .for_each(|c| c.recipient_id = wrong_id.clone());
        assert!(
            maker
                .accept_swap_transfers(maker_online, wrong_recipient, OnchainSwapRole::Maker, false)
                .is_err()
        );

        let mut missing_consignment = completion.clone();
        missing_consignment
            .consignments
            .retain(|c| Some(c.asset_id.as_str()) != maker_receives_asset_id.as_deref());
        assert!(
            maker
                .accept_swap_transfers(
                    maker_online,
                    missing_consignment,
                    OnchainSwapRole::Maker,
                    false,
                )
                .is_err()
        );
        let receive_result = maker
            .accept_swap_transfers(
                maker_online,
                completion.clone(),
                OnchainSwapRole::Maker,
                false,
            )
            .unwrap();
        assert!(!receive_result.assignments.is_empty());
    }
    // parties receiving only BTC still settle the RGB leg they sent
    if !taker_receives_rgb {
        let receive_result = taker
            .accept_swap_transfers(
                taker_online,
                completion.clone(),
                OnchainSwapRole::Taker,
                false,
            )
            .unwrap();
        assert!(receive_result.assignments.is_empty());
    }
    if !maker_receives_rgb {
        let receive_result = maker
            .accept_swap_transfers(
                maker_online,
                completion.clone(),
                OnchainSwapRole::Maker,
                false,
            )
            .unwrap();
        assert!(receive_result.assignments.is_empty());
    }
    completion
}

fn alternate_swap_recipient_id(wallet: &mut Wallet) -> String {
    let address = wallet.get_address().unwrap();
    let script = wallet.get_script_pubkey(&address).unwrap();
    recipient_id_from_script_buf(script, BitcoinNetwork::Regtest)
}

fn assert_consignment_transport(consignments: &[OnchainSwapConsignment]) {
    if consignments.is_empty() {
        return;
    }
    for consignment in consignments {
        RgbTransfer::load(&consignment_bytes(&consignment.consignment)[..])
            .expect("swap consignments travel in-band");
    }
}

fn assert_asset_history_transport(history: Option<&OnchainSwapAssetHistory>) {
    let Some(history) = history else {
        return;
    };
    RgbTransfer::load(&consignment_bytes(&history.consignment)[..])
        .expect("swap asset histories travel in-band");
}

fn signature_count(psbt: &str) -> usize {
    Psbt::from_str(psbt)
        .unwrap()
        .inputs
        .iter()
        .map(|input| {
            input.partial_sigs.len()
                + input.tap_script_sigs.len()
                + usize::from(input.tap_key_sig.is_some())
                + usize::from(input.final_script_sig.is_some())
                + usize::from(input.final_script_witness.is_some())
        })
        .sum()
}

fn total_btc(wallet: &mut Wallet, online: Online) -> u64 {
    let balance = wallet.get_btc_balance(Some(online), false).unwrap();

    balance.vanilla.future + balance.colored.future
}

fn asset_amount(wallet: &Wallet, asset_id: &str) -> u64 {
    wallet
        .get_asset_balance(asset_id.to_string())
        .map(|balance| balance.future)
        .unwrap_or(0)
}

fn assert_btc_delta(
    maker: &mut Wallet,
    maker_online: Online,
    maker_before: u64,
    taker: &mut Wallet,
    taker_online: Online,
    taker_before: u64,
    expected: ExpectedBtcDelta,
) {
    assert_btc_delta_with_extra_outputs(
        maker,
        maker_online,
        maker_before,
        taker,
        taker_online,
        taker_before,
        expected,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn assert_btc_delta_with_extra_outputs(
    maker: &mut Wallet,
    maker_online: Online,
    maker_before: u64,
    taker: &mut Wallet,
    taker_online: Online,
    taker_before: u64,
    expected: ExpectedBtcDelta,
    extra_outputs_sat: u64,
) {
    let maker_after = total_btc(maker, maker_online);
    let taker_after = total_btc(taker, taker_online);
    assert_eq!(
        maker_after as i64 - maker_before as i64,
        expected.maker,
        "maker BTC delta mismatch"
    );
    assert_eq!(
        taker_after as i64 - taker_before as i64,
        expected.taker,
        "taker BTC delta mismatch"
    );
    assert_eq!(
        maker_after + taker_after + SWAP_FEE + extra_outputs_sat,
        maker_before + taker_before,
        "total BTC should only decrease by the swap fee and the extra outputs"
    );
}

fn assert_asset_balances(
    maker: &Wallet,
    taker: &Wallet,
    expected_balances: &[ExpectedAssetBalance<'_>],
) {
    for expected in expected_balances {
        let maker_amount = asset_amount(maker, expected.asset_id);
        let taker_amount = asset_amount(taker, expected.asset_id);
        assert_eq!(
            maker_amount, expected.maker,
            "maker asset balance mismatch for {}",
            expected.asset_id
        );
        assert_eq!(
            taker_amount, expected.taker,
            "taker asset balance mismatch for {}",
            expected.asset_id
        );
        assert_eq!(
            maker_amount + taker_amount,
            SWAP_RGB_AMOUNT,
            "asset amount should be conserved for {}",
            expected.asset_id
        );
    }
}

/// A maker selling RGB hands the taker a bad consignment for it. Each one is refused before the
/// taker signs, and leaves the taker's wallet as it was. The consignment travels inside the
/// proposal, so a maker can put any bytes it likes there.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn taker_refuses_a_bad_maker_consignment_before_signing() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SBAD",
        "Swap Bad Consignment",
        SWAP_RGB_AMOUNT * 2,
    );

    // an earlier swap, whose consignment the maker replays
    let earlier = execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&asset_id, SWAP_RGB_AMOUNT),
        btc(SWAP_BTC_PRICE),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    let earlier_consignment = earlier.consignments[0].clone();
    let earlier_bytes = consignment_bytes(&earlier_consignment.consignment);

    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    assert_eq!(proposal.consignments.len(), 1);
    let honest = proposal.consignments[0].clone();
    let honest_bytes = consignment_bytes(&honest.consignment);
    let with_consignment = |consignment: OnchainSwapConsignment| {
        let mut bad = proposal.clone();
        bad.consignments = vec![consignment];
        bad
    };

    let mut bad_proposals = vec![];
    let mut consignment = honest.clone();
    consignment.blinding += 1;
    bad_proposals.push((
        "blinding + 1",
        with_consignment(consignment),
        "blinding mismatch",
    ));
    let mut consignment = honest.clone();
    consignment.vout += 1;
    bad_proposals.push(("wrong vout", with_consignment(consignment), "vout mismatch"));
    bad_proposals.push((
        "earlier swap's consignment",
        with_consignment(earlier_consignment),
        "txid mismatch",
    ));
    // every field matches this swap, the bytes are the earlier swap's
    let mut consignment = honest.clone();
    consignment.consignment = general_purpose::STANDARD.encode(&earlier_bytes);
    bad_proposals.push((
        "replayed bytes",
        with_consignment(consignment),
        "does not include the expected witness transaction",
    ));
    let mut consignment = honest.clone();
    consignment.consignment =
        general_purpose::STANDARD.encode(&honest_bytes[..honest_bytes.len() / 2]);
    bad_proposals.push((
        "truncated bytes",
        with_consignment(consignment),
        "unexpected end of file",
    ));

    let before = wallet_snapshot(&mut taker, taker_online, &[&asset_id]);
    for (name, bad_proposal, expected) in bad_proposals {
        let err = taker
            .complete_swap_proposal(taker_online, bad_proposal, 0, false)
            .unwrap_err();
        assert!(err.to_string().contains(expected), "{name}: {err}");
        assert_refused_before_signing(&mut taker, taker_online, &swap_id, &[&asset_id], &before);
    }

    // the honest proposal still completes and settles
    settle_swap(&mut maker, maker_online, &mut taker, taker_online, proposal);
    assert_settled_balance(&maker, &asset_id, 0);
    assert_settled_balance(&taker, &asset_id, SWAP_RGB_AMOUNT * 2);
}

/// RGB-for-RGB: the taker imports the maker's asset history before signing. A truncated one is
/// refused without touching the taker's wallet.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn taker_refuses_a_truncated_maker_history_before_signing() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let maker_asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SHMA",
        "Swap History Maker",
        SWAP_RGB_AMOUNT,
    );
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SHTA",
        "Swap History Taker",
        SWAP_RGB_AMOUNT,
    );
    let offer = maker
        .create_swap_offer(
            rgb(&maker_asset_id, SWAP_RGB_AMOUNT),
            rgb(&taker_asset_id, SWAP_RGB_AMOUNT),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();
    let history = proposal.maker_history.clone().unwrap();
    let history_bytes = consignment_bytes(&history.consignment);
    let mut bad_proposal = proposal.clone();
    bad_proposal.maker_history.as_mut().unwrap().consignment =
        general_purpose::STANDARD.encode(&history_bytes[..history_bytes.len() / 2]);

    let before = wallet_snapshot(&mut taker, taker_online, &[&taker_asset_id]);
    let err = taker
        .complete_swap_proposal(taker_online, bad_proposal, 0, false)
        .unwrap_err();
    assert!(err.to_string().contains("unexpected end of file"), "{err}");
    assert_refused_before_signing(
        &mut taker,
        taker_online,
        &swap_id,
        &[&taker_asset_id],
        &before,
    );
    assert!(taker.get_asset_balance(maker_asset_id.clone()).is_err());

    settle_swap(&mut maker, maker_online, &mut taker, taker_online, proposal);
    assert_settled_balance(&taker, &maker_asset_id, SWAP_RGB_AMOUNT);
    assert_settled_balance(&maker, &taker_asset_id, SWAP_RGB_AMOUNT);
}

/// BTC-for-RGB: the maker receives RGB, then spends it in two hops, part to a third wallet, which
/// forwards it to a fourth, and its change straight to the fourth.
#[test]
#[parallel]
fn btc_for_rgb_received_asset_survives_two_hops() {
    initialize();

    const PARTIAL: u64 = 400;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SHOP",
        "Swap Hops",
        SWAP_RGB_AMOUNT,
    );
    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        btc(SWAP_BTC_PRICE),
        rgb(&asset_id, SWAP_RGB_AMOUNT),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);
    assert_settled_balance(&maker, &asset_id, SWAP_RGB_AMOUNT);

    let mut receiver = party!(maker, maker_online);
    let mut w3 = get_funded_party!();
    let mut w4 = get_funded_party!();
    normal_send(&mut receiver, &mut w3, &asset_id, PARTIAL);
    normal_send(&mut w3, &mut w4, &asset_id, PARTIAL);
    normal_send(&mut receiver, &mut w4, &asset_id, SWAP_RGB_AMOUNT - PARTIAL);
    assert_eq!(receiver.get_asset_balance(&asset_id).settled, 0);
    assert_eq!(w3.get_asset_balance(&asset_id).settled, 0);
    assert_eq!(w4.get_asset_balance(&asset_id).settled, SWAP_RGB_AMOUNT);
}

/// RGB-for-RGB: each side spends part of what it received to a third wallet, which forwards both
/// assets to a fourth, and sends the rest back across to the other side.
#[test]
#[parallel]
fn rgb_for_rgb_received_assets_survive_two_hops() {
    initialize();

    const MAKER_PARTIAL: u64 = 400;
    const TAKER_PARTIAL: u64 = 300;

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let maker_asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SHPA",
        "Swap Hops Maker",
        SWAP_RGB_AMOUNT,
    );
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SHPB",
        "Swap Hops Taker",
        SWAP_RGB_AMOUNT,
    );
    execute_swap(
        &mut maker,
        maker_online,
        &mut taker,
        taker_online,
        rgb(&maker_asset_id, SWAP_RGB_AMOUNT),
        rgb(&taker_asset_id, SWAP_RGB_AMOUNT),
    );
    refresh_settled(&mut maker, maker_online);
    refresh_settled(&mut taker, taker_online);

    let mut maker = party!(maker, maker_online);
    let mut taker = party!(taker, taker_online);
    let mut w3 = get_funded_party!();
    let mut w4 = get_funded_party!();
    normal_send(&mut maker, &mut w3, &taker_asset_id, MAKER_PARTIAL);
    normal_send(&mut taker, &mut w3, &maker_asset_id, TAKER_PARTIAL);
    normal_send(&mut w3, &mut w4, &taker_asset_id, MAKER_PARTIAL);
    normal_send(&mut w3, &mut w4, &maker_asset_id, TAKER_PARTIAL);
    normal_send(
        &mut maker,
        &mut taker,
        &taker_asset_id,
        SWAP_RGB_AMOUNT - MAKER_PARTIAL,
    );
    normal_send(
        &mut taker,
        &mut maker,
        &maker_asset_id,
        SWAP_RGB_AMOUNT - TAKER_PARTIAL,
    );

    let settled =
        |party: &SinglesigParty, asset_id: &str| party.get_asset_balance(asset_id).settled;
    assert_eq!(settled(&w4, &taker_asset_id), MAKER_PARTIAL);
    assert_eq!(settled(&w4, &maker_asset_id), TAKER_PARTIAL);
    assert_eq!(settled(&w3, &taker_asset_id), 0);
    assert_eq!(settled(&w3, &maker_asset_id), 0);
    assert_eq!(
        settled(&maker, &maker_asset_id),
        SWAP_RGB_AMOUNT - TAKER_PARTIAL
    );
    assert_eq!(settled(&maker, &taker_asset_id), 0);
    assert_eq!(
        settled(&taker, &taker_asset_id),
        SWAP_RGB_AMOUNT - MAKER_PARTIAL
    );
    assert_eq!(settled(&taker, &maker_asset_id), 0);
}

/// The maker spends the RGB coin it declared after sending the proposal: the taker refuses to
/// sign, both sides cancel, and the taker's wallet is as it was.
#[test]
#[parallel]
fn taker_refuses_a_proposal_whose_maker_rgb_input_was_spent() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SDRI",
        "Swap Spent RGB Input",
        SWAP_RGB_AMOUNT,
    );
    // an asset the taker holds outside the swap
    let taker_asset_id = issue_swap_asset(
        &mut taker,
        taker_online,
        "SDRT",
        "Swap Spent Taker Own",
        SWAP_RGB_AMOUNT,
    );
    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            None,
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    let request = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap();
    let proposal = maker
        .accept_swap_request(maker_online, request, 0, false, vec![])
        .unwrap();

    // the maker drops the swap on its side and sends the asset elsewhere, spending the coin
    maker.cancel_swap(maker_online, swap_id.clone()).unwrap();
    let mut maker = party!(maker, maker_online);
    let mut w3 = get_funded_party!();
    normal_send(&mut maker, &mut w3, &asset_id, SWAP_RGB_AMOUNT);
    let mut maker = maker.wallet;
    let maker_unspents = settled_unspents(&mut maker, maker_online);
    for input in &proposal.maker_inputs {
        assert!(
            !maker_unspents
                .iter()
                .any(|u| u.starts_with(&input.outpoint.to_string())),
            "declared maker input {} should be spent",
            input.outpoint
        );
    }

    let before = wallet_snapshot(&mut taker, taker_online, &[&taker_asset_id]);
    let err = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap_err();
    assert!(err.to_string().contains("already spent"), "{err}");
    assert_refused_before_signing(
        &mut taker,
        taker_online,
        &swap_id,
        &[&taker_asset_id],
        &before,
    );
    taker.cancel_swap(taker_online, swap_id.clone()).unwrap();
    assert_eq!(swap_stage(&taker, &swap_id), OnchainSwapStage::Cancelled);
    assert_eq!(
        wallet_snapshot(&mut taker, taker_online, &[&taker_asset_id]),
        before
    );
    assert_eq!(swap_stage(&maker, &swap_id), OnchainSwapStage::Cancelled);
    assert_settled_balance(&taker, &taker_asset_id, SWAP_RGB_AMOUNT);
    assert_eq!(w3.get_asset_balance(&asset_id).settled, SWAP_RGB_AMOUNT);
}

#[test]
#[parallel]
fn taker_refuses_an_expired_offer() {
    initialize();

    let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
    let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
    let asset_id = issue_swap_asset(
        &mut maker,
        maker_online,
        "SXPO",
        "Swap Expired Offer",
        SWAP_RGB_AMOUNT,
    );
    let expiration = now().unix_timestamp() as u64 + 5;
    let offer = maker
        .create_swap_offer(
            rgb(&asset_id, SWAP_RGB_AMOUNT),
            btc(SWAP_BTC_PRICE),
            SWAP_FEE,
            Some(expiration),
            vec![],
        )
        .unwrap();
    let swap_id = offer.swap_id.clone();
    while (now().unix_timestamp() as u64) <= expiration {
        std::thread::sleep(Duration::from_millis(500));
    }

    let before = settled_unspents(&mut taker, taker_online);
    let err = taker
        .accept_swap_offer(taker_online, offer, 0, false, vec![])
        .unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
    assert!(!swap_state_path(taker.wallet_dir(), &swap_id, SWAP_REQUEST_FILE).exists());
    assert!(
        !taker
            .list_swaps()
            .unwrap()
            .iter()
            .any(|s| s.swap_id == swap_id)
    );
    assert_eq!(settled_unspents(&mut taker, taker_online), before);
}

/// After a swap and a refresh, in every direction and on both sides: no batch of the swap is left
/// waiting, every output of the swap transaction the wallet tracks exists and has its witness,
/// and every input the wallet declared is spent.
#[test]
#[parallel]
fn swap_db_invariants_hold_after_refresh() {
    initialize();

    for (i, direction) in [
        SwapDirection::RgbForBtc,
        SwapDirection::BtcForRgb,
        SwapDirection::RgbForRgb,
    ]
    .into_iter()
    .enumerate()
    {
        let (mut maker, maker_online) = get_funded_noutxo_wallet(true, None);
        let (mut taker, taker_online) = get_funded_noutxo_wallet(true, None);
        let issue = |wallet: &mut Wallet, online: Online, side: &str| {
            issue_swap_asset(
                wallet,
                online,
                &format!("SDB{i}{side}"),
                "Swap DB Invariants",
                SWAP_RGB_AMOUNT,
            )
        };
        let (maker_gives, maker_receives) = match direction {
            SwapDirection::RgbForBtc => (
                rgb(&issue(&mut maker, maker_online, "M"), SWAP_RGB_AMOUNT),
                btc(SWAP_BTC_PRICE),
            ),
            SwapDirection::BtcForRgb => (
                btc(SWAP_BTC_PRICE),
                rgb(&issue(&mut taker, taker_online, "T"), SWAP_RGB_AMOUNT),
            ),
            SwapDirection::RgbForRgb => (
                rgb(&issue(&mut maker, maker_online, "M"), SWAP_RGB_AMOUNT),
                rgb(&issue(&mut taker, taker_online, "T"), SWAP_RGB_AMOUNT),
            ),
        };
        let completion = execute_swap(
            &mut maker,
            maker_online,
            &mut taker,
            taker_online,
            maker_gives,
            maker_receives,
        );
        refresh_settled(&mut maker, maker_online);
        refresh_settled(&mut taker, taker_online);
        assert_swap_db_invariants(
            &mut maker,
            maker_online,
            &completion,
            &completion.proposal.maker_inputs,
            &format!("{direction:?} maker"),
        );
        assert_swap_db_invariants(
            &mut taker,
            taker_online,
            &completion,
            &completion.proposal.request.taker_inputs,
            &format!("{direction:?} taker"),
        );
    }
}

fn assert_swap_db_invariants(
    wallet: &mut Wallet,
    online: Online,
    completion: &OnchainSwapCompletion,
    own_inputs: &[OnchainSwapInput],
    side: &str,
) {
    let _ = wallet.list_unspents(Some(online), false, false).unwrap();
    let db_data = wallet
        .database()
        .begin_transaction()
        .unwrap()
        .get_db_data(false)
        .unwrap();
    let batches = db_data
        .batch_transfers
        .iter()
        .filter(|b| b.txid.as_deref() == Some(completion.txid.as_str()))
        .collect::<Vec<_>>();
    assert!(!batches.is_empty(), "{side}: no batch for the swap");
    for batch in batches {
        assert_eq!(
            batch.status,
            TransferStatus::Settled,
            "{side}: batch {} not settled",
            batch.idx
        );
    }
    for txo in db_data.txos.iter().filter(|t| t.txid == completion.txid) {
        assert!(
            txo.exists && !txo.pending_witness,
            "{side}: swap output {}:{} exists={} pending_witness={}",
            txo.txid,
            txo.vout,
            txo.exists,
            txo.pending_witness
        );
    }
    for input in own_inputs {
        if let Some(txo) = db_data
            .txos
            .iter()
            .find(|t| t.txid == input.outpoint.txid && t.vout == input.outpoint.vout)
        {
            assert!(
                txo.spent,
                "{side}: input {} not spent in the DB",
                input.outpoint
            );
        }
        assert!(
            wallet
                .bdk_wallet()
                .get_utxo(input.outpoint.clone().into())
                .is_none(),
            "{side}: input {} still unspent for BDK",
            input.outpoint
        );
    }
}

/// Complete, process, broadcast and accept an honest proposal, then refresh both sides.
fn settle_swap(
    maker: &mut Wallet,
    maker_online: Online,
    taker: &mut Wallet,
    taker_online: Online,
    proposal: OnchainSwapProposal,
) {
    let completion = taker
        .complete_swap_proposal(taker_online, proposal, 0, false)
        .unwrap();
    let completion = maker
        .process_swap_completion(maker_online, completion)
        .unwrap();
    maker
        .broadcast_swap_completion(maker_online, completion.clone())
        .unwrap();
    mine(false);
    maker
        .accept_swap_transfers(
            maker_online,
            completion.clone(),
            OnchainSwapRole::Maker,
            false,
        )
        .unwrap();
    taker
        .accept_swap_transfers(taker_online, completion, OnchainSwapRole::Taker, false)
        .unwrap();
    refresh_settled(maker, maker_online);
    refresh_settled(taker, taker_online);
}

/// What a refused swap step must leave unchanged: transfers, unspents, the stash and balance of
/// `asset_ids`, and the row count of every DB table.
fn wallet_snapshot(wallet: &mut Wallet, online: Online, asset_ids: &[&str]) -> Vec<String> {
    let mut snapshot = wallet
        .list_transfers(AssetFilter::AnyOrNone, TransferScope::All)
        .unwrap()
        .iter()
        .map(|t| format!("{t:?}"))
        .collect::<Vec<_>>();
    snapshot.extend(settled_unspents(wallet, online));
    for asset_id in asset_ids {
        snapshot.push(format!("{:?}", stash_assignments(wallet, online, asset_id)));
        snapshot.push(format!(
            "{:?}",
            wallet.get_asset_balance(asset_id.to_string()).unwrap()
        ));
    }
    let db_data = wallet
        .database()
        .begin_transaction()
        .unwrap()
        .get_db_data(false)
        .unwrap();
    snapshot.push(format!(
        "batch_transfers={} asset_transfers={} transfers={} colorings={} txos={}",
        db_data.batch_transfers.len(),
        db_data.asset_transfers.len(),
        db_data.transfers.len(),
        db_data.colorings.len(),
        db_data.txos.len(),
    ));
    snapshot
}

/// The taker refused to complete `swap_id`: it saved no completion (so no signature left it),
/// is still waiting for a proposal, and its wallet is unchanged.
fn assert_refused_before_signing(
    taker: &mut Wallet,
    taker_online: Online,
    swap_id: &str,
    asset_ids: &[&str],
    before: &[String],
) {
    assert!(!swap_state_path(taker.wallet_dir(), swap_id, SWAP_COMPLETION_FILE).exists());
    assert!(!swap_outgoing_path(taker, swap_id).exists());
    assert_eq!(swap_stage(taker, swap_id), OnchainSwapStage::Requested);
    assert_eq!(wallet_snapshot(taker, taker_online, asset_ids), before);
}

fn consignment_bytes(consignment: &str) -> Vec<u8> {
    general_purpose::STANDARD.decode(consignment).unwrap()
}
