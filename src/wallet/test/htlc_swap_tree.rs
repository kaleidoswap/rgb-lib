//! RGB assets locked in a two-leaf P2TR swap tree HTLC (claim leaf + refund leaf) and moved out
//! of it through the claim leaf, the refund leaf and the key path.
//!
//! The HTLC is built and signed here: rgb-lib only colors the spend (`psbt_op_prepare`) and signs
//! the wallet-owned fee input.

use bdk_wallet::TxOrdering;
use bitcoin::{
    Amount as BtcAmount, OutPoint as BtcOutPoint, Sequence as BtcSequence,
    Transaction as BtcTransaction, TxOut as BtcTxOut, Weight, Witness as BtcWitness,
    absolute::LockTime as BtcLockTime,
    hashes::{Hash, hash160},
    key::{Keypair, TapTweak, XOnlyPublicKey},
    opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CLTV, OP_EQUALVERIFY, OP_HASH160},
    psbt::Input as PsbtInput,
    script::Builder,
    secp256k1::{All, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{
        LeafVersion, Signature as TapSignature, TapLeafHash, TaprootBuilder, TaprootSpendInfo,
    },
};
use rand::RngExt;

use super::*;
use crate::wallet::script_send::{ScriptPayment, ScriptPaymentAck, ScriptPaymentRevocation};

const HTLC_SAT: u64 = 1_000;
const LOCK_AMOUNT: u64 = 600;
const LOCK_BLINDING: u64 = 4_242;
const FEE_UTXO_SAT: u32 = 5_000;
// blocks between the lock and the refund timeout, enough to test an early refund
const REFUND_DELTA: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtlcPath {
    Claim,
    Refund,
    KeyPath,
}

/// Boltz-style swap tree.
///
/// In production the internal key is the MuSig2 aggregate of the claim and refund keys. On-chain
/// it is just a Schnorr key, so a single key held by the test exercises the same key-path spend.
struct SwapTreeHtlc {
    secp: Secp256k1<All>,
    preimage: [u8; 32],
    claim_key: Keypair,
    refund_key: Keypair,
    internal_key: Keypair,
    timeout_height: u32,
    claim_leaf: ScriptBuf,
    refund_leaf: ScriptBuf,
    spend_info: TaprootSpendInfo,
}

fn random_keypair(secp: &Secp256k1<All>) -> Keypair {
    let secret = SecretKey::from_slice(&rand::rng().random::<[u8; 32]>()).unwrap();
    Keypair::from_secret_key(secp, &secret)
}

fn claim_leaf_script(payment_hash160: &hash160::Hash, claim_key: &XOnlyPublicKey) -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_HASH160)
        .push_slice(payment_hash160.to_byte_array())
        .push_opcode(OP_EQUALVERIFY)
        .push_x_only_key(claim_key)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

fn refund_leaf_script(refund_key: &XOnlyPublicKey, timeout_height: u32) -> ScriptBuf {
    Builder::new()
        .push_x_only_key(refund_key)
        .push_opcode(OP_CHECKSIGVERIFY)
        .push_int(timeout_height as i64)
        .push_opcode(OP_CLTV)
        .into_script()
}

/// Both leaves at depth 1 under `internal_key` (the Boltz/maker layout). Taproot sorts the two
/// branch hashes, so the order the leaves are added in is not committed.
fn swap_tree_spend_info(
    secp: &Secp256k1<All>,
    claim_leaf: &ScriptBuf,
    refund_leaf: &ScriptBuf,
    internal_key: XOnlyPublicKey,
) -> TaprootSpendInfo {
    TaprootBuilder::new()
        .add_leaf(1, claim_leaf.clone())
        .unwrap()
        .add_leaf(1, refund_leaf.clone())
        .unwrap()
        .finalize(secp, internal_key)
        .unwrap()
}

impl SwapTreeHtlc {
    fn new(timeout_height: u32) -> Self {
        let secp = Secp256k1::new();
        let preimage = rand::rng().random::<[u8; 32]>();
        let claim_key = random_keypair(&secp);
        let refund_key = random_keypair(&secp);
        let internal_key = random_keypair(&secp);
        let claim_leaf = claim_leaf_script(
            &hash160::Hash::hash(&preimage),
            &claim_key.x_only_public_key().0,
        );
        let refund_leaf = refund_leaf_script(&refund_key.x_only_public_key().0, timeout_height);
        let spend_info = swap_tree_spend_info(
            &secp,
            &claim_leaf,
            &refund_leaf,
            internal_key.x_only_public_key().0,
        );
        Self {
            secp,
            preimage,
            claim_key,
            refund_key,
            internal_key,
            timeout_height,
            claim_leaf,
            refund_leaf,
            spend_info,
        }
    }

    fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(self.spend_info.output_key())
    }

    fn leaf(&self, path: HtlcPath) -> Option<&ScriptBuf> {
        match path {
            HtlcPath::Claim => Some(&self.claim_leaf),
            HtlcPath::Refund => Some(&self.refund_leaf),
            HtlcPath::KeyPath => None,
        }
    }

    fn witness(&self, path: HtlcPath, signature: &[u8]) -> BtcWitness {
        let mut witness = BtcWitness::new();
        witness.push(signature);
        if path == HtlcPath::Claim {
            witness.push(self.preimage);
        }
        if let Some(leaf) = self.leaf(path) {
            let control_block = self
                .spend_info
                .control_block(&(leaf.clone(), LeafVersion::TapScript))
                .unwrap();
            witness.push(leaf.as_bytes());
            witness.push(control_block.serialize());
        }
        witness
    }

    fn satisfaction_weight(&self, path: HtlcPath) -> Weight {
        Weight::from_wu(self.witness(path, &[0u8; 64]).size() as u64)
    }

    /// Sign and finalize the HTLC input of `tx` (sighash over all prevouts).
    fn sign(&self, tx: &BtcTransaction, prevouts: &[BtcTxOut], path: HtlcPath) -> BtcWitness {
        let input_index = prevouts
            .iter()
            .position(|p| p.script_pubkey == self.script_pubkey())
            .expect("tx must spend the HTLC");
        let mut cache = SighashCache::new(tx);
        let prevouts = Prevouts::All(prevouts);
        let (sighash, keypair) = match self.leaf(path) {
            Some(leaf) => (
                cache
                    .taproot_script_spend_signature_hash(
                        input_index,
                        &prevouts,
                        TapLeafHash::from_script(leaf, LeafVersion::TapScript),
                        TapSighashType::Default,
                    )
                    .unwrap(),
                if path == HtlcPath::Claim {
                    self.claim_key
                } else {
                    self.refund_key
                },
            ),
            None => (
                cache
                    .taproot_key_spend_signature_hash(
                        input_index,
                        &prevouts,
                        TapSighashType::Default,
                    )
                    .unwrap(),
                self.internal_key
                    .tap_tweak(&self.secp, self.spend_info.merkle_root())
                    .to_keypair(),
            ),
        };
        let msg = Message::from_digest(sighash.to_byte_array());
        let signature = TapSignature {
            signature: self.secp.sign_schnorr_no_aux_rand(&msg, &keypair),
            sighash_type: TapSighashType::Default,
        };
        self.witness(path, &signature.to_vec())
    }
}

fn psbt_prevouts(psbt: &Psbt) -> Vec<BtcTxOut> {
    psbt.inputs
        .iter()
        .zip(&psbt.unsigned_tx.input)
        .map(|(input, txin)| {
            input.witness_utxo.clone().unwrap_or_else(|| {
                input.non_witness_utxo.as_ref().unwrap().output[txin.previous_output.vout as usize]
                    .clone()
            })
        })
        .collect()
}

fn htlc_input_index(psbt: &Psbt, outpoint: BtcOutPoint) -> usize {
    psbt.unsigned_tx
        .input
        .iter()
        .position(|i| i.previous_output == outpoint)
        .expect("PSBT must spend the HTLC")
}

fn expected_nia(asset_id: &str, amount: u64) -> ExpectedTransfer {
    ExpectedTransfer {
        asset_id: asset_id.to_string(),
        asset_schema: AssetSchema::Nia,
        assignment: Assignment::Fungible(amount),
    }
}

fn coloring_info_for(asset_id: &str, vout: u32, amount: u64, blinding: u64) -> ColoringInfo {
    let asset_info_map = HashMap::from([(
        ContractId::from_str(asset_id).unwrap(),
        AssetColoringInfo {
            output_map: HashMap::from([(vout, amount)]),
            static_blinding: Some(blinding),
        },
    )]);
    ColoringInfo {
        asset_info_map,
        static_blinding: Some(blinding),
        nonce: None,
    }
}

fn insert_op_return_first(psbt: &mut Psbt) {
    psbt.unsigned_tx.output.insert(
        0,
        BtcTxOut {
            value: BtcAmount::ZERO,
            script_pubkey: ScriptBuf::new_op_return([]),
        },
    );
    psbt.outputs.insert(0, Default::default());
}

fn tip_height(party: &SinglesigParty) -> u32 {
    party.wallet.indexer().get_latest_block_height().unwrap()
}

fn fee_utxo(party: &mut SinglesigParty) -> BtcOutPoint {
    party
        .list_unspents(true)
        .into_iter()
        .find(|u| {
            u.utxo.colorable
                && u.rgb_allocations.is_empty()
                && u.utxo.btc_amount >= FEE_UTXO_SAT as u64
        })
        .expect("uncolored fee UTXO")
        .utxo
        .outpoint
        .into()
}

fn funded_party_with_fee_utxos() -> SinglesigParty {
    let mut party = get_funded_noutxo_party!();
    party.create_utxos(false, Some(3), Some(FEE_UTXO_SAT), FEE_RATE, None);
    party
}

struct LockedHtlc {
    htlc: SwapTreeHtlc,
    asset_id: String,
    contract_id: ContractId,
    recipient_id: String,
    outpoint: BtcOutPoint,
    txout: BtcTxOut,
    consignment: String,
}

/// Lock `LOCK_AMOUNT` of a freshly issued NIA in the HTLC through the regular send path: the HTLC
/// is an out-of-band witness recipient (`recipient_id_from_script_buf` + `WitnessData`) and the
/// send is a donation, so it is broadcast without waiting for an ACK; the consignment is handed
/// over out-of-band (base64).
fn lock_in_htlc(sender: &mut SinglesigParty, timeout_height: Option<u32>) -> LockedHtlc {
    let asset = sender.issue_asset_nia(Some(&[AMOUNT]));
    let htlc =
        SwapTreeHtlc::new(timeout_height.unwrap_or_else(|| tip_height(sender) + REFUND_DELTA));
    let htlc_spk = htlc.script_pubkey();
    let recipient_id = recipient_id_from_script_buf(htlc_spk.clone(), BitcoinNetwork::Regtest);
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            recipient_id: recipient_id.clone(),
            witness_data: Some(WitnessData {
                amount_sat: HTLC_SAT,
                blinding: Some(LOCK_BLINDING),
            }),
            assignment: Assignment::Fungible(LOCK_AMOUNT),
            transport_endpoints: vec![],
            public_key: None,
            expiration_timestamp: None,
            encryption: Encryption::Optional,
        }],
    )]);
    let online = sender.party_online();
    let lock_txid = sender
        .wallet
        .send(
            online,
            recipient_map,
            true,
            FEE_RATE,
            MIN_CONFIRMATIONS,
            default_send_expiration(),
            None,
            None,
        )
        .unwrap()
        .txid;
    mine_tx(&lock_txid);

    let lock_tx = sender
        .wallet
        .bdk_wallet()
        .get_tx(bitcoin::Txid::from_str(&lock_txid).unwrap())
        .expect("the sender knows its lock transaction")
        .tx_node
        .tx
        .clone();
    let vout = lock_tx
        .output
        .iter()
        .position(|o| o.script_pubkey == htlc_spk)
        .expect("lock transaction must pay the HTLC script") as u32;
    let outpoint = BtcOutPoint {
        txid: bitcoin::Txid::from_str(&lock_txid).unwrap(),
        vout,
    };
    let consignment_path = sender
        .wallet
        .get_send_consignment_path(&asset.asset_id, &lock_txid);
    let consignment = general_purpose::STANDARD.encode(std::fs::read(consignment_path).unwrap());
    LockedHtlc {
        htlc,
        contract_id: ContractId::from_str(&asset.asset_id).unwrap(),
        asset_id: asset.asset_id,
        recipient_id,
        outpoint,
        txout: BtcTxOut {
            value: BtcAmount::from_sat(HTLC_SAT),
            script_pubkey: htlc_spk,
        },
        consignment,
    }
}

/// Import the lock into a wallet that did not create it, pinning the out-of-band consignment to
/// the HTLC output.
fn accept_htlc_lock(party: &mut SinglesigParty, locked: &LockedHtlc) {
    let online = party.party_online();
    let (consignment, assignments) = party
        .wallet
        .accept_htlc_consignment(
            online,
            locked.consignment.clone(),
            locked.outpoint.txid.to_string(),
            locked.outpoint.vout,
            locked.recipient_id.clone(),
            LOCK_BLINDING,
            MIN_CONFIRMATIONS,
            expected_nia(&locked.asset_id, LOCK_AMOUNT),
        )
        .unwrap();
    assert_eq!(assignments, vec![Assignment::Fungible(LOCK_AMOUNT)]);
    party
        .wallet
        .save_new_asset(online, consignment, locked.outpoint.txid.to_string())
        .unwrap();
}

fn assert_htlc_holds_lock(party: &SinglesigParty, locked: &LockedHtlc) {
    let rows = party
        .wallet
        .contract_assignments_for_outpoints(locked.contract_id, vec![locked.outpoint.into()])
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, vec![Assignment::Fungible(LOCK_AMOUNT)]);
}

/// Build an HTLC spend to `dest_script` with a fee input from `party`'s wallet. With `colored`
/// the PSBT carries the OP_RETURN commitment and the LOCK_AMOUNT allocation on `dest_script`.
fn build_htlc_spend(
    party: &mut SinglesigParty,
    locked: &LockedHtlc,
    path: HtlcPath,
    dest_script: ScriptBuf,
    colored: bool,
) -> Psbt {
    let fee_utxo = fee_utxo(party);
    let mut builder = party.wallet.bdk_wallet_mut().build_tx();
    builder.ordering(TxOrdering::Untouched);
    builder
        .add_foreign_utxo_with_sequence(
            locked.outpoint,
            PsbtInput {
                witness_utxo: Some(locked.txout.clone()),
                ..Default::default()
            },
            locked.htlc.satisfaction_weight(path),
            BtcSequence::ENABLE_RBF_NO_LOCKTIME,
        )
        .unwrap();
    builder.add_utxo(fee_utxo).unwrap();
    builder.manually_selected_only();
    builder
        .add_recipient(dest_script, BtcAmount::from_sat(HTLC_SAT))
        .fee_rate(FeeRate::from_sat_per_vb_u32(FEE_RATE as u32));
    if path == HtlcPath::Refund {
        builder.nlocktime(BtcLockTime::from_height(locked.htlc.timeout_height).unwrap());
    }
    let mut psbt = builder.finish().unwrap();
    party.wallet.add_non_witness_utxos(&mut psbt);
    if colored {
        insert_op_return_first(&mut psbt);
    }
    psbt
}

fn dest_vout(psbt: &Psbt, dest_script: &ScriptBuf) -> u32 {
    psbt.unsigned_tx
        .output
        .iter()
        .position(|o| &o.script_pubkey == dest_script)
        .unwrap() as u32
}

/// Finalize the HTLC input by hand, then let the wallet sign and finalize its fee input. Neither
/// step may touch the other's input. The HTLC goes first: `finalize_psbt` fails unless every input
/// ends up finalized, and BDK skips inputs that already are.
fn sign_htlc_spend(
    party: &SinglesigParty,
    locked: &LockedHtlc,
    psbt: &Psbt,
    path: HtlcPath,
) -> BtcTransaction {
    let mut psbt = psbt.clone();
    let htlc_index = htlc_input_index(&psbt, locked.outpoint);
    let witness = locked
        .htlc
        .sign(&psbt.unsigned_tx, &psbt_prevouts(&psbt), path);
    psbt.inputs[htlc_index].final_script_witness = Some(witness.clone());

    // the lock TX is not in this wallet's graph: trust the witness UTXO of the inputs (BDK 3.2)
    let sign_options = bdk_wallet::SignOptions {
        trust_witness_utxo: true,
        ..Default::default()
    };
    let signed = party
        .wallet
        .sign_psbt(psbt.to_string(), Some(sign_options))
        .unwrap();
    let finalized = party.wallet.finalize_psbt(signed, None).unwrap();
    let finalized = Psbt::from_str(&finalized).unwrap();
    assert_eq!(
        finalized.inputs[htlc_index].final_script_witness,
        Some(witness),
        "wallet signing must leave the HTLC input untouched"
    );
    for (i, input) in finalized.inputs.iter().enumerate() {
        assert!(
            input.final_script_witness.is_some(),
            "input {i} must be finalized"
        );
    }
    finalized.extract_tx().expect("valid tx")
}

struct PreparedSpend {
    psbt: Psbt,
    operation_id: String,
    allocations: Vec<PsbtOpAllocation>,
    dest_vout: u32,
    receive_data: ReceiveData,
}

/// Color an HTLC spend to a fresh out-of-band `witness_receive` output of `party`.
fn prepare_htlc_spend(
    party: &mut SinglesigParty,
    locked: &LockedHtlc,
    path: HtlcPath,
    blinding: u64,
) -> PreparedSpend {
    let receive_data = party.witness_receive_out_of_band();
    prepare_htlc_spend_to(party, locked, path, blinding, receive_data).unwrap()
}

fn prepare_htlc_spend_to(
    party: &mut SinglesigParty,
    locked: &LockedHtlc,
    path: HtlcPath,
    blinding: u64,
    receive_data: ReceiveData,
) -> Result<PreparedSpend, Error> {
    let dest_script = script_buf_from_recipient_id(receive_data.recipient_id.clone())
        .unwrap()
        .expect("witness_receive yields a script");
    let mut psbt = build_htlc_spend(party, locked, path, dest_script.clone(), true);
    let dest_vout = dest_vout(&psbt, &dest_script);
    let PsbtOpPrepareResult {
        operation_id,
        allocations,
        ..
    } = party.wallet.psbt_op_prepare(
        &mut psbt,
        coloring_info_for(&locked.asset_id, dest_vout, LOCK_AMOUNT, blinding),
        vec![locked.outpoint],
        MIN_CONFIRMATIONS,
        None,
    )?;
    assert!(
        psbt.unsigned_tx.output[0].script_pubkey.is_op_return(),
        "commitment must stay in output 0"
    );
    Ok(PreparedSpend {
        psbt,
        operation_id,
        allocations,
        dest_vout,
        receive_data,
    })
}

/// Broadcast, apply and settle the incoming `witness_receive`, as in
/// `psbt_op_foreign_escrow_witness_receive_apply_refresh_balance`.
fn broadcast_and_settle(
    party: &mut SinglesigParty,
    locked: &LockedHtlc,
    prepared: &PreparedSpend,
    tx: BtcTransaction,
) {
    let txid = tx.compute_txid().to_string();
    party.wallet.broadcast_tx(tx).unwrap();
    party
        .wallet
        .psbt_op_apply(party.party_online(), &prepared.operation_id)
        .unwrap();
    assert_eq!(
        party
            .wallet
            .psbt_op_reconcile(&prepared.operation_id)
            .unwrap(),
        PsbtOperationStatus::Applied
    );
    mine_tx(&txid);

    party
        .wallet
        .psbt_op_provide_receive_consignment(
            party.party_online(),
            &prepared.operation_id,
            &locked.asset_id,
        )
        .unwrap();
    mine(false);
    party.wait_for_refresh(None);

    let receive = party
        .list_transfers(Some(&locked.asset_id))
        .into_iter()
        .find(|t| {
            t.kind == TransferKind::ReceiveWitness
                && t.recipient_id.as_deref() == Some(prepared.receive_data.recipient_id.as_str())
        })
        .expect("incoming witness transfer");
    assert_eq!(receive.status, TransferStatus::Settled);
    assert_eq!(receive.assignments, vec![Assignment::Fungible(LOCK_AMOUNT)]);
}

/// Spend the asset with a regular send to prove the settled allocation is usable.
fn send_onward(party: &mut SinglesigParty, asset_id: &str, amount: u64) {
    let mut rcv_party = get_funded_party!();
    let receive_data = rcv_party.blind_receive();
    let recipient_map = HashMap::from([(
        asset_id.to_string(),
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
    let txid = party.send(recipient_map, FEE_RATE, None).txid;
    rcv_party.wait_for_refresh(None);
    party.wait_for_refresh(Some(asset_id));
    mine_tx(&txid);
    rcv_party.wait_for_refresh(None);
    party.wait_for_refresh(Some(asset_id));
    assert!(party.check_test_transfer_status_sender(&txid, TransferStatus::Settled));
    assert_eq!(rcv_party.get_asset_balance(asset_id).settled, amount);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn lock_then_claim() {
    initialize();

    let mut sender = get_funded_party!();
    let mut claimer = funded_party_with_fee_utxos();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut claimer, &locked);
    assert_htlc_holds_lock(&claimer, &locked);

    let prepared = prepare_htlc_spend(&mut claimer, &locked, HtlcPath::Claim, 888);
    let tx = sign_htlc_spend(&claimer, &locked, &prepared.psbt, HtlcPath::Claim);
    assert_eq!(
        tx.input[htlc_input_index(&prepared.psbt, locked.outpoint)]
            .witness
            .nth(1),
        Some(&locked.htlc.preimage[..]),
        "claim witness must reveal the preimage"
    );
    broadcast_and_settle(&mut claimer, &locked, &prepared, tx);

    let balance = claimer.get_asset_balance(&locked.asset_id);
    assert_eq!(balance.settled, LOCK_AMOUNT);
    assert_eq!(balance.spendable, LOCK_AMOUNT);
    send_onward(&mut claimer, &locked.asset_id, AMOUNT_SMALL);
    assert_eq!(
        claimer.get_asset_balance(&locked.asset_id).settled,
        LOCK_AMOUNT - AMOUNT_SMALL
    );
}

// serial: the early-refund check needs the tip to stay below the timeout
#[cfg(feature = "electrum")]
#[test]
#[serial]
fn lock_then_refund_after_timeout() {
    initialize();

    let mut sender = funded_party_with_fee_utxos();
    let locked = lock_in_htlc(&mut sender, None);
    // the sender consumed the lock fascia on broadcast, no import needed
    assert_htlc_holds_lock(&sender, &locked);
    sender.wait_for_refresh(Some(&locked.asset_id));
    assert_eq!(
        sender.get_asset_balance(&locked.asset_id).settled,
        AMOUNT - LOCK_AMOUNT
    );

    let prepared = prepare_htlc_spend(&mut sender, &locked, HtlcPath::Refund, 889);
    assert_eq!(
        prepared.psbt.unsigned_tx.lock_time,
        BtcLockTime::from_height(locked.htlc.timeout_height).unwrap()
    );
    assert_ne!(
        prepared.psbt.unsigned_tx.input[htlc_input_index(&prepared.psbt, locked.outpoint)].sequence,
        BtcSequence::MAX,
        "a final sequence would disable nLockTime"
    );
    let tx = sign_htlc_spend(&sender, &locked, &prepared.psbt, HtlcPath::Refund);

    assert!(tip_height(&sender) < locked.htlc.timeout_height);
    let early = sender.wallet.broadcast_tx(tx.clone());
    assert_matches!(
        early,
        Err(Error::FailedBroadcast { ref details }) if details.contains("non-final")
    );

    while tip_height(&sender) < locked.htlc.timeout_height {
        mine(false);
    }
    broadcast_and_settle(&mut sender, &locked, &prepared, tx);

    let balance = sender.get_asset_balance(&locked.asset_id);
    assert_eq!(balance.settled, AMOUNT);
    assert_eq!(balance.spendable, AMOUNT);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn lock_then_cooperative_key_path_spend() {
    initialize();

    let mut sender = get_funded_party!();
    let mut claimer = funded_party_with_fee_utxos();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut claimer, &locked);

    let prepared = prepare_htlc_spend(&mut claimer, &locked, HtlcPath::KeyPath, 890);
    let commitment = prepared.psbt.unsigned_tx.output[0].script_pubkey.clone();
    assert!(commitment.is_op_return());
    assert!(
        commitment.len() > 2,
        "coloring must write the commitment into the OP_RETURN"
    );
    let tx = sign_htlc_spend(&claimer, &locked, &prepared.psbt, HtlcPath::KeyPath);
    let htlc_witness = &tx.input[htlc_input_index(&prepared.psbt, locked.outpoint)].witness;
    assert_eq!(
        htlc_witness.len(),
        1,
        "key path spends carry only a signature"
    );
    assert_eq!(tx.output[0].script_pubkey, commitment);
    broadcast_and_settle(&mut claimer, &locked, &prepared, tx);

    let balance = claimer.get_asset_balance(&locked.asset_id);
    assert_eq!(balance.settled, LOCK_AMOUNT);
    assert_eq!(balance.spendable, LOCK_AMOUNT);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn claim_prepared_then_aborted_then_claimed() {
    initialize();

    let mut sender = get_funded_party!();
    let mut claimer = funded_party_with_fee_utxos();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut claimer, &locked);

    let receive_data = claimer.witness_receive_out_of_band();
    let balance_before = claimer.get_asset_balance(&locked.asset_id);
    let txos_before = claimer.db_txos().len();
    let colorings_before = claimer.db_colorings();

    let aborted =
        prepare_htlc_spend_to(&mut claimer, &locked, HtlcPath::Claim, 891, receive_data).unwrap();
    let aborted_txid = aborted.psbt.unsigned_tx.compute_txid().to_string();
    // signed but never broadcast
    let _ = sign_htlc_spend(&claimer, &locked, &aborted.psbt, HtlcPath::Claim);
    assert!(claimer.check_test_transfer_status_sender(&aborted_txid, TransferStatus::Initiated));
    claimer
        .wallet
        .psbt_op_abort(claimer.party_online(), &aborted.operation_id)
        .unwrap();
    assert_eq!(
        claimer
            .wallet
            .psbt_op_reconcile(&aborted.operation_id)
            .unwrap(),
        PsbtOperationStatus::Failed
    );
    assert!(claimer.check_test_transfer_status_sender(&aborted_txid, TransferStatus::Failed));

    // stash: the HTLC still holds the lock; DB: no new allocations, balance unchanged
    assert_htlc_holds_lock(&claimer, &locked);
    assert_eq!(claimer.get_asset_balance(&locked.asset_id), balance_before);
    let failed_idx: HashSet<i32> = claimer
        .db_batch_transfers()
        .into_iter()
        .filter(|b| b.status == TransferStatus::Failed)
        .map(|b| b.idx)
        .collect();
    let failed_asset_transfers: HashSet<i32> = claimer
        .db_asset_transfers()
        .into_iter()
        .filter(|a| failed_idx.contains(&a.batch_transfer_idx))
        .map(|a| a.idx)
        .collect();
    let live_colorings: Vec<_> = claimer
        .db_colorings()
        .into_iter()
        .filter(|c| !failed_asset_transfers.contains(&c.asset_transfer_idx))
        .collect();
    assert_eq!(live_colorings, colorings_before);
    assert_eq!(claimer.db_txos().len(), txos_before);
    assert!(
        !claimer.db_txos().iter().any(|t| t.txid == aborted_txid),
        "abort must not leave claim outputs as wallet TXOs"
    );
    let aborted_receive = claimer
        .list_transfers_filtered(AssetFilter::AnyOrNone, TransferScope::All)
        .into_iter()
        .find(|t| t.recipient_id.as_deref() == Some(aborted.receive_data.recipient_id.as_str()))
        .unwrap();
    assert_eq!(aborted_receive.status, TransferStatus::WaitingCounterparty);

    let prepared = prepare_htlc_spend(&mut claimer, &locked, HtlcPath::Claim, 892);
    let tx = sign_htlc_spend(&claimer, &locked, &prepared.psbt, HtlcPath::Claim);
    broadcast_and_settle(&mut claimer, &locked, &prepared, tx);
    assert_eq!(
        claimer.get_asset_balance(&locked.asset_id).settled,
        LOCK_AMOUNT
    );
}

/// Invariant: RGB state on the HTLC lives in a single-use seal. A spend of the HTLC without an RGB
/// commitment closes that seal with no transition, so the asset is burned: no output of the spend
/// carries it and the HTLC outpoint cannot be spent again. The stash still reports the stale
/// allocation (it is not spend-aware), so callers must also check the outpoint is unspent. This is
/// why a maker must never produce an uncolored HTLC spend.
#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn uncolored_htlc_spend_burns_asset() {
    initialize();

    let mut sender = get_funded_party!();
    let mut claimer = funded_party_with_fee_utxos();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut claimer, &locked);

    let dest_script = BdkAddress::from_str(&claimer.get_address())
        .unwrap()
        .assume_checked()
        .script_pubkey();
    let psbt = build_htlc_spend(&mut claimer, &locked, HtlcPath::Claim, dest_script, false);
    assert!(
        !psbt
            .unsigned_tx
            .output
            .iter()
            .any(|o| o.script_pubkey.is_op_return())
    );
    let tx = sign_htlc_spend(&claimer, &locked, &psbt, HtlcPath::Claim);
    let burn_txid = tx.compute_txid();
    claimer.wallet.broadcast_tx(tx.clone()).unwrap();
    mine_tx(&burn_txid.to_string());

    let burn_outpoints: Vec<Outpoint> = (0..tx.output.len() as u32)
        .map(|vout| {
            BtcOutPoint {
                txid: burn_txid,
                vout,
            }
            .into()
        })
        .collect();
    for (outpoint, assignments) in claimer
        .wallet
        .contract_assignments_for_outpoints(locked.contract_id, burn_outpoints)
        .unwrap()
    {
        assert!(
            assignments.is_empty(),
            "uncolored spend output {outpoint:?} must not carry the asset"
        );
    }
    assert_htlc_holds_lock(&claimer, &locked);
    assert_eq!(claimer.get_asset_balance(&locked.asset_id).settled, 0);

    // a colored claim of the stale allocation, if it can be prepared at all, can never be mined
    let receive_data = claimer.witness_receive_out_of_band();
    if let Ok(prepared) =
        prepare_htlc_spend_to(&mut claimer, &locked, HtlcPath::Claim, 893, receive_data)
    {
        let tx = sign_htlc_spend(&claimer, &locked, &prepared.psbt, HtlcPath::Claim);
        let broadcast = claimer.wallet.broadcast_tx(tx);
        assert_matches!(broadcast, Err(Error::FailedBroadcast { .. }));
        claimer
            .wallet
            .psbt_op_abort(claimer.party_online(), &prepared.operation_id)
            .unwrap();
    }
    assert_eq!(claimer.get_asset_balance(&locked.asset_id).settled, 0);
}

// no services needed from here on

fn synthetic_spend(htlc: &SwapTreeHtlc, lock_time: BtcLockTime) -> (BtcTransaction, Vec<BtcTxOut>) {
    let other_prevout = BtcTxOut {
        value: BtcAmount::from_sat(5_000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(
            random_keypair(&htlc.secp)
                .x_only_public_key()
                .0
                .dangerous_assume_tweaked(),
        ),
    };
    let htlc_prevout = BtcTxOut {
        value: BtcAmount::from_sat(HTLC_SAT),
        script_pubkey: htlc.script_pubkey(),
    };
    let txin = |byte: u8| bitcoin::TxIn {
        previous_output: BtcOutPoint {
            txid: bitcoin::Txid::from_byte_array([byte; 32]),
            vout: 0,
        },
        script_sig: ScriptBuf::new(),
        sequence: BtcSequence::ENABLE_RBF_NO_LOCKTIME,
        witness: BtcWitness::new(),
    };
    let tx = BtcTransaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time,
        input: vec![txin(1), txin(2)],
        output: vec![
            BtcTxOut {
                value: BtcAmount::ZERO,
                script_pubkey: ScriptBuf::new_op_return([7u8; 32]),
            },
            BtcTxOut {
                value: BtcAmount::from_sat(5_500),
                script_pubkey: htlc.script_pubkey(),
            },
        ],
    };
    // HTLC deliberately second, to check the input index is resolved
    (tx, vec![other_prevout, htlc_prevout])
}

fn htlc_signature_valid(htlc: &SwapTreeHtlc, tx: &BtcTransaction, prevouts: &[BtcTxOut]) -> bool {
    let witness = &tx.input[1].witness;
    let signature = TapSignature::from_slice(witness.nth(0).unwrap()).unwrap();
    assert_eq!(signature.sighash_type, TapSighashType::Default);
    let mut cache = SighashCache::new(tx);
    let prevouts = Prevouts::All(prevouts);
    let (sighash, key) = if witness.len() == 1 {
        (
            cache
                .taproot_key_spend_signature_hash(1, &prevouts, TapSighashType::Default)
                .unwrap(),
            htlc.spend_info.output_key().to_x_only_public_key(),
        )
    } else {
        let control_block =
            bitcoin::taproot::ControlBlock::decode(witness.last().unwrap()).unwrap();
        let leaf = ScriptBuf::from_bytes(witness.nth(witness.len() - 2).unwrap().to_vec());
        assert!(control_block.verify_taproot_commitment(
            &htlc.secp,
            htlc.spend_info.output_key().to_x_only_public_key(),
            &leaf,
        ));
        let key = if leaf == htlc.claim_leaf {
            assert_eq!(witness.len(), 4);
            let preimage = witness.nth(1).unwrap();
            assert_eq!(
                claim_leaf_script(
                    &hash160::Hash::hash(preimage),
                    &htlc.claim_key.x_only_public_key().0
                ),
                leaf,
                "preimage must satisfy the claim leaf hashlock"
            );
            htlc.claim_key.x_only_public_key().0
        } else {
            assert_eq!(leaf, htlc.refund_leaf);
            assert_eq!(witness.len(), 3);
            htlc.refund_key.x_only_public_key().0
        };
        (
            cache
                .taproot_script_spend_signature_hash(
                    1,
                    &prevouts,
                    TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
                    TapSighashType::Default,
                )
                .unwrap(),
            key,
        )
    };
    htlc.secp
        .verify_schnorr(
            &signature.signature,
            &Message::from_digest(sighash.to_byte_array()),
            &key,
        )
        .is_ok()
}

#[test]
#[parallel]
fn swap_tree_leaves_match_boltz_layout() {
    let htlc = SwapTreeHtlc::new(1_234);
    let claim_x = htlc.claim_key.x_only_public_key().0.serialize();
    let refund_x = htlc.refund_key.x_only_public_key().0.serialize();

    let mut claim = vec![0xa9, 0x14];
    claim.extend(hash160::Hash::hash(&htlc.preimage).to_byte_array());
    claim.extend([0x88, 0x20]);
    claim.extend(claim_x);
    claim.push(0xac);
    assert_eq!(htlc.claim_leaf.as_bytes(), claim);

    let mut refund = vec![0x20];
    refund.extend(refund_x);
    // 1234 = 0x04d2, minimally encoded little endian
    refund.extend([0xad, 0x02, 0xd2, 0x04, 0xb1]);
    assert_eq!(htlc.refund_leaf.as_bytes(), refund);

    assert!(htlc.script_pubkey().is_p2tr());
    assert!(htlc.spend_info.merkle_root().is_some());
    for leaf in [&htlc.claim_leaf, &htlc.refund_leaf] {
        let control_block = htlc
            .spend_info
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .unwrap();
        assert_eq!(control_block.leaf_version, LeafVersion::TapScript);
        assert_eq!(
            control_block.merkle_branch.len(),
            1,
            "both leaves at depth 1"
        );
    }
}

#[test]
#[parallel]
fn swap_tree_witnesses_verify() {
    let htlc = SwapTreeHtlc::new(1_234);
    for (path, lock_time) in [
        (HtlcPath::Claim, BtcLockTime::ZERO),
        (
            HtlcPath::Refund,
            BtcLockTime::from_height(htlc.timeout_height).unwrap(),
        ),
        (HtlcPath::KeyPath, BtcLockTime::ZERO),
    ] {
        let (mut tx, prevouts) = synthetic_spend(&htlc, lock_time);
        let witness = htlc.sign(&tx, &prevouts, path);
        assert_eq!(
            witness.size() as u64,
            htlc.satisfaction_weight(path).to_wu(),
            "{path:?} satisfaction weight must match the real witness"
        );
        tx.input[1].witness = witness;
        assert!(htlc_signature_valid(&htlc, &tx, &prevouts), "{path:?}");

        // the sighash commits to the OP_RETURN: rewriting the commitment invalidates it
        let mut recolored = tx.clone();
        recolored.output[0].script_pubkey = ScriptBuf::new_op_return([8u8; 32]);
        assert!(
            !htlc_signature_valid(&htlc, &recolored, &prevouts),
            "{path:?} signature must not survive recoloring"
        );
        // and to every prevout, not only the HTLC one
        let mut other_prevouts = prevouts.clone();
        other_prevouts[0].value = BtcAmount::from_sat(5_001);
        assert!(
            !htlc_signature_valid(&htlc, &tx, &other_prevouts),
            "{path:?}"
        );
    }
}

fn received_lock(locked: &LockedHtlc) -> ReceivedConsignment {
    ReceivedConsignment::from_base64(
        &locked.consignment,
        locked.outpoint.txid.to_string(),
        locked.outpoint.vout,
    )
    .unwrap()
}

/// Import the lock with the out-of-band consignment and the pinned accept, then save the asset.
fn accept_htlc_lock_pinned(party: &mut SinglesigParty, locked: &LockedHtlc) -> AcceptedTransfer {
    let fetched = received_lock(locked);
    let online = party.party_online();
    let accepted = party
        .wallet
        .accept_transfer_pinned(
            online,
            fetched,
            locked.recipient_id.clone(),
            LOCK_BLINDING,
            MIN_CONFIRMATIONS,
            expected_nia(&locked.asset_id, LOCK_AMOUNT),
        )
        .unwrap();
    party
        .wallet
        .save_new_asset(
            online,
            accepted.consignment.clone(),
            accepted.outpoint.txid.clone(),
        )
        .unwrap();
    accepted
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn pinned_accept_then_claim_settles_through_the_operation() {
    initialize();

    let mut sender = get_funded_party!();
    let mut claimer = funded_party_with_fee_utxos();
    let locked = lock_in_htlc(&mut sender, None);

    // not a consignment
    let invalid = ReceivedConsignment::from_base64(
        "not base64",
        locked.outpoint.txid.to_string(),
        locked.outpoint.vout,
    );
    assert_matches!(invalid, Err(Error::InvalidConsignment));

    // the consignment is pinned to the HTLC output, not to another script
    let fetched = received_lock(&locked);
    let online = claimer.party_online();
    let other = claimer.witness_receive().recipient_id;
    let result = claimer.wallet.accept_transfer_pinned(
        online,
        fetched,
        other,
        LOCK_BLINDING,
        MIN_CONFIRMATIONS,
        expected_nia(&locked.asset_id, LOCK_AMOUNT),
    );
    assert_matches!(result, Err(Error::WitnessOutputMismatch { .. }));

    let accepted = accept_htlc_lock_pinned(&mut claimer, &locked);
    assert_eq!(
        accepted.assignments,
        vec![Assignment::Fungible(LOCK_AMOUNT)]
    );
    assert_eq!(accepted.outpoint, Outpoint::from(locked.outpoint));
    assert_htlc_holds_lock(&claimer, &locked);

    // the operation reports what its transition assigns, at prepare and on lookup
    // an out-of-band receive, as a maker's claim uses: only those settle through the handover,
    // proxy invoices settle through refresh
    let receive_data = claimer
        .wallet
        .witness_receive(
            Some(claimer.online),
            None,
            Assignment::Any,
            ReceiveAmountPolicy::Whatever,
            default_rcv_expiration(),
            vec![],
            MIN_CONFIRMATIONS,
            None,
            None,
            None,
        )
        .unwrap();
    let prepared =
        prepare_htlc_spend_to(&mut claimer, &locked, HtlcPath::Claim, 893, receive_data).unwrap();
    let expected = vec![PsbtOpAllocation {
        asset_id: locked.asset_id.clone(),
        vout: Some(prepared.dest_vout),
        assignment: Assignment::Fungible(LOCK_AMOUNT),
    }];
    assert_eq!(prepared.allocations, expected);
    let txid = prepared.psbt.unsigned_tx.compute_txid().to_string();
    assert_eq!(
        claimer.wallet.psbt_op_by_txid(&txid).unwrap().allocations,
        expected
    );

    let tx = sign_htlc_spend(&claimer, &locked, &prepared.psbt, HtlcPath::Claim);
    claimer.wallet.broadcast_tx(tx).unwrap();
    // not before the operation is applied
    let online = claimer.party_online();
    let result = claimer.wallet.psbt_op_provide_receive_consignment(
        online,
        &prepared.operation_id,
        &locked.asset_id,
    );
    assert_matches!(result, Err(Error::InvalidPsbtOperationStatus { .. }));
    claimer
        .wallet
        .psbt_op_apply(online, &prepared.operation_id)
        .unwrap();
    mine_tx(&txid);

    // a contract the operation doesn't move
    let other_asset = claimer.issue_asset_nia(Some(&[AMOUNT]));
    let result = claimer.wallet.psbt_op_provide_receive_consignment(
        online,
        &prepared.operation_id,
        &other_asset.asset_id,
    );
    assert_matches!(result, Err(Error::CannotProvideOutOfBandConsignment { .. }));

    // any spelling rgb-lib parses: no `rgb:` prefix, no dashes
    let bare_asset_id = locked.asset_id.trim_start_matches("rgb:").replace('-', "");
    claimer
        .wallet
        .psbt_op_provide_receive_consignment(online, &prepared.operation_id, &bare_asset_id)
        .unwrap();
    mine(false);
    claimer.wait_for_refresh(None);
    let receive = claimer
        .list_transfers(Some(&locked.asset_id))
        .into_iter()
        .find(|t| {
            t.kind == TransferKind::ReceiveWitness
                && t.recipient_id.as_deref() == Some(prepared.receive_data.recipient_id.as_str())
        })
        .expect("incoming witness transfer");
    assert_eq!(receive.status, TransferStatus::Settled);
    assert_eq!(receive.assignments, vec![Assignment::Fungible(LOCK_AMOUNT)]);
    assert_eq!(
        claimer.get_asset_balance(&locked.asset_id).settled,
        LOCK_AMOUNT
    );

    // the receive was handed over once; there is nothing left to match
    let result = claimer.wallet.psbt_op_provide_receive_consignment(
        online,
        &prepared.operation_id,
        &locked.asset_id,
    );
    assert_matches!(result, Err(Error::CannotProvideOutOfBandConsignment { .. }));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn ops_spending_lists_every_operation_on_an_outpoint() {
    initialize();

    let mut sender = get_funded_party!();
    let mut claimer = funded_party_with_fee_utxos();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut claimer, &locked);
    let htlc: Outpoint = locked.outpoint.into();

    assert!(
        claimer
            .wallet
            .psbt_ops_spending(htlc.clone())
            .unwrap()
            .is_empty()
    );

    let aborted = prepare_htlc_spend(&mut claimer, &locked, HtlcPath::Claim, 894);
    let ops = claimer.wallet.psbt_ops_spending(htlc.clone()).unwrap();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].operation_id, aborted.operation_id);
    assert_eq!(ops[0].status, PsbtOperationStatus::Prepared);
    assert_eq!(ops[0].allocations, aborted.allocations);

    // an aborted operation is still listed, with its status
    claimer
        .wallet
        .psbt_op_abort(claimer.party_online(), &aborted.operation_id)
        .unwrap();
    let prepared = prepare_htlc_spend(&mut claimer, &locked, HtlcPath::Claim, 895);
    let ops = claimer.wallet.psbt_ops_spending(htlc.clone()).unwrap();
    // both may be created within the same second, so compare regardless of order
    let mut listed: Vec<(&str, PsbtOperationStatus)> = ops
        .iter()
        .map(|op| (op.operation_id.as_str(), op.status))
        .collect();
    listed.sort_by_key(|(id, _)| *id);
    let mut expected = vec![
        (aborted.operation_id.as_str(), PsbtOperationStatus::Failed),
        (
            prepared.operation_id.as_str(),
            PsbtOperationStatus::Prepared,
        ),
    ];
    expected.sort_by_key(|(id, _)| *id);
    assert_eq!(listed, expected);

    // another output of the lock transaction is spent by neither
    let unrelated = Outpoint {
        txid: htlc.txid.clone(),
        vout: htlc.vout + 1,
    };
    assert!(
        claimer
            .wallet
            .psbt_ops_spending(unrelated)
            .unwrap()
            .is_empty()
    );

    let result = claimer.wallet.psbt_ops_spending(Outpoint {
        txid: s!("not a txid"),
        vout: 0,
    });
    assert_matches!(result, Err(Error::InvalidTxid));
}

/// Golden vectors frozen from real maker responses and shared with the SDK (see
/// `tests/fixtures/kaleidoswap-sdk/rgb-v1/README.md`). They pin the swap tree, the MuSig2 key
/// order and the recipient-id encoder used here to what the maker and the SDK produce, so all
/// three sides build the same HTLC. No services needed.
mod sdk_golden_vectors {
    use std::str::FromStr;

    use bitcoin::{
        Address, Network, PublicKey as BtcPublicKey,
        hashes::sha256,
        opcodes::all::OP_SIZE,
        taproot::{TapNodeHash, TaprootSpendInfo},
    };
    use secp256k1_musig::{PublicKey as MusigPublicKey, musig::KeyAggCache};

    use super::*;
    use crate::no_wallet::{
        BitcoinNetwork, recipient_id_from_script_buf, script_buf_from_recipient_id,
    };

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/kaleidoswap-sdk/rgb-v1/htlc-golden-vectors.json"
    ));

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SwapKind {
        Submarine,
        Reverse,
    }

    struct GoldenSwap {
        kind: SwapKind,
        claim_key: BtcPublicKey,
        refund_key: BtcPublicKey,
        claim_leaf: ScriptBuf,
        refund_leaf: ScriptBuf,
        timeout_height: u32,
        address: String,
        script_pubkey: ScriptBuf,
        recipient_id: String,
    }

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn str_at<'a>(v: &'a Value, pointer: &str) -> &'a str {
        v.pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("golden vector missing string at {pointer}"))
    }

    fn bytes_at(v: &Value, pointer: &str) -> Vec<u8> {
        hex::decode(str_at(v, pointer)).unwrap()
    }

    fn script_at(v: &Value, pointer: &str) -> ScriptBuf {
        ScriptBuf::from_bytes(bytes_at(v, pointer))
    }

    fn key_at(v: &Value, pointer: &str) -> BtcPublicKey {
        BtcPublicKey::from_str(str_at(v, pointer)).unwrap()
    }

    fn leaf_at(v: &Value, pointer: &str) -> ScriptBuf {
        let leaf = v.pointer(pointer).unwrap();
        assert_eq!(
            leaf["version"].as_u64().unwrap(),
            LeafVersion::TapScript.to_consensus() as u64,
            "{pointer} leaf version"
        );
        script_at(leaf, "/output")
    }

    fn preimage(v: &Value) -> [u8; 32] {
        bytes_at(v, "/wireContract/preimage").try_into().unwrap()
    }

    fn golden_swap(v: &Value, kind: SwapKind) -> GoldenSwap {
        let (base, claim_key, refund_key, address) = match kind {
            SwapKind::Submarine => (
                "/wireContract/create/submarine",
                "/response/claimPublicKey",
                "/request/refundPublicKey",
                "/response/address",
            ),
            SwapKind::Reverse => (
                "/wireContract/create/reverse",
                "/request/claimPublicKey",
                "/response/refundPublicKey",
                "/response/lockupAddress",
            ),
        };
        let swap = v.pointer(base).unwrap();
        GoldenSwap {
            kind,
            claim_key: key_at(swap, claim_key),
            refund_key: key_at(swap, refund_key),
            claim_leaf: leaf_at(swap, "/response/swapTree/claimLeaf"),
            refund_leaf: leaf_at(swap, "/response/swapTree/refundLeaf"),
            timeout_height: swap
                .pointer("/response/timeoutBlockHeight")
                .and_then(Value::as_u64)
                .unwrap() as u32,
            address: str_at(swap, address).to_string(),
            script_pubkey: script_at(swap, "/response/rgb/scriptPubkey"),
            recipient_id: str_at(swap, "/response/rgb/recipientId").to_string(),
        }
    }

    fn golden_swaps() -> [GoldenSwap; 2] {
        let v = vectors();
        [
            golden_swap(&v, SwapKind::Submarine),
            golden_swap(&v, SwapKind::Reverse),
        ]
    }

    fn x_only(key: &BtcPublicKey) -> XOnlyPublicKey {
        key.inner.x_only_public_key().0
    }

    /// BIP327 KeyAgg of `keys` in the given order (libsecp256k1's MuSig2 module).
    fn musig_agg(keys: [&BtcPublicKey; 2]) -> XOnlyPublicKey {
        let keys = keys.map(|k| MusigPublicKey::from_slice(&k.to_bytes()).unwrap());
        let agg = KeyAggCache::new(&[&keys[0], &keys[1]]).agg_pk();
        XOnlyPublicKey::from_slice(&agg.to_byte_array()).unwrap()
    }

    /// Boltz key order: the swap provider's key first. That is the claim key in a submarine swap
    /// (the maker claims) and the refund key in a reverse swap (the maker refunds).
    fn boltz_key_order(swap: &GoldenSwap) -> [&BtcPublicKey; 2] {
        match swap.kind {
            SwapKind::Submarine => [&swap.claim_key, &swap.refund_key],
            SwapKind::Reverse => [&swap.refund_key, &swap.claim_key],
        }
    }

    fn golden_spend_info(secp: &Secp256k1<All>, swap: &GoldenSwap) -> TaprootSpendInfo {
        swap_tree_spend_info(
            secp,
            &swap.claim_leaf,
            &swap.refund_leaf,
            musig_agg(boltz_key_order(swap)),
        )
    }

    fn network_from_prefix(prefix: &str) -> BitcoinNetwork {
        match prefix {
            "bc" => BitcoinNetwork::Mainnet,
            "tb3" => BitcoinNetwork::Testnet,
            "tb4" => BitcoinNetwork::Testnet4,
            "sb" => BitcoinNetwork::Signet,
            "sbc" => BitcoinNetwork::SignetCustom,
            "bcrt" => BitcoinNetwork::Regtest,
            other => panic!("golden vector uses an unknown RGB network prefix {other}"),
        }
    }

    #[test]
    #[parallel]
    fn htlc_swap_tree_leaves_match_sdk_golden_vectors() {
        let v = vectors();
        let preimage = preimage(&v);
        assert_eq!(
            sha256::Hash::hash(&preimage).to_byte_array().to_vec(),
            bytes_at(&v, "/wireContract/create/reverse/request/preimageHash"),
        );
        let payment_hash160 = hash160::Hash::hash(&preimage);

        for swap in golden_swaps() {
            assert_eq!(
                refund_leaf_script(&x_only(&swap.refund_key), swap.timeout_height),
                swap.refund_leaf,
                "{:?} refund leaf",
                swap.kind
            );
            let claim_leaf = claim_leaf_script(&payment_hash160, &x_only(&swap.claim_key));
            match swap.kind {
                SwapKind::Submarine => {
                    assert_eq!(claim_leaf, swap.claim_leaf, "submarine claim leaf")
                }
                SwapKind::Reverse => {
                    // the reverse claim leaf adds Boltz's preimage-size guard in front of the
                    // hashlock; claim_leaf_script only builds the submarine shape
                    let mut guarded = Builder::new()
                        .push_opcode(OP_SIZE)
                        .push_int(32)
                        .push_opcode(OP_EQUALVERIFY)
                        .into_script()
                        .into_bytes();
                    guarded.extend(claim_leaf.as_bytes());
                    assert_eq!(
                        ScriptBuf::from_bytes(guarded),
                        swap.claim_leaf,
                        "reverse claim leaf"
                    );
                }
            }
        }
    }

    #[test]
    #[parallel]
    fn htlc_swap_tree_output_key_matches_sdk_golden_vectors() {
        let secp = Secp256k1::new();
        for swap in golden_swaps() {
            let kind = swap.kind;
            assert_eq!(
                Address::from_str(&swap.address)
                    .unwrap()
                    .require_network(Network::Regtest)
                    .unwrap()
                    .script_pubkey(),
                swap.script_pubkey,
                "{kind:?} lockup address and RGB scriptPubkey must be the same output"
            );

            let spend_info = golden_spend_info(&secp, &swap);
            assert_eq!(
                ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
                swap.script_pubkey,
                "{kind:?} output key (MuSig2 internal key tweaked by the swap tree)"
            );

            // the key order matters: the other order must not produce the vector output
            let [first, second] = boltz_key_order(&swap);
            let swapped = swap_tree_spend_info(
                &secp,
                &swap.claim_leaf,
                &swap.refund_leaf,
                musig_agg([second, first]),
            );
            assert_ne!(
                ScriptBuf::new_p2tr_tweaked(swapped.output_key()),
                swap.script_pubkey,
                "{kind:?} MuSig2 aggregation order"
            );

            // tapleaf hashes: both leaves at depth 1, committed by the vector's output key
            let output_key =
                XOnlyPublicKey::from_slice(&swap.script_pubkey.as_bytes()[2..]).unwrap();
            let leaf_hashes = [&swap.claim_leaf, &swap.refund_leaf]
                .map(|leaf| TapLeafHash::from_script(leaf, LeafVersion::TapScript));
            assert_eq!(
                spend_info.merkle_root(),
                Some(TapNodeHash::from_node_hashes(
                    leaf_hashes[0].into(),
                    leaf_hashes[1].into()
                )),
                "{kind:?} merkle root"
            );
            for (leaf, leaf_hash) in [&swap.claim_leaf, &swap.refund_leaf]
                .into_iter()
                .zip(leaf_hashes)
            {
                let control_block = spend_info
                    .control_block(&(leaf.clone(), LeafVersion::TapScript))
                    .unwrap();
                assert_eq!(control_block.merkle_branch.len(), 1, "{kind:?} leaf depth");
                assert!(
                    control_block.verify_taproot_commitment(&secp, output_key, leaf),
                    "{kind:?} leaf {leaf_hash} not committed by the vector output key"
                );
            }
        }
    }

    #[test]
    #[parallel]
    fn htlc_recipient_ids_match_sdk_golden_vectors() {
        let v = vectors();
        let recipients = v
            .pointer("/goldenVectors/recipients")
            .and_then(Value::as_array)
            .unwrap();
        let swaps = golden_swaps();
        // both HTLC scripts on all six RGB networks
        assert_eq!(recipients.len(), 12);
        let mut seen = std::collections::BTreeSet::new();
        for recipient in recipients {
            let script = script_at(recipient, "/scriptPubkey");
            let prefix = str_at(recipient, "/network");
            let expected = str_at(recipient, "/recipientId");
            assert!(swaps.iter().any(|s| s.script_pubkey == script));
            assert!(seen.insert((script.clone(), prefix)), "duplicate vector");
            assert_eq!(
                recipient_id_from_script_buf(script.clone(), network_from_prefix(prefix)),
                expected,
                "{prefix} recipient id"
            );
            assert_eq!(
                script_buf_from_recipient_id(expected.to_string()).unwrap(),
                Some(script),
                "{prefix} recipient id round trip"
            );
        }

        // the ids the maker returned in its create responses
        for swap in swaps {
            assert_eq!(
                recipient_id_from_script_buf(swap.script_pubkey, BitcoinNetwork::Regtest),
                swap.recipient_id,
                "{:?} create response recipient id",
                swap.kind
            );
        }
    }
}

/// Color and sign the cooperative spend of a lock paying `invoice`, as a refund to another wallet.
#[cfg(feature = "electrum")]
fn prepare_script_payment(
    party: &mut SinglesigParty,
    locked: &LockedHtlc,
    invoice: &str,
) -> (ScriptPayment, String, BtcTransaction) {
    // it has to outlast the retention grace of the sender's proxy
    let expiry = (now().unix_timestamp() + 3 * 86_400) as u64;
    prepare_script_payment_expiring(party, locked, invoice, expiry)
}

#[cfg(feature = "electrum")]
fn prepare_script_payment_expiring(
    party: &mut SinglesigParty,
    locked: &LockedHtlc,
    invoice: &str,
    expiry: u64,
) -> (ScriptPayment, String, BtcTransaction) {
    let payment = party
        .wallet
        .script_payment(
            invoice,
            &expected_nia(&locked.asset_id, LOCK_AMOUNT),
            default_send_expiration(),
            &TRANSPORT_ENDPOINTS,
        )
        .unwrap();
    let dest_script = payment.script_pubkey().unwrap();
    let mut psbt = build_htlc_spend(party, locked, HtlcPath::KeyPath, dest_script.clone(), true);
    let vout = dest_vout(&psbt, &dest_script);
    let operation_id = party
        .wallet
        .psbt_op_prepare_with_expiry(
            &mut psbt,
            coloring_info_for(&locked.asset_id, vout, LOCK_AMOUNT, payment.blinding),
            vec![locked.outpoint],
            MIN_CONFIRMATIONS,
            PsbtOpExpiry::At(expiry),
        )
        .unwrap()
        .operation_id;
    let tx = sign_htlc_spend(party, locked, &psbt, HtlcPath::KeyPath);
    (payment, operation_id, tx)
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_success() {
    initialize();

    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);

    let invoice = recipient.witness_receive().invoice;
    let (payment, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    // what the caller saves is enough to go on after a restart
    let saved = serde_json::to_string(&payment).unwrap();
    assert!(!saved.contains("secret_key"));
    let payment: ScriptPayment = serde_json::from_str(&saved).unwrap();
    let online = maker.party_online();
    let txid = tx.compute_txid().to_string();
    let ack = |maker: &SinglesigParty| {
        maker
            .wallet
            .script_payment_ack(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap()
    };
    let known = |maker: &SinglesigParty| {
        maker
            .wallet
            .indexer()
            .get_tx_confirmations(&txid)
            .unwrap()
            .is_some()
    };

    assert_eq!(ack(&maker), ScriptPaymentAck::Unknown);
    // posting again after a crash changes nothing
    for _ in 0..2 {
        maker
            .wallet
            .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT)
            .unwrap();
        assert_eq!(ack(&maker), ScriptPaymentAck::Waiting);
    }
    assert!(!known(&maker));

    // any wallet that can receive an RGB asset takes it from here
    recipient.wait_for_refresh(None);
    assert_eq!(ack(&maker), ScriptPaymentAck::Acked);
    let (_, posted) = maker.wallet.psbt_op_posted(&op).unwrap();
    assert!(posted.unwrap().released);
    assert_eq!(
        maker
            .wallet
            .revoke_script_payment(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentRevocation::Released
    );
    if !known(&maker) {
        maker.wallet.broadcast_tx(tx).unwrap();
    }
    maker.wallet.psbt_op_apply(online, &op).unwrap();
    mine_tx(&txid);
    recipient.wait_for_refresh(None);
    assert_eq!(
        recipient.get_asset_balance(&locked.asset_id).settled,
        LOCK_AMOUNT
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_revoked_then_paid_to_another_invoice() {
    initialize();

    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let online = maker.party_online();

    let invoice = recipient.witness_receive().invoice;
    let (payment, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    maker
        .wallet
        .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT)
        .unwrap();
    // the recipient may get the TX at any time
    assert_matches!(
        maker.wallet.psbt_op_abort(online, &op),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );
    let another = maker
        .wallet
        .script_payment(
            &recipient.witness_receive().invoice,
            &expected_nia(&locked.asset_id, LOCK_AMOUNT),
            default_send_expiration(),
            std::slice::from_ref(&*PROXY_ENDPOINT),
        )
        .unwrap();
    assert_matches!(
        maker
            .wallet
            .revoke_script_payment(online, &another, &op, &PROXY_ENDPOINT),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );
    assert_eq!(
        maker
            .wallet
            .revoke_script_payment(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentRevocation::Revoked
    );
    // the late recipient gets no TX
    let _ = recipient
        .wallet
        .refresh(recipient.online, None, vec![], false);
    let stale = tx.compute_txid().to_string();
    assert!(
        maker
            .wallet
            .indexer()
            .get_tx_confirmations(&stale)
            .unwrap()
            .is_none()
    );
    maker.wallet.psbt_op_abort(online, &op).unwrap();
    // an aborted operation is never left with a proxy again
    assert_matches!(
        maker
            .wallet
            .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );

    let mut other = get_empty_party!();
    let invoice = other.witness_receive().invoice;
    let (payment, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    maker
        .wallet
        .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT)
        .unwrap();
    other.wait_for_refresh(None);
    assert_eq!(
        maker
            .wallet
            .script_payment_ack(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentAck::Acked
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_checks() {
    initialize();

    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_funded_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let online = maker.party_online();
    let expected = expected_nia(&locked.asset_id, LOCK_AMOUNT);
    let expiration = default_send_expiration();
    let invoice = recipient.witness_receive().invoice;
    let check = |invoice: &str, expiration: u64, proxies: &[String]| {
        maker
            .wallet
            .script_payment(invoice, &expected, expiration, proxies)
    };

    assert!(check(&invoice, expiration, &TRANSPORT_ENDPOINTS).is_ok());
    let blinded = recipient.blind_receive().invoice;
    assert_matches!(
        check(&blinded, expiration, &TRANSPORT_ENDPOINTS),
        Err(Error::InvalidInvoice { .. })
    );
    let other = [s!("rpc://127.0.0.1:1/json-rpc")];
    assert_matches!(
        check(&invoice, expiration, &other),
        Err(Error::InvalidTransportEndpoints { .. })
    );
    for expiration in [1, default_rcv_expiration() + 1_000] {
        assert_matches!(
            check(&invoice, expiration, &TRANSPORT_ENDPOINTS),
            Err(Error::InvalidExpiration)
        );
    }
    // an invoice asking for another amount or asset
    let mut wrong = |asset_id: Option<String>, amount: u64| {
        recipient
            .wallet
            .witness_receive(
                Some(recipient.online),
                asset_id,
                Assignment::Fungible(amount),
                ReceiveAmountPolicy::Exact,
                default_rcv_expiration(),
                TRANSPORT_ENDPOINTS.clone(),
                MIN_CONFIRMATIONS,
                None,
                None,
                None,
            )
            .unwrap()
            .invoice
    };
    let invoice = wrong(None, LOCK_AMOUNT + 1);
    assert_matches!(
        check(&invoice, expiration, &TRANSPORT_ENDPOINTS),
        Err(Error::InvalidAssignment)
    );

    // an operation that could be rolled back while the recipient can still broadcast
    let invoice = recipient.witness_receive().invoice;
    let (payment, op, tx) = prepare_script_payment_expiring(
        &mut maker,
        &locked,
        &invoice,
        default_send_expiration() + 60,
    );
    assert_matches!(
        maker
            .wallet
            .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT),
        Err(Error::InvalidExpiration)
    );
    maker.wallet.psbt_op_abort(online, &op).unwrap();

    // a TX that isn't the operation's, or isn't signed
    let invoice = recipient.witness_receive().invoice;
    let (payment, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    let mut unsigned = tx.clone();
    unsigned.input[0].witness.clear();
    assert_matches!(
        maker
            .wallet
            .post_script_payment(online, &payment, &op, &unsigned, &PROXY_ENDPOINT),
        Err(Error::InvalidPsbt { .. })
    );
    // A non-empty but invalid witness on either the fee or HTLC input
    // must be rejected before the proxy is contacted.
    for i in 0..tx.input.len() {
        let mut invalid = tx.clone();
        invalid.input[i].witness.clear();
        invalid.input[i].witness.push([0u8; 64]);
        assert_matches!(
            maker
                .wallet
                .post_script_payment(online, &payment, &op, &invalid, &PROXY_ENDPOINT),
            Err(Error::InvalidPsbt { .. })
        );
    }
    assert!(maker.wallet.psbt_op_posted(&op).unwrap().1.is_none());
    // a payment to someone else's invoice
    let (elsewhere, ..) = {
        let invoice = recipient.witness_receive().invoice;
        let payment = maker
            .wallet
            .script_payment(&invoice, &expected, expiration, &TRANSPORT_ENDPOINTS)
            .unwrap();
        (payment,)
    };
    assert_matches!(
        maker
            .wallet
            .post_script_payment(online, &elsewhere, &op, &tx, &PROXY_ENDPOINT),
        Err(Error::InvalidColoringInfo { .. })
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_nacked() {
    initialize();

    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let online = maker.party_online();

    let receive = recipient.witness_receive();
    let (payment, op, tx) = prepare_script_payment(&mut maker, &locked, &receive.invoice);
    maker
        .wallet
        .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT)
        .unwrap();
    let consignment = maker
        .wallet
        .psbt_op_consignment(&op, &locked.asset_id)
        .unwrap();
    let transfer_id = payment.transfer_id();
    let signature = recipient.sign_proxy_ack(
        &receive.recipient_id,
        &transfer_id,
        false,
        &hex::encode(sha256_digest(&consignment)),
    );
    get_proxy_client(None)
        .post_ack(&transfer_id, false, &signature)
        .unwrap();
    assert_eq!(
        maker
            .wallet
            .script_payment_ack(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentAck::Nacked
    );
    assert_eq!(
        maker
            .wallet
            .revoke_script_payment(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentRevocation::Revoked
    );
    maker.wallet.psbt_op_abort(online, &op).unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[serial]
fn script_payment_expired() {
    initialize();

    MOCK_CLOCK_SKEW_MARGIN.replace(Some(0));
    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let online = maker.party_online();

    let invoice = recipient.witness_receive().invoice;
    let (mut payment, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    payment.expiration_timestamp = (now().unix_timestamp() + 4) as u64;
    maker
        .wallet
        .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT)
        .unwrap();
    std::thread::sleep(Duration::from_secs(6));
    // too late for the recipient, whatever it answers
    let _ = recipient
        .wallet
        .refresh(recipient.online, None, vec![], false);
    let revoked = maker
        .wallet
        .revoke_script_payment(online, &payment, &op, &PROXY_ENDPOINT)
        .unwrap();
    assert_ne!(revoked, ScriptPaymentRevocation::Released);
    assert!(
        maker
            .wallet
            .indexer()
            .get_tx_confirmations(&tx.compute_txid().to_string())
            .unwrap()
            .is_none()
    );
    maker.wallet.psbt_op_abort(online, &op).unwrap();
    MOCK_CLOCK_SKEW_MARGIN.replace(None);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_rejects_recreated_or_modified_blinding() {
    initialize();
    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let invoice = recipient.witness_receive().invoice;
    let (a, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    let b = maker
        .wallet
        .script_payment(
            &invoice,
            &expected_nia(&locked.asset_id, LOCK_AMOUNT),
            a.expiration_timestamp,
            &TRANSPORT_ENDPOINTS,
        )
        .unwrap();
    assert_eq!(a.recipient_id, b.recipient_id);
    assert_ne!(a.blinding, b.blinding);
    let online = maker.party_online();
    let mut modified = a.clone();
    modified.blinding = b.blinding;
    for payment in [b, modified] {
        let result = maker
            .wallet
            .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT);
        assert_matches!(result, Err(Error::InvalidColoringInfo { .. }));
    }
    // Both checks must precede registration at the sender proxy.
    assert!(maker.wallet.psbt_op_posted(&op).unwrap().1.is_none());
    maker.wallet.psbt_op_abort(online, &op).unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_backup() {
    initialize();
    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let invoice = recipient.witness_receive().invoice;
    let (payment, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    let mut wallet_data = maker.get_wallet_data();
    let keys = maker.get_keys();
    let tmp = tempfile::tempdir().unwrap();
    let backup = |name: &str| {
        let path = tmp.path().join(name);
        maker
            .wallet
            .backup_customize(
                path.to_str().unwrap(),
                PASSWORD,
                Some(ScryptParams::new(Some(1), Some(1), Some(1))),
            )
            .unwrap();
        assert!(!maker.wallet.backup_info().unwrap());
        path
    };
    backup("prepared");
    let online = maker.party_online();
    maker
        .wallet
        .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT)
        .unwrap();
    assert!(maker.wallet.backup_info().unwrap());
    let latest = backup("posted");
    wallet_data.data_dir = tmp.path().join("recovered").to_string_lossy().into_owned();
    restore_backup(latest.to_str().unwrap(), PASSWORD, &wallet_data.data_dir).unwrap();
    let mut restored = Wallet::new(wallet_data, keys).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for wallet in [&maker.wallet, &restored] {
            let path = wallet
                .wallet_dir()
                .join(crate::wallet::core::SCRIPT_PROXY_KEY_FILE);
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        }
    }
    let online = restored.go_online(test_go_online_options(None)).unwrap();
    assert_matches!(
        restored.psbt_op_abort(online, &op),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );
    assert_eq!(
        restored
            .revoke_script_payment(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentRevocation::Revoked
    );
    assert!(restored.backup_info().unwrap());
    restored.psbt_op_abort(online, &op).unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_rejects_out_of_range_expiry() {
    initialize();
    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let invoice = recipient.witness_receive().invoice;
    let payment = maker
        .wallet
        .script_payment(
            &invoice,
            &expected_nia(&locked.asset_id, LOCK_AMOUNT),
            default_send_expiration(),
            &TRANSPORT_ENDPOINTS,
        )
        .unwrap();
    let dest = payment.script_pubkey().unwrap();
    let mut psbt = build_htlc_spend(&mut maker, &locked, HtlcPath::KeyPath, dest.clone(), true);
    let vout = dest_vout(&psbt, &dest);
    let original = psbt.clone();
    let result = maker.wallet.psbt_op_prepare_with_expiry(
        &mut psbt,
        coloring_info_for(&locked.asset_id, vout, LOCK_AMOUNT, payment.blinding),
        vec![locked.outpoint],
        MIN_CONFIRMATIONS,
        PsbtOpExpiry::At(u64::MAX),
    );
    assert_matches!(result, Err(Error::InvalidExpiration));
    assert_eq!(psbt, original);
    assert!(
        maker
            .wallet
            .psbt_ops_spending(locked.outpoint.into())
            .unwrap()
            .is_empty()
    );
}

#[cfg(feature = "electrum")]
#[test]
#[serial]
fn script_payment_released_then_expired() {
    initialize();
    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let receive = recipient.witness_receive();
    MOCK_CLOCK_SKEW_MARGIN.replace(Some(0));
    MOCK_RETENTION_GRACE.replace(Some(0));
    // Simulate the end of proxy retention without waiting for the normal grace period.
    let expiry = (now().unix_timestamp() + 16) as u64;
    let (mut payment, op, tx) =
        prepare_script_payment_expiring(&mut maker, &locked, &receive.invoice, expiry);
    payment.expiration_timestamp = expiry - 1;
    let online = maker.party_online();
    maker
        .wallet
        .post_script_payment(online, &payment, &op, &tx, &PROXY_ENDPOINT)
        .unwrap();
    let consignment = maker
        .wallet
        .psbt_op_consignment(&op, &locked.asset_id)
        .unwrap();
    let id = payment.transfer_id();
    let sig = recipient.sign_proxy_ack(
        &receive.recipient_id,
        &id,
        true,
        &hex::encode(sha256_digest(&consignment)),
    );
    // Acknowledge and obtain the TX. Hold it instead of immediately broadcasting.
    let response = get_proxy_client(None).post_ack(&id, true, &sig).unwrap();
    assert!(response.result.unwrap().signed_tx.is_some());
    assert_eq!(
        maker
            .wallet
            .revoke_script_payment(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentRevocation::Released
    );
    let (_, posted) = maker.wallet.psbt_op_posted(&op).unwrap();
    assert!(posted.unwrap().released);
    while now().unix_timestamp() <= expiry as i64 {
        std::thread::sleep(Duration::from_millis(100));
    }
    let txid = tx.compute_txid().to_string();
    let batch = maker.db_batch_transfers_filtered(&txid)[0].idx;
    assert!(!maker.fail_transfers_all());
    assert_matches!(
        maker.fail_transfers(Some(batch), false, true),
        Err(Error::CannotFailBatchTransfer)
    );
    assert_matches!(
        maker.wallet.psbt_op_abort(online, &op),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );
    assert_eq!(
        maker.wallet.psbt_op_reconcile(&op).unwrap(),
        PsbtOperationStatus::Prepared
    );
    // Expiration did not invalidate the copy already handed to the recipient.
    maker.wallet.broadcast_tx(tx).unwrap();
    mine_tx(&txid);
    maker.wallet.psbt_op_apply(online, &op).unwrap();
    MOCK_CLOCK_SKEW_MARGIN.replace(None);
    MOCK_RETENTION_GRACE.replace(None);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn script_payment_prepare_failure_is_recoverable() {
    initialize();
    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let invoice = recipient.witness_receive().invoice;
    let (payment, op, tx) = prepare_script_payment(&mut maker, &locked, &invoice);
    let online = maker.party_online();
    let (_server, _mock, endpoint) = proxy_failing("ack.prepare", false, -104);
    assert_matches!(
        maker
            .wallet
            .post_script_payment(online, &payment, &op, &tx, &endpoint),
        Err(Error::OperationNotFound)
    );
    assert!(
        maker
            .wallet
            .psbt_op_posted(&op)
            .unwrap()
            .1
            .unwrap()
            .preparing
    );
    assert_matches!(
        maker.wallet.psbt_op_abort(online, &op),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );
    assert_eq!(
        maker
            .wallet
            .revoke_script_payment(online, &payment, &op, &endpoint)
            .unwrap(),
        ScriptPaymentRevocation::Revoked
    );
    assert!(maker.wallet.psbt_op_posted(&op).unwrap().1.is_none());
    maker.wallet.psbt_op_abort(online, &op).unwrap();
}

#[cfg(feature = "electrum")]
#[test]
#[serial]
fn script_payment_unknown_until_confirmed_conflict() {
    initialize();
    let mut sender = get_funded_party!();
    let mut maker = funded_party_with_fee_utxos();
    let mut recipient = get_empty_party!();
    let locked = lock_in_htlc(&mut sender, None);
    accept_htlc_lock(&mut maker, &locked);
    let (payment, op, _) = prepare_script_payment_expiring(
        &mut maker,
        &locked,
        &recipient.witness_receive().invoice,
        (now().unix_timestamp() - 600) as u64,
    );
    // Simulate a crash at delivery. The proxy has no record of the payment.
    maker
        .wallet
        .psbt_op_mark_posted(
            &op,
            PsbtOpPosted {
                transfer_id: payment.transfer_id(),
                proxy_url: PROXY_URL.to_owned(),
                deadline: 1,
                preparing: false,
                released: false,
            },
        )
        .unwrap();
    // Even a failed retry must not downgrade an earlier publication.
    let mut retry = maker.wallet.psbt_op_posted(&op).unwrap().1.unwrap();
    retry.preparing = true;
    maker.wallet.psbt_op_mark_posted(&op, retry).unwrap();
    assert!(
        !maker
            .wallet
            .psbt_op_posted(&op)
            .unwrap()
            .1
            .unwrap()
            .preparing
    );
    let online = maker.party_online();
    assert_eq!(
        maker
            .wallet
            .revoke_script_payment(online, &payment, &op, &PROXY_ENDPOINT)
            .unwrap(),
        ScriptPaymentRevocation::Unknown
    );
    assert!(!maker.fail_transfers_all());
    assert_matches!(
        maker.wallet.psbt_op_abort(online, &op),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );

    let mut other = funded_party_with_fee_utxos();
    accept_htlc_lock(&mut other, &locked);
    let spend = prepare_htlc_spend(&mut other, &locked, HtlcPath::KeyPath, 4243);
    let competing = sign_htlc_spend(&other, &locked, &spend.psbt, HtlcPath::KeyPath);
    let txid = competing.compute_txid().to_string();
    other.wallet.broadcast_tx(competing).unwrap();
    assert_matches!(
        maker.wallet.psbt_op_abort(online, &op),
        Err(Error::InvalidPsbtOperationStatus { .. })
    );
    mine_tx(&txid);
    maker.wallet.psbt_op_abort(online, &op).unwrap();
}
