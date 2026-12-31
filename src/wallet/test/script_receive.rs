use super::*;
use crate::wallet::rust_only::{ExpectedTransfer, ReceivedConsignment};
use crate::wallet::script_receive::{ScriptInvoice, ScriptReceive, ScriptTransfer};

const MIN_SAT: u64 = 1000;

struct Setup {
    sender: SinglesigParty,
    receiver: SinglesigParty,
    expected: ExpectedTransfer,
    script: ScriptBuf,
    invoice: ScriptInvoice,
}

/// A script no wallet of the test owns, as an HTLC.
fn foreign_script() -> ScriptBuf {
    let address = get_empty_party!().get_address();
    BdkAddress::from_str(&address)
        .unwrap()
        .assume_checked()
        .script_pubkey()
}

fn setup() -> Setup {
    let mut sender = get_funded_party!();
    let receiver = get_empty_party!();
    let asset = sender.issue_asset_nia(None);
    let expected = ExpectedTransfer {
        asset_id: asset.asset_id,
        asset_schema: AssetSchema::Nia,
        assignment: Assignment::Fungible(AMOUNT_SMALL),
    };
    let script = foreign_script();
    let invoice = receiver
        .wallet
        .script_invoice(
            receiver.online,
            script.clone(),
            &expected,
            default_rcv_expiration(),
            TRANSPORT_ENDPOINTS.clone(),
        )
        .unwrap();
    Setup {
        sender,
        receiver,
        expected,
        script,
        invoice,
    }
}

impl Setup {
    /// Pay the invoice as any wallet would, from its string alone.
    fn pay(&mut self, amount: u64, amount_sat: u64, donation: bool) -> String {
        let invoice = Invoice::new(self.invoice.invoice.clone()).unwrap();
        let data = invoice.invoice_data();
        let recipient_map = HashMap::from([(
            data.asset_id.unwrap(),
            vec![Recipient {
                assignment: Assignment::Fungible(amount),
                recipient_id: data.recipient_id,
                public_key: data.public_key,
                expiration_timestamp: data.expiration_timestamp,
                encryption: data.encryption,
                witness_data: Some(WitnessData {
                    amount_sat,
                    blinding: None,
                }),
                transport_endpoints: data.transport_endpoints,
            }],
        )]);
        self.sender
            .wallet
            .send(
                self.sender.online,
                recipient_map,
                donation,
                FEE_RATE,
                MIN_CONFIRMATIONS,
                default_send_expiration(),
                Some(PROXY_ENDPOINT.clone()),
                None,
            )
            .unwrap()
            .txid
    }

    fn fetch(&self) -> ScriptReceive {
        self.fetch_from(&TRANSPORT_ENDPOINTS)
    }

    fn fetch_from(&self, sender_proxies: &[String]) -> ScriptReceive {
        self.receiver
            .wallet
            .fetch_script_transfer(
                self.receiver.online,
                &self.invoice,
                &self.expected,
                MIN_SAT,
                MIN_CONFIRMATIONS,
                sender_proxies,
            )
            .unwrap()
    }

    fn nack(&self, transfer: &ScriptTransfer) -> bool {
        self.receiver
            .wallet
            .nack_script_transfer(self.receiver.online, &self.invoice, transfer)
            .unwrap()
    }

    fn received(&self) -> ScriptTransfer {
        match self.fetch() {
            ScriptReceive::Received(transfer) => *transfer,
            other => panic!("expected a transfer, got {other:?}"),
        }
    }

    fn ack(&self, transfer: &ScriptTransfer) -> bool {
        self.receiver
            .wallet
            .ack_script_transfer(self.receiver.online, &self.invoice, transfer)
            .unwrap()
    }

    fn accept(&mut self, transfer: &ScriptTransfer) -> Vec<Assignment> {
        let received = ReceivedConsignment::from_base64(
            &transfer.consignment,
            transfer.txid.clone(),
            transfer.vout,
        )
        .unwrap();
        self.receiver
            .wallet
            .accept_transfer_pinned(
                self.receiver.online,
                received,
                self.invoice.recipient_id.clone(),
                transfer.blinding,
                MIN_CONFIRMATIONS,
                self.expected.clone(),
            )
            .unwrap()
            .assignments
    }

    fn broadcast(&self, txid: &str) -> bool {
        self.receiver
            .wallet
            .indexer()
            .get_tx_confirmations(txid)
            .unwrap()
            .is_some()
    }
}

#[test]
#[parallel]
fn success() {
    initialize();
    let mut s = setup();

    let data = Invoice::new(s.invoice.invoice.clone())
        .unwrap()
        .invoice_data();
    assert_eq!(data.asset_id.as_ref(), Some(&s.expected.asset_id));
    assert_eq!(data.assignment, s.expected.assignment);
    assert_eq!(
        data.recipient_id,
        recipient_id_from_script_buf(s.script.clone(), BitcoinNetwork::Regtest)
    );
    assert_eq!(s.fetch(), ScriptReceive::Waiting);

    let txid = s.pay(AMOUNT_SMALL, MIN_SAT, false);
    let transfer = s.received();
    assert_eq!(transfer.txid, txid);
    assert_eq!(transfer.amount_sat, MIN_SAT);
    assert!(!transfer.donation);
    // nothing moves until the ACK, and a transfer not ACKed yet is found again
    assert!(!s.broadcast(&txid));
    assert_eq!(s.received(), transfer);

    // The application persists a handle, and only this wallet can resume it.
    let saved = serde_json::to_string(&(&s.invoice, &transfer)).unwrap();
    assert!(!saved.contains("secret_key"));
    assert!(!format!("{transfer:?}").contains(&transfer.consignment));
    assert!(!format!("{:?}", s.fetch()).contains(&transfer.consignment));
    assert!(
        s.sender
            .wallet
            .fetch_script_transfer(
                s.sender.online,
                &s.invoice,
                &s.expected,
                MIN_SAT,
                MIN_CONFIRMATIONS,
                &TRANSPORT_ENDPOINTS,
            )
            .is_err()
    );
    let (invoice, transfer): (ScriptInvoice, ScriptTransfer) =
        serde_json::from_str(&saved).unwrap();
    s.invoice = invoice;
    assert!(s.ack(&transfer));
    assert!(s.broadcast(&txid));
    // a caller that crashed after the ACK repeats it
    assert!(s.ack(&transfer));
    assert_eq!(s.fetch(), ScriptReceive::Waiting);

    mine(false);
    assert_eq!(
        s.accept(&transfer),
        vec![Assignment::Fungible(AMOUNT_SMALL)]
    );
    s.sender.refresh_all();
    mine(false);
    s.sender.refresh_all();
    assert!(
        s.sender
            .check_test_transfer_status_sender(&txid, TransferStatus::Settled)
    );
}

#[test]
#[parallel]
fn saved_transfer_belongs_to_the_validated_invoice() {
    initialize();
    let mut s = setup();
    s.pay(AMOUNT_SMALL, MIN_SAT, false);
    let transfer = s.received();
    let other = s
        .receiver
        .wallet
        .script_invoice(
            s.receiver.online,
            s.script.clone(),
            &s.expected,
            default_rcv_expiration(),
            TRANSPORT_ENDPOINTS.clone(),
        )
        .unwrap();
    let reject = |invoice: &ScriptInvoice, transfer: &ScriptTransfer| {
        assert_matches!(
            s.receiver
                .wallet
                .ack_script_transfer(s.receiver.online, invoice, transfer),
            Err(Error::InvalidContentSignature)
        );
        assert_matches!(
            s.receiver
                .wallet
                .nack_script_transfer(s.receiver.online, invoice, transfer),
            Err(Error::InvalidContentSignature)
        );
    };
    reject(&other, &transfer);
    for (field, value) in [
        ("sender_proxy", serde_json::json!("")),
        ("proxy_url", serde_json::json!("")),
        ("consignment", serde_json::json!("")),
        ("donation", serde_json::json!(true)),
        ("amount_sat", serde_json::json!(transfer.amount_sat + 1)),
    ] {
        let mut saved = serde_json::to_value(&transfer).unwrap();
        saved[field] = value;
        reject(&s.invoice, &serde_json::from_value(saved).unwrap());
    }
    assert_eq!(s.received(), transfer);
    assert!(!s.broadcast(&transfer.txid));
    assert!(s.nack(&transfer));
}

#[test]
#[parallel]
fn wrong_payments_are_refused_before_they_move() {
    initialize();
    let mut s = setup();

    for (amount, amount_sat) in [
        (AMOUNT_SMALL - 1, MIN_SAT),
        (AMOUNT_SMALL + 1, MIN_SAT),
        (AMOUNT_SMALL, MIN_SAT - 1),
    ] {
        let txid = s.pay(amount, amount_sat, false);
        let refused = s.fetch();
        assert_matches!(refused, ScriptReceive::Refused { donation: None, .. });
        assert_eq!(s.fetch(), ScriptReceive::Waiting);
        s.sender.refresh_all();
        assert!(
            s.sender
                .check_test_transfer_status_sender(&txid, TransferStatus::Failed)
        );
        assert!(!s.broadcast(&txid));
    }

    // the invoice can still be paid
    let txid = s.pay(AMOUNT_SMALL, MIN_SAT, false);
    let transfer = s.received();
    assert_eq!(transfer.txid, txid);
    assert!(s.ack(&transfer));
}

#[test]
#[parallel]
fn donation() {
    initialize();
    let mut s = setup();

    let txid = s.pay(AMOUNT_SMALL, MIN_SAT, true);
    let transfer = s.received();
    assert!(transfer.donation);
    assert!(s.ack(&transfer));
    assert!(s.broadcast(&txid));
    mine(false);
    assert_eq!(
        s.accept(&transfer),
        vec![Assignment::Fungible(AMOUNT_SMALL)]
    );
}

#[test]
#[parallel]
fn wrong_donation_is_handed_over() {
    initialize();
    let mut s = setup();

    let txid = s.pay(AMOUNT_SMALL - 1, MIN_SAT, true);
    let refused = s.fetch();
    let debug = format!("{refused:?}");
    let ScriptReceive::Refused {
        donation: Some(consignment),
        ..
    } = refused
    else {
        panic!("expected a refused donation");
    };
    assert!(!debug.contains(&consignment));
    ReceivedConsignment::from_base64(&consignment, txid, 1).unwrap();
    // it doesn't hold the invoice
    assert_eq!(s.fetch(), ScriptReceive::Waiting);
    mine(false);
    s.sender.refresh_all();
    s.pay(AMOUNT_SMALL, MIN_SAT, false);
    s.received();
}

#[test]
#[parallel]
fn short_retention_grace_is_refused() {
    initialize();
    let mut s = setup();

    let txid = s.pay(AMOUNT_SMALL, MIN_SAT, false);
    MOCK_MIN_RETENTION_GRACE.replace(Some(u32::MAX));
    let refused = s.fetch();
    MOCK_MIN_RETENTION_GRACE.replace(None);
    assert_matches!(refused, ScriptReceive::Refused { donation: None, .. });
    assert!(!s.broadcast(&txid));
}

#[test]
#[parallel]
fn other_sender_proxies_are_refused() {
    initialize();
    let other = [s!("rpc://127.0.0.1:1/json-rpc")];

    for donation in [false, true] {
        // without a NACK, the first transfer holds the sender's allocation
        let mut s = setup();
        let txid = s.pay(AMOUNT_SMALL, MIN_SAT, donation);
        let ScriptReceive::Refused {
            reason,
            donation: consignment,
        } = s.fetch_from(if donation { &[] } else { &other })
        else {
            panic!("expected a refused transfer");
        };
        assert!(reason.contains("proxy"));
        assert_eq!(consignment.is_some(), donation);
        assert_eq!(s.broadcast(&txid), donation);
        assert_eq!(s.fetch(), ScriptReceive::Waiting);
    }
}

#[test]
#[parallel]
fn nack() {
    initialize();
    let mut s = setup();

    // a checked transfer can be given up until it's ACKed
    let txid = s.pay(AMOUNT_SMALL, MIN_SAT, false);
    let transfer = s.received();
    assert!(s.nack(&transfer));
    assert_eq!(s.fetch(), ScriptReceive::Waiting);
    s.sender.refresh_all();
    assert!(
        s.sender
            .check_test_transfer_status_sender(&txid, TransferStatus::Failed)
    );
    assert!(!s.broadcast(&txid));

    let txid = s.pay(AMOUNT_SMALL, MIN_SAT, false);
    let transfer = s.received();
    assert!(s.ack(&transfer));
    assert!(!s.nack(&transfer));
    assert!(s.broadcast(&txid));
}

#[test]
#[parallel]
fn unsafe_history_is_not_acked() {
    initialize();
    let mut s = setup();

    // spend an allocation whose witness TX is in the history of the payment
    let first = s.pay(AMOUNT_SMALL, MIN_SAT, false);
    let transfer = s.received();
    assert!(s.ack(&transfer));
    s.sender.refresh_all();
    mine_tx(&first);
    s.sender.refresh_all();
    s.invoice = s
        .receiver
        .wallet
        .script_invoice(
            s.receiver.online,
            foreign_script(),
            &s.expected,
            default_rcv_expiration(),
            TRANSPORT_ENDPOINTS.clone(),
        )
        .unwrap();
    s.pay(AMOUNT_SMALL, MIN_SAT, false);

    // A resolver outage must not NACK or delete this payment. The same
    // consignment must still be available after witness lookups recover.
    MOCK_SPV_ONLY.replace(true);
    let unavailable = s.receiver.wallet.fetch_script_transfer(
        s.receiver.online,
        &s.invoice,
        &s.expected,
        MIN_SAT,
        MIN_CONFIRMATIONS,
        &TRANSPORT_ENDPOINTS,
    );
    MOCK_SPV_ONLY.replace(false);
    assert_matches!(unavailable, Err(Error::Network { .. }));

    let deep = s.receiver.wallet.fetch_script_transfer(
        s.receiver.online,
        &s.invoice,
        &s.expected,
        MIN_SAT,
        u8::MAX,
        &TRANSPORT_ENDPOINTS,
    );
    assert_matches!(deep, Err(Error::UnsafeTransferHistory { details }) if details.contains(&first));
    // it's not refused, only not safe yet
    s.received();
}

#[test]
#[parallel]
fn invoice_fail() {
    initialize();
    let receiver = get_empty_party!();
    let expected = |assignment| ExpectedTransfer {
        asset_id: s!("rgb:Ar4ouaLv-b7f7Dc_-z5EMvtu-FA5KNh1-nlae~jk-8xMBo7E"),
        asset_schema: AssetSchema::Nia,
        assignment,
    };
    let invoice = |script: ScriptBuf, assignment: &Assignment, expiration, endpoints: &[String]| {
        receiver.wallet.script_invoice(
            receiver.online,
            script,
            &expected(assignment.clone()),
            expiration,
            endpoints.to_vec(),
        )
    };
    let endpoints = &TRANSPORT_ENDPOINTS[..];
    let expiration = default_rcv_expiration();
    let amount = Assignment::Fungible(1);

    for assignment in [
        Assignment::Fungible(0),
        Assignment::Any,
        Assignment::NonFungible,
    ] {
        assert_matches!(
            invoice(foreign_script(), &assignment, expiration, endpoints),
            Err(Error::InvalidAssignment)
        );
    }
    assert_matches!(
        invoice(ScriptBuf::new(), &amount, expiration, endpoints),
        Err(Error::InvalidRecipientID)
    );
    assert_matches!(
        invoice(foreign_script(), &amount, 1, endpoints),
        Err(Error::InvalidExpiration)
    );
    assert_matches!(
        invoice(foreign_script(), &amount, expiration, &[]),
        Err(Error::InvalidTransportEndpoints { .. })
    );
}
