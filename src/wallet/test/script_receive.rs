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
        self.receiver
            .wallet
            .fetch_script_transfer(self.receiver.online, &self.invoice, &self.expected, MIN_SAT)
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

    // what the caller saves is enough to go on after a restart
    let saved = serde_json::to_string(&(&s.invoice, &transfer)).unwrap();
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
        assert_matches!(
            refused,
            ScriptReceive::Refused {
                donation: false,
                ..
            }
        );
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
fn wrong_donation_is_kept_on_the_proxy() {
    initialize();
    let mut s = setup();

    s.pay(AMOUNT_SMALL - 1, MIN_SAT, true);
    for _ in 0..2 {
        assert_matches!(s.fetch(), ScriptReceive::Refused { donation: true, .. });
    }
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
