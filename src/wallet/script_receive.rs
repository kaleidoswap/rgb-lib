//! Receiving an asset on a script that isn't one of the wallet's, through a regular RGB invoice.
//!
//! The invoice pays a witness output with the given script (e.g. an HTLC), so it reserves no UTXO
//! and any wallet speaking the proxy protocol can pay it. The payment is checked before it's
//! ACKed, hence (unless it's a donation) before the sender's TX is released: one that doesn't
//! match what was asked for is refused while the sender still holds its assets.
//!
//! Nothing is saved to the wallet DB: the caller keeps the [`ScriptInvoice`] and, before ACKing it,
//! the [`ScriptTransfer`]. The received allocation is taken into the stash with
//! [`Wallet::accept_transfer_pinned`], once the TX is confirmed.

use super::online::{client_retention_grace, min_sender_retention_grace};
use super::rust_only::ExpectedTransfer;
use super::script_key::{Role, ScriptKey};
use super::*;

/// How long to wait for the sender's proxy, which the sender chose.
const SENDER_PROXY_TIMEOUT: Duration = Duration::from_secs(15);

/// An invoice paying a script, created by [`Wallet::script_invoice`].
///
/// Save this handle with the application state. Resuming requires the original wallet
/// directory or a wallet backup taken after the first script invoice or payment.
/// The wallet stores a local proxy key in `script_proxy.key`. Unix builds enforce
/// owner-only access. On other platforms, restrict the wallet and restore directories
/// to the wallet account before use. For example, on Windows use a private directory
/// with an inheritable ACL. The library does not configure or verify Windows ACLs.
#[derive(Clone, Serialize, Deserialize)]
pub struct ScriptInvoice {
    /// The invoice string, for the sender.
    pub invoice: String,
    /// The (witness) recipient ID of the script.
    pub recipient_id: String,
    /// The transport endpoints of the invoice.
    pub transport_endpoints: Vec<String>,
    /// UNIX timestamp of the invoice expiration.
    pub expiration_timestamp: u64,
    key: ScriptKey,
}

impl fmt::Debug for ScriptInvoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptInvoice")
            .field("invoice", &self.invoice)
            .field("expiration_timestamp", &self.expiration_timestamp)
            .finish_non_exhaustive()
    }
}

/// A transfer paying a [`ScriptInvoice`], validated but not ACKed yet.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptTransfer {
    /// The transfer consignment, base64-encoded.
    pub consignment: String,
    /// ID of the witness TX.
    pub txid: String,
    /// Output of the witness TX paying the script.
    pub vout: u32,
    /// Blinding of the seal on that output.
    pub blinding: u64,
    /// Bitcoin amount of that output.
    pub amount_sat: u64,
    /// Whether the sender's TX doesn't depend on the ACK (it may be broadcast already).
    pub donation: bool,
    proxy_url: String,
    transfer_id: String,
    sender_proxy: String,
    sender_pubkey: String,
    consignment_hash: String,
    tag: [u8; 32],
}

impl ScriptTransfer {
    /// Authenticate the exact result of validation, including both approved
    /// endpoints, before any use of the application-saved state. Keep the
    /// potentially large consignment out of the metadata buffer.
    fn authenticator(&self, seed: &[u8; 32]) -> Result<SimpleHmac<Sha256>, Error> {
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(None, seed)
            .expand(b"rgb-lib/script-transfer/v1", &mut key)
            .expect("HKDF expand to 32 bytes");
        let mut mac = <SimpleHmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(&key)
            .expect("HMAC accepts any key length");
        let metadata = serde_json::to_vec(&(
            &self.txid,
            self.vout,
            self.blinding,
            self.amount_sat,
            self.donation,
            &self.proxy_url,
            &self.transfer_id,
            &self.sender_proxy,
            &self.sender_pubkey,
            &self.consignment_hash,
        ))
        .map_err(InternalError::from)?;
        mac.update(&metadata);
        mac.update(self.consignment.as_bytes());
        Ok(mac)
    }

    fn verify(&self, seed: &[u8; 32]) -> Result<(), Error> {
        self.authenticator(seed)?
            .verify_slice(&self.tag)
            .map_err(|_| Error::InvalidContentSignature)
    }
}

/// What [`Wallet::fetch_script_transfer`] found.
#[derive(Clone, PartialEq, Eq)]
pub enum ScriptReceive {
    /// No transfer to the invoice yet.
    Waiting,
    /// The transfer doesn't pay what was asked for. It has been NACKed (unless a donation) and
    /// deleted from the proxy.
    Refused {
        /// Why it was refused.
        reason: String,
        /// The base64-encoded consignment of a donation, whose TX doesn't depend on the ACK: if
        /// it's out, this is the proof of what it has moved to the script. No longer on the proxy,
        /// but its sender has it too.
        donation: Option<String>,
    },
    /// A valid transfer, to be saved and then ACKed with [`Wallet::ack_script_transfer`].
    Received(Box<ScriptTransfer>),
}

impl fmt::Debug for ScriptTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptTransfer")
            .field("txid", &self.txid)
            .field("vout", &self.vout)
            .field("donation", &self.donation)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ScriptReceive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Waiting => f.write_str("Waiting"),
            Self::Refused { donation, .. } => f
                .debug_struct("Refused")
                .field("donation", &donation.is_some())
                .finish_non_exhaustive(),
            Self::Received(transfer) => f.debug_tuple("Received").field(transfer).finish(),
        }
    }
}

struct RefusedTransfer {
    reason: String,
    donation: Option<String>,
}

// find_payments already matches the script at this output. Keep the lookup
// fallible here too, independently of how the matcher selects payments.
fn witness_payment(seal: PaymentSeal, outputs: &[TxOut]) -> Option<(u32, u64)> {
    let vout = seal.vout()?;
    let output = outputs.get(vout as usize)?;
    Some((vout, output.value.to_sat()))
}

#[test]
fn witness_payment_requires_an_existing_output() {
    let output = TxOut {
        value: BdkAmount::from_sat(1000),
        script_pubkey: ScriptBuf::new(),
    };
    let outputs = [output];
    assert_eq!(
        witness_payment(PaymentSeal::WitnessVout(0), &outputs),
        Some((0, 1000))
    );
    assert_eq!(witness_payment(PaymentSeal::WitnessVout(1), &outputs), None);
    assert_eq!(witness_payment(PaymentSeal::WitnessVout(0), &[]), None);
}

/// Only refuse a definitive failure. The validation layer distinguishes an invalid
/// consignment from a resolver failure (Network). All other errors, including
/// unconfirmed history and pending claims, must leave the transfer on the proxy.
fn refuses_transfer(error: &Error) -> bool {
    matches!(
        error,
        Error::InvalidConsignment
            | Error::ConsignmentRejected { .. }
            | Error::UnexpectedTransfer { .. }
            | Error::UnsupportedSchema { .. }
            | Error::UnknownRgbSchema { .. }
            | Error::MintLockExpired { .. }
    )
}

impl Wallet {
    /// Create an invoice for the `expected` transfer, of a fungible amount, paying a witness output
    /// with the given script, and reserve it on the proxies of `transport_endpoints`.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn script_invoice(
        &self,
        online: Online,
        script_pubkey: ScriptBuf,
        expected: &ExpectedTransfer,
        expiration_timestamp: u64,
        transport_endpoints: Vec<String>,
    ) -> Result<ScriptInvoice, Error> {
        info!(self.logger(), "Creating script invoice...");
        self.check_online(online)?;
        let Assignment::Fungible(amount @ 1..) = expected.assignment else {
            return Err(Error::InvalidAssignment);
        };
        if !expected
            .asset_schema
            .supports_assignment(&expected.assignment)
        {
            return Err(Error::InvalidAssignment);
        }
        let contract_id =
            ContractId::from_str(&expected.asset_id).map_err(|_| Error::AssetNotFound {
                asset_id: expected.asset_id.clone(),
            })?;
        AddressPayload::from_script(&script_pubkey).map_err(|_| Error::InvalidRecipientID)?;
        if transport_endpoints.is_empty() {
            return Err(Error::InvalidTransportEndpoints {
                details: s!("must provide at least a transport endpoint"),
            });
        }
        self.check_transport_endpoints(&transport_endpoints)?;
        let endpoints = self.convert_transport_endpoints(&transport_endpoints)?;
        let now = now().unix_timestamp();
        let expiration = i64::try_from(expiration_timestamp)
            .ok()
            .filter(|e| *e > now && *e <= now + i64::from(MAX_EXPIRATION_SECS))
            .ok_or(Error::InvalidExpiration)?;

        let beneficiary =
            XChainNet::with(self.chain_net(), beneficiary_from_script_buf(script_pubkey));
        let recipient_id = beneficiary.to_string();
        let (key, _) = ScriptKey::new(self, Role::Invoice, &recipient_id)?;
        let public_key = key.public_key;
        let mut builder = RgbInvoiceBuilder::new(beneficiary)
            .set_schema(expected.asset_schema.into())
            .set_contract(contract_id)
            .set_amount_raw(amount)
            .set_expiry_timestamp(expiration)
            .set_public_key(public_key)
            .set_encryption(Encryption::Required.into())
            .add_transports(
                transport_endpoints
                    .iter()
                    .map(AsRef::as_ref)
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| Error::InvalidTransportEndpoints {
                details: s!("cannot add the transport endpoints to the invoice"),
            })?;
        if let Some(state_name) = expected.assignment.state_name() {
            builder = builder.set_assignment_name(state_name);
        }
        let invoice = builder.finish().to_string();

        let public_key = hex::encode(public_key);
        let invoice_id = invoice_id(&recipient_id, &public_key);
        self.reserve_script_invoice(&endpoints, &invoice_id, &public_key, expiration)?;

        info!(self.logger(), "Create script invoice completed");
        Ok(ScriptInvoice {
            invoice,
            recipient_id,
            transport_endpoints,
            expiration_timestamp,
            key,
        })
    }

    /// Reserve the invoice, for a single transfer, on every endpoint that can take it.
    fn reserve_script_invoice(
        &self,
        endpoints: &[String],
        invoice_id: &str,
        public_key: &str,
        expiration: i64,
    ) -> Result<(), Error> {
        let expiration = expiration.to_string();
        let mut failure = Error::NoValidTransportEndpoint;
        let mut reserved = false;
        for endpoint in endpoints {
            if check_proxy(endpoint).is_err() {
                continue;
            }
            let signature = self.online_data().as_ref().and_then(|online_data| {
                online_data.proxy_auth_signature(
                    endpoint,
                    &prepare_invoice_auth_message(invoice_id, &expiration, public_key, 1),
                )
            });
            let Ok(res) = ProxyClient::new(endpoint)?.prepare_invoice(
                invoice_id,
                &expiration,
                public_key,
                1,
                signature,
            ) else {
                continue;
            };
            match res.error.map(map_proxy_error) {
                None => reserved = true,
                Some(e @ Error::ProxyDraining) => failure = e,
                Some(e) => return Err(e),
            }
        }
        if reserved { Ok(()) } else { Err(failure) }
    }

    /// Look for the transfer paying the invoice on its proxies and validate it.
    ///
    /// It has to pay the script exactly `expected`, on a single output holding at least
    /// `min_amount_sat`. One that doesn't is refused: NACKed and deleted from the proxy, so that
    /// the invoice can still be paid. A transfer that can't be checked now (e.g. the indexer is
    /// unreachable), or whose history doesn't have `min_confirmations` yet
    /// ([`Error::UnsafeTransferHistory`]), is left there and the error returned.
    ///
    /// The transfer names the proxy its sender wants the ACK on. Only the ones in `sender_proxies`
    /// (transport endpoints, e.g. `rpcs://host/json-rpc`) are ever contacted: a transfer naming any
    /// other is refused, without a NACK.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn fetch_script_transfer(
        &self,
        online: Online,
        invoice: &ScriptInvoice,
        expected: &ExpectedTransfer,
        min_amount_sat: u64,
        min_confirmations: u8,
        sender_proxies: &[String],
    ) -> Result<ScriptReceive, Error> {
        self.check_online(online)?;
        let sender_proxies = self.convert_transport_endpoints(sender_proxies)?;
        let key = invoice
            .key
            .open(self, Role::Invoice, &invoice.recipient_id)?;
        let public_key = invoice.key.public_key;
        let invoice_id = invoice_id(&invoice.recipient_id, &hex::encode(public_key));
        for proxy_url in self.convert_transport_endpoints(&invoice.transport_endpoints)? {
            let Some((transfer_id, posted)) =
                self.find_invoice_transfer(&proxy_url, &invoice_id, key.as_bytes())?
            else {
                continue;
            };
            let checked = self.check_script_transfer(
                &invoice.recipient_id,
                key.as_bytes(),
                expected,
                min_amount_sat,
                min_confirmations,
                &proxy_url,
                &transfer_id,
                &posted,
                &sender_proxies,
            )?;
            let refused = match checked {
                Ok(transfer) => return Ok(ScriptReceive::Received(Box::new(transfer))),
                Err(refused) => refused,
            };
            warn!(
                self.logger(),
                "Refusing transfer {transfer_id} to a script invoice: {}", refused.reason
            );
            // the TX of a donation may be out already: a NACK would have its sender fail it
            if refused.donation.is_none()
                && let Ok(sender_proxy) =
                    self.convert_transport_endpoint_url(&posted.sender_transport_endpoint)
                && sender_proxies.contains(&sender_proxy)
                && let Err(e) = self.sign_and_post_ack_with(
                    &ProxyClient::with_timeout(&sender_proxy, SENDER_PROXY_TIMEOUT)?,
                    &transfer_id,
                    false,
                    &posted.consignment_hash,
                    key.as_bytes(),
                )
            {
                warn!(self.logger(), "Failed to post NACK: {e}");
            }
            Self::release_transfer_data(
                self.logger(),
                &proxy_url,
                &transfer_id,
                key.as_bytes(),
                true,
            );
            return Ok(ScriptReceive::Refused {
                reason: refused.reason,
                donation: refused.donation,
            });
        }
        Ok(ScriptReceive::Waiting)
    }

    #[allow(clippy::too_many_arguments)]
    fn check_script_transfer(
        &self,
        recipient_id: &str,
        seed: &[u8; 32],
        expected: &ExpectedTransfer,
        min_amount_sat: u64,
        min_confirmations: u8,
        proxy_url: &str,
        transfer_id: &str,
        posted: &GetConsignmentResponse,
        sender_proxies: &[String],
    ) -> Result<Result<ScriptTransfer, RefusedTransfer>, Error> {
        let mut donation = None;
        macro_rules! refuse {
            ($($reason:tt)*) => {
                return Ok(Err(RefusedTransfer { reason: format!($($reason)*), donation }))
            };
        }

        let Ok(sender_proxy) =
            self.convert_transport_endpoint_url(&posted.sender_transport_endpoint)
        else {
            refuse!("invalid sender transport endpoint");
        };
        let Some(blinding) = Self::proxy_seal_blinding(seed, &posted.sender_pk)? else {
            refuse!("invalid sender public key");
        };
        let decrypted = general_purpose::STANDARD
            .decode(&posted.consignment)
            .ok()
            .and_then(|raw| {
                self.decrypt_blob_with_shared_key(
                    raw,
                    Encryption::Required,
                    seed,
                    &posted.sender_pk,
                    &posted.consignment_hash,
                )
                .ok()
            });
        let Some(bytes) = decrypted else {
            refuse!("the consignment cannot be decrypted");
        };
        let Ok(consignment) = RgbTransfer::load(&bytes[..]) else {
            refuse!("the consignment cannot be decoded");
        };

        let script_pubkey = script_buf_from_recipient_id(recipient_id.to_owned())?
            .ok_or(Error::InvalidRecipientID)?;
        let matcher = ReceiveMatcher::Witness(script_pubkey, Some(blinding));
        let spent = Self::known_spent_opouts(&consignment);
        let (witness_id, vout, amount_sat) = {
            let mut payments = self.find_payments(&consignment, &matcher, &spent);
            let (Some(payment), None) = (payments.next(), payments.next()) else {
                refuse!("the consignment doesn't pay the script exactly once");
            };
            let tx = &payment.bundle.tx;
            donation = Self::donation_signed_tx(tx)
                .is_some()
                .then(|| general_purpose::STANDARD.encode(&bytes));
            let Some((vout, amount_sat)) = witness_payment(payment.payment_seal, &tx.output) else {
                refuse!("the payment seal does not name a witness output");
            };
            (payment.bundle.witness_id(), vout, amount_sat)
        };
        if !sender_proxies.contains(&sender_proxy) {
            refuse!("the sender's proxy is not an accepted one");
        }
        if amount_sat < min_amount_sat {
            refuse!("the output holds {amount_sat} sats, less than {min_amount_sat}");
        }

        let safe_height = NonZeroU32::new(self.safe_height(min_confirmations)?);
        let checked = AssetSchema::try_from(consignment.schema_id()).and_then(|asset_schema| {
            self.check_schema_support(&asset_schema)?;
            Self::validate_expected_transfer_intent(&consignment, &asset_schema, expected)?;
            self.validate_transfer_to_vout(
                &consignment,
                witness_id,
                vout,
                asset_schema,
                Some(expected),
                safe_height,
            )
        });
        match checked {
            Ok(_) => {}
            Err(e) if refuses_transfer(&e) => refuse!("{e}"),
            Err(e) => return Err(e),
        }

        // a released TX has to stay available long enough for it to be retrieved
        if donation.is_none()
            && client_retention_grace(&ProxyClient::with_timeout(
                &sender_proxy,
                SENDER_PROXY_TIMEOUT,
            )?)? < min_sender_retention_grace()
        {
            refuse!("the sender's proxy doesn't keep a released TX long enough");
        }

        let mut transfer = ScriptTransfer {
            consignment: general_purpose::STANDARD.encode(&bytes),
            txid: witness_id.to_string(),
            vout,
            blinding,
            amount_sat,
            donation: donation.is_some(),
            proxy_url: proxy_url.to_string(),
            transfer_id: transfer_id.to_string(),
            sender_proxy,
            sender_pubkey: posted.sender_pk.clone(),
            consignment_hash: posted.consignment_hash.clone(),
            tag: [0; 32],
        };
        transfer.tag = transfer.authenticator(seed)?.finalize().into_bytes().into();
        Ok(Ok(transfer))
    }

    /// ACK a transfer returned by [`Wallet::fetch_script_transfer`] and broadcast the TX the ACK
    /// releases.
    ///
    /// Save the transfer first: the ACK lets the sender's TX out, and the consignment is needed to
    /// spend the allocation. Returns `false` if the TX hasn't been released (yet), as for a batch
    /// some recipient of which didn't ACK. It can be called again, until it returns `true`.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn ack_script_transfer(
        &self,
        online: Online,
        invoice: &ScriptInvoice,
        transfer: &ScriptTransfer,
    ) -> Result<bool, Error> {
        info!(self.logger(), "ACKing transfer to a script invoice...");
        self.check_online(online)?;
        let key = invoice
            .key
            .open(self, Role::Invoice, &invoice.recipient_id)?;
        transfer.verify(key.as_bytes())?;
        let ack = self.sign_and_post_ack_with(
            &ProxyClient::with_timeout(&transfer.sender_proxy, SENDER_PROXY_TIMEOUT)?,
            &transfer.transfer_id,
            true,
            &transfer.consignment_hash,
            key.as_bytes(),
        );
        let released = match ack {
            Ok(res) => match (res.signed_tx, res.signed_tx_hash) {
                (Some(tx), Some(hash)) => self.released_tx(key.as_bytes(), transfer, &tx, &hash)?,
                _ => None,
            },
            // the sender of a donation may have no operation on its proxy
            Err(Error::OperationNotFound) if transfer.donation => None,
            Err(e) => return Err(e),
        };
        let tx = match released {
            Some(tx) => tx,
            None if transfer.donation => self.donated_tx(transfer)?,
            None => return Ok(false),
        };
        self.broadcast_tx(tx)?;
        Self::release_transfer_data(
            self.logger(),
            &transfer.proxy_url,
            &transfer.transfer_id,
            key.as_bytes(),
            false,
        );
        info!(self.logger(), "ACK transfer to a script invoice completed");
        Ok(true)
    }

    /// NACK a transfer returned by [`Wallet::fetch_script_transfer`], e.g. because it isn't wanted
    /// anymore, and delete it from the proxy, so that the invoice can be paid again.
    ///
    /// Returns `false`, and changes nothing, if it's too late: the transfer is a donation, or the
    /// sender's proxy already has an ACK of it.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn nack_script_transfer(
        &self,
        online: Online,
        invoice: &ScriptInvoice,
        transfer: &ScriptTransfer,
    ) -> Result<bool, Error> {
        info!(self.logger(), "NACKing transfer to a script invoice...");
        self.check_online(online)?;
        let key = invoice
            .key
            .open(self, Role::Invoice, &invoice.recipient_id)?;
        transfer.verify(key.as_bytes())?;
        if transfer.donation {
            return Ok(false);
        }
        match self.sign_and_post_ack_with(
            &ProxyClient::with_timeout(&transfer.sender_proxy, SENDER_PROXY_TIMEOUT)?,
            &transfer.transfer_id,
            false,
            &transfer.consignment_hash,
            key.as_bytes(),
        ) {
            Ok(_) => {}
            Err(Error::ProxyCannotChange { .. } | Error::ProxyTxAlreadyReleased) => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
        Self::release_transfer_data(
            self.logger(),
            &transfer.proxy_url,
            &transfer.transfer_id,
            key.as_bytes(),
            true,
        );
        info!(self.logger(), "NACK transfer to a script invoice completed");
        Ok(true)
    }

    /// The TX released by the ACK, `None` if it isn't the one of the transfer.
    fn released_tx(
        &self,
        seed: &[u8; 32],
        transfer: &ScriptTransfer,
        signed_tx: &str,
        signed_tx_hash: &str,
    ) -> Result<Option<BdkTransaction>, Error> {
        let tx = general_purpose::STANDARD
            .decode(signed_tx)
            .ok()
            .and_then(|raw| {
                self.decrypt_blob_with_shared_key(
                    raw,
                    Encryption::Required,
                    seed,
                    &transfer.sender_pubkey,
                    signed_tx_hash,
                )
                .ok()
            })
            .and_then(|bytes| {
                bdk_wallet::bitcoin::consensus::encode::deserialize::<BdkTransaction>(&bytes).ok()
            })
            .filter(|tx| tx.compute_txid().to_string() == transfer.txid);
        if tx.is_none() {
            warn!(
                self.logger(),
                "Ignoring an invalid released TX for {}", transfer.txid
            );
        }
        Ok(tx)
    }

    /// The signed TX the consignment of a donation carries.
    fn donated_tx(&self, transfer: &ScriptTransfer) -> Result<BdkTransaction, Error> {
        let bytes = general_purpose::STANDARD
            .decode(&transfer.consignment)
            .map_err(|_| Error::InvalidConsignment)?;
        let consignment = RgbTransfer::load(&bytes[..]).map_err(|_| Error::InvalidConsignment)?;
        consignment
            .bundles
            .iter()
            .find(|bundle| bundle.witness_id().to_string() == transfer.txid)
            .and_then(|bundle| Self::donation_signed_tx(&bundle.tx))
            .ok_or(Error::InvalidConsignment)
    }
}
