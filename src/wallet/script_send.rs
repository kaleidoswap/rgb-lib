//! Paying a regular RGB invoice from a script that isn't one of the wallet's (e.g. an HTLC).
//!
//! The counterpart of [`super::script_receive`]. The wallet colors the spend with
//! [`Wallet::psbt_op_prepare_with_expiry`], as for any other PSBT operation; this module takes it
//! to a wallet that only knows how to be paid by invoice:
//!
//! 1. [`Wallet::script_payment`] checks the invoice and gives the output to pay and the blinding of
//!    the seal on it, to be used as the `static_blinding` of the coloring;
//! 2. once the TX is signed by whoever holds the script's keys, [`Wallet::post_script_payment`]
//!    sends the consignment. The TX stays on the sender's proxy until the recipient ACKs;
//! 3. [`Wallet::script_payment_ack`] tells the recipient's answer. On an ACK the TX can be
//!    broadcast, and the recipient may do it too;
//! 4. [`Wallet::revoke_script_payment`] attempts to withdraw the TX. Only a confirmed revocation
//!    rules out the recipient obtaining it from the proxy.
//!
//! Nothing is saved to the wallet DB, besides the PSBT operation: the caller keeps the
//! [`ScriptPayment`] and the signed TX.

use super::online::{
    WalletOnline, check_operation_expiration, clean_ack_signed, get_ack_signed,
    invoice_expiration_margin, sender_proxy_retention_grace,
};
use super::rust_only::ExpectedTransfer;
use super::script_key::{Role, ScriptKey};
use super::*;

/// The payment of an RGB invoice, created by [`Wallet::script_payment`].
///
/// Save this handle with the application state. Resuming requires the original wallet
/// directory or a wallet backup taken after the first script invoice or payment.
/// The wallet stores a local proxy key in `script_proxy.key`. Unix builds enforce
/// owner-only access. On other platforms, restrict the wallet and restore directories
/// to the wallet account before use. For example, on Windows use a private directory
/// with an inheritable ACL. The library does not configure or verify Windows ACLs.
#[derive(Clone, Serialize, Deserialize)]
pub struct ScriptPayment {
    /// The (witness) recipient ID of the invoice.
    pub recipient_id: String,
    /// ID of the asset to pay.
    pub asset_id: String,
    /// Amount to pay.
    pub amount: u64,
    /// Blinding of the seal on the output paying the recipient, who derives the same one.
    pub blinding: u64,
    /// UNIX timestamp after which the recipient can no longer ACK the payment. One that did may
    /// retrieve the TX until the deadline [`Wallet::post_script_payment`] returns.
    pub expiration_timestamp: u64,
    recipient_pubkey: [u8; 32],
    encryption: Encryption,
    transport_endpoints: Vec<String>,
    key: ScriptKey,
}

impl fmt::Debug for ScriptPayment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptPayment")
            .field("recipient_id", &self.recipient_id)
            .field("asset_id", &self.asset_id)
            .field("amount", &self.amount)
            .field("expiration_timestamp", &self.expiration_timestamp)
            .finish_non_exhaustive()
    }
}

impl ScriptPayment {
    /// The script the invoice wants to be paid on.
    pub fn script_pubkey(&self) -> Result<ScriptBuf, Error> {
        script_buf_from_recipient_id(self.recipient_id.clone())?.ok_or(Error::InvalidRecipientID)
    }

    fn sender_key(&self, wallet: &Wallet) -> Result<ed25519_dalek::SigningKey, Error> {
        self.key.open(wallet, Role::Payment, &self.recipient_id)
    }

    fn recipient(&self, vout: u32, amount_sat: u64) -> LocalRecipient {
        LocalRecipient {
            recipient_id: self.recipient_id.clone(),
            local_recipient_data: LocalRecipientData::Witness(LocalWitnessData {
                amount_sat,
                blinding: Some(self.blinding),
                vout,
            }),
            assignment: Assignment::Fungible(self.amount),
            transport_endpoints: self
                .transport_endpoints
                .iter()
                .map(|endpoint| LocalTransportEndpoint {
                    transport_type: TransportType::JsonRpc,
                    endpoint: endpoint.clone(),
                    used: false,
                    usable: true,
                })
                .collect(),
            public_key: self.recipient_pubkey.to_vec(),
            encryption: self.encryption,
            invoice_expiration: None,
        }
    }

    pub(crate) fn transfer_id(&self) -> String {
        let invoice_id = invoice_id(&self.recipient_id, &hex::encode(self.recipient_pubkey));
        transfer_id(&invoice_id, &hex::encode(self.key.public_key))
    }
}

/// The recipient's answer to a [`ScriptPayment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptPaymentAck {
    /// No answer yet.
    Waiting,
    /// The recipient has validated the consignment and can obtain the TX: broadcast it.
    Acked,
    /// The recipient refuses the payment: [revoke](Wallet::revoke_script_payment) it.
    Nacked,
    /// The sender's proxy doesn't know the payment: it was never posted or its data is lost, in
    /// which case the recipient may have obtained the TX.
    Unknown,
}

/// The outcome of [`Wallet::revoke_script_payment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptPaymentRevocation {
    /// The recipient can no longer obtain the TX: the operation can be aborted.
    Revoked,
    /// The recipient already obtained the TX and may broadcast it.
    Released,
    /// The sender's proxy doesn't know the payment, see [`ScriptPaymentAck::Unknown`].
    Unknown,
}

/// Check the actual final scripts, including the wallet's fee inputs, using the
/// prevouts committed to by the saved PSBT. Never trust a pre-filled final field.
fn verify_script_payment_inputs(colored_psbt: &str, tx: &BdkTransaction) -> Result<(), Error> {
    let invalid = || Error::InvalidPsbt {
        details: s!("missing prevout or invalid final script for script payment"),
    };
    let mut psbt = Psbt::from_str(colored_psbt).map_err(|_| invalid())?;
    if tx.input.is_empty() || tx.input.len() != psbt.inputs.len() {
        return Err(invalid());
    }
    for (input, txin) in psbt.inputs.iter_mut().zip(&tx.input) {
        if txin.script_sig.is_empty() && txin.witness.is_empty() {
            return Err(invalid());
        }
        // Check the output index before passing a non-witness UTXO to the interpreter.
        if input.witness_utxo.is_none() {
            let prevout = txin.previous_output;
            let prev = input.non_witness_utxo.as_ref().ok_or_else(invalid)?;
            if prev.compute_txid() != prevout.txid
                || prev.output.get(prevout.vout as usize).is_none()
            {
                return Err(invalid());
            }
        }
        input.final_script_sig = Some(txin.script_sig.clone());
        input.final_script_witness = Some(txin.witness.clone());
    }
    bdk_wallet::miniscript::psbt::interpreter_check(&psbt, &Secp256k1::verification_only())
        .map_err(|_| invalid())
}

impl Wallet {
    /// Check an invoice that has to be paid exactly `expected`, of a fungible amount, from a
    /// script. It must be a witness one, so that the output to pay is known before coloring.
    ///
    /// The recipient can ACK until `expiration_timestamp`, which has to be at least 10 minutes
    /// before the invoice's. The invoice names the proxies to post the consignment to: only the ones in
    /// `recipient_proxies` (transport endpoints, e.g. `rpcs://host/json-rpc`) are ever contacted
    /// and an invoice with none of them is refused.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn script_payment(
        &self,
        invoice: &str,
        expected: &ExpectedTransfer,
        expiration_timestamp: u64,
        recipient_proxies: &[String],
    ) -> Result<ScriptPayment, Error> {
        let Assignment::Fungible(amount @ 1..) = expected.assignment else {
            return Err(Error::InvalidAssignment);
        };
        let data = Invoice::new(invoice.to_string())?.invoice_data();
        let contract_id = |asset_id: &str| {
            ContractId::from_str(asset_id).map_err(|_| Error::AssetNotFound {
                asset_id: asset_id.to_string(),
            })
        };
        let asset = contract_id(&expected.asset_id)?;
        if let Some(asset_id) = &data.asset_id
            && contract_id(asset_id)? != asset
        {
            return Err(Error::AssetNotFound {
                asset_id: asset_id.clone(),
            });
        }
        if data
            .asset_schema
            .is_some_and(|schema| schema != expected.asset_schema)
            || !(data.assignment == Assignment::Any || data.assignment == expected.assignment)
        {
            return Err(Error::InvalidAssignment);
        }
        if data.network != self.bitcoin_network() {
            return Err(Error::InvalidInvoice {
                details: s!("the invoice is for another network"),
            });
        }
        if script_buf_from_recipient_id(data.recipient_id.clone())?.is_none() {
            return Err(Error::InvalidInvoice {
                details: s!("only an invoice paid on a witness output is supported"),
            });
        }
        let recipient_pubkey: [u8; 32] = data
            .public_key
            .as_deref()
            .and_then(|key| hex::decode(key).ok())
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| Error::InvalidInvoice {
                details: s!("missing or invalid recipient public key"),
            })?;

        let expiration =
            i64::try_from(expiration_timestamp).map_err(|_| Error::InvalidExpiration)?;
        check_operation_expiration(expiration)?;
        let margin = u64::from(invoice_expiration_margin());
        if data
            .expiration_timestamp
            .is_none_or(|invoice| expiration_timestamp + margin > invoice)
        {
            return Err(Error::InvalidExpiration);
        }

        let accepted = self.convert_transport_endpoints(recipient_proxies)?;
        // an endpoint that isn't accepted doesn't matter if another one is
        let transport_endpoints: Vec<String> = data
            .transport_endpoints
            .iter()
            .filter_map(|endpoint| self.convert_transport_endpoint_url(endpoint).ok())
            .filter(|endpoint| accepted.contains(endpoint))
            .collect();
        if transport_endpoints.is_empty() {
            return Err(Error::InvalidTransportEndpoints {
                details: s!("the invoice names no accepted proxy"),
            });
        }

        let (key, secret_key) = ScriptKey::new(self, Role::Payment, &data.recipient_id)?;
        let derived = derive_shared(&secret_key, &verifying_key_from_bytes(&recipient_pubkey)?)?;
        Ok(ScriptPayment {
            recipient_id: data.recipient_id,
            asset_id: asset.to_string(),
            amount,
            blinding: derived.seal_blinding,
            expiration_timestamp,
            recipient_pubkey,
            encryption: data.encryption,
            transport_endpoints,
            key,
        })
    }

    /// Leave the signed TX of a PSBT operation on the sender's proxy, for the recipient to obtain
    /// it with its ACK, and post the consignment.
    ///
    /// Save the signed TX first: posting again (e.g. after a crash or an error) completes the
    /// payment only with the same one. Whatever the error, the recipient may have got the
    /// consignment: before giving the payment up, [revoke](Wallet::revoke_script_payment) it. Until
    /// then the operation can't be aborted.
    ///
    /// Inputs must preserve the prepared txid and have final scripts verifiable by
    /// Miniscript against the prevouts supplied at preparation. This does not check
    /// chain state, relay policy or whether a timelock has matured.
    ///
    /// Returns the UNIX timestamp until which a recipient that ACKed may retrieve the TX.
    /// The operation has to expire at least 5 minutes after it. A recipient holding the TX
    /// may still broadcast it after either deadline.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn post_script_payment(
        &self,
        online: Online,
        payment: &ScriptPayment,
        operation_id: &str,
        signed_tx: &BdkTransaction,
        sender_proxy: &str,
    ) -> Result<u64, Error> {
        info!(self.logger(), "Posting script payment...");
        self.check_online(online)?;
        let txid = signed_tx.compute_txid().to_string();
        let (operation, fascia) = self.psbt_op_with_fascia_by_txid(&txid)?;
        if operation.operation_id != operation_id
            || operation.status != rust_only::PsbtOperationStatus::Prepared
        {
            return Err(Error::InvalidPsbtOperationStatus {
                details: format!("operation {operation_id} is not the prepared one of TX {txid}"),
            });
        }
        verify_script_payment_inputs(&operation.colored_psbt, signed_tx)?;
        let script_pubkey = payment.script_pubkey()?;
        let vout = match operation.allocations.as_slice() {
            [allocation]
                if allocation.asset_id == payment.asset_id
                    && allocation.assignment == Assignment::Fungible(payment.amount) =>
            {
                allocation.vout
            }
            _ => None,
        };
        let Some((vout, output)) = vout
            .and_then(|vout| {
                signed_tx
                    .output
                    .get(vout as usize)
                    .map(|output| (vout, output))
            })
            .filter(|(_, output)| output.script_pubkey == script_pubkey)
        else {
            return Err(Error::InvalidColoringInfo {
                details: s!("the operation doesn't pay the invoice"),
            });
        };

        let sender_sk = payment.sender_key(self)?;
        let sender_pubkey = hex::encode(sender_sk.verifying_key().to_bytes());
        let recipient_vk = verifying_key_from_bytes(&payment.recipient_pubkey)?;
        let derived = derive_shared(&sender_sk, &recipient_vk)?;
        // The single allocation above must use the exact seal the recipient will derive.
        // Recreating a ScriptPayment for the same invoice generates a new sender key.
        let seal = GraphSeal::with_blinded_vout(vout, derived.seal_blinding);
        if payment.blinding != derived.seal_blinding
            || !fascia
                .bundles()
                .values()
                .flat_map(|bundle| bundle.known_transitions.iter())
                .flat_map(|known| known.transition.assignments.values())
                .flat_map(|assigns| assigns.as_fungible())
                .any(|assignment| assignment.revealed_seal() == Some(seal))
        {
            return Err(Error::InvalidColoringInfo {
                details: s!("the operation doesn't use the payment's seal blinding"),
            });
        }
        let consignment = self.psbt_op_consignment(operation_id, &payment.asset_id)?;
        let consignment_hash = hex::encode(sha256_digest(&consignment));
        let tx_bytes = bdk_wallet::bitcoin::consensus::encode::serialize(signed_tx);
        let tx_hash = sha256_digest(&tx_bytes);
        let signed_tx_hash = hex::encode(tx_hash);
        let transfer_data = HashMap::from([(
            payment.transfer_id(),
            AckTransferData {
                recipient_pk: hex::encode(payment.recipient_pubkey),
                consignment_hash: consignment_hash.clone(),
                signed_tx: general_purpose::STANDARD.encode(encrypt_blob(
                    &tx_bytes,
                    &derived.sym_key,
                    &tx_hash,
                )?),
            },
        )]);
        let expiration = payment.expiration_timestamp.to_string();
        let sender_proxy_url = self.convert_transport_endpoint_url(sender_proxy)?;
        // only needed by proxies with proxy-level authentication enabled
        let signature = self.online_data().as_ref().and_then(|online_data| {
            online_data.proxy_auth_signature(
                &sender_proxy_url,
                &prepare_ack_auth_message(
                    &sender_pubkey,
                    &expiration,
                    &signed_tx_hash,
                    &transfer_data,
                ),
            )
        });
        let retention_deadline = payment
            .expiration_timestamp
            .saturating_add(u64::from(sender_proxy_retention_grace(&sender_proxy_url)?));
        // Reserve this payment before uploading the TX. A lost prepare response
        // still needs ack.clean, but the consignment cannot have been sent yet.
        let mut posted = rust_only::PsbtOpPosted {
            transfer_id: payment.transfer_id(),
            proxy_url: sender_proxy_url.clone(),
            deadline: retention_deadline,
            preparing: true,
            released: false,
        };
        self.psbt_op_mark_posted(operation_id, posted.clone())?;
        let prepared = ProxyClient::new(&sender_proxy_url)?.prepare_ack(
            transfer_data,
            &expiration,
            &signed_tx_hash,
            &sender_pubkey,
            signature,
        )?;
        if let Some(err) = prepared.error {
            return Err(map_proxy_error(err));
        }

        // The proxy returns false for a successful, idempotent retry.
        if prepared.result.is_none() {
            return Err(Error::Proxy {
                details: s!("ack.prepare not confirmed"),
            });
        }

        let transfer_dir = tempfile::tempdir()?;
        fs::write(
            self.get_send_consignment_path_impl(transfer_dir.path()),
            &consignment,
        )?;
        let medias = {
            let txn = self.database().begin_transaction()?;
            let asset =
                txn.get_asset(payment.asset_id.clone())?
                    .ok_or_else(|| Error::AssetNotFound {
                        asset_id: payment.asset_id.clone(),
                    })?;
            self.get_asset_medias(&txn, asset.media_idx, None)?
        };
        // Persist the point of no return before the first possible delivery.
        posted.preparing = false;
        self.psbt_op_mark_posted(operation_id, posted)?;
        self.post_transfer_data(
            &mut vec![payment.recipient(vout, output.value.to_sat())],
            transfer_dir.path().to_path_buf(),
            medias,
            &sender_sk,
            &sender_pubkey,
            Some(sender_proxy),
            &consignment_hash,
            false,
            &mut false,
        )?;
        info!(self.logger(), "Post script payment completed");
        Ok(retention_deadline)
    }

    /// Ask the sender's proxy for the recipient's answer to a posted payment.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn script_payment_ack(
        &self,
        online: Online,
        payment: &ScriptPayment,
        operation_id: &str,
        sender_proxy: &str,
    ) -> Result<ScriptPaymentAck, Error> {
        self.check_online(online)?;
        let consignment = self.psbt_op_consignment(operation_id, &payment.asset_id)?;
        let consignment_hash = hex::encode(sha256_digest(&consignment));
        let transfer_id = payment.transfer_id();
        let sender_proxy_url = self.convert_transport_endpoint_url(sender_proxy)?;
        let client = ProxyClient::new(&sender_proxy_url)?;
        let res = get_ack_signed(
            &client,
            std::slice::from_ref(&transfer_id),
            &payment.sender_key(self)?,
        )?;
        if let Some(err) = res.error {
            return match map_proxy_error(err) {
                Error::OperationNotFound => Ok(ScriptPaymentAck::Unknown),
                e => Err(e),
            };
        }
        let res = res.result.ok_or_else(|| Error::Proxy {
            details: s!("missing ack.get result"),
        })?;
        let Some(ack) = res.acks.get(&transfer_id).copied() else {
            return Ok(ScriptPaymentAck::Waiting);
        };
        let recipient_vk = verifying_key_from_bytes(&payment.recipient_pubkey)?;
        let digest = Self::ack_digest(&transfer_id, ack, &consignment_hash);
        let signed = res
            .signatures
            .as_ref()
            .and_then(|signatures| signatures.get(&transfer_id))
            .and_then(|signature| signature.as_deref())
            .and_then(|signature| hex::decode(signature).ok())
            .is_some_and(|signature| verify_ed25519(&recipient_vk, &digest, &signature));
        if !signed {
            return Err(Error::InvalidContentSignature);
        }
        Ok(if ack {
            self.psbt_op_mark_released(operation_id, &transfer_id, &sender_proxy_url)?;
            ScriptPaymentAck::Acked
        } else {
            ScriptPaymentAck::Nacked
        })
    }

    /// Withdraw the signed TX of a posted payment from the sender's proxy.
    ///
    /// A posted payment remains protected until the proxy confirms revocation or a conflicting
    /// spend confirms and the retention period ends. A proxy that forgot the payment can't tell
    /// whether the TX was released. Always spend the same script output to pay again so only one
    /// of the payments can confirm.
    ///
    /// <div class="warning">This method is meant for special usage on HTLC outpoints</div>
    pub fn revoke_script_payment(
        &self,
        online: Online,
        payment: &ScriptPayment,
        operation_id: &str,
        sender_proxy: &str,
    ) -> Result<ScriptPaymentRevocation, Error> {
        info!(self.logger(), "Revoking script payment...");
        self.check_online(online)?;
        let sender_proxy_url = self.convert_transport_endpoint_url(sender_proxy)?;
        let transfer_id = payment.transfer_id();
        let (txid, posted) = self.psbt_op_posted(operation_id)?;
        if posted.as_ref().is_some_and(|posted| {
            posted.transfer_id != transfer_id || posted.proxy_url != sender_proxy_url
        }) {
            return Err(Error::InvalidPsbtOperationStatus {
                details: format!("operation {operation_id} is posted for another payment"),
            });
        }
        if posted.as_ref().is_some_and(|posted| posted.released) {
            return Ok(ScriptPaymentRevocation::Released);
        }
        let client = ProxyClient::new(&sender_proxy_url)?;
        match clean_ack_signed(
            &client,
            std::slice::from_ref(&transfer_id),
            &payment.sender_key(self)?,
        )? {
            CleanAckOutcome::Revoked => {}
            CleanAckOutcome::Released => {
                self.psbt_op_mark_released(operation_id, &transfer_id, &sender_proxy_url)?;
                return Ok(ScriptPaymentRevocation::Released);
            }
            // the proxy forgot it: the recipient may have got the TX before
            CleanAckOutcome::Unknown => {
                if self.indexer().get_tx_confirmations(&txid)?.is_some() {
                    return Ok(ScriptPaymentRevocation::Released);
                }
                // Only a first attempt interrupted before delivery can be
                // cleared on an explicit "not found". A transport error propagates.
                if posted.is_some_and(|p| !p.preparing) {
                    return Ok(ScriptPaymentRevocation::Unknown);
                }
            }
        }
        self.psbt_op_clear_posted(operation_id)?;
        info!(self.logger(), "Revoke script payment completed");
        Ok(ScriptPaymentRevocation::Revoked)
    }
}
