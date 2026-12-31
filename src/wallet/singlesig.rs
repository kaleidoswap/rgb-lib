//! RGB singlesig wallet module.
//!
//! This module defines the methods of the [`Wallet`] structure.

#[cfg(feature = "_online")]
use super::offline::{
    SWAP_ACCEPTED_FILE, SWAP_BROADCAST_FILE, SWAP_CANCELLED_EXTENSION, SWAP_COMPLETION_FILE,
    SWAP_INVALIDATION_FILE, SWAP_OFFER_FILE, SWAP_OUTGOING_FILE, SWAP_PROPOSAL_FILE,
    SWAP_REQUEST_FILE, SwapDirection, SwapInvalidationState, SwapOutgoingState, swap_build_psbt,
    swap_consignment_dir, swap_ensure_lock_time_current, swap_ensure_not_expired,
    swap_ensure_state_matches, swap_extra_funded_by, swap_input_to_outpoint, swap_invalid,
    swap_is_bare_offer, swap_load_state, swap_mpc_entropy, swap_random_blinding,
    swap_require_rgb_destination, swap_restore_input_metadata, swap_save_state,
    swap_side_rgb_output_cost, swap_state_path, swap_tx_fee, swap_validate_extra_outputs,
    swap_validate_legs, swap_validate_proposal_psbt, swap_write_state,
};
#[cfg(feature = "_online")]
use super::online::{
    SwapRgbSend, swap_accept_transfer_from_file, swap_color_rgb_leg, swap_emit_asset_history,
    swap_ensure_inputs_confirmed, swap_ensure_inputs_foreign, swap_ensure_inputs_unspent,
    swap_finalize_psbt, swap_finalize_psbt_required, swap_import_asset_history,
    swap_input_rgb_amounts, swap_prepare_rgb_leg, swap_select_inputs, swap_sign_psbt,
    swap_stage_rgb_leg, swap_validate_fascia_received_leg, swap_validate_received_swap_leg,
    swap_validate_received_transfer, swap_write_consignment_to_file,
};
use super::*;
#[cfg(feature = "postgres")]
use crate::database::operations::DbOperation;
#[cfg(feature = "_online")]
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};

/// Max size, in bytes, of a contract consignment file accepted by
/// [`import_contract`](Wallet::import_contract), so that a hostile one, which could be arbitrarily
/// big, is refused before being loaded into memory and validated. The current schemas allow a
/// genesis of about 8MB (IFA), so this covers them with room for bigger future ones.
pub(crate) const MAX_CONTRACT_SIZE: u64 = 16 * 1024 * 1024;

/// Keys for the singlesig wallet.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "camel_case", serde(rename_all = "camelCase"))]
pub struct SinglesigKeys {
    /// Wallet account-level xPub for the vanilla side of the wallet
    pub account_xpub_vanilla: String,
    /// Wallet account-level xPub for the colored side of the wallet
    pub account_xpub_colored: String,
    /// Keychain index for the vanilla-side of the wallet (default: 0)
    #[serde(deserialize_with = "from_str_or_number_optional")]
    pub vanilla_keychain: Option<u8>,
    /// Wallet master fingerprint
    pub master_fingerprint: String,
    /// Wallet mnemonic phrase
    pub mnemonic: Option<String>,
    /// Witness version these keys were derived with
    #[serde(default)]
    pub witness_version: WitnessVersion,
}

impl SinglesigKeys {
    pub(crate) fn build_descriptors(
        &self,
        bitcoin_network: &BitcoinNetwork,
    ) -> Result<(WalletDescriptors, bool), Error> {
        let network_kind = bitcoin_network.network_kind();
        let xpub_rgb = str_to_xpub(&self.account_xpub_colored, &network_kind)?;
        let xpub_btc = str_to_xpub(&self.account_xpub_vanilla, &network_kind)?;
        Ok(if let Some(mnemonic) = &self.mnemonic {
            let descs = get_descriptors(
                bitcoin_network,
                mnemonic,
                self.vanilla_keychain,
                &xpub_btc,
                &xpub_rgb,
                self.witness_version,
            )?;
            // check master fingerprint derived from mnemonic matches provided one
            let mnemonic = Mnemonic::parse_in(Language::English, mnemonic)?;
            let master_xprv = Xpriv::new_master(*bitcoin_network, &mnemonic.to_seed("")).unwrap();
            let master_xpub = Xpub::from_priv(&Secp256k1::new(), &master_xprv);
            let master_fp = master_xpub.fingerprint();
            if master_fp
                != Fingerprint::from_str(&self.master_fingerprint)
                    .map_err(|_| Error::InvalidFingerprint)?
            {
                return Err(Error::FingerprintMismatch);
            }
            (descs, false)
        } else {
            let descs = get_descriptors_from_xpubs(
                bitcoin_network,
                &self.master_fingerprint,
                &xpub_rgb,
                &xpub_btc,
                self.vanilla_keychain,
                self.witness_version,
            )?;
            (descs, true)
        })
    }

    /// Create a new [`SinglesigKeys`] from a [`Keys`] object.
    pub fn from_keys(keys: &Keys, vanilla_keychain: Option<u8>) -> Self {
        Self {
            account_xpub_vanilla: keys.account_xpub_vanilla.clone(),
            account_xpub_colored: keys.account_xpub_colored.clone(),
            vanilla_keychain,
            master_fingerprint: keys.master_fingerprint.clone(),
            mnemonic: Some(keys.mnemonic.clone()),
            witness_version: keys.witness_version,
        }
    }

    /// Create a new [`SinglesigKeys`] from a [`Keys`] object without a mnemonic.
    pub fn from_keys_no_mnemonic(keys: &Keys, vanilla_keychain: Option<u8>) -> Self {
        Self {
            account_xpub_vanilla: keys.account_xpub_vanilla.clone(),
            account_xpub_colored: keys.account_xpub_colored.clone(),
            vanilla_keychain,
            master_fingerprint: keys.master_fingerprint.clone(),
            mnemonic: None,
            witness_version: keys.witness_version,
        }
    }
}

/// An RGB singlesig wallet.
///
/// Can be obtained with the [`Wallet::new`] method.
pub struct Wallet {
    // state shared with the multisig wallet (data, logger, DB, BDK wallet, online data)
    pub(crate) internals: WalletInternals,
    // keys the wallet was created with, the mnemonic is missing for a watch-only wallet
    pub(crate) keys: SinglesigKeys,
    // colored and vanilla signers, empty for a watch-only wallet
    signers: [SignersContainer; 2],
}

impl WalletCore for Wallet {
    fn internals(&self) -> &WalletInternals {
        &self.internals
    }

    fn internals_mut(&mut self) -> &mut WalletInternals {
        &mut self.internals
    }
}

impl WalletBackup for Wallet {}

impl WalletOffline for Wallet {}

#[cfg(feature = "_online")]
impl WalletOnline for Wallet {
    fn heal_psbt_ops_after_failed_transfers(&self) -> Result<bool, Error> {
        self.psbt_op_heal_failed()
    }

    fn psbt_op_live_broadcast_blocks_fail(
        &self,
        batch_transfer: &DbBatchTransfer,
    ) -> Result<bool, Error> {
        self.psbt_op_has_live_broadcast(batch_transfer)
    }

    fn wallet_specific_consistency_checks(&mut self, txn: &DbTxn) -> Result<(), Error> {
        self.sync_wallet(
            txn,
            SyncOptions {
                keychain: SyncKeychain::Colored,
                strategy: SyncStrategy::FullScan,
            },
            false,
        )?;
        self.sync_wallet(
            txn,
            SyncOptions {
                keychain: SyncKeychain::Vanilla {
                    lookback: self.vanilla_sync_lookback(),
                },
                strategy: SyncStrategy::FullScan,
            },
            false,
        )?;
        let bdk_utxos: Vec<String> = self
            .bdk_wallet()
            .list_unspent()
            .map(|u| u.outpoint.to_string())
            .collect();
        let bdk_utxos: HashSet<String> = HashSet::from_iter(bdk_utxos);
        let db_utxos: Vec<String> = txn
            .iter_txos()?
            .into_iter()
            .filter(|t| !t.spent && t.exists)
            .map(|u| u.outpoint().to_string())
            .collect();
        let db_utxos: HashSet<String> = HashSet::from_iter(db_utxos);
        // the TX of an outgoing transfer waiting for the counterparty may have been broadcast by
        // a recipient, which leaves its inputs unspent in the DB until the next refresh
        let waiting_counterparty_txids: HashSet<String> = txn
            .iter_batch_transfers()?
            .into_iter()
            .filter(|bt| !bt.incoming && bt.status == TransferStatus::WaitingCounterparty)
            .filter_map(|bt| bt.txid)
            .collect();
        let spent_by_own_transfers: HashSet<String> = self
            .bdk_wallet()
            .transactions()
            .filter(|wallet_tx| {
                waiting_counterparty_txids.contains(&wallet_tx.tx_node.txid.to_string())
            })
            .flat_map(|wallet_tx| {
                wallet_tx
                    .tx_node
                    .tx
                    .input
                    .iter()
                    .map(|i| i.previous_output.to_string())
                    .collect::<Vec<String>>()
            })
            .collect();
        let diff: Vec<&String> = db_utxos
            .difference(&bdk_utxos)
            .filter(|o| !spent_by_own_transfers.contains(*o))
            .collect();
        if !diff.is_empty() {
            return Err(Error::Inconsistency {
                details: format!("spent bitcoins with another wallet: {diff:?}"),
            });
        }
        Ok(())
    }
}

/// Common offline APIs of the wallet.
impl RgbWalletOpsOffline for Wallet {}

/// Common online APIs of the wallet.
#[cfg(feature = "_online")]
impl RgbWalletOpsOnline for Wallet {}

/// Offline APIs of the wallet.
impl Wallet {
    /// Create a new RGB singlesig wallet based on the provided [`WalletData`] and
    /// [`SinglesigKeys`].
    ///
    /// Returns [`Error::WalletAlreadyOpen`] if another instance owns the directory.
    /// Returns [`Error::WalletRestoreIncomplete`] if an interrupted restore needs to be retried.
    pub fn new(wallet_data: WalletData, keys: SinglesigKeys) -> Result<Self, Error> {
        let db_config = DatabaseConfig::without_settings(wallet_data.database_type)?;
        Self::new_with_db(wallet_data, keys, db_config)
    }

    fn new_with_db(
        wallet_data: WalletData,
        keys: SinglesigKeys,
        db_config: DatabaseConfig,
    ) -> Result<Self, Error> {
        let descriptors = keys.build_descriptors(&wallet_data.bitcoin_network)?;
        if wallet_data.max_allocations_per_utxo == 0 {
            return Err(Error::NoMaxAllocationsPerUtxo);
        }
        let (wallet_dir, directory_lock) =
            lock_wallet_dir(&wallet_data.data_dir, &keys.master_fingerprint, true)?;
        Self::new_locked(
            wallet_data,
            keys,
            wallet_dir,
            directory_lock,
            descriptors,
            db_config,
        )
    }

    fn new_locked(
        wallet_data: WalletData,
        keys: SinglesigKeys,
        wallet_dir: PathBuf,
        directory_lock: fs::File,
        descriptors: (WalletDescriptors, bool),
        db_config: DatabaseConfig,
    ) -> Result<Self, Error> {
        let wdata = wallet_data.clone();

        // wallet keys
        let (descs, watch_only) = descriptors;

        // wallet directory and file logging setup
        let (logger, _logger_guard) = setup_new_wallet(&wallet_data, &wallet_dir)?;

        // reject settings the wallet wasn't created with before any of them reaches the database
        WalletManifest::check_settings_unchanged(&wallet_dir, &wallet_data, &keys)?;
        // address reuse can only be turned on when the wallet is created: an existing wallet without
        // a manifest (from before manifest support) was created without it
        if !WalletManifest::exists(&wallet_dir) && db_exists(&wallet_dir) {
            for (setting, value) in [
                ("address_reuse_vanilla", wdata.address_reuse_vanilla),
                (
                    "address_reuse_colored_auto",
                    wdata.address_reuse_colored_auto,
                ),
            ] {
                if value {
                    return Err(Error::WalletSettingMismatch {
                        setting: setting.to_string(),
                        expected: format!("{:?}", false),
                        provided: format!("{:?}", true),
                    });
                }
            }
        }

        // setup rgb-lib DB
        let database = db_config.setup(
            &wallet_dir,
            &WalletManifest::new(&wallet_data, &keys),
            &logger,
        )?;
        // the manifest may just have been taken from the database
        #[cfg(feature = "postgres")]
        if database.stores_files() {
            WalletManifest::check_settings_unchanged(&wallet_dir, &wallet_data, &keys)?;
        }

        // setup the BDK wallet, persisting its data inside the rgb-lib DB
        let bdk_wallet = setup_bdk(
            &database,
            &wallet_dir,
            descs.colored.clone(),
            descs.vanilla.clone(),
            wdata.bitcoin_network,
        )?;

        // migrate any legacy filesystem RGB data into the DB (one-time, no-op otherwise)
        migrate_rgb_fs_to_db(&wallet_dir, &database)?;

        // keep the signing keys outside the BDK wallet
        let signers = if watch_only {
            Default::default()
        } else {
            let network_kind = wdata.bitcoin_network.network_kind();
            let secp = bdk_wallet.secp_ctx();
            let build_signers = |desc: &str, keychain| -> Result<SignersContainer, Error> {
                let (_, keymap) = desc
                    .into_wallet_descriptor(secp, network_kind)
                    .map_err(InternalError::from)?;
                Ok(SignersContainer::build(
                    keymap,
                    bdk_wallet.public_descriptor(keychain),
                    secp,
                ))
            };
            [
                build_signers(&descs.colored, KeychainKind::External)?,
                build_signers(&descs.vanilla, KeychainKind::Internal)?,
            ]
        };

        // setup RGB
        setup_rgb(
            &database,
            wdata.supported_schemas,
            wdata.bitcoin_network,
            wdata.allow_reckless_schemas,
            &logger,
        )?;

        // persist the settings needed to load the wallet back
        WalletManifest::new(&wallet_data, &keys).write(&wallet_dir)?;
        database.flush_files()?;

        info!(logger, "New wallet completed");
        Ok(Self {
            internals: WalletInternals {
                wallet_data,
                logger,
                _logger_guard,
                database: Arc::new(database),
                wallet_dir,
                bdk_wallet,
                bdk_pending: Arc::new(Mutex::new(ChangeSet::default())),
                #[cfg(feature = "_online")]
                online_data: None,
                #[cfg(feature = "vss")]
                vss_client: None,
                _directory_lock: directory_lock,
            },
            keys,
            signers,
        })
    }

    /// Load an existing RGB singlesig wallet, identified by its master fingerprint, from the
    /// wallet directory inside `data_dir`.
    ///
    /// The settings are read back from the manifest that [`Wallet::new`] wrote in the wallet
    /// directory, so they don't need to be supplied again. Pass the `mnemonic` to load a wallet
    /// able to sign, or `None` to load it in watch-only mode.
    ///
    /// Wallets created before manifest support, or never opened with [`Wallet::new`] since, have
    /// no manifest and cannot be loaded; call [`Wallet::new`] once to write one.
    ///
    /// The directory is locked before checking the manifest. If the directory exists, this may
    /// create a persistent `wallet.lock` file even when loading fails.
    ///
    /// Returns [`Error::WalletAlreadyOpen`] if another instance owns the directory.
    /// Returns [`Error::WalletRestoreIncomplete`] if an interrupted restore needs to be retried.
    pub fn load(
        data_dir: &str,
        master_fingerprint: &str,
        mnemonic: Option<String>,
    ) -> Result<Self, Error> {
        let (wallet_dir, directory_lock) = lock_wallet_dir(data_dir, master_fingerprint, false)?;
        let manifest = WalletManifest::read(&wallet_dir)?;
        // a manifest reached via a renamed wallet directory would make `new` set up a second,
        // unrelated wallet at the fingerprint the manifest names
        if manifest.master_fingerprint != master_fingerprint {
            return Err(Error::FingerprintMismatch);
        }
        let db_config = DatabaseConfig::without_settings(manifest.database_type)?;
        let (wallet_data, keys) = manifest.into_parts(data_dir.to_string(), mnemonic);
        let descriptors = keys.build_descriptors(&wallet_data.bitcoin_network)?;
        Self::new_locked(
            wallet_data,
            keys,
            wallet_dir,
            directory_lock,
            descriptors,
            db_config,
        )
    }

    /// Initialize a PostgreSQL database for the singlesig wallet described by `wallet_data` and
    /// `keys`, whose `database_type` must be [`DatabaseType::Postgres`].
    ///
    /// This creates the wallet's tables and records the wallet's identity (bitcoin network, master
    /// fingerprint and account xpubs) in the database, which [`Wallet::new_postgres`] and
    /// [`Wallet::load_postgres`] then check. Opening a wallet never initializes a database, so
    /// this must be called once, before the wallet is first opened.
    ///
    /// The wallet directory isn't touched.
    ///
    /// Returns [`Error::DatabaseAlreadyInitialized`] if the database already holds this wallet,
    /// leaving it unchanged, or a mismatch error ([`Error::FingerprintMismatch`],
    /// [`Error::BitcoinNetworkMismatch`] or [`Error::WalletSettingMismatch`]) if it holds another
    /// one. An initialization that was interrupted is completed.
    #[cfg(feature = "postgres")]
    pub fn create_postgres_store(
        wallet_data: &WalletData,
        keys: &SinglesigKeys,
        config: &PostgresConfig,
    ) -> Result<(), Error> {
        Self::require_postgres(wallet_data.database_type)?;
        keys.build_descriptors(&wallet_data.bitcoin_network)?;
        if wallet_data.max_allocations_per_utxo == 0 {
            return Err(Error::NoMaxAllocationsPerUtxo);
        }
        crate::database::postgres::create_store(config, &WalletManifest::new(wallet_data, keys))
    }

    /// Open the singlesig wallet described by `wallet_data` and `keys`, whose data is in the
    /// PostgreSQL database reached with `config`. The `database_type` of `wallet_data` must be
    /// [`DatabaseType::Postgres`].
    ///
    /// This works as [`Wallet::new`] does, except that the database must have been initialized
    /// for this wallet by [`Wallet::create_postgres_store`]: the identity recorded there is checked
    /// before the database is used, and its schema is then brought up to date.
    ///
    /// Returns [`Error::DatabaseNotInitialized`] if the database holds no wallet, or a mismatch
    /// error ([`Error::FingerprintMismatch`], [`Error::BitcoinNetworkMismatch`] or
    /// [`Error::WalletSettingMismatch`]) if it holds another one, in both cases leaving it
    /// unchanged. A wallet created on SQLite isn't opened on PostgreSQL, and vice versa: that
    /// fails with [`Error::WalletSettingMismatch`] for the `database_type` setting.
    #[cfg(feature = "postgres")]
    pub fn new_postgres(
        wallet_data: WalletData,
        keys: SinglesigKeys,
        config: PostgresConfig,
    ) -> Result<Self, Error> {
        Self::require_postgres(wallet_data.database_type)?;
        Self::new_with_db(wallet_data, keys, DatabaseConfig::Postgres(config))
    }

    /// Load an existing singlesig wallet whose data is in the PostgreSQL database reached with
    /// `config`, as [`Wallet::load`] does for one in SQLite.
    ///
    /// The checks of [`Wallet::new_postgres`] apply.
    #[cfg(feature = "postgres")]
    pub fn load_postgres(
        data_dir: &str,
        master_fingerprint: &str,
        mnemonic: Option<String>,
        config: PostgresConfig,
    ) -> Result<Self, Error> {
        // a wallet created on SQLite is refused before reaching the database
        let local_dir = Path::new(data_dir).join(master_fingerprint);
        let on_sqlite = db_exists(&local_dir)
            || (WalletManifest::exists(&local_dir)
                && WalletManifest::read(&local_dir)?.database_type == DatabaseType::Sqlite);
        if on_sqlite {
            return Err(Error::WalletSettingMismatch {
                setting: s!("database_type"),
                expected: format!("{:?}", DatabaseType::Sqlite),
                provided: format!("{:?}", DatabaseType::Postgres),
            });
        }
        let manifest = crate::database::postgres::read_manifest(&config, master_fingerprint)?;
        let (wallet_data, keys) = manifest.into_parts(data_dir.to_string(), mnemonic);
        Self::new_with_db(wallet_data, keys, DatabaseConfig::Postgres(config))
    }

    /// Take the PostgreSQL database of the wallet with the given fingerprint over from the instance
    /// using it, so that the wallet can be opened here.
    ///
    /// Only one instance of a wallet can use its database: opening another one fails with
    /// [`Error::WalletLeaseHeld`] until the first is closed or, if its host is lost, about a minute
    /// later. This is to avoid that wait, or to stop an instance that can't be closed. From then on
    /// that instance can't change anything in the database and its methods fail with
    /// [`Error::WalletLeaseLost`]. An operation it was in the middle of may have to be resumed (see
    /// [`list_interrupted_operations`](Wallet::list_interrupted_operations)).
    ///
    /// Returns [`Error::DatabaseNotInitialized`] if the database holds no wallet and
    /// [`Error::FingerprintMismatch`] if it holds another one.
    #[cfg(feature = "postgres")]
    pub fn take_over_postgres_store(
        master_fingerprint: &str,
        config: &PostgresConfig,
    ) -> Result<(), Error> {
        crate::database::postgres::take_over_store(config, master_fingerprint)
    }

    /// Export the wallet with the given fingerprint from its PostgreSQL database to a new file at
    /// `export_path`, encrypted with `password`.
    ///
    /// The export is a consistent snapshot of everything the database holds, so the wallet can be
    /// in use in the meantime, by this or another host. It doesn't include the mnemonic. Nothing is
    /// recorded in the wallet, whose [`backup_info`](Wallet::backup_info) doesn't take exports into
    /// account.
    ///
    /// Returns [`Error::DatabaseNotInitialized`] if the database holds no wallet,
    /// [`Error::FingerprintMismatch`] if it holds another one and [`Error::FileAlreadyExists`] if
    /// there's a file at `export_path`.
    #[cfg(feature = "postgres")]
    pub fn export_postgres_store(
        master_fingerprint: &str,
        config: &PostgresConfig,
        export_path: &str,
        password: &str,
    ) -> Result<(), Error> {
        crate::database::export::export_store(
            config,
            master_fingerprint,
            Path::new(export_path),
            password,
            Default::default(),
        )
    }

    /// Import the wallet with the given fingerprint from a file written by
    /// [`Wallet::export_postgres_store`] into an empty PostgreSQL database. The wallet can then be
    /// opened with [`Wallet::load_postgres`], from an empty wallet directory too.
    ///
    /// Either the whole wallet is imported or nothing is. An export made by an earlier version of
    /// rgb-lib is brought up to date.
    ///
    /// **Never use a wallet from two databases**: nothing can detect it, and the two would spend
    /// the same UTXOs and lose assets. Before opening an imported wallet, make sure that the
    /// database it was exported from is not used anymore. As with any backup, what happened after
    /// the export is not in it: transfers made since then are unknown to the imported wallet, which
    /// can lead to a loss of assets too.
    ///
    /// Returns [`Error::DatabaseAlreadyInitialized`] if the database holds a wallet,
    /// [`Error::DatabaseNotEmpty`] if it holds anything else, [`Error::FingerprintMismatch`] if the
    /// export is of another wallet, [`Error::UnsupportedBackupVersion`] if it was made by a later
    /// version of rgb-lib, [`Error::WrongPassword`] if it can't be decrypted and
    /// [`Error::InvalidPostgresExport`] if it's damaged.
    #[cfg(feature = "postgres")]
    pub fn import_postgres_store(
        master_fingerprint: &str,
        config: &PostgresConfig,
        export_path: &str,
        password: &str,
    ) -> Result<(), Error> {
        crate::database::export::import_store(
            config,
            master_fingerprint,
            Path::new(export_path),
            password,
        )
    }

    #[cfg(feature = "postgres")]
    fn require_postgres(database_type: DatabaseType) -> Result<(), Error> {
        if database_type != DatabaseType::Postgres {
            return Err(Error::UnsupportedDatabaseOperation {
                details: s!("the wallet data must have the Postgres database type"),
            });
        }
        Ok(())
    }

    /// Return the bitcoin keys of the wallet.
    pub fn get_keys(&self) -> SinglesigKeys {
        self.keys.clone()
    }

    /// Return the descriptors of the wallet.
    pub fn get_descriptors(&self) -> WalletDescriptors {
        self.keys
            .build_descriptors(&self.internals.wallet_data.bitcoin_network)
            .expect("already succeeded at wallet creation")
            .0
    }

    pub(crate) fn sign_psbt_impl(
        &self,
        psbt: &mut Psbt,
        sign_options: Option<SignOptions>,
    ) -> Result<(), Error> {
        let sign_options = sign_options.unwrap_or_default();
        let [colored, vanilla] = &self.signers;
        self.bdk_wallet()
            .sign_with_signers(psbt, &[colored, vanilla], sign_options)
            .map_err(InternalError::from)?;
        Ok(())
    }

    /// Sign a PSBT, optionally providing BDK sign options.
    pub fn sign_psbt(
        &self,
        unsigned_psbt: String,
        sign_options: Option<SignOptions>,
    ) -> Result<String, Error> {
        info!(self.logger(), "Signing PSBT...");
        let mut psbt = Psbt::from_str(&unsigned_psbt)?;
        self.sign_psbt_impl(&mut psbt, sign_options)?;
        info!(self.logger(), "Sign PSBT completed");
        Ok(psbt.to_string())
    }

    /// Return a new Bitcoin address from the vanilla wallet, or always the same one if the wallet
    /// reuses its vanilla address (see [`WalletData::address_reuse_vanilla`]).
    pub fn get_address(&mut self) -> Result<String, Error> {
        info!(self.logger(), "Getting address...");
        let address = self.get_output_address(KeychainKind::Internal)?;
        let txn = self.database().begin_transaction()?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Get address completed");
        Ok(address.to_string())
    }

    /// List the pending vanilla transactions that have reserved TXOs in the wallet.
    ///
    /// A vanilla transaction becomes "pending" when the caller invokes a vanilla `_begin` method
    #[cfg_attr(
        feature = "_online",
        doc = "(e.g. [`send_btc_begin`](Wallet::send_btc_begin))"
    )]
    #[cfg_attr(not(feature = "_online"), doc = "(e.g. `send_btc_begin`)")]
    /// with `dry_run = false`. The reserved
    /// TXOs are freed when the matching `_end` method is called or via
    /// [`abort_pending_vanilla_tx`](Wallet::abort_pending_vanilla_tx).
    pub fn list_pending_vanilla_txs(&self) -> Result<Vec<PendingVanillaTx>, Error> {
        info!(self.logger(), "Listing pending vanilla TXs...");
        let txn = self.database().begin_transaction()?;
        let reserved_idxs: Vec<i32> = txn
            .iter_reserved_txos()?
            .into_iter()
            .filter_map(|r| r.reserved_for_vanilla)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let result = if reserved_idxs.is_empty() {
            vec![]
        } else {
            txn.get_wallet_transactions_by_idxs(&reserved_idxs)?
                .into_iter()
                .map(|wt| PendingVanillaTx {
                    txid: wt.txid,
                    r#type: wt.r#type,
                })
                .collect()
        };
        txn.commit()?;
        info!(self.logger(), "List pending vanilla TXs completed");
        Ok(result)
    }

    /// Return the operation with the given ID, which an application can store to link its own
    /// records to it.
    ///
    /// Operations are deleted along with their transfer (see
    /// [`delete_transfers`](Wallet::delete_transfers)) or when aborted (see
    /// [`abort_pending_vanilla_tx`](Wallet::abort_pending_vanilla_tx)). An
    /// [`Error::UnknownWalletOperation`] is returned if there's none.
    ///
    /// Only available if the wallet is stored in PostgreSQL.
    #[cfg(feature = "postgres")]
    pub fn get_wallet_operation(&self, operation_id: String) -> Result<WalletOperation, Error> {
        info!(self.logger(), "Getting operation {operation_id}...");
        let txn = self.database().begin_transaction()?;
        let operation = self.get_db_operation(&txn, &operation_id)?.operation;
        txn.commit()?;
        info!(self.logger(), "Get operation completed");
        Ok(operation)
    }

    /// List the operations of the wallet, oldest first.
    ///
    /// To find the ID of an operation just begun or completed, look for its
    /// [`batch_transfer_idx`](WalletOperation::batch_transfer_idx) or
    /// [`txid`](WalletOperation::txid).
    ///
    /// Only available if the wallet is stored in PostgreSQL.
    #[cfg(feature = "postgres")]
    pub fn list_wallet_operations(&self) -> Result<Vec<WalletOperation>, Error> {
        info!(self.logger(), "Listing operations...");
        self.require_operations()?;
        let txn = self.database().begin_transaction()?;
        let operations = txn.get_operations(None)?;
        txn.commit()?;
        info!(self.logger(), "List operations completed");
        Ok(operations.into_iter().map(|o| o.operation).collect())
    }

    /// List the operations that the wallet was ending when it stopped, e.g. as its host or the
    /// connection to the database was lost.
    ///
    /// They have to be checked after opening the wallet and before retrying a method that returned
    /// an error, as calling it again would start another operation while the interrupted one may
    /// have been broadcast. Complete them with `resume_wallet_operation`.
    ///
    /// Only available if the wallet is stored in PostgreSQL.
    #[cfg(feature = "postgres")]
    pub fn list_interrupted_operations(&self) -> Result<Vec<WalletOperation>, Error> {
        let mut operations = self.list_wallet_operations()?;
        operations.retain(|o| o.interrupted);
        Ok(operations)
    }

    #[cfg(feature = "postgres")]
    fn require_operations(&self) -> Result<(), Error> {
        if !self.database().stores_files() {
            return Err(Error::UnsupportedDatabaseOperation {
                details: s!("operations are only recorded for wallets stored in PostgreSQL"),
            });
        }
        Ok(())
    }

    #[cfg(feature = "postgres")]
    fn get_db_operation(&self, txn: &DbTxn, operation_id: &str) -> Result<DbOperation, Error> {
        self.require_operations()?;
        txn.get_operations(Some(operation_id))?
            .pop()
            .ok_or_else(|| Error::UnknownWalletOperation {
                operation_id: operation_id.to_string(),
            })
    }

    /// Abort a pending vanilla transaction, releasing the TXOs it reserved.
    ///
    /// Errors with [`Error::CannotAbortPendingVanillaTx`] if no pending vanilla transaction with
    /// the given `txid` is found (e.g. because it was never created by the wallet, was already
    /// aborted or has been broadcast).
    pub fn abort_pending_vanilla_tx(&self, txid: String) -> Result<(), Error> {
        info!(self.logger(), "Aborting pending vanilla TX {}...", txid);
        let txn = self.database().begin_transaction()?;
        let (wt, reservations) = txn
            .get_wallet_transaction_with_reserved_txos_by_txid(&txid)?
            .ok_or(Error::CannotAbortPendingVanillaTx)?;
        if reservations.is_empty() {
            return Err(Error::CannotAbortPendingVanillaTx);
        }
        // interrupted while being broadcast: it may be on the network
        #[cfg(feature = "postgres")]
        if self.database().get_broadcast(&txid)? == OperationBroadcast::Attempted {
            return Err(Error::CannotAbortPendingVanillaTx);
        }
        txn.del_wallet_transaction(wt.idx)?; // relies on cascade to delete reserved txos
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        self.trigger_auto_backup();
        info!(self.logger(), "Abort pending vanilla TX completed");
        Ok(())
    }

    /// Import the RGB contract (no bundles, as exported by
    /// [`export_contract`](Wallet::export_contract)) at the provided `contract_path`, making it
    /// known to the wallet, with no allocations.
    ///
    /// The consignment is validated and its contract must not be already known to the wallet. A
    /// file that isn't a contract consignment is refused with [`Error::InvalidContract`], one
    /// larger than 16MB with [`Error::FileTooLarge`].
    ///
    /// Media of the contract is taken from the files already present in the wallet media directory,
    /// falling back to the provided `media_file_paths` (matched by content hash). A contract
    /// defining media that is neither already present nor provided cannot be imported.
    pub fn import_contract(
        &self,
        contract_path: String,
        media_file_paths: Vec<String>,
    ) -> Result<(), Error> {
        info!(self.logger(), "Importing contract...");
        let invalid_file_path = || Error::InvalidFilePath {
            file_path: contract_path.clone(),
        };
        // the size is checked on the opened file, which is then read only up to the max size
        let contract_file = fs::File::open(&contract_path).map_err(|_| invalid_file_path())?;
        let contract_file_metadata = contract_file.metadata()?;
        if !contract_file_metadata.is_file() {
            return Err(invalid_file_path());
        }
        if contract_file_metadata.len() > MAX_CONTRACT_SIZE {
            return Err(Error::FileTooLarge {
                file_path: contract_path,
                max_size: MAX_CONTRACT_SIZE,
            });
        }
        let contract = Contract::load(contract_file.take(MAX_CONTRACT_SIZE)).map_err(|_| {
            Error::InvalidContract {
                file_path: contract_path.clone(),
            }
        })?;
        let asset_id = contract.contract_id().to_string();
        let asset_schema: AssetSchema = contract.schema_id().try_into()?;
        self.check_schema_support(&asset_schema)?;

        let check_unknown = |txn: &DbTxn| match txn.get_asset(asset_id.clone())? {
            Some(_) => Err(Error::AssetAlreadyKnown {
                asset_id: asset_id.clone(),
            }),
            None => Ok(()),
        };
        // checked before validating, which can be slow, in its own transaction so that the DB isn't
        // blocked while validating
        let txn = self.database().begin_transaction()?;
        check_unknown(&txn)?;
        txn.commit()?;

        // a contract has no witnesses nor claims
        let validation_config = ValidationConfig {
            chain_net: self.chain_net(),
            ..Default::default()
        };
        let valid_contract = validate_consignment_internal(
            &contract,
            None,
            &DumbResolver,
            ClaimResolution::Resolver(None),
            &validation_config,
        )?;

        let txn = self.database().begin_transaction()?;
        // checked again, as the contract might have been imported while validating
        check_unknown(&txn)?;
        let mut stock = self.rgb_stock(&txn)?;
        let attachments = self.extract_attachments(&stock, &valid_contract, asset_schema)?;
        let Some(saved_media_paths) =
            self.save_provided_attachments(attachments, &media_file_paths)?
        else {
            return Err(Error::InvalidAttachments {
                details: s!("media defined by the contract was not provided"),
            });
        };
        // the media saved above is removed if the contract then cannot be saved
        let saved = self
            .save_new_asset_internal(&txn, &mut stock, asset_schema, valid_contract, None)
            .and_then(|_| self.update_backup_info(&txn, false))
            .and_then(|_| txn.commit());
        if let Err(e) = saved {
            self.discard_media_files(&saved_media_paths);
            return Err(e);
        }
        info!(self.logger(), "Import contract '{}' completed", asset_id);
        Ok(())
    }

    fn finalize_offline_issuance<T: IssuedAssetDetails>(
        &self,
        txn: &DbTxn,
        issue_data: &IssueData,
    ) -> Result<T, Error> {
        let mut stock = self.rgb_stock(txn)?;
        let asset = self.import_and_save_contract(txn, issue_data, &mut stock)?;
        T::from_issuance(txn, self, &asset, issue_data)
    }

    /// Issue a new RGB NIA asset with the provided `ticker`, `name`, `precision` and `amounts`,
    /// then return it.
    ///
    /// At least 1 amount needs to be provided and the sum of all amounts cannot exceed the maximum
    /// `u64` value.
    ///
    /// If `amounts` contains more than 1 element, each one will be issued as a separate allocation
    /// for the same asset (on a separate UTXO that needs to be already available).
    pub fn issue_asset_nia(
        &self,
        ticker: String,
        name: String,
        precision: u8,
        amounts: Vec<u64>,
    ) -> Result<AssetNIA, Error> {
        info!(self.logger(), "Issuing NIA...");
        let txn = self.database().begin_transaction()?;
        let issue_data = self.create_nia_contract(&txn, ticker, name, precision, amounts)?;
        let res = self.finalize_offline_issuance(&txn, &issue_data)?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        self.trigger_auto_backup();
        info!(self.logger(), "Issue asset NIA completed");
        Ok(res)
    }

    /// Issue a new RGB UDA asset with the provided `ticker`, `name`, optional `details` and
    /// `precision`, then return it.
    ///
    /// An optional `media_file_path` containing the path to a media file can be provided. Its hash
    /// and mime type will be encoded in the contract.
    ///
    /// An optional `attachments_file_paths` containing paths to extra media files can be provided.
    /// Their hash and mime type will be encoded in the contract.
    pub fn issue_asset_uda(
        &self,
        ticker: String,
        name: String,
        details: Option<String>,
        precision: u8,
        media_file_path: Option<String>,
        attachments_file_paths: Vec<String>,
    ) -> Result<AssetUDA, Error> {
        info!(self.logger(), "Issuing UDA...");
        let txn = self.database().begin_transaction()?;
        let issue_data = self.create_uda_contract(
            &txn,
            ticker,
            name,
            details,
            precision,
            media_file_path,
            attachments_file_paths,
        )?;
        let res = self.finalize_offline_issuance(&txn, &issue_data)?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        self.trigger_auto_backup();
        info!(self.logger(), "Issue asset UDA completed");
        Ok(res)
    }

    /// Issue a new RGB CFA asset with the provided `name`, optional `details`, `precision` and
    /// `amounts`, then return it.
    ///
    /// An optional `file_path` containing the path to a media file can be provided. Its hash and
    /// mime type will be encoded in the contract.
    ///
    /// At least 1 amount needs to be provided and the sum of all amounts cannot exceed the maximum
    /// `u64` value.
    ///
    /// If `amounts` contains more than 1 element, each one will be issued as a separate allocation
    /// for the same asset (on a separate UTXO that needs to be already available).
    pub fn issue_asset_cfa(
        &self,
        name: String,
        details: Option<String>,
        precision: u8,
        amounts: Vec<u64>,
        file_path: Option<String>,
    ) -> Result<AssetCFA, Error> {
        info!(self.logger(), "Issuing CFA...");
        let txn = self.database().begin_transaction()?;
        let issue_data =
            self.create_cfa_contract(&txn, name, details, precision, amounts, file_path)?;
        let res = self.finalize_offline_issuance(&txn, &issue_data)?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        self.trigger_auto_backup();
        info!(self.logger(), "Issue asset CFA completed");
        Ok(res)
    }

    /// Issue a new RGB IFA asset with the provided `ticker`, `name`, `precision`, `amounts` and
    /// `inflation_amounts`, then return it.
    ///
    /// The `ticker` is optional and, if provided, can contain any Unicode characters, up to 16.
    ///
    /// At least 1 amount needs to be provided and the sum of all amounts cannot exceed the maximum
    /// `u64` value.
    ///
    /// If `amounts` contains more than 1 element, each one will be issued as a separate allocation
    /// for the same asset (on a separate UTXO that needs to be already available).
    ///
    /// The `inflation_amounts` can be empty. If provided the sum of its elements plus the sum of
    /// `amounts` cannot exceed the maximum `u64` value.
    ///
    /// If `link_right` is true, a link right is issued, on a separate UTXO, which can be spent
    /// once to link to another contract (see
    #[cfg_attr(feature = "_online", doc = "[`link`](Wallet::link)).")]
    #[cfg_attr(not(feature = "_online"), doc = "`link`).")]
    ///
    /// The optional `linked_from_contract` is the ID of the contract this is linked from. The
    /// wallet needs to know it, to check it can link to the contract being issued: its schema
    /// needs to support links and it needs to be unlinked. Set `skip_contract_checks` to skip
    /// these checks and link from a contract the wallet cannot check, e.g. one it doesn't know.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_asset_ifa(
        &self,
        ticker: Option<String>,
        name: String,
        precision: u8,
        amounts: Vec<u64>,
        inflation_amounts: Vec<u64>,
        reject_list_url: Option<String>,
        link_right: bool,
        linked_from_contract: Option<String>,
        skip_contract_checks: bool,
    ) -> Result<AssetIFA, Error> {
        info!(self.logger(), "Issuing IFA...");
        let txn = self.database().begin_transaction()?;
        let issue_data = self.create_ifa_contract(
            &txn,
            ticker,
            name,
            precision,
            amounts,
            inflation_amounts,
            reject_list_url,
            link_right,
            linked_from_contract,
            skip_contract_checks,
        )?;
        let res = self.finalize_offline_issuance(&txn, &issue_data)?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        self.trigger_auto_backup();
        info!(self.logger(), "Issue asset IFA completed");
        Ok(res)
    }

    /// Issue a new RGB BFA asset with the provided `ticker`, `name` and `precision`, bridging the
    /// asset from the bridge contract at the provided `contract_address` on the EVM chain with
    /// the provided EIP-155 `chain_id`, then return it.
    ///
    /// The `ticker` is optional and, if provided, can contain any Unicode characters, up to 16.
    ///
    /// The initial supply is zero: assets enter circulation via mint operations (see
    #[cfg_attr(feature = "_online", doc = "[`mint_begin`](Wallet::mint_begin)),")]
    #[cfg_attr(not(feature = "_online"), doc = "`mint_begin`),")]
    /// backed by tokens locked on the bridge contract.
    ///
    /// The bridge location (chain ID and contract address) is committed in the asset's genesis
    /// and cannot be changed afterwards: mint operations and their validation use the EVM RPC
    /// endpoint configured for that chain (see
    #[cfg_attr(feature = "_online", doc = "[`OnlineOptions::evm_chains`]),")]
    #[cfg_attr(not(feature = "_online"), doc = "`OnlineOptions::evm_chains`),")]
    /// checking it is
    /// actually on it.
    ///
    /// If a `reject_list_address` is provided, the asset commits to the reject list kept by the
    /// `IRgbRejectList` contract at that address, on the same chain as the bridge. Transfers
    /// are then checked against it, which needs the same EVM RPC endpoint.
    ///
    /// At least 1 mint right needs to be requested via `mint_rights`. Each one will be issued
    /// as a separate allocation (on a separate UTXO that needs to be already available).
    ///
    /// If `link_right` is true, a link right is issued, on a separate UTXO, which can be spent
    /// once to link to another contract (see
    #[cfg_attr(feature = "_online", doc = "[`link`](Wallet::link)).")]
    #[cfg_attr(not(feature = "_online"), doc = "`link`).")]
    ///
    /// The optional `linked_from_contract` is the ID of the contract this is linked from. The
    /// wallet needs to know it, to check it can link to the contract being issued: its schema
    /// needs to support links and it needs to be unlinked. Set `skip_contract_checks` to skip
    /// these checks and link from a contract the wallet cannot check, e.g. one it doesn't know.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_asset_bfa(
        &self,
        ticker: Option<String>,
        name: String,
        precision: u8,
        mint_rights: u8,
        chain_id: u64,
        contract_address: String,
        reject_list_address: Option<String>,
        link_right: bool,
        linked_from_contract: Option<String>,
        skip_contract_checks: bool,
    ) -> Result<AssetBFA, Error> {
        info!(self.logger(), "Issuing BFA...");
        let txn = self.database().begin_transaction()?;
        let issue_data = self.create_bfa_contract(
            &txn,
            ticker,
            name,
            precision,
            mint_rights,
            chain_id,
            contract_address,
            reject_list_address,
            link_right,
            linked_from_contract,
            skip_contract_checks,
        )?;
        let res = self.finalize_offline_issuance(&txn, &issue_data)?;
        self.update_backup_info(&txn, false)?;
        txn.commit()?;
        info!(self.logger(), "Issue asset BFA completed");
        Ok(res)
    }

    /// Blind an UTXO to receive RGB assets and return the resulting [`ReceiveData`].
    ///
    /// An optional asset ID can be specified, which will be embedded in the invoice, resulting in
    /// the refusal of the transfer if the asset doesn't match.
    ///
    /// An optional amount can be specified, which will be embedded in the invoice. The received
    /// amount is checked according to the `receive_amount_policy` (see [`ReceiveAmountPolicy`]).
    /// Received assignments of a type other than the requested one are refused (unless
    /// [`Assignment::Any`] is requested).
    ///
    /// A UTXO holds at most one mint right of an asset: an invoice requesting one
    /// ([`Assignment::MintRight`]) blinds a UTXO that doesn't hold one and isn't due to receive
    /// one, and a transfer paying a mint right to a UTXO holding one (e.g. through an invoice
    /// requesting [`Assignment::Any`]) is refused.
    ///
    /// An expiration UTC timestamp must be specified, which will set the expiration of the
    /// invoice and the transfer. An expiration more than [`MAX_EXPIRATION_SECS`] in the future is
    /// refused.
    ///
    /// The `online` object is required when transport endpoints are provided, since the recipient
    /// ID is reserved on their proxies, and can be `None` for the out-of-band exchange.
    ///
    /// Each endpoint in the provided `transport_endpoints` list will be used as RGB data exchange
    /// medium. The list can contain at most 1 endpoint, as each proxy enforces the invoice `quota`
    /// on its own; strings specifying invalid endpoints will cause an error to be raised. A valid
    /// endpoint string encodes an
    /// [`RgbTransport`](https://docs.rs/rgb-invoicing/latest/rgbinvoice/enum.RgbTransport.html).
    /// At the moment the only supported variant is JsonRpc (e.g. `rpc://127.0.0.1` or
    /// `rpcs://example.com`).
    /// Providing an empty list selects the out-of-band exchange: the invoice carries no transport
    /// endpoints and the consignment and ACK are exchanged out-of-band (see
    #[cfg_attr(
        feature = "_online",
        doc = "[`provide_out_of_band_consignment`](Wallet::provide_out_of_band_consignment) and"
    )]
    #[cfg_attr(
        not(feature = "_online"),
        doc = "`provide_out_of_band_consignment` and"
    )]
    #[cfg_attr(
        feature = "_online",
        doc = "[`provide_out_of_band_ack`](Wallet::provide_out_of_band_ack)),"
    )]
    #[cfg_attr(not(feature = "_online"), doc = "`provide_out_of_band_ack`),")]
    /// without using automated
    /// transport endpoints.
    ///
    /// The `min_confirmations` number determines the minimum number of confirmations needed for
    /// the transaction anchoring the transfer for it to be considered final and move (while
    /// refreshing) to the [`TransferStatus::Settled`] status.
    ///
    /// An optional `quota` (default 1) sets the number of transfers the invoice can receive. A
    /// reusable invoice (quota greater than 1) requires transport endpoints. Each transfer received
    /// after the first one gets a transfer of its own, which is created when refreshing. The
    /// blinded UTXO keeps room for the transfers the invoice can still receive and cannot be spent
    /// until a transfer posted before the invoice expiration can no longer be downloaded (the
    /// expiration plus the longest retention grace among the proxies the invoice is reserved on).
    pub fn blind_receive(
        &mut self,
        online: Option<Online>,
        asset_id: Option<String>,
        assignment: Assignment,
        receive_amount_policy: ReceiveAmountPolicy,
        expiration_timestamp: u64,
        transport_endpoints: Vec<String>,
        min_confirmations: u8,
        encryption: Option<Encryption>,
        quota: Option<u32>,
    ) -> Result<ReceiveData, Error> {
        info!(
            self.logger(),
            "Receiving via blinded UTXO for asset '{:?}' with expiration '{}'...",
            asset_id,
            expiration_timestamp,
        );
        let txn = self.database().begin_transaction()?;
        let receive_data_internal = self.create_receive_data(
            &txn,
            online,
            asset_id,
            assignment,
            receive_amount_policy,
            expiration_timestamp as i64,
            transport_endpoints,
            RecipientType::Blind,
            encryption,
            quota.unwrap_or(1),
            None,
        )?;
        let batch_transfer_idx =
            self.store_receive_transfer(&txn, &receive_data_internal, min_confirmations)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Blind receive completed");
        Ok(ReceiveData {
            invoice: receive_data_internal.invoice_string,
            recipient_id: receive_data_internal.recipient_id,
            expiration_timestamp: receive_data_internal.expiration_timestamp as u64,
            batch_transfer_idx,
            public_key: hex::encode(&receive_data_internal.recipient_pubkey),
            address: receive_data_internal.address,
        })
    }

    /// Create an address to receive RGB assets and return the resulting [`ReceiveData`].
    ///
    /// An optional asset ID can be specified, which will be embedded in the invoice, resulting in
    /// the refusal of the transfer if the asset doesn't match.
    ///
    /// An optional amount can be specified, which will be embedded in the invoice. The received
    /// amount is checked according to the `receive_amount_policy` (see [`ReceiveAmountPolicy`]).
    /// Received assignments of a type other than the requested one are refused (unless
    /// [`Assignment::Any`] is requested).
    ///
    /// An expiration UTC timestamp must be specified, which will set the expiration of the
    /// invoice and the transfer. An expiration more than [`MAX_EXPIRATION_SECS`] in the future is
    /// refused.
    ///
    /// The `online` object is required when transport endpoints are provided, since the recipient
    /// ID is reserved on their proxies, and can be `None` for the out-of-band exchange.
    ///
    /// Each endpoint in the provided `transport_endpoints` list will be used as RGB data exchange
    /// medium. The list can contain at most 1 endpoint, as each proxy enforces the invoice `quota`
    /// on its own; strings specifying invalid endpoints will cause an error to be raised. A valid
    /// endpoint string encodes an
    /// [`RgbTransport`](https://docs.rs/rgb-invoicing/latest/rgbinvoice/enum.RgbTransport.html).
    /// At the moment the only supported variant is JsonRpc (e.g. `rpc://127.0.0.1` or
    /// `rpcs://example.com`).
    /// Providing an empty list selects the out-of-band exchange: the invoice carries no transport
    /// endpoints and the consignment and ACK are exchanged out-of-band (see
    #[cfg_attr(
        feature = "_online",
        doc = "[`provide_out_of_band_consignment`](Wallet::provide_out_of_band_consignment) and"
    )]
    #[cfg_attr(
        not(feature = "_online"),
        doc = "`provide_out_of_band_consignment` and"
    )]
    #[cfg_attr(
        feature = "_online",
        doc = "[`provide_out_of_band_ack`](Wallet::provide_out_of_band_ack)),"
    )]
    #[cfg_attr(not(feature = "_online"), doc = "`provide_out_of_band_ack`),")]
    /// without using automated
    /// transport endpoints.
    ///
    /// The `min_confirmations` number determines the minimum number of confirmations needed for
    /// the transaction anchoring the transfer for it to be considered final and move (while
    /// refreshing) to the [`TransferStatus::Settled`] status.
    ///
    /// An optional `quota` (default 1) sets the number of transfers the invoice can receive. A
    /// reusable invoice (quota greater than 1) requires transport endpoints. Each transfer received
    /// after the first one gets a transfer of its own, which is created when refreshing. Every
    /// transfer to a reusable invoice uses a different seal blinding, derived from the keys of the
    /// parties, which identifies the output paying it. The outputs paying a reusable invoice cannot
    /// be spent until the transfer each pays has been accepted.
    ///
    /// An optional `address` reuses an address paid by earlier witness receives (e.g. to give a
    /// user the same deposit address every time), instead of a new one. Its value is the
    /// [`ReceiveData::address`] of an earlier witness receive. The address must be a revealed
    /// address of the colored keychain and no earlier witness receive on it must have used the
    /// out-of-band exchange, otherwise an [`Error::CannotReuseAddress`] is returned. Reusing an
    /// address requires transport endpoints, otherwise an [`Error::UnsupportedAddressReuse`] is
    /// returned. Each transfer paying it uses a different seal blinding, derived from the keys of
    /// the parties, which identifies the output paying it. The invoices on the same address share
    /// its recipient ID, so a sender can't pay more than one of them in the same batch (it would
    /// get an [`Error::RecipientIDDuplicated`]).
    ///
    /// The wallet can't tell what a new output on a reused address carries until a transfer claims
    /// it, except for the outputs the wallet creates for itself, which are registered before being
    /// broadcast. Until then, the output can't be used in RGB operations: it can't receive
    /// allocations and RGB sends can't spend it. It stays like this while any receive on the
    /// address is pending, so an output no transfer claims (e.g. dust) is only released once no
    /// receive on the address is pending: an address that always has a pending receive can keep
    /// it unusable indefinitely. Reusing an address also links on-chain all the payments to it.
    pub fn witness_receive(
        &mut self,
        online: Option<Online>,
        asset_id: Option<String>,
        assignment: Assignment,
        receive_amount_policy: ReceiveAmountPolicy,
        expiration_timestamp: u64,
        transport_endpoints: Vec<String>,
        min_confirmations: u8,
        encryption: Option<Encryption>,
        quota: Option<u32>,
        address: Option<String>,
    ) -> Result<ReceiveData, Error> {
        info!(
            self.logger(),
            "Receiving via witness TX for asset '{:?}' with expiration '{}'...",
            asset_id,
            expiration_timestamp,
        );
        let txn = self.database().begin_transaction()?;
        let receive_data_internal = self.create_receive_data(
            &txn,
            online,
            asset_id,
            assignment,
            receive_amount_policy,
            expiration_timestamp as i64,
            transport_endpoints,
            RecipientType::Witness,
            encryption,
            quota.unwrap_or(1),
            address,
        )?;
        let batch_transfer_idx =
            self.store_receive_transfer(&txn, &receive_data_internal, min_confirmations)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Witness receive completed");
        Ok(ReceiveData {
            invoice: receive_data_internal.invoice_string,
            recipient_id: receive_data_internal.recipient_id,
            expiration_timestamp: receive_data_internal.expiration_timestamp as u64,
            batch_transfer_idx,
            public_key: hex::encode(&receive_data_internal.recipient_pubkey),
            address: receive_data_internal.address,
        })
    }
}

/// Online APIs of the wallet.
#[cfg(feature = "_online")]
impl Wallet {
    pub(crate) fn watch_only(&self) -> bool {
        self.keys.mnemonic.is_none()
    }

    /// The path of the fascia file of an operation that has been begun, `None` if as a dry run,
    /// which saves nothing.
    fn begun_fascia_path(&self, begin_operation_data: &BeginOperationData) -> Option<String> {
        begin_operation_data.batch_transfer_idx.map(|_| {
            let txid = begin_operation_data.psbt.unsigned_tx.compute_txid();
            self.get_transfer_dir(&txid.to_string())
                .join(FASCIA_FILE)
                .to_string_lossy()
                .to_string()
        })
    }

    fn check_xprv(&self) -> Result<(), Error> {
        if self.watch_only() {
            error!(self.logger(), "Invalid operation for a watch only wallet");
            return Err(Error::WatchOnly);
        }
        Ok(())
    }

    /// End an operation begun and signed in `txn`, committing it.
    ///
    /// If the database keeps track of the operations, the begun one is committed before ending it,
    /// so that it's known about should the wallet stop once its TX has been broadcast. If ending it
    /// fails it's then discarded, as rolling back would do, unless its TX may be on the network: it's
    /// left as interrupted then (see [`Wallet::list_interrupted_operations`]).
    fn end_begun<T>(
        &mut self,
        txn: DbTxn,
        signed_psbt: &Psbt,
        end: impl FnOnce(&mut Self, &DbTxn, &Psbt) -> Result<T, Error>,
    ) -> Result<T, Error> {
        #[cfg(feature = "postgres")]
        let tracked = self.database().stores_files();
        #[cfg(feature = "postgres")]
        let txn = if tracked {
            self.update_backup_info(&txn, false)?;
            self.persist_and_commit(txn)?;
            self.database().begin_transaction()?
        } else {
            txn
        };
        let res = end(self, &txn, signed_psbt).and_then(|res| {
            self.update_backup_info(&txn, false)?;
            Ok(res)
        });
        let res = match res {
            Ok(res) => self.persist_and_commit(txn).map(|()| res),
            Err(e) => {
                drop(txn);
                Err(e)
            }
        };
        #[cfg(feature = "postgres")]
        if tracked && res.is_err() {
            let txid = signed_psbt.unsigned_tx.compute_txid().to_string();
            if let Err(e) = self.discard_begun(&txid) {
                warn!(
                    self.logger(),
                    "Cannot discard the operation of TX {txid}: {e}"
                );
            }
        }
        res
    }

    /// Discard the operation with the given TXID, begun but not ended, unless its TX may be on the
    /// network.
    #[cfg(feature = "postgres")]
    fn discard_begun(&self, txid: &str) -> Result<(), Error> {
        if !matches!(
            self.database().get_broadcast(txid)?,
            OperationBroadcast::NotAttempted | OperationBroadcast::Rejected
        ) {
            warn!(
                self.logger(),
                "Interrupted while broadcasting TX {txid}: its operation has to be resumed"
            );
            return Ok(());
        }
        let txn = self.database().begin_transaction()?;
        if let Some((wallet_transaction, _)) =
            txn.get_wallet_transaction_with_reserved_txos_by_txid(txid)?
        {
            txn.del_wallet_transaction(wallet_transaction.idx)?;
        }
        if let Some(batch_transfer) = txn
            .get_batch_transfers_by_txid(txid)?
            .into_iter()
            .find(|b| !b.incoming && b.status == TransferStatus::Initiated)
        {
            let db_data = txn.get_db_data(true)?;
            self.delete_batch_transfer(
                &txn,
                &batch_transfer,
                &batch_transfer.get_asset_transfers(&db_data.asset_transfers),
                &db_data.colorings,
                &db_data.txos,
            )?;
        }
        self.update_backup_info(&txn, false)?;
        txn.commit()
    }

    /// Resume an operation that the wallet was ending when it stopped (see
    /// [`WalletOperation::interrupted`]), completing it with the transaction signed at the time.
    ///
    /// A transaction already on the network is not broadcast again.
    ///
    /// On-chain swaps and the operations prepared from an external PSBT are completed with their
    /// own methods instead: [`Error::WrongOperation`] is returned for these.
    ///
    /// Returns the operation as it is once resumed. One that wasn't interrupted is returned as it
    /// is, with nothing done.
    #[cfg(feature = "postgres")]
    pub fn resume_wallet_operation(
        &mut self,
        online: Online,
        operation_id: String,
    ) -> Result<WalletOperation, Error> {
        info!(self.logger(), "Resuming operation {operation_id}...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let DbOperation {
            operation,
            signed_tx,
        } = self.get_db_operation(&txn, &operation_id)?;
        if !operation.interrupted {
            return Ok(operation);
        }
        let txid = operation.txid.clone().ok_or_else(|| Error::Internal {
            details: s!("an interrupted operation has a TXID"),
        })?;
        let transfer_dir = self.get_transfer_dir(&txid);
        let is_transfer = operation.batch_transfer_idx.is_some();
        let (Some(psbt), true) = (
            &operation.psbt,
            !is_transfer || transfer_dir.join(TRANSFER_DATA_FILE).exists(),
        ) else {
            return Err(Error::WrongOperation { txid });
        };
        let tx: BdkTransaction =
            match signed_tx {
                Some(bytes) => bdk_wallet::bitcoin::consensus::encode::deserialize(&bytes)
                    .map_err(|e| Error::Database {
                        details: format!("invalid TX in the database: {e}"),
                    })?,
                None => self.get_signed_tx(&transfer_dir)?,
            };
        let mut psbt = Psbt::from_str(psbt)?;
        if tx.compute_txid() != psbt.unsigned_tx.compute_txid() {
            return Err(Error::Inconsistency {
                details: format!("the signed TX of operation {operation_id} is another one"),
            });
        }
        for (input, tx_input) in psbt.inputs.iter_mut().zip(&tx.input) {
            input.final_script_witness =
                (!tx_input.witness.is_empty()).then(|| tx_input.witness.clone());
            input.final_script_sig =
                (!tx_input.script_sig.is_empty()).then(|| tx_input.script_sig.clone());
        }

        match operation.vanilla_type {
            Some(WalletTransactionType::CreateUtxos) => {
                self.create_utxos_end_impl(&txn, &psbt)?;
            }
            Some(WalletTransactionType::Drain) => {
                self.drain_to_end_impl(&txn, &psbt)?;
            }
            Some(WalletTransactionType::SendBtc) => {
                self.send_btc_end_impl(&txn, &psbt)?;
            }
            None => {
                let (_, _, info, _) = self.get_transfer_end_data(&psbt)?;
                if info.is_operation(&TypeOfTransition::Transfer) {
                    self.send_end_impl(&txn, &psbt)?;
                } else if info.is_operation(&TypeOfTransition::Inflate) {
                    self.inflate_end_impl(&txn, &psbt)?;
                } else if info.is_operation(&TypeOfTransition::Burn) {
                    self.burn_end_impl(&txn, &psbt)?;
                } else if info.is_operation(&TypeOfTransition::Link) {
                    self.link_end_impl(&txn, &psbt)?;
                } else if info.is_operation(&TypeOfTransition::Mint) {
                    self.mint_end_impl(&txn, &psbt)?;
                } else {
                    return Err(Error::WrongOperation { txid });
                }
            }
        }
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();

        let operation = self.get_wallet_operation(operation_id)?;
        info!(self.logger(), "Resume operation completed");
        Ok(operation)
    }

    /// Create new UTXOs.
    ///
    /// This calls [`create_utxos_begin`](Wallet::create_utxos_begin), signs the resulting PSBT and
    /// finally calls [`create_utxos_end`](Wallet::create_utxos_end).
    ///
    /// A wallet with private keys is required.
    pub fn create_utxos(
        &mut self,
        online: Online,
        up_to: bool,
        num: Option<u8>,
        size: Option<u32>,
        fee_rate: u64,
        skip_sync: bool,
    ) -> Result<u8, Error> {
        info!(self.logger(), "Creating UTXOs...");
        self.check_xprv()?;
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut psbt =
            self.create_utxos_begin_impl(&txn, up_to, num, size, fee_rate, skip_sync, false, &[])?;
        self.sign_psbt_impl(&mut psbt, None)?;
        let res = self.end_begun(txn, &psbt, |wallet, txn, psbt| {
            wallet.create_utxos_end_impl(txn, psbt)
        })?;
        self.trigger_auto_backup();
        info!(self.logger(), "Create UTXOs completed");
        Ok(res)
    }

    /// Prepare the PSBT to create new UTXOs to hold RGB allocations with the provided `fee_rate`
    /// (in sat/vB).
    ///
    /// If `up_to` is false, just create the required UTXOs, if it is true, create as many UTXOs as
    /// needed to reach the requested number or return an error if none need to be created.
    ///
    /// Providing the optional `num` parameter requests that many UTXOs, if it's not specified the
    /// default number (5<!--UTXO_NUM-->) is used.
    ///
    /// Providing the optional `size` parameter requests that UTXOs be created of that size (in
    /// sats), if it's not specified the default one (1000<!--UTXO_SIZE-->) is used.
    ///
    /// If not enough bitcoin funds are available to create the requested (or default) number of
    /// UTXOs, the number is decremented by one until it is possible to complete the operation. If
    /// the number reaches zero, an error is returned.
    ///
    /// If `dry_run` is true nothing is saved: the selected vanilla TXOs are not reserved and the
    /// returned PSBT cannot be completed with [`create_utxos_end`](Wallet::create_utxos_end),
    /// which fails with [`Error::UnknownTransfer`]. It only tells that the operation can be
    /// prepared, and how (e.g. with which inputs and fee).
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`create_utxos_end`](Wallet::create_utxos_end) function.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed.
    pub fn create_utxos_begin(
        &mut self,
        online: Online,
        up_to: bool,
        num: Option<u8>,
        size: Option<u32>,
        fee_rate: u64,
        skip_sync: bool,
        dry_run: bool,
    ) -> Result<String, Error> {
        self.create_utxos_begin_excluding(
            online,
            up_to,
            num,
            size,
            fee_rate,
            skip_sync,
            dry_run,
            vec![],
        )
    }

    /// [`create_utxos_begin`](Wallet::create_utxos_begin) that never spends an outpoint in
    /// `exclude_outpoints`.
    ///
    /// The split is funded from every other vanilla UTXO the wallet hasn't reserved, so a caller
    /// keeping its own reservations (e.g. the inputs of in-flight swaps) can still create UTXOs
    /// while they are held. Outpoints the wallet doesn't own are ignored.
    ///
    /// Returns a PSBT ready to be signed.
    pub fn create_utxos_begin_excluding(
        &mut self,
        online: Online,
        up_to: bool,
        num: Option<u8>,
        size: Option<u32>,
        fee_rate: u64,
        skip_sync: bool,
        dry_run: bool,
        exclude_outpoints: Vec<Outpoint>,
    ) -> Result<String, Error> {
        info!(self.logger(), "Creating UTXOs (begin)...");
        self.check_online(online)?;
        let exclude = exclude_outpoints
            .iter()
            .map(BdkOutPoint::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let txn = self.database().begin_transaction()?;
        let res = self.create_utxos_begin_impl(
            &txn, up_to, num, size, fee_rate, skip_sync, dry_run, &exclude,
        )?;
        if !dry_run {
            self.update_backup_info(&txn, false)?;
        }
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Create UTXOs (begin) completed");
        Ok(res.to_string())
    }

    /// Broadcast the provided PSBT to create new UTXOs.
    ///
    /// The provided PSBT, prepared with the [`create_utxos_begin`](Wallet::create_utxos_begin)
    /// function, needs to have already been signed.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns the number of created UTXOs.
    pub fn create_utxos_end(&mut self, online: Online, signed_psbt: String) -> Result<u8, Error> {
        info!(self.logger(), "Creating UTXOs (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let res = self.create_utxos_end_impl(&txn, &psbt)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Create UTXOs (end) completed");
        Ok(res)
    }

    /// Return the existing or freshly generated wallet [`Online`] data.
    ///
    /// See [`OnlineOptions`] for details on the available options.
    pub fn go_online(&mut self, online_options: OnlineOptions) -> Result<Online, Error> {
        info!(self.logger(), "Going online...");
        let online = self.go_online_impl(&online_options)?;
        info!(self.logger(), "Go online completed");
        Ok(online)
    }

    /// Send bitcoin funds to the provided address.
    ///
    /// This calls [`drain_to_begin`](Wallet::drain_to_begin), signs the resulting PSBT and finally
    /// calls [`drain_to_end`](Wallet::drain_to_end).
    ///
    /// A wallet with private keys is required.
    pub fn drain_to(
        &mut self,
        online: Online,
        address: String,
        fee_rate: u64,
    ) -> Result<String, Error> {
        info!(self.logger(), "Draining to '{}'...", address);
        self.check_xprv()?;
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut psbt = self.drain_to_begin_impl(&txn, address, fee_rate, false)?;
        self.sign_psbt_impl(&mut psbt, None)?;
        let tx = self.end_begun(txn, &psbt, |wallet, txn, psbt| {
            wallet.drain_to_end_impl(txn, psbt)
        })?;
        self.trigger_auto_backup();
        info!(self.logger(), "Drain completed");
        Ok(tx.compute_txid().to_string())
    }

    /// Prepare the PSBT to send all bitcoin funds to the provided `address` with the provided
    /// `fee_rate` (in sat/vB).
    ///
    /// <div class="warning">Warning: draining all funds is a destructive and irreversible
    /// operation, only do this if you know what you're doing! After draining the wallet will not
    /// be usable anymore.</div>
    ///
    /// If `dry_run` is true nothing is saved: the selected vanilla TXOs are not reserved and the
    /// returned PSBT cannot be completed with [`drain_to_end`](Wallet::drain_to_end), which fails
    /// with [`Error::UnknownTransfer`]. It only tells that the operation can be prepared, and how
    /// (e.g. with which inputs and fee).
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`drain_to_end`](Wallet::drain_to_end) function.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed.
    pub fn drain_to_begin(
        &mut self,
        online: Online,
        address: String,
        fee_rate: u64,
        dry_run: bool,
    ) -> Result<String, Error> {
        info!(self.logger(), "Draining (begin) to '{}'...", address);
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let psbt = self.drain_to_begin_impl(&txn, address, fee_rate, dry_run)?;
        if !dry_run {
            self.update_backup_info(&txn, false)?;
        }
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Drain (begin) completed");
        Ok(psbt.to_string())
    }

    /// Broadcast the provided PSBT to send bitcoin funds.
    ///
    /// The provided PSBT, prepared with the [`drain_to_begin`](Wallet::drain_to_begin) function,
    /// needs to have already been signed.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns the TXID of the transaction that's been broadcast.
    pub fn drain_to_end(&mut self, online: Online, signed_psbt: String) -> Result<String, Error> {
        info!(self.logger(), "Draining (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let tx = self.drain_to_end_impl(&txn, &psbt)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Drain (end) completed");
        Ok(tx.compute_txid().to_string())
    }

    /// Send RGB assets.
    ///
    /// This calls [`send_begin`](Wallet::send_begin), signs the resulting PSBT and finally calls
    /// [`send_end`](Wallet::send_end).
    ///
    /// A wallet with private keys is required.
    pub fn send(
        &mut self,
        online: Online,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: Option<String>,
        lock_time: Option<u32>,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Sending to: {:?}...", recipient_map);
        self.check_xprv()?;
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut begin_op_data = self.send_begin_impl(
            &txn,
            recipient_map,
            donation,
            fee_rate,
            min_confirmations,
            Some(expiration_timestamp as i64),
            sender_transport_endpoint,
            false,
            lock_time,
            &[],
            &[],
        )?;
        self.sign_psbt_impl(&mut begin_op_data.psbt, None)?;
        let res = self.end_begun(txn, &begin_op_data.psbt, |wallet, txn, psbt| {
            wallet.send_end_impl(txn, psbt)
        })?;
        self.trigger_auto_backup();
        info!(self.logger(), "Send completed");
        Ok(res)
    }

    /// Prepare the PSBT to send RGB assets according to the given recipient map, with the provided
    /// `fee_rate` (in sat/vB).
    ///
    /// The `recipient_map` maps asset IDs to a vector of [`Recipient`]s. When multiple recipients
    /// are provided, a batch transfer will be performed, meaning a single Bitcoin transaction will
    /// be used to move all assets to the respective recipients. Each asset being sent will result
    /// in the creation of a single consignment, which will then be posted to the RGB proxy server
    /// for each of its recipients. A recipient with no transport endpoints uses the out-of-band
    /// exchange: its consignment is not posted anywhere and it doesn't need a public key, see
    /// [`provide_out_of_band_ack`](Wallet::provide_out_of_band_ack).
    ///
    /// Mint rights ([`Assignment::MintRight`] recipients) can be duplicated: a single mint right
    /// of the wallet is spent, however many of them are sent.
    ///
    /// The mint rights moved along by spending the UTXOs holding them go each to a UTXO without
    /// one, as a UTXO holds at most one mint right of an asset: the RGB change, if it can take it,
    /// otherwise another UTXO, erroring with [`Error::InsufficientAllocationSlots`] if none is
    /// available.
    ///
    /// If `donation` is true, the resulting transaction will be broadcast (by
    /// [`send_end`](Wallet::send_end)) as soon as it's ready, without the need for recipients to
    /// ACK the transfer.
    /// If `donation` is false, all recipients will need to ACK the transfer before the transaction
    /// is broadcast. Such a transfer cannot mix proxy and out-of-band recipients, as the sender
    /// proxy would release the signed transaction to the proxy recipients without waiting for the
    /// out-of-band ACKs: an [`Error::InvalidTransportEndpoints`] is returned if it does. This is a
    /// temporary limitation, which a future release is expected to lift.
    ///
    /// <div class="warning">Warning: donation transfers are less safe than standard transfers
    /// because the Bitcoin transaction is broadcast without confirmation that the recipients have
    /// successfully received and validated the consignment. This may result in irreversible asset
    /// loss. Standard transfers (<tt>donation</tt> set to false) are recommended for
    /// general-purpose payments.</div>
    ///
    /// The `min_confirmations` number determines the minimum number of confirmations needed for
    /// the transaction anchoring the transfer for it to be considered final and move (while
    /// refreshing) to the [`TransferStatus::Settled`] status.
    ///
    /// An expiration UTC timestamp must be specified, which will set the expiration of the
    /// transfer: once it passes, the sender will avoid broadcasting it even if a late ACK is
    /// received. It must be at least 5 minutes in the future, the clock skew the proxy tolerates
    /// on timestamps, so that it cannot already be past on the sender proxy's clock. For
    /// recipients with transport endpoints, it must also be at least 10 minutes (twice that
    /// tolerance) before the earliest of their invoice expirations, so the TX can only be released
    /// while they are still waiting for it, even with skewed clocks: their invoices therefore need
    /// at least 15 minutes left. It must not be more than [`MAX_EXPIRATION_SECS`] in the future.
    /// [`Error::InvalidExpiration`] is returned otherwise.
    ///
    /// The `sender_transport_endpoint` is the sender's own proxy, where recipients post their ACK
    /// and the signed transaction is released. It is required when at least one recipient has
    /// transport endpoints and can be `None` when every recipient uses the out-of-band exchange.
    ///
    /// If `dry_run` is true nothing is saved, neither to the wallet DB nor to the wallet
    /// directory: the operation is not persisted as [`TransferStatus::Initiated`] (the returned
    /// [`SendBeginResult::batch_transfer_idx`] is None, and so is the fascia path of the details),
    /// no TXO is reserved and the returned PSBT cannot be completed with
    /// [`send_end`](Wallet::send_end), which fails with [`Error::UnknownTransfer`]. It only tells
    /// that the operation can be prepared, and how (e.g. with which inputs and fee).
    ///
    /// This API requires to be online since it checks the validity and reachability of the
    /// transport endpoints.
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`send_end`](Wallet::send_end) function to complete the send operation.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed and operation details.
    pub fn send_begin(
        &mut self,
        online: Online,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: Option<String>,
        dry_run: bool,
        lock_time: Option<u32>,
    ) -> Result<SendBeginResult, Error> {
        self.send_begin_with_outpoints(
            online,
            recipient_map,
            donation,
            fee_rate,
            min_confirmations,
            expiration_timestamp,
            sender_transport_endpoint,
            dry_run,
            lock_time,
            vec![],
            vec![],
        )
    }

    /// [`send_begin`](Wallet::send_begin) that lets the caller choose the UTXOs to spend
    /// (`include_outpoints`) and keep others out of the send (`exclude_outpoints`). With both lists
    /// empty the UTXOs are selected as `send_begin` does.
    ///
    /// If `include_outpoints` is not empty, the send spends all the UTXOs in it and no other one
    /// holding allocations. UTXOs holding none can still be added to pay fees. The allocations of
    /// the included UTXOs that the send doesn't need are moved to the change. An
    /// [`Error::InvalidIncludedOutpoint`] is returned if one of them is unknown, can't be spent
    /// (e.g. as it's reserved by a pending operation) or is also excluded, and an
    /// [`Error::InsufficientAssignments`] if together they don't hold enough of an asset.
    ///
    /// The UTXOs in `exclude_outpoints` are left out of the whole selection: they are never asset
    /// inputs, extra inputs added to pay fees or destinations of the RGB change. Outpoints the
    /// wallet doesn't own are ignored. If the UTXOs left don't hold enough of an asset, an
    /// [`Error::InsufficientAssignments`] is returned.
    ///
    /// An [`Error::InvalidTxid`] is returned if an outpoint of either list is malformed.
    ///
    /// Returns a PSBT ready to be signed and operation details.
    pub fn send_begin_with_outpoints(
        &mut self,
        online: Online,
        recipient_map: HashMap<String, Vec<Recipient>>,
        donation: bool,
        fee_rate: u64,
        min_confirmations: u8,
        expiration_timestamp: u64,
        sender_transport_endpoint: Option<String>,
        dry_run: bool,
        lock_time: Option<u32>,
        include_outpoints: Vec<Outpoint>,
        exclude_outpoints: Vec<Outpoint>,
    ) -> Result<SendBeginResult, Error> {
        info!(self.logger(), "Sending (begin) to: {:?}...", recipient_map);
        self.check_online(online)?;
        // spell the outpoints as the wallet stores them, refusing malformed ones
        let normalize = |outpoints: Vec<Outpoint>| {
            outpoints
                .iter()
                .map(|o| BdkOutPoint::try_from(o).map(Outpoint::from))
                .collect::<Result<Vec<_>, _>>()
        };
        let include = normalize(include_outpoints)?;
        let exclude = normalize(exclude_outpoints)?;
        let txn = self.database().begin_transaction()?;
        let begin_op_data = self.send_begin_impl(
            &txn,
            recipient_map,
            donation,
            fee_rate,
            min_confirmations,
            Some(expiration_timestamp as i64),
            sender_transport_endpoint,
            dry_run,
            lock_time,
            &include,
            &exclude,
        )?;
        if !dry_run {
            self.update_backup_info(&txn, false)?;
        }
        self.persist_and_commit(txn)?;
        if !dry_run {
            self.trigger_auto_backup();
        }
        info!(self.logger(), "Send (begin) completed");
        Ok(SendBeginResult {
            psbt: begin_op_data.psbt.to_string(),
            batch_transfer_idx: begin_op_data.batch_transfer_idx,
            details: SendDetails {
                fascia_path: self.begun_fascia_path(&begin_op_data),
                min_confirmations,
                entropy: begin_op_data.info_batch_transfer.entropy,
                is_donation: donation,
            },
        })
    }

    /// Complete the send operation by saving the PSBT to disk, POSTing consignments to the RGB
    /// proxy server, saving the transfer to DB and broadcasting the provided PSBT, if appropriate.
    ///
    /// The provided PSBT, prepared with the [`send_begin`](Wallet::send_begin) function, needs to
    /// have already been signed.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// If a consignment cannot be posted, the error telling why is returned and the sender proxy
    /// is asked to revoke the signed transaction. Once that's done the send can no longer
    /// complete and a new one is needed: a later attempt to end the same send returns
    /// [`Error::SendCancelled`], unless the send has been failed since.
    ///
    /// A send that has already failed (including a cancelled one) or been ended errors with
    /// [`Error::CannotEndTransfer`].
    ///
    /// Returns a [`OperationResult`].
    pub fn send_end(
        &mut self,
        online: Online,
        signed_psbt: String,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Sending (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let res = self.send_end_impl(&txn, &psbt)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Send (end) completed");
        Ok(res)
    }

    /// Receive an RGB transfer whose consignment was exchanged out-of-band, without using automated
    /// transport endpoints.
    ///
    /// This is the out-of-band counterpart of [`refresh`](Wallet::refresh) for transfers created
    /// with an empty transport endpoint list. The consignment at `consignment_path` (received
    /// through any external channel) is matched against the pending incoming out-of-band transfers,
    /// validated and if it carries an unknown asset this is imported.
    ///
    /// A single consignment transfers a single asset but can satisfy more than one pending invoice
    /// of this wallet (e.g. a sender batched a send to several of them); every matched receive is
    /// processed and the result is keyed by batch transfer idx, mirroring
    /// [`refresh`](Wallet::refresh).
    ///
    /// Media of an unknown asset is taken from the files already present in the wallet media
    /// directory, falling back to the out-of-band `media_file_paths` (matched by content hash). A
    /// consignment defining media that is neither already present nor provided fails locally.
    ///
    /// On success, if a signed witness transaction is found it is broadcast and the transfer moves
    /// to [`TransferStatus::WaitingConfirmations`], otherwise it moves to
    /// [`TransferStatus::WaitingBroadcast`], leaving the ACK to be communicated to the sender
    /// out-of-band. An invalid consignment fails the transfer locally, without any proxy NACK, and
    /// so does a mint, as mints are only received through proxies (see
    /// [`get_received_mint`](Wallet::get_received_mint)).
    pub fn provide_out_of_band_consignment(
        &mut self,
        online: Online,
        consignment_path: String,
        media_file_paths: Vec<String>,
    ) -> Result<RefreshResult, Error> {
        info!(self.logger(), "Providing out-of-band consignment...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let res =
            self.provide_out_of_band_consignment_impl(&txn, &consignment_path, media_file_paths)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Provide out-of-band consignment completed");
        Ok(res)
    }

    /// Record the out-of-band ACK for an out-of-band recipient of an outgoing
    /// [`TransferStatus::WaitingCounterparty`] batch transfer, identified by its `recipient_id`,
    /// after the ACK has been received out-of-band.
    ///
    /// Incoming transfers and historical sends with the same recipient ID are ignored. If
    /// several pending outgoing out-of-band sends match, returns
    /// [`Error::CannotProvideOutOfBandAck`] without recording an ACK, since the recipient ID
    /// alone cannot identify the intended send. This happens e.g. when a batch still waiting for
    /// other recipients' ACKs and a later send both go to this recipient. Fail one of the sends
    /// with [`fail_transfers`](Wallet::fail_transfers), or wait for it to complete, then call this
    /// again.
    ///
    /// This is the out-of-band counterpart of the proxy ACK flow driven by [`refresh`](Wallet::refresh).
    /// The batch is broadcast only once *every* recipient has ACKed via this call. A batch waiting
    /// for ACKs cannot (temporarily, see [`send_begin`](Wallet::send_begin)) mix out-of-band and
    /// proxy recipients. Recipients using the JSON-RPC proxy are rejected here, keeping the
    /// `refresh` flow authoritative for them.
    ///
    /// Returns the broadcast [`OperationResult`] (transfer moved to
    /// [`TransferStatus::WaitingConfirmations`]) when this ACK completed the batch, or `None` when
    /// the batch still has recipients waiting to ACK.
    pub fn provide_out_of_band_ack(
        &mut self,
        online: Online,
        recipient_id: String,
    ) -> Result<Option<OperationResult>, Error> {
        info!(
            self.logger(),
            "Providing out-of-band ACK for recipient {recipient_id}..."
        );
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let res = self.provide_out_of_band_ack_impl(&txn, recipient_id)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Provide out-of-band ACK completed");
        Ok(res)
    }

    /// Send bitcoins using the vanilla wallet.
    ///
    /// This calls [`send_btc_begin`](Wallet::send_btc_begin), signs the resulting PSBT and finally
    /// calls [`send_btc_end`](Wallet::send_btc_end).
    ///
    /// A wallet with private keys and [`Online`] data are required.
    pub fn send_btc(
        &mut self,
        online: Online,
        address: String,
        amount: u64,
        fee_rate: u64,
        skip_sync: bool,
        lock_time: Option<u32>,
    ) -> Result<String, Error> {
        info!(self.logger(), "Sending BTC...");
        self.check_xprv()?;
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut psbt = self.send_btc_begin_impl(
            &txn,
            &[(address, amount)],
            fee_rate,
            skip_sync,
            false,
            lock_time,
            &[],
        )?;
        self.sign_psbt_impl(&mut psbt, None)?;
        let res = self.end_begun(txn, &psbt, |wallet, txn, psbt| {
            wallet.send_btc_end_impl(txn, psbt)
        })?;
        self.trigger_auto_backup();
        info!(self.logger(), "Send BTC completed");
        Ok(res)
    }

    /// Prepare the PSBT to send the specified `amount` of bitcoins (in sats) using the vanilla
    /// wallet to the specified Bitcoin `address` with the specified `fee_rate` (in sat/vB).
    ///
    /// If `dry_run` is true nothing is saved: the selected vanilla TXOs are not reserved and the
    /// returned PSBT cannot be completed with [`send_btc_end`](Wallet::send_btc_end), which fails
    /// with [`Error::UnknownTransfer`]. It only tells that the operation can be prepared, and how
    /// (e.g. with which inputs and fee).
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`send_btc_end`](Wallet::send_btc_end) function.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed.
    pub fn send_btc_begin(
        &mut self,
        online: Online,
        address: String,
        amount: u64,
        fee_rate: u64,
        skip_sync: bool,
        dry_run: bool,
        lock_time: Option<u32>,
    ) -> Result<String, Error> {
        self.send_btc_many_begin(
            online,
            vec![(address, amount)],
            fee_rate,
            skip_sync,
            dry_run,
            lock_time,
            vec![],
        )
    }

    /// Prepare the PSBT to send bitcoins using the vanilla wallet to several `recipients` in one
    /// transaction, with the specified `fee_rate` (in sat/vB).
    ///
    /// Each recipient is a Bitcoin address and the amount (in sats) it receives, one output each.
    /// Outpoints in `exclude_outpoints` are never spent; outpoints the wallet doesn't own are
    /// ignored. `skip_sync`, `dry_run` and `lock_time` are as in
    /// [`send_btc_begin`](Wallet::send_btc_begin).
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`send_btc_end`](Wallet::send_btc_end) function.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed.
    pub fn send_btc_many_begin(
        &mut self,
        online: Online,
        recipients: Vec<(String, u64)>,
        fee_rate: u64,
        skip_sync: bool,
        dry_run: bool,
        lock_time: Option<u32>,
        exclude_outpoints: Vec<Outpoint>,
    ) -> Result<String, Error> {
        info!(self.logger(), "Sending BTC (begin)...");
        self.check_online(online)?;
        let exclude = exclude_outpoints
            .iter()
            .map(BdkOutPoint::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let txn = self.database().begin_transaction()?;
        let res = self.send_btc_begin_impl(
            &txn,
            &recipients,
            fee_rate,
            skip_sync,
            dry_run,
            lock_time,
            &exclude,
        )?;
        if !dry_run {
            self.update_backup_info(&txn, false)?;
        }
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Send BTC (begin) completed");
        Ok(res.to_string())
    }

    /// Broadcast the provided PSBT to send bitcoins using the vanilla wallet.
    ///
    /// The provided PSBT, prepared with the [`send_btc_begin`](Wallet::send_btc_begin) function,
    /// needs to have already been signed.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns the TXID of the broadcasted transaction.
    pub fn send_btc_end(&mut self, online: Online, signed_psbt: String) -> Result<String, Error> {
        info!(self.logger(), "Sending BTC (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let res = self.send_btc_end_impl(&txn, &psbt)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Send BTC (end) completed");
        Ok(res)
    }

    /// Inflate RGB assets.
    ///
    /// This calls [`inflate_begin`](Wallet::inflate_begin), signs the resulting PSBT and finally
    /// calls [`inflate_end`](Wallet::inflate_end).
    ///
    /// A wallet with private keys is required.
    pub fn inflate(
        &mut self,
        online: Online,
        asset_id: String,
        inflation_amounts: Vec<u64>,
        fee_rate: u64,
        min_confirmations: u8,
    ) -> Result<OperationResult, Error> {
        info!(
            self.logger(),
            "Inflating amounts: {:?}...", inflation_amounts
        );
        self.check_xprv()?;
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut begin_op_data = self.inflate_begin_impl(
            &txn,
            asset_id,
            inflation_amounts,
            fee_rate,
            min_confirmations,
            false,
        )?;
        self.sign_psbt_impl(&mut begin_op_data.psbt, None)?;
        let res = self.end_begun(txn, &begin_op_data.psbt, |wallet, txn, psbt| {
            wallet.inflate_end_impl(txn, psbt)
        })?;
        self.trigger_auto_backup();
        info!(self.logger(), "Inflate completed");
        Ok(res)
    }

    /// Prepare the PSBT to inflate RGB assets according to the given inflation amounts, with the
    /// provided `fee_rate` (in sat/vB).
    ///
    /// For every amount in `inflation_amounts` a new UTXO allocating the requested
    /// asset amount will be created. The sum of its elements plus the known circulating supply
    /// cannot exceed the maximum `u64` value.
    ///
    /// The `min_confirmations` number determines the minimum number of confirmations needed for
    /// the transaction anchoring the transfer for it to be considered final and move (while
    /// refreshing) to the [`TransferStatus::Settled`] status.
    ///
    /// If `dry_run` is true nothing is saved, neither to the wallet DB nor to the wallet
    /// directory: the operation is not persisted as [`TransferStatus::Initiated`] (the returned
    /// [`InflateBeginResult::batch_transfer_idx`] is None, and so is the fascia path of the
    /// details), no TXO is reserved and the returned PSBT cannot be completed with
    /// [`inflate_end`](Wallet::inflate_end), which fails with [`Error::UnknownTransfer`]. It only
    /// tells that the operation can be prepared, and how (e.g. with which inputs and fee).
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`inflate_end`](Wallet::inflate_end) function for broadcasting.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed and operation details.
    pub fn inflate_begin(
        &mut self,
        online: Online,
        asset_id: String,
        inflation_amounts: Vec<u64>,
        fee_rate: u64,
        min_confirmations: u8,
        dry_run: bool,
    ) -> Result<InflateBeginResult, Error> {
        info!(
            self.logger(),
            "Inflating (begin) amounts: {:?}...", inflation_amounts
        );
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let begin_operation_data = self.inflate_begin_impl(
            &txn,
            asset_id,
            inflation_amounts,
            fee_rate,
            min_confirmations,
            dry_run,
        )?;
        if !dry_run {
            self.update_backup_info(&txn, false)?;
        }
        self.persist_and_commit(txn)?;
        if !dry_run {
            self.trigger_auto_backup();
        }
        info!(self.logger(), "Inflate (begin) completed");
        Ok(InflateBeginResult {
            psbt: begin_operation_data.psbt.to_string(),
            batch_transfer_idx: begin_operation_data.batch_transfer_idx,
            details: InflateDetails {
                fascia_path: self.begun_fascia_path(&begin_operation_data),
                min_confirmations,
                entropy: begin_operation_data.info_batch_transfer.entropy,
            },
        })
    }

    /// Complete the inflate operation by broadcasting the provided PSBT and saving the transfer to
    /// DB.
    ///
    /// The provided PSBT, prepared with the [`inflate_begin`](Wallet::inflate_begin) function,
    /// needs to have already been signed.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a [`OperationResult`].
    pub fn inflate_end(
        &mut self,
        online: Online,
        signed_psbt: String,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Inflating (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let res = self.inflate_end_impl(&txn, &psbt)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Inflate (end) completed");
        Ok(res)
    }

    /// Burn RGB assets.
    ///
    /// This calls [`burn_begin`](Wallet::burn_begin), signs the resulting PSBT and finally
    /// calls [`burn_end`](Wallet::burn_end).
    ///
    /// A wallet with private keys is required.
    pub fn burn(
        &mut self,
        online: Online,
        asset_id: String,
        amount: u64,
        burn_reason: Option<String>,
        fee_rate: u64,
        min_confirmations: u8,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Burning amount: {}...", amount);
        self.check_xprv()?;
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut begin_op_data = self.burn_begin_impl(
            &txn,
            asset_id,
            amount,
            burn_reason,
            fee_rate,
            min_confirmations,
            false,
        )?;
        self.sign_psbt_impl(&mut begin_op_data.psbt, None)?;
        let res = self.end_begun(txn, &begin_op_data.psbt, |wallet, txn, psbt| {
            wallet.burn_end_impl(txn, psbt)
        })?;
        self.trigger_auto_backup();
        info!(self.logger(), "Burn completed");
        Ok(res)
    }

    /// Prepare the PSBT to burn RGB assets according to the given amount, with the provided
    /// `fee_rate` (in sat/vB).
    ///
    /// The amount of assets to burn is specified by the `amount` parameter and cannot be zero.
    ///
    /// The optional `burn_reason` is a hex-encoded 32-byte value committed in the burn transition
    /// (e.g. a hash binding the burn to an external destination).
    ///
    /// If `dry_run` is true nothing is saved, neither to the wallet DB nor to the wallet
    /// directory: the operation is not persisted as [`TransferStatus::Initiated`] (the returned
    /// [`BurnBeginResult::batch_transfer_idx`] is None, and so is the fascia path of the details),
    /// no TXO is reserved and the returned PSBT cannot be completed with
    /// [`burn_end`](Wallet::burn_end), which fails with [`Error::UnknownTransfer`]. It only tells
    /// that the operation can be prepared, and how (e.g. with which inputs and fee).
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`burn_end`](Wallet::burn_end) function for broadcasting.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed and operation details.
    pub fn burn_begin(
        &mut self,
        online: Online,
        asset_id: String,
        amount: u64,
        burn_reason: Option<String>,
        fee_rate: u64,
        min_confirmations: u8,
        dry_run: bool,
    ) -> Result<BurnBeginResult, Error> {
        info!(self.logger(), "Burning (begin) amount: {}...", amount);
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let begin_operation_data = self.burn_begin_impl(
            &txn,
            asset_id,
            amount,
            burn_reason,
            fee_rate,
            min_confirmations,
            dry_run,
        )?;
        if !dry_run {
            self.update_backup_info(&txn, false)?;
        }
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Burn (begin) completed");
        Ok(BurnBeginResult {
            psbt: begin_operation_data.psbt.to_string(),
            batch_transfer_idx: begin_operation_data.batch_transfer_idx,
            details: BurnDetails {
                fascia_path: self.begun_fascia_path(&begin_operation_data),
                min_confirmations,
                entropy: begin_operation_data.info_batch_transfer.entropy,
                burn_reason: begin_operation_data
                    .info_batch_transfer
                    .transfers
                    .values()
                    .next()
                    .and_then(|transfer| transfer.main_transition.burn_reason())
                    .map(|burn_reason| burn_reason.to_string()),
            },
        })
    }

    /// Complete the burn operation by broadcasting the provided PSBT and saving the transfer to DB.
    ///
    /// The provided PSBT, prepared with the [`burn_begin`](Wallet::burn_begin) function, needs to
    /// have already been signed.
    ///
    /// A consignment proving the burn (with its full history) is also written to disk, at the
    /// `consignment_path` reported by [`list_transfers`](Wallet::list_transfers) for the burn
    /// operation, so that it can be handed to third parties that need to verify it.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a [`OperationResult`].
    pub fn burn_end(
        &mut self,
        online: Online,
        signed_psbt: String,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Burning (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let res = self.burn_end_impl(&txn, &psbt)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Burn (end) completed");
        Ok(res)
    }

    // ─── On-chain swap ─────────────────────────────────────────────────────────

    /// Create a maker offer for an on-chain swap.
    ///
    /// The maker specifies what they give (`maker_gives`) and what they want in return
    /// (`maker_receives`). `network_fee_sat` is the total miner fee the taker will reserve in
    /// the swap transaction. Consignments produced during the swap, and the current asset history
    /// the taker validates before accepting, travel inside the swap messages.
    ///
    /// `extra_outputs` are further Bitcoin outputs the swap transaction pays, such as a fee owed
    /// to a third party. Each names the side that funds it. The offer commits to them, so the
    /// taker and the maker both build and verify them. Pass an empty list for none.
    ///
    /// This method is **offline** — no network connection is required.
    #[allow(clippy::too_many_arguments)]
    pub fn create_swap_offer(
        &mut self,
        maker_gives: OnchainSwapLeg,
        maker_receives: OnchainSwapLeg,
        network_fee_sat: u64,
        expiration_timestamp: Option<u64>,
        extra_outputs: Vec<OnchainSwapExtraOutput>,
    ) -> Result<OnchainSwapOffer, Error> {
        info!(self.logger(), "Creating on-chain swap offer...");
        let txn = self.database().begin_transaction()?;
        let offer = self.create_swap_offer_impl(
            &txn,
            maker_gives,
            maker_receives,
            network_fee_sat,
            expiration_timestamp,
            extra_outputs,
        )?;
        swap_save_state(self.wallet_dir(), &offer.swap_id, SWAP_OFFER_FILE, &offer)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Create swap offer completed");
        Ok(offer)
    }

    /// Accept a maker offer as the taker and return the taker's request message.
    ///
    /// The taker validates the offer, selects their inputs, and derives the receive destination.
    /// Inputs in `exclude_outpoints` are never selected. The returned [`OnchainSwapRequest`] must
    /// be forwarded to the maker.
    pub fn accept_swap_offer(
        &mut self,
        online: Online,
        offer: OnchainSwapOffer,
        min_confirmations: u8,
        skip_sync: bool,
        exclude_outpoints: Vec<Outpoint>,
    ) -> Result<OnchainSwapRequest, Error> {
        info!(self.logger(), "Accepting on-chain swap offer...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        swap_validate_legs(&offer.maker_gives, &offer.maker_receives)?;
        swap_ensure_not_expired(&offer)?;
        if offer.bitcoin_network != self.bitcoin_network() {
            return Err(Error::BitcoinNetworkMismatch);
        }
        swap_validate_extra_outputs(&offer.extra_outputs, offer.bitcoin_network)?;
        let taker_gives = offer.maker_receives.clone();
        let taker_receives = offer.maker_gives.clone();
        let (taker_inputs, taker_change_keychain) = swap_select_inputs(
            self,
            &txn,
            online,
            &taker_gives,
            swap_side_rgb_output_cost(&taker_receives, offer.rgb_output_sat)
                .checked_add(offer.network_fee_sat)
                .and_then(|v| {
                    v.checked_add(
                        swap_extra_funded_by(&offer.extra_outputs, OnchainSwapRole::Taker).ok()?,
                    )
                })
                .ok_or_else(|| swap_invalid("swap amounts overflow"))?,
            min_confirmations,
            skip_sync,
            &exclude_outpoints,
        )?;
        let (
            taker_btc_address,
            taker_rgb_recipient_id,
            taker_rgb_script_pubkey_hex,
            taker_rgb_blinding,
        ) = if matches!(taker_receives.kind, OnchainSwapLegKind::Btc) {
            // Use get_new_addresses directly (BDK-only, no DB) to avoid opening a second
            // connection while the outer transaction already holds the single pool connection.
            (
                Some(
                    self.get_new_addresses(KeychainKind::Internal, 1)?
                        .to_string(),
                ),
                None,
                None,
                None,
            )
        } else {
            let script = self
                .get_new_addresses(KeychainKind::External, 1)?
                .script_pubkey();
            let blinding = swap_random_blinding();
            (
                None,
                Some(recipient_id_from_script_buf(
                    script.clone(),
                    self.bitcoin_network(),
                )),
                Some(script.to_hex_string()),
                Some(blinding),
            )
        };
        // the change is colored only when it has to carry RGB change, else it stays vanilla
        let taker_change_script_pubkey_hex = self
            .get_new_addresses(taker_change_keychain, 1)?
            .script_pubkey()
            .to_hex_string();
        // and then the sats it doesn't need go to a vanilla output, spendable as plain BTC
        let taker_btc_change_script_pubkey_hex = if taker_change_keychain == KeychainKind::External
        {
            Some(
                self.get_new_addresses(KeychainKind::Internal, 1)?
                    .script_pubkey()
                    .to_hex_string(),
            )
        } else {
            None
        };
        let request = OnchainSwapRequest {
            offer,
            taker_inputs,
            taker_btc_address,
            taker_rgb_recipient_id,
            taker_rgb_script_pubkey_hex,
            taker_rgb_blinding,
            taker_change_script_pubkey_hex,
            taker_btc_change_script_pubkey_hex,
        };
        swap_save_state(
            self.wallet_dir(),
            &request.offer.swap_id,
            SWAP_REQUEST_FILE,
            &request,
        )?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        self.trigger_auto_backup();
        info!(self.logger(), "Accept swap offer completed");
        Ok(request)
    }

    /// Accept a taker request as the maker and return the maker's PSBT proposal.
    ///
    /// The maker validates the request, selects their inputs, builds the collaborative PSBT and
    /// colors any RGB leg they are sending, without signing: the maker signs last, in
    /// [`process_swap_completion`](Wallet::process_swap_completion). Inputs in
    /// `exclude_outpoints` are never selected, so a caller running concurrent swaps can keep its
    /// own reservations. The returned [`OnchainSwapProposal`] must be forwarded to the taker.
    pub fn accept_swap_request(
        &mut self,
        online: Online,
        request: OnchainSwapRequest,
        min_confirmations: u8,
        skip_sync: bool,
        exclude_outpoints: Vec<Outpoint>,
    ) -> Result<OnchainSwapProposal, Error> {
        info!(self.logger(), "Accepting on-chain swap request...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let offer = request.offer.clone();
        let local_offer: OnchainSwapOffer =
            swap_load_state(self.wallet_dir(), &offer.swap_id, SWAP_OFFER_FILE)?;
        swap_ensure_state_matches(&local_offer, &offer, "offer")?;
        let direction = swap_validate_legs(&offer.maker_gives, &offer.maker_receives)?;
        swap_ensure_not_expired(&offer)?;
        if offer.bitcoin_network != self.bitcoin_network() {
            return Err(Error::BitcoinNetworkMismatch);
        }
        swap_validate_extra_outputs(&offer.extra_outputs, offer.bitcoin_network)?;
        // Correctness: verify the taker's inputs are unspent and sufficiently confirmed before the
        // maker commits resources to building the PSBT.
        swap_ensure_inputs_foreign(self, &request.taker_inputs, &[])?;
        swap_ensure_inputs_confirmed(self, &request.taker_inputs, min_confirmations)?;
        swap_ensure_inputs_unspent(self, &[], &request.taker_inputs)?;
        swap_require_rgb_destination(
            &offer.maker_gives,
            &request.taker_rgb_script_pubkey_hex,
            &request.taker_rgb_blinding,
        )?;
        swap_require_rgb_destination(
            &offer.maker_receives,
            &offer.maker_rgb_script_pubkey_hex,
            &offer.maker_rgb_blinding,
        )?;
        let (maker_inputs, maker_change_keychain) = swap_select_inputs(
            self,
            &txn,
            online,
            &offer.maker_gives,
            swap_side_rgb_output_cost(&offer.maker_receives, offer.rgb_output_sat)
                .checked_add(swap_extra_funded_by(
                    &offer.extra_outputs,
                    OnchainSwapRole::Maker,
                )?)
                .ok_or_else(|| swap_invalid("swap amounts overflow"))?,
            min_confirmations,
            skip_sync,
            &exclude_outpoints,
        )?;
        // with `skip_sync` the wallet may not know its selected coins were spent already
        swap_ensure_inputs_unspent(self, &maker_inputs, &[])?;
        // the change is colored only when it has to carry RGB change, else it stays vanilla
        let maker_change_script_pubkey_hex = self
            .get_new_addresses(maker_change_keychain, 1)?
            .script_pubkey()
            .to_hex_string();
        let mut proposal = OnchainSwapProposal {
            request,
            maker_inputs,
            maker_change_script_pubkey_hex,
            psbt: String::new(),
            txid: String::new(),
            consignments: vec![],
            maker_history: None,
            lock_time: self.indexer().get_latest_block_height()?,
        };
        let (mut psbt, _maker_rgb_vout, taker_rgb_vout) = swap_build_psbt(&proposal)?;
        let mut consignments = vec![];
        let mut maker_history = None;
        let mut outgoing = None;
        if matches!(offer.maker_gives.kind, OnchainSwapLegKind::Rgb) {
            maker_history = swap_emit_asset_history(
                self,
                &txn,
                &offer.maker_gives,
                &proposal.maker_inputs,
                &offer.swap_id,
            )?;
            let send = SwapRgbSend {
                leg: &offer.maker_gives,
                inputs: &proposal.maker_inputs,
                change_script_hex: &proposal.maker_change_script_pubkey_hex,
                recipient_id: proposal
                    .request
                    .taker_rgb_recipient_id
                    .as_deref()
                    .ok_or_else(|| swap_invalid("missing taker RGB recipient ID"))?,
                recipient_vout: taker_rgb_vout
                    .ok_or_else(|| swap_invalid("missing taker RGB vout"))?,
                blinding: proposal
                    .request
                    .taker_rgb_blinding
                    .ok_or_else(|| swap_invalid("missing taker RGB blinding"))?,
            };
            match direction {
                SwapDirection::RgbForBtc => {
                    let (leg_consignments, leg_outgoing) = swap_color_rgb_leg(
                        &txn,
                        self,
                        &mut psbt,
                        &send,
                        &offer.swap_id,
                        offer.expiration_timestamp,
                    )?;
                    consignments = leg_consignments;
                    outgoing = Some(leg_outgoing);
                }
                SwapDirection::RgbForRgb => {
                    swap_stage_rgb_leg(&txn, self, &mut psbt, &send)?;
                }
                SwapDirection::BtcForRgb => {
                    unreachable!("BTC-for-RGB cannot reach maker_gives==Rgb branch")
                }
            }
            let inputs = proposal
                .maker_inputs
                .iter()
                .chain(proposal.request.taker_inputs.iter())
                .cloned()
                .collect::<Vec<_>>();
            swap_restore_input_metadata(&mut psbt, &inputs)?;
        }
        proposal.txid = psbt.unsigned_tx.compute_txid().to_string();
        proposal.psbt = psbt.to_string();
        proposal.consignments = consignments;
        proposal.maker_history = maker_history;
        swap_save_state(
            self.wallet_dir(),
            &offer.swap_id,
            SWAP_PROPOSAL_FILE,
            &proposal,
        )?;
        self.swap_commit(txn, &offer.swap_id, outgoing.as_ref())?;
        self.trigger_auto_backup();
        info!(self.logger(), "Accept swap request completed");
        Ok(proposal)
    }

    /// Complete a maker proposal as the taker.
    ///
    /// The taker validates the PSBT, colors any RGB leg they are sending and signs the PSBT. The
    /// maker always signs last, so the returned [`OnchainSwapCompletion`] is never broadcastable
    /// by the taker: it must be forwarded to the maker, who calls
    /// [`process_swap_completion`](Wallet::process_swap_completion) and broadcasts.
    ///
    /// The completion is also saved in the local swap state, so the swap can be invalidated after
    /// a restart.
    ///
    /// **Residual risk**: the completion carries this wallet's signatures on a transaction with
    /// no expiry (its lock time, the maker's chain tip, only sets the earliest block it can be
    /// mined in): it stays valid for as long as the inputs this wallet declared are unspent. An honest maker refuses to sign once the offer has expired, but a
    /// dishonest one can keep the completion and broadcast it later, e.g. once the price has moved
    /// in its favour. If the maker hasn't broadcast the swap in time, call
    /// [`invalidate_swap`](Wallet::invalidate_swap): [`cancel_swap`](Wallet::cancel_swap) only
    /// drops the local state and doesn't rule this out.
    pub fn complete_swap_proposal(
        &mut self,
        online: Online,
        proposal: OnchainSwapProposal,
        min_confirmations: u8,
        skip_sync: bool,
    ) -> Result<OnchainSwapCompletion, Error> {
        info!(self.logger(), "Completing on-chain swap proposal...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let offer = &proposal.request.offer;
        let local_request: OnchainSwapRequest =
            swap_load_state(self.wallet_dir(), &offer.swap_id, SWAP_REQUEST_FILE)?;
        swap_ensure_state_matches(&local_request, &proposal.request, "request")?;
        let direction = swap_validate_legs(&offer.maker_gives, &offer.maker_receives)?;
        swap_ensure_not_expired(offer)?;
        if offer.bitcoin_network != self.bitcoin_network() {
            return Err(Error::BitcoinNetworkMismatch);
        }
        swap_ensure_lock_time_current(&proposal, self.indexer().get_latest_block_height()?)?;
        let mut psbt = Psbt::from_str(&proposal.psbt)?;
        swap_validate_proposal_psbt(&proposal, &psbt)?;
        if proposal.txid != psbt.unsigned_tx.compute_txid().to_string() {
            return Err(swap_invalid("swap proposal txid mismatch"));
        }
        // Security: the maker picked `maker_inputs` and built the PSBT from them, so the checks
        // above can't catch one of this wallet's coins listed as a maker input. Refuse it before
        // coloring anything.
        swap_ensure_inputs_foreign(self, &proposal.maker_inputs, &proposal.request.taker_inputs)?;
        let mut consignments = proposal.consignments.clone();
        let mut taker_history = None;
        let (_expected_psbt, maker_rgb_vout, taker_rgb_vout) = swap_build_psbt(&proposal)?;
        let all_inputs = proposal
            .maker_inputs
            .iter()
            .chain(proposal.request.taker_inputs.iter())
            .cloned()
            .collect::<Vec<_>>();
        swap_restore_input_metadata(&mut psbt, &all_inputs)?;
        // Correctness: refuse spent inputs before coloring, uploading or recording anything. The
        // check is repeated right before signing, to catch a spend in between.
        swap_ensure_inputs_unspent(self, &proposal.request.taker_inputs, &proposal.maker_inputs)?;
        let taker_send = SwapRgbSend {
            leg: &offer.maker_receives,
            inputs: &proposal.request.taker_inputs,
            change_script_hex: &proposal.request.taker_change_script_pubkey_hex,
            recipient_id: offer.maker_rgb_recipient_id.as_deref().unwrap_or_default(),
            recipient_vout: maker_rgb_vout.unwrap_or_default(),
            blinding: offer.maker_rgb_blinding.unwrap_or_default(),
        };
        if matches!(offer.maker_receives.kind, OnchainSwapLegKind::Rgb)
            && (offer.maker_rgb_recipient_id.is_none()
                || maker_rgb_vout.is_none()
                || offer.maker_rgb_blinding.is_none())
        {
            return Err(swap_invalid("missing maker RGB receive data"));
        }
        let mut outgoing = None;
        match direction {
            SwapDirection::BtcForRgb => {
                let (leg_consignments, leg_outgoing) = swap_color_rgb_leg(
                    &txn,
                    self,
                    &mut psbt,
                    &taker_send,
                    &offer.swap_id,
                    offer.expiration_timestamp,
                )?;
                consignments.extend(leg_consignments);
                outgoing = Some(leg_outgoing);
                swap_restore_input_metadata(&mut psbt, &all_inputs)?;
            }
            SwapDirection::RgbForBtc => {
                let vout = taker_rgb_vout.ok_or_else(|| swap_invalid("missing taker RGB vout"))?;
                let blinding = proposal
                    .request
                    .taker_rgb_blinding
                    .ok_or_else(|| swap_invalid("missing taker RGB blinding"))?;
                let recipient_id = proposal
                    .request
                    .taker_rgb_recipient_id
                    .as_deref()
                    .ok_or_else(|| swap_invalid("missing taker RGB recipient ID"))?;
                swap_validate_received_swap_leg(
                    self,
                    &txn,
                    &proposal.consignments,
                    &offer.maker_gives,
                    &proposal.txid,
                    vout,
                    blinding,
                    recipient_id,
                )?;
            }
            SwapDirection::RgbForRgb => {
                let maker_history = proposal
                    .maker_history
                    .as_ref()
                    .ok_or_else(|| swap_invalid("missing maker asset history"))?;
                swap_import_asset_history(self, &txn, maker_history, &offer.maker_gives)?;
                taker_history = swap_emit_asset_history(
                    self,
                    &txn,
                    &offer.maker_receives,
                    &proposal.request.taker_inputs,
                    &offer.swap_id,
                )?;
                swap_stage_rgb_leg(&txn, self, &mut psbt, &taker_send)?;
                let mpc_entropy = swap_mpc_entropy(self.wallet_dir(), &offer.swap_id)?;
                let fascia = self.color_psbt_finalize(&mut psbt, Some(mpc_entropy))?;
                let taker_recv_vout =
                    taker_rgb_vout.ok_or_else(|| swap_invalid("missing taker RGB vout"))?;
                let taker_recv_blinding = proposal
                    .request
                    .taker_rgb_blinding
                    .ok_or_else(|| swap_invalid("missing taker RGB blinding"))?;
                swap_validate_fascia_received_leg(
                    &fascia,
                    &offer.maker_gives,
                    taker_recv_vout,
                    taker_recv_blinding,
                )?;
                // with the maker's history in the stash, the consignment of the received leg can
                // be rebuilt from the committed PSBT and validated in full before signing
                let taker_recv_recipient_id = proposal
                    .request
                    .taker_rgb_recipient_id
                    .as_deref()
                    .ok_or_else(|| swap_invalid("missing taker RGB recipient ID"))?;
                let maker_contract_id = ContractId::from_str(
                    offer
                        .maker_gives
                        .asset_id
                        .as_deref()
                        .expect("RGB leg has asset ID"),
                )
                .map_err(|e| swap_invalid(format!("invalid RGB asset ID: {e}")))?;
                let received = self.generate_transfer(
                    &txn,
                    maker_contract_id,
                    vec![BuilderSeal::Revealed(GraphSeal::with_blinded_vout(
                        taker_recv_vout,
                        taker_recv_blinding,
                    ))],
                    psbt.get_txid(),
                    &fascia,
                )?;
                swap_validate_received_transfer(
                    self,
                    &txn,
                    received,
                    &offer.maker_gives,
                    psbt.unsigned_tx.compute_txid().to_string(),
                    taker_recv_vout,
                    taker_recv_blinding,
                    taker_recv_recipient_id,
                )?;
                let (leg_consignments, leg_outgoing) = swap_prepare_rgb_leg(
                    &txn,
                    self,
                    &psbt,
                    &fascia,
                    &taker_send,
                    &offer.swap_id,
                    offer.expiration_timestamp,
                )?;
                consignments.extend(leg_consignments);
                outgoing = Some(leg_outgoing);
                swap_restore_input_metadata(&mut psbt, &all_inputs)?;
            }
        }
        self.sync_if_requested(&txn, Some(online), skip_sync, KeychainKind::Internal)?;
        self.sync_if_requested(&txn, Some(online), skip_sync, KeychainKind::External)?;
        swap_ensure_inputs_confirmed(self, &proposal.maker_inputs, min_confirmations)?;
        swap_ensure_inputs_confirmed(self, &proposal.request.taker_inputs, min_confirmations)?;
        swap_ensure_inputs_unspent(self, &proposal.request.taker_inputs, &proposal.maker_inputs)?;
        swap_sign_psbt(self, &mut psbt, &proposal, OnchainSwapRole::Taker)?;
        let finalized_psbt = swap_finalize_psbt(self, &psbt)?;
        let txid = psbt.unsigned_tx.compute_txid().to_string();
        let completion = OnchainSwapCompletion {
            proposal,
            psbt: psbt.to_string(),
            finalized_psbt,
            txid,
            consignments,
            taker_history,
        };
        // saved before the signatures leave this wallet: invalidate_swap needs the swap txid and
        // the inputs it may spend
        swap_save_state(
            self.wallet_dir(),
            &completion.proposal.request.offer.swap_id,
            SWAP_COMPLETION_FILE,
            &completion,
        )?;
        self.swap_commit(
            txn,
            &completion.proposal.request.offer.swap_id,
            outgoing.as_ref(),
        )?;
        self.trigger_auto_backup();
        info!(self.logger(), "Complete swap proposal completed");
        Ok(completion)
    }

    /// Process a swap completion as the maker after receiving it from the taker.
    ///
    /// For BTC-for-RGB and RGB-for-RGB swaps, the maker first validates the incoming RGB
    /// consignment and only then signs/finalizes the PSBT. For RGB-for-RGB swaps, the maker also
    /// consumes the taker's fascia and generates the consignment for the leg they are sending.
    ///
    /// The returned (possibly updated) [`OnchainSwapCompletion`] is what both parties should
    /// use when calling [`accept_swap_transfers`](Wallet::accept_swap_transfers).
    pub fn process_swap_completion(
        &mut self,
        online: Online,
        completion: OnchainSwapCompletion,
    ) -> Result<OnchainSwapCompletion, Error> {
        info!(self.logger(), "Processing on-chain swap completion...");
        self.check_online(online)?;
        let offer = completion.proposal.request.offer.clone();
        let local_proposal: OnchainSwapProposal =
            swap_load_state(self.wallet_dir(), &offer.swap_id, SWAP_PROPOSAL_FILE)?;
        swap_ensure_state_matches(&local_proposal, &completion.proposal, "proposal")?;
        let direction = swap_validate_legs(&offer.maker_gives, &offer.maker_receives)?;
        // the maker signs last: never sign a swap whose offer has expired
        swap_ensure_not_expired(&offer)?;
        let mut psbt = Psbt::from_str(&completion.psbt)?;
        swap_validate_proposal_psbt(&completion.proposal, &psbt)?;
        let txid = psbt.unsigned_tx.compute_txid().to_string();
        if completion.txid != txid {
            return Err(swap_invalid("swap completion txid mismatch"));
        }
        let all_inputs = completion
            .proposal
            .maker_inputs
            .iter()
            .chain(completion.proposal.request.taker_inputs.iter())
            .cloned()
            .collect::<Vec<_>>();
        swap_restore_input_metadata(&mut psbt, &all_inputs)?;
        let (_expected_psbt, maker_rgb_vout, taker_rgb_vout) =
            swap_build_psbt(&completion.proposal)?;

        match direction {
            SwapDirection::RgbForBtc => {
                // the maker's RGB leg was committed when building the proposal: the taker may only
                // have added signatures
                if txid != completion.proposal.txid {
                    return Err(swap_invalid("swap completion txid mismatch"));
                }
                let txn = self.database().begin_transaction()?;
                self.sync_if_requested(&txn, Some(online), false, KeychainKind::Internal)?;
                self.sync_if_requested(&txn, Some(online), false, KeychainKind::External)?;
                swap_ensure_inputs_unspent(
                    self,
                    &completion.proposal.maker_inputs,
                    &completion.proposal.request.taker_inputs,
                )?;
                swap_sign_psbt(
                    self,
                    &mut psbt,
                    &completion.proposal,
                    OnchainSwapRole::Maker,
                )?;
                let finalized_psbt = Some(swap_finalize_psbt_required(self, &psbt)?);
                let completion = OnchainSwapCompletion {
                    psbt: psbt.to_string(),
                    finalized_psbt,
                    ..completion
                };
                self.update_backup_info(&txn, false)?;
                self.persist_and_commit(txn)?;
                self.trigger_auto_backup();
                info!(self.logger(), "Process swap completion completed");
                Ok(completion)
            }
            SwapDirection::BtcForRgb => {
                let recv_vout =
                    maker_rgb_vout.ok_or_else(|| swap_invalid("missing maker RGB vout"))?;
                let recv_blinding = offer
                    .maker_rgb_blinding
                    .ok_or_else(|| swap_invalid("missing maker RGB blinding"))?;
                let recv_recipient_id = offer
                    .maker_rgb_recipient_id
                    .as_deref()
                    .ok_or_else(|| swap_invalid("missing maker RGB recipient ID"))?;
                let txn = self.database().begin_transaction()?;
                swap_validate_received_swap_leg(
                    self,
                    &txn,
                    &completion.consignments,
                    &offer.maker_receives,
                    &txid,
                    recv_vout,
                    recv_blinding,
                    recv_recipient_id,
                )?;

                self.sync_if_requested(&txn, Some(online), false, KeychainKind::Internal)?;
                self.sync_if_requested(&txn, Some(online), false, KeychainKind::External)?;
                swap_ensure_inputs_unspent(
                    self,
                    &completion.proposal.maker_inputs,
                    &completion.proposal.request.taker_inputs,
                )?;
                swap_sign_psbt(
                    self,
                    &mut psbt,
                    &completion.proposal,
                    OnchainSwapRole::Maker,
                )?;
                let finalized_psbt = Some(swap_finalize_psbt_required(self, &psbt)?);
                let completion = OnchainSwapCompletion {
                    psbt: psbt.to_string(),
                    finalized_psbt,
                    ..completion
                };
                self.update_backup_info(&txn, false)?;
                self.persist_and_commit(txn)?;
                self.trigger_auto_backup();
                info!(self.logger(), "Process swap completion completed");
                Ok(completion)
            }
            SwapDirection::RgbForRgb => {
                // Correctness: refuse spent inputs before importing, recording or uploading
                // anything. The check is repeated right before signing, to catch a spend in
                // between.
                swap_ensure_inputs_unspent(
                    self,
                    &completion.proposal.maker_inputs,
                    &completion.proposal.request.taker_inputs,
                )?;
                let recv_vout =
                    maker_rgb_vout.ok_or_else(|| swap_invalid("missing maker RGB vout"))?;
                let recv_blinding = offer
                    .maker_rgb_blinding
                    .ok_or_else(|| swap_invalid("missing maker RGB blinding"))?;
                let recv_recipient_id = offer
                    .maker_rgb_recipient_id
                    .as_deref()
                    .ok_or_else(|| swap_invalid("missing maker RGB recipient ID"))?;
                let txn = self.database().begin_transaction()?;
                swap_validate_received_swap_leg(
                    self,
                    &txn,
                    &completion.consignments,
                    &offer.maker_receives,
                    &txid,
                    recv_vout,
                    recv_blinding,
                    recv_recipient_id,
                )?;

                let taker_history = completion
                    .taker_history
                    .as_ref()
                    .ok_or_else(|| swap_invalid("missing taker asset history"))?;
                swap_import_asset_history(self, &txn, taker_history, &offer.maker_receives)?;
                // the taker finalizes the commitment: the maker's staged transitions must be
                // committed unchanged
                let staged_bundles = Psbt::from_str(&local_proposal.psbt)?
                    .rgb_bundles()
                    .map_err(InternalError::from)?;
                let committed_bundles = psbt.rgb_bundles().map_err(InternalError::from)?;
                if staged_bundles
                    .iter()
                    .any(|(contract_id, bundle)| committed_bundles.get(contract_id) != Some(bundle))
                {
                    return Err(swap_invalid(
                        "swap PSBT does not commit the maker's staged RGB transitions",
                    ));
                }
                let fascia = self.fascia_from_finalized_psbt(&psbt)?;
                let maker_send = SwapRgbSend {
                    leg: &offer.maker_gives,
                    inputs: &completion.proposal.maker_inputs,
                    change_script_hex: &completion.proposal.maker_change_script_pubkey_hex,
                    recipient_id: completion
                        .proposal
                        .request
                        .taker_rgb_recipient_id
                        .as_deref()
                        .ok_or_else(|| swap_invalid("missing taker RGB recipient ID"))?,
                    recipient_vout: taker_rgb_vout
                        .ok_or_else(|| swap_invalid("missing taker RGB vout"))?,
                    blinding: completion
                        .proposal
                        .request
                        .taker_rgb_blinding
                        .ok_or_else(|| swap_invalid("missing taker RGB blinding"))?,
                };
                let mut consignments = completion.consignments.clone();
                let (leg_consignments, outgoing) = swap_prepare_rgb_leg(
                    &txn,
                    self,
                    &psbt,
                    &fascia,
                    &maker_send,
                    &offer.swap_id,
                    offer.expiration_timestamp,
                )?;
                consignments.extend(leg_consignments);
                self.sync_if_requested(&txn, Some(online), false, KeychainKind::Internal)?;
                self.sync_if_requested(&txn, Some(online), false, KeychainKind::External)?;
                swap_ensure_inputs_unspent(
                    self,
                    &completion.proposal.maker_inputs,
                    &completion.proposal.request.taker_inputs,
                )?;
                swap_sign_psbt(
                    self,
                    &mut psbt,
                    &completion.proposal,
                    OnchainSwapRole::Maker,
                )?;
                let finalized_psbt = Some(swap_finalize_psbt_required(self, &psbt)?);
                let completion = OnchainSwapCompletion {
                    psbt: psbt.to_string(),
                    finalized_psbt,
                    consignments,
                    ..completion
                };
                self.swap_commit(txn, &offer.swap_id, Some(&outgoing))?;
                self.trigger_auto_backup();
                info!(self.logger(), "Process swap completion completed");
                Ok(completion)
            }
        }
    }

    /// Broadcast the finalized Bitcoin transaction for a completed on-chain swap.
    ///
    /// The completion must be the latest processed completion for the swap, with
    /// `finalized_psbt` populated by the last signing party.
    pub fn broadcast_swap_completion(
        &mut self,
        online: Online,
        completion: OnchainSwapCompletion,
    ) -> Result<String, Error> {
        info!(self.logger(), "Broadcasting on-chain swap completion...");
        self.check_online(online)?;
        let offer = &completion.proposal.request.offer;
        swap_validate_legs(&offer.maker_gives, &offer.maker_receives)?;
        let finalized_psbt = completion
            .finalized_psbt
            .as_deref()
            .ok_or_else(|| swap_invalid("swap completion is not finalized"))?;
        let psbt = Psbt::from_str(finalized_psbt)?;
        swap_validate_proposal_psbt(&completion.proposal, &psbt)?;
        let txid = psbt.unsigned_tx.compute_txid().to_string();
        if completion.txid != txid {
            return Err(swap_invalid("swap completion txid mismatch"));
        }

        // from here on the swap can no longer be cancelled
        let rebroadcast =
            swap_state_path(self.wallet_dir(), &offer.swap_id, SWAP_BROADCAST_FILE).exists();
        swap_save_state(
            self.wallet_dir(),
            &offer.swap_id,
            SWAP_BROADCAST_FILE,
            &txid,
        )?;
        // a broadcast leg must never be failed by the expiry sweep while the indexer hasn't seen
        // the transaction yet: that would release inputs the transaction spends. Committed before
        // broadcasting, since a failed broadcast attempt may still have reached the network; a
        // rejected swap stays cancellable, cancel_swap doesn't depend on the expiration.
        self.swap_clear_outgoing_expiration(&offer.swap_id)?;
        let txn = self.database().begin_transaction()?;
        let tx = match self.broadcast_psbt(&txn, &psbt) {
            Ok(tx) => tx,
            Err(
                e @ (Error::FailedBroadcast { .. }
                | Error::MinFeeNotMet { .. }
                | Error::MaxFeeExceeded { .. }),
            ) => {
                // a refused re-broadcast (e.g. the tx is already in the mempool or mined) or a tx
                // the indexer knows is out there: the swap must stay uncancellable
                if rebroadcast || self.indexer().get_tx_confirmations(&txid)?.is_some() {
                    return Err(e);
                }
                // rejected and unknown to the indexer: the swap can still be cancelled
                self.swap_remove_state(&offer.swap_id, SWAP_BROADCAST_FILE);
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        let txid = tx.compute_txid().to_string();
        if self.indexer().get_tx_confirmations(&txid)?.is_some() {
            self.swap_apply_outgoing(online, &offer.swap_id, &txid)?;
        }
        self.trigger_auto_backup();
        info!(self.logger(), "Broadcast swap completion completed");
        Ok(txid)
    }

    /// Cancel an on-chain swap whose transaction has not been broadcast.
    ///
    /// Fails the batch transfer recording the RGB leg this wallet prepared, if any, which releases
    /// its inputs, and archives the local swap state so no further step can be run on it.
    ///
    /// Returns [`Error::CannotFailBatchTransfer`] once the swap transaction has been broadcast by
    /// this wallet, is known to the indexer or the swap has been settled.
    ///
    /// Cancelling only drops the local state: a maker holding the completion this wallet signed as
    /// the taker can still broadcast it. To rule that out, call
    /// [`invalidate_swap`](Wallet::invalidate_swap), which also works on a swap cancelled here. A
    /// swap being invalidated is only cancelled once the invalidation has confirmed.
    pub fn cancel_swap(&mut self, online: Online, swap_id: String) -> Result<(), Error> {
        info!(self.logger(), "Cancelling on-chain swap {swap_id}...");
        self.check_online(online)?;
        swap_validate_id(&swap_id)?;
        let swap_dir = swap_consignment_dir(self.wallet_dir(), &swap_id);
        if !swap_dir.is_dir() {
            return Err(swap_invalid(format!("unknown swap {swap_id}")));
        }
        if [SWAP_BROADCAST_FILE, SWAP_ACCEPTED_FILE]
            .iter()
            .any(|marker| swap_dir.join(marker).exists())
        {
            return Err(Error::CannotFailBatchTransfer);
        }
        if swap_dir.join(SWAP_INVALIDATION_FILE).exists() {
            match self.swap_resolve_invalidation(online, &swap_id)? {
                SwapInvalidationOutcome::Cancelled => {}
                SwapInvalidationOutcome::Settled => return Err(Error::CannotFailBatchTransfer),
                SwapInvalidationOutcome::Pending => {
                    return Err(swap_invalid(format!(
                        "swap {swap_id} is being invalidated, its invalidation is not confirmed yet"
                    )));
                }
            }
        } else {
            let bare_offer = if swap_is_bare_offer(&swap_dir)? {
                Some(swap_load_state::<OnchainSwapOffer>(
                    self.wallet_dir(),
                    &swap_id,
                    SWAP_OFFER_FILE,
                )?)
            } else {
                None
            };
            self.swap_archive_cancelled(online, &swap_id)?;
            if let Some(offer) = bare_offer {
                self.swap_free_btc_address(&offer)?;
            }
        }
        self.trigger_auto_backup();
        info!(self.logger(), "Cancel swap completed");
        Ok(())
    }

    /// Invalidate an on-chain swap this wallet signed as the taker, by spending the uncolored
    /// inputs it declared back to itself. Returns the ID of the invalidation transaction.
    ///
    /// Call this when the maker hasn't broadcast the swap in time: see the residual risk described
    /// in [`complete_swap_proposal`](Wallet::complete_swap_proposal). Once the invalidation is
    /// broadcast the swap is [`OnchainSwapStage::Invalidating`] and the race with the swap
    /// transaction is settled by [`cancel_expired_swaps`](Wallet::cancel_expired_swaps) or
    /// [`cancel_swap`](Wallet::cancel_swap): when the invalidation confirms, the RGB leg this
    /// wallet prepared, if any, is failed and the swap is archived as cancelled; when the swap
    /// transaction gets out first, the swap moves to [`OnchainSwapStage::Broadcast`] and settles
    /// with [`accept_swap_transfers`](Wallet::accept_swap_transfers) as usual.
    ///
    /// The invalidation pays `fee_rate` (in sat/vB) but at least the absolute fee of the swap
    /// transaction, so the swap transaction can't replace it in the mempool.
    ///
    /// Only uncolored inputs are spent, so no RGB allocation is ever destroyed. A taker sending an
    /// RGB leg declares only colored inputs: its swap can't be invalidated this way and this
    /// returns an error.
    ///
    /// Calling this again while the swap is being invalidated re-broadcasts the same transaction.
    /// A swap cancelled after signing, e.g. by [`cancel_expired_swaps`], can still be invalidated.
    ///
    /// Returns [`Error::CannotFailBatchTransfer`] once the swap transaction is known to the
    /// indexer or the swap has been settled.
    ///
    /// [`cancel_expired_swaps`]: Wallet::cancel_expired_swaps
    pub fn invalidate_swap(
        &mut self,
        online: Online,
        swap_id: String,
        fee_rate: u64,
    ) -> Result<String, Error> {
        info!(self.logger(), "Invalidating on-chain swap {swap_id}...");
        self.check_xprv()?;
        self.check_online(online)?;
        let fee_rate = self.check_fee_rate(fee_rate)?;
        swap_validate_id(&swap_id)?;
        let swap_dir = swap_consignment_dir(self.wallet_dir(), &swap_id);
        let cancelled_dir = swap_dir.with_extension(SWAP_CANCELLED_EXTENSION);
        let reopen = !swap_dir.is_dir() && cancelled_dir.is_dir();
        let dir = if reopen { &cancelled_dir } else { &swap_dir };
        if !dir.is_dir() {
            return Err(swap_invalid(format!("unknown swap {swap_id}")));
        }
        if dir.join(SWAP_OFFER_FILE).exists() || !dir.join(SWAP_REQUEST_FILE).exists() {
            return Err(swap_invalid("only the taker can invalidate a swap"));
        }
        if !dir.join(SWAP_COMPLETION_FILE).exists() {
            return Err(swap_invalid(format!(
                "this wallet has not signed swap {swap_id}, cancel it instead"
            )));
        }
        if reopen {
            if let Some(invalidation) =
                swap_read_state::<SwapInvalidationState>(dir, SWAP_INVALIDATION_FILE)
            {
                // invalidated and archived already
                return Ok(invalidation.txid);
            }
            files::rename_dir(&cancelled_dir, &swap_dir)?;
        }
        let res = self.invalidate_swap_impl(online, &swap_id, fee_rate);
        // nothing is in flight: put a reopened swap back where it was
        if reopen
            && res.is_err()
            && swap_dir.is_dir()
            && ![SWAP_INVALIDATION_FILE, SWAP_BROADCAST_FILE]
                .iter()
                .any(|marker| swap_dir.join(marker).exists())
        {
            files::rename_dir(&swap_dir, &cancelled_dir)?;
            self.database().flush_files()?;
        }
        let txid = res?;
        self.trigger_auto_backup();
        info!(self.logger(), "Invalidate swap completed");
        Ok(txid)
    }

    fn invalidate_swap_impl(
        &mut self,
        online: Online,
        swap_id: &str,
        fee_rate: FeeRate,
    ) -> Result<String, Error> {
        let swap_dir = swap_consignment_dir(self.wallet_dir(), swap_id);
        if [SWAP_BROADCAST_FILE, SWAP_ACCEPTED_FILE]
            .iter()
            .any(|marker| swap_dir.join(marker).exists())
        {
            return Err(Error::CannotFailBatchTransfer);
        }
        let completion: OnchainSwapCompletion =
            swap_load_state(self.wallet_dir(), swap_id, SWAP_COMPLETION_FILE)?;
        if self
            .indexer()
            .get_tx_confirmations(&completion.txid)?
            .is_some()
        {
            self.swap_record_settling(online, swap_id, &completion.txid)?;
            return Err(Error::CannotFailBatchTransfer);
        }
        if swap_dir.join(SWAP_INVALIDATION_FILE).exists() {
            let invalidation: SwapInvalidationState =
                swap_load_state(self.wallet_dir(), swap_id, SWAP_INVALIDATION_FILE)?;
            self.swap_rebroadcast_invalidation(&invalidation)?;
            return Ok(invalidation.txid);
        }

        let txn = self.database().begin_transaction()?;
        self.sync_if_requested(&txn, Some(online), false, KeychainKind::Internal)?;
        // Security: a coin on the colored side may carry RGB allocations, which spending it
        // without a transition would destroy, so only vanilla coins are spent
        let colored_txos = txn
            .iter_txos()?
            .into_iter()
            .map(BdkOutPoint::from)
            .collect::<HashSet<_>>();
        let taker_inputs = &completion.proposal.request.taker_inputs;
        let mut inputs = vec![];
        let mut any_unspent = false;
        for declared in taker_inputs {
            let outpoint = swap_input_to_outpoint(declared);
            let Some(utxo) = self.bdk_wallet().get_utxo(outpoint) else {
                continue;
            };
            if utxo.is_spent {
                continue;
            }
            any_unspent = true;
            if utxo.keychain == KeychainKind::Internal
                && !colored_txos.contains(&outpoint)
                && swap_input_rgb_amounts(self, &txn, &HashSet::from([outpoint]))?.is_empty()
            {
                inputs.push(outpoint);
            }
        }
        if inputs.is_empty() {
            return Err(swap_invalid(if any_unspent {
                format!(
                    "swap {swap_id} only spends colored inputs of this wallet, which can't be spent \
                     outside the swap without destroying their RGB allocations"
                )
            } else {
                format!("the inputs this wallet declared in swap {swap_id} are already spent")
            }));
        }
        let script_pubkey = self
            .get_new_addresses(KeychainKind::Internal, 1)?
            .script_pubkey();
        let swap_fee = swap_tx_fee(&completion.proposal)?;
        let mut psbt =
            self.swap_build_invalidation_psbt(&inputs, script_pubkey.clone(), fee_rate, None)?;
        if psbt_fee(&psbt)? < swap_fee {
            psbt = self.swap_build_invalidation_psbt(
                &inputs,
                script_pubkey,
                fee_rate,
                Some(swap_fee),
            )?;
        }
        self.sign_psbt_impl(&mut psbt, None)?;
        let tx = psbt.clone().extract_tx().map_err(InternalError::from)?;
        let invalidation = SwapInvalidationState {
            txid: tx.compute_txid().to_string(),
            tx_hex: serialize_hex(&tx),
        };
        // the sync and the new change address are BDK changes
        self.persist_and_commit(txn)?;

        // from here on the swap is being invalidated. Saved before broadcasting, since a failed
        // broadcast attempt may still have reached the network
        swap_save_state(
            self.wallet_dir(),
            swap_id,
            SWAP_INVALIDATION_FILE,
            &invalidation,
        )?;
        // the swap transaction may still confirm until the invalidation does
        self.swap_clear_outgoing_expiration(swap_id)?;
        let txn = self.database().begin_transaction()?;
        match self.broadcast_psbt(&txn, &psbt) {
            Ok(_) => {}
            Err(
                e @ (Error::FailedBroadcast { .. }
                | Error::MinFeeNotMet { .. }
                | Error::MaxFeeExceeded { .. }),
            ) => {
                // rejected and unknown to the indexer: nothing is being invalidated
                drop(txn);
                self.swap_remove_state(swap_id, SWAP_INVALIDATION_FILE);
                // the swap transaction most likely got there first
                if self
                    .indexer()
                    .get_tx_confirmations(&completion.txid)?
                    .is_some()
                {
                    self.swap_record_settling(online, swap_id, &completion.txid)?;
                    return Err(Error::CannotFailBatchTransfer);
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        }
        self.finalize_vanilla_wallet_transaction(&txn, &psbt, WalletTransactionType::SendBtc)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        Ok(invalidation.txid)
    }

    /// Cancel every on-chain swap whose offer has expired and whose transaction has not been
    /// broadcast, as [`cancel_swap`](Wallet::cancel_swap) does. Returns the cancelled swap IDs.
    ///
    /// This is also the recovery step for swaps being invalidated (see
    /// [`invalidate_swap`](Wallet::invalidate_swap)), whatever their expiration: a swap whose
    /// invalidation has confirmed is cancelled and returned, a swap whose transaction got out
    /// first moves to [`OnchainSwapStage::Broadcast`] and an invalidation missing from the
    /// mempool is re-broadcast.
    pub fn cancel_expired_swaps(&mut self, online: Online) -> Result<Vec<String>, Error> {
        info!(self.logger(), "Cancelling expired on-chain swaps...");
        self.check_online(online)?;
        let transfers_dir = swap_consignment_dir(self.wallet_dir(), "")
            .parent()
            .expect("swap dir has a parent")
            .to_path_buf();
        if !transfers_dir.is_dir() {
            return Ok(vec![]);
        }
        let mut swap_ids = vec![];
        for entry in fs::read_dir(&transfers_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(swap_id) = name.strip_prefix("swap-") else {
                continue;
            };
            if !entry.path().is_dir() || !swap_id.chars().all(|c| c.is_ascii_alphanumeric()) {
                continue;
            }
            if entry.path().join(SWAP_INVALIDATION_FILE).exists() {
                if self.swap_resolve_invalidation(online, swap_id)?
                    == SwapInvalidationOutcome::Cancelled
                {
                    swap_ids.push(swap_id.to_string());
                }
                continue;
            }
            let offer = if let Ok(offer) =
                swap_load_state::<OnchainSwapOffer>(self.wallet_dir(), swap_id, SWAP_OFFER_FILE)
            {
                offer
            } else if let Ok(request) =
                swap_load_state::<OnchainSwapRequest>(self.wallet_dir(), swap_id, SWAP_REQUEST_FILE)
            {
                request.offer
            } else {
                continue;
            };
            if swap_ensure_not_expired(&offer).is_ok() {
                continue;
            }
            match self.cancel_swap(online, swap_id.to_string()) {
                Ok(()) => swap_ids.push(swap_id.to_string()),
                Err(Error::CannotFailBatchTransfer) => {}
                Err(e) => return Err(e),
            }
        }
        self.trigger_auto_backup();
        info!(self.logger(), "Cancel expired swaps completed");
        Ok(swap_ids)
    }

    /// List the on-chain swaps this wallet has local state for, including cancelled ones, so a
    /// caller can reconcile them against its own records after a restart.
    pub fn list_swaps(&self) -> Result<Vec<OnchainSwapSummary>, Error> {
        let transfers_dir = swap_consignment_dir(self.wallet_dir(), "")
            .parent()
            .expect("swap dir has a parent")
            .to_path_buf();
        if !transfers_dir.is_dir() {
            return Ok(vec![]);
        }
        let cancelled_suffix = format!(".{SWAP_CANCELLED_EXTENSION}");
        let mut swaps = vec![];
        for entry in fs::read_dir(&transfers_dir)? {
            let entry = entry?;
            let dir = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(rest) = name.strip_prefix("swap-") else {
                continue;
            };
            let (swap_id, cancelled) = match rest.strip_suffix(&cancelled_suffix) {
                Some(id) => (id, true),
                None => (rest, false),
            };
            if !dir.is_dir() || !swap_id.chars().all(|c| c.is_ascii_alphanumeric()) {
                continue;
            }
            let (role, offer) =
                if let Some(offer) = swap_read_state::<OnchainSwapOffer>(&dir, SWAP_OFFER_FILE) {
                    (OnchainSwapRole::Maker, offer)
                } else if let Some(request) =
                    swap_read_state::<OnchainSwapRequest>(&dir, SWAP_REQUEST_FILE)
                {
                    (OnchainSwapRole::Taker, request.offer)
                } else {
                    continue;
                };
            // the maker keeps its proposal, the taker the completion it signed
            let proposal_txid = swap_read_state::<OnchainSwapProposal>(&dir, SWAP_PROPOSAL_FILE)
                .map(|p| p.txid)
                .or_else(|| {
                    swap_read_state::<OnchainSwapCompletion>(&dir, SWAP_COMPLETION_FILE)
                        .map(|c| c.txid)
                });
            let broadcast_txid = swap_read_state::<String>(&dir, SWAP_BROADCAST_FILE);
            let stage = if cancelled {
                OnchainSwapStage::Cancelled
            } else if dir.join(SWAP_ACCEPTED_FILE).exists() {
                OnchainSwapStage::Accepted
            } else if broadcast_txid.is_some() {
                OnchainSwapStage::Broadcast
            } else if dir.join(SWAP_INVALIDATION_FILE).exists() {
                OnchainSwapStage::Invalidating
            } else if proposal_txid.is_some() {
                OnchainSwapStage::Proposed
            } else if role == OnchainSwapRole::Maker {
                OnchainSwapStage::Offered
            } else {
                OnchainSwapStage::Requested
            };
            swaps.push(OnchainSwapSummary {
                swap_id: swap_id.to_string(),
                role,
                stage,
                expiration_timestamp: offer.expiration_timestamp,
                txid: broadcast_txid.or(proposal_txid),
            });
        }
        swaps.sort_by(|a, b| a.swap_id.cmp(&b.swap_id));
        Ok(swaps)
    }

    /// Make the broadcast swap TX known to BDK: parties that did not broadcast it would not
    /// discover it with a colored sync, leaving their swap outputs unknown.
    fn swap_apply_witness_tx(&mut self, completion: &OnchainSwapCompletion) -> Result<(), Error> {
        let tx = match completion.finalized_psbt.as_deref() {
            Some(finalized_psbt) => {
                let psbt = Psbt::from_str(finalized_psbt)?;
                swap_validate_proposal_psbt(&completion.proposal, &psbt)?;
                psbt.extract_tx().map_err(InternalError::from)?
            }
            // the maker broadcast the swap without sending back its finalized completion (e.g.
            // after the taker stopped waiting): the taker only has the one it signed. Its PSBT
            // must be the proposal's transaction, and the txid commits to everything in it but
            // the witnesses, which the network has checked
            None => {
                let psbt = Psbt::from_str(&completion.psbt)?;
                swap_validate_proposal_psbt(&completion.proposal, &psbt)?;
                if psbt.unsigned_tx.compute_txid().to_string() != completion.txid {
                    return Err(swap_invalid("swap completion txid mismatch"));
                }
                self.indexer().get_tx(&completion.txid)?.ok_or_else(|| {
                    swap_invalid(
                        "swap completion is not finalized and its transaction is not known to \
                         the indexer",
                    )
                })?
            }
        };
        if tx.compute_txid().to_string() != completion.txid {
            return Err(swap_invalid("swap completion txid mismatch"));
        }
        if self
            .indexer()
            .get_tx_confirmations(&completion.txid)?
            .is_none()
        {
            return Err(swap_invalid("swap transaction is not known to the indexer"));
        }
        // the swap TX spends foreign outputs, which BDK needs to verify its signatures
        self.insert_foreign_prev_txouts(&tx)?;
        let seen_at = now().unix_timestamp() as u64;
        // BDK drops, without an error, a TX whose signatures of this wallet's inputs it can't
        // verify: report it, as its outputs would otherwise never become spendable
        for event in self
            .bdk_wallet_mut()
            .apply_unconfirmed_txs_events([(tx, seen_at)])
        {
            if let bdk_wallet::WalletEvent::TxRejected { txid, reason, .. } = event {
                return Err(swap_invalid(format!(
                    "swap transaction {txid} rejected by the wallet: {reason}"
                )));
            }
        }
        let txn = self.database().begin_transaction()?;
        self.persist_and_commit(txn)
    }

    /// Remove a state file of a swap (best-effort).
    fn swap_remove_state(&self, swap_id: &str, file_name: &str) {
        let path = swap_state_path(self.wallet_dir(), swap_id, file_name);
        let _ = files::remove_file(&path);
        if let Err(e) = self.database().flush_files() {
            warn!(
                self.logger(),
                "Cannot save the removal of {file_name} of swap {swap_id}: {e}"
            );
        }
    }

    /// Commit a swap step's `txn`, recording the RGB leg it prepared, if any, as
    /// `SWAP_OUTGOING_FILE`.
    ///
    /// The record is written after every fallible step of the swap step and removed if the commit
    /// fails, so it only points at a batch that was committed. A crash in between can still leave
    /// a record of a rolled-back batch, which `swap_outgoing_batch` ignores. Writing the record
    /// after the commit instead would trade that for a committed Initiated batch that
    /// [`cancel_swap`](Wallet::cancel_swap) can't find, keeping its inputs locked.
    fn swap_commit(
        &mut self,
        txn: DbTxn,
        swap_id: &str,
        outgoing: Option<&SwapOutgoingState>,
    ) -> Result<(), Error> {
        self.update_backup_info(&txn, false)?;
        if let Some(outgoing) = outgoing {
            swap_write_state(self.wallet_dir(), swap_id, SWAP_OUTGOING_FILE, outgoing)?;
        }
        if let Err(e) = self.persist_and_commit(txn) {
            if outgoing.is_some() {
                self.swap_remove_state(swap_id, SWAP_OUTGOING_FILE);
            }
            return Err(e);
        }
        Ok(())
    }

    /// The Initiated batch recording this wallet's RGB leg of a swap, if any.
    ///
    /// A `SWAP_OUTGOING_FILE` that doesn't match a batch in the database (one rolled back by a
    /// crash before its commit, or a failed batch removed by `delete_transfers`, whose index may
    /// since have been reused) is stale: there is nothing to fail or consume, so it's ignored
    /// rather than blocking [`cancel_swap`](Wallet::cancel_swap) and the expiry sweep.
    fn swap_outgoing_batch(
        &self,
        swap_id: &str,
    ) -> Result<Option<(SwapOutgoingState, DbBatchTransfer)>, Error> {
        if !swap_state_path(self.wallet_dir(), swap_id, SWAP_OUTGOING_FILE).exists() {
            return Ok(None);
        }
        let outgoing: SwapOutgoingState =
            swap_load_state(self.wallet_dir(), swap_id, SWAP_OUTGOING_FILE)?;
        let txn = self.database().begin_transaction()?;
        let db_data = txn.get_db_data(false)?;
        let batch_transfer = db_data
            .batch_transfers
            .into_iter()
            .find(|bt| bt.idx == outgoing.batch_transfer_idx)
            .filter(|bt| !bt.incoming && bt.txid.as_deref() == Some(&outgoing.txid));
        let Some(batch_transfer) = batch_transfer else {
            warn!(
                self.logger(),
                "Ignoring swap {swap_id} outgoing state: batch transfer {} for {} not found",
                outgoing.batch_transfer_idx,
                outgoing.txid
            );
            return Ok(None);
        };
        Ok(Some((outgoing, batch_transfer)))
    }

    /// Consume this wallet's prepared RGB leg of a swap into the stash, once `txid` is known.
    fn swap_apply_outgoing(
        &mut self,
        online: Online,
        swap_id: &str,
        txid: &str,
    ) -> Result<(), Error> {
        let Some((outgoing, batch_transfer)) = self.swap_outgoing_batch(swap_id)? else {
            return Ok(());
        };
        if outgoing.txid != txid {
            return Err(swap_invalid(
                "swap txid does not match the prepared RGB leg",
            ));
        }
        if batch_transfer.status == TransferStatus::Initiated {
            self.consume_transfer_fascia(online, batch_transfer.idx)?;
        }
        Ok(())
    }

    /// A prepared RGB leg must never be failed by the expiry sweep while the swap transaction may
    /// still confirm: that would release inputs the transaction spends.
    fn swap_clear_outgoing_expiration(&self, swap_id: &str) -> Result<(), Error> {
        if let Some((_, batch_transfer)) = self.swap_outgoing_batch(swap_id)?
            && batch_transfer.expiration.is_some()
        {
            let txn = self.database().begin_transaction()?;
            let mut updated: DbBatchTransferActMod = batch_transfer.into();
            updated.expiration = ActiveValue::Set(None);
            txn.update_batch_transfer(&mut updated)?;
            txn.commit()?;
        }
        Ok(())
    }

    /// Fail the RGB leg this wallet prepared for a swap, if any, and archive the swap state.
    fn swap_archive_cancelled(&mut self, online: Online, swap_id: &str) -> Result<(), Error> {
        if let Some((outgoing, batch_transfer)) = self.swap_outgoing_batch(swap_id)? {
            if self
                .indexer()
                .get_tx_confirmations(&outgoing.txid)?
                .is_some()
            {
                return Err(Error::CannotFailBatchTransfer);
            }
            match batch_transfer.status {
                TransferStatus::Initiated => {
                    self.fail_transfers(online, Some(batch_transfer.idx), false, false)?;
                }
                TransferStatus::Failed => {}
                _ => return Err(Error::CannotFailBatchTransfer),
            }
        }
        let swap_dir = swap_consignment_dir(self.wallet_dir(), swap_id);
        files::rename_dir(
            &swap_dir,
            &swap_dir.with_extension(SWAP_CANCELLED_EXTENSION),
        )?;
        self.database().flush_files()
    }

    /// Settle the race between a swap being invalidated and the swap transaction.
    fn swap_resolve_invalidation(
        &mut self,
        online: Online,
        swap_id: &str,
    ) -> Result<SwapInvalidationOutcome, Error> {
        let swap_dir = swap_consignment_dir(self.wallet_dir(), swap_id);
        if [SWAP_BROADCAST_FILE, SWAP_ACCEPTED_FILE]
            .iter()
            .any(|marker| swap_dir.join(marker).exists())
        {
            // interrupted while recording the swap transaction
            self.swap_remove_state(swap_id, SWAP_INVALIDATION_FILE);
            return Ok(SwapInvalidationOutcome::Settled);
        }
        let invalidation: SwapInvalidationState =
            swap_load_state(self.wallet_dir(), swap_id, SWAP_INVALIDATION_FILE)?;
        let completion: OnchainSwapCompletion =
            swap_load_state(self.wallet_dir(), swap_id, SWAP_COMPLETION_FILE)?;
        let invalidation_confirmations = self.indexer().get_tx_confirmations(&invalidation.txid)?;
        if invalidation_confirmations.unwrap_or_default() > 0 {
            // the swap transaction can no longer confirm: release what it would have spent
            self.swap_archive_cancelled(online, swap_id)?;
            info!(self.logger(), "Swap {swap_id} invalidated");
            return Ok(SwapInvalidationOutcome::Cancelled);
        }
        if self
            .indexer()
            .get_tx_confirmations(&completion.txid)?
            .is_some()
        {
            self.swap_record_settling(online, swap_id, &completion.txid)?;
            return Ok(SwapInvalidationOutcome::Settled);
        }
        if invalidation_confirmations.is_none() {
            // evicted or never relayed: the swap transaction is still valid
            self.swap_rebroadcast_invalidation(&invalidation)?;
        }
        Ok(SwapInvalidationOutcome::Pending)
    }

    /// The swap transaction this wallet signed as the taker is out: the swap settles, whatever
    /// this wallet was doing to invalidate it.
    fn swap_record_settling(
        &mut self,
        online: Online,
        swap_id: &str,
        txid: &str,
    ) -> Result<(), Error> {
        warn!(
            self.logger(),
            "Swap {swap_id} transaction {txid} is out, it can no longer be invalidated"
        );
        if !swap_state_path(self.wallet_dir(), swap_id, SWAP_BROADCAST_FILE).exists() {
            swap_save_state(self.wallet_dir(), swap_id, SWAP_BROADCAST_FILE, &txid)?;
        }
        self.swap_remove_state(swap_id, SWAP_INVALIDATION_FILE);
        self.swap_apply_outgoing(online, swap_id, txid)
    }

    fn swap_rebroadcast_invalidation(
        &self,
        invalidation: &SwapInvalidationState,
    ) -> Result<(), Error> {
        let tx: BdkTransaction =
            deserialize_hex(&invalidation.tx_hex).map_err(|e| Error::Internal {
                details: format!("invalid swap invalidation transaction: {e}"),
            })?;
        if let Err(e) = self.broadcast_tx(tx) {
            warn!(
                self.logger(),
                "Re-broadcasting swap invalidation {} failed: {e}", invalidation.txid
            );
        }
        Ok(())
    }

    /// Spend `inputs` (and nothing else) to `script_pubkey`.
    fn swap_build_invalidation_psbt(
        &mut self,
        inputs: &[BdkOutPoint],
        script_pubkey: ScriptBuf,
        fee_rate: FeeRate,
        fee_absolute: Option<u64>,
    ) -> Result<Psbt, Error> {
        let mut tx_builder = self.bdk_wallet_mut().build_tx();
        tx_builder
            .add_utxos(inputs)
            .map_err(|e| Error::Internal {
                details: e.to_string(),
            })?
            .manually_selected_only()
            .drain_to(script_pubkey);
        match fee_absolute {
            Some(fee) => tx_builder.fee_absolute(BdkAmount::from_sat(fee)),
            None => tx_builder.fee_rate(fee_rate),
        };
        tx_builder.finish().map_err(|e| match e {
            bdk_wallet::error::CreateTxError::CoinSelection(InsufficientFunds {
                needed,
                available,
            }) => Error::InsufficientBitcoins {
                needed: needed.to_sat(),
                available: available.to_sat(),
            },
            bdk_wallet::error::CreateTxError::OutputBelowDustLimit(_) => {
                Error::OutputBelowDustLimit
            }
            _ => Error::Internal {
                details: e.to_string(),
            },
        })
    }

    /// Accept the RGB transfers received from a completed on-chain swap.
    ///
    /// Each party calls this method with their own `role` once the swap transaction has been
    /// broadcast (or confirmed, depending on `min_confirmations`). The consignments embedded in
    /// the completion are validated and accepted into the wallet's RGB state. The taker may pass
    /// the completion it signed itself when the maker broadcast without sending back its own: the
    /// swap transaction is then taken from the indexer.
    ///
    /// Returns the list of [`Assignment`]s received, or an empty list if this party is receiving
    /// only BTC.
    pub fn accept_swap_transfers(
        &mut self,
        online: Online,
        completion: OnchainSwapCompletion,
        role: OnchainSwapRole,
        skip_sync: bool,
    ) -> Result<OnchainSwapReceiveResult, Error> {
        info!(self.logger(), "Accepting on-chain swap transfers...");
        self.check_online(online)?;
        let offer = &completion.proposal.request.offer;
        self.swap_apply_witness_tx(&completion)?;
        self.swap_apply_outgoing(online, &offer.swap_id, &completion.txid)?;
        let txn = self.database().begin_transaction()?;
        self.sync_if_requested(&txn, Some(online), skip_sync, KeychainKind::External)?;
        let receives = match role {
            OnchainSwapRole::Maker => offer.maker_receives.clone(),
            OnchainSwapRole::Taker => offer.maker_gives.clone(),
        };
        if !matches!(receives.kind, OnchainSwapLegKind::Rgb) {
            let result = OnchainSwapReceiveResult {
                assignments: vec![],
            };
            self.update_backup_info(&txn, false)?;
            self.persist_and_commit(txn)?;
            swap_save_state(
                self.wallet_dir(),
                &offer.swap_id,
                SWAP_ACCEPTED_FILE,
                &completion.txid,
            )?;
            return Ok(result);
        }
        let mut assignments = vec![];
        let matching_consignments = completion
            .consignments
            .iter()
            .filter(|c| receives.asset_id.as_deref() == Some(c.asset_id.as_str()))
            .collect::<Vec<_>>();
        if matching_consignments.is_empty() {
            return Err(swap_invalid("missing RGB swap consignment"));
        }
        for consignment in matching_consignments {
            let local_path = swap_write_consignment_to_file(self, consignment)?;
            let mut accepted = swap_accept_transfer_from_file(
                self,
                &txn,
                &local_path,
                consignment.txid.clone(),
                consignment.vout,
                consignment.blinding,
                &consignment.recipient_id,
                offer.rgb_output_sat,
            )?;
            assignments.append(&mut accepted);
        }
        if assignments.is_empty() {
            return Err(swap_invalid(
                "RGB swap consignment did not assign any state",
            ));
        }
        let result = OnchainSwapReceiveResult { assignments };
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        swap_save_state(
            self.wallet_dir(),
            &offer.swap_id,
            SWAP_ACCEPTED_FILE,
            &completion.txid,
        )?;
        self.trigger_auto_backup();
        info!(self.logger(), "Accept swap transfers completed");
        Ok(result)
    }

    /// Link an RGB contract to the contract with ID `linked_to_contract`, spending its link right.
    ///
    /// The contract to link to is checked as in [`link_begin`](Wallet::link_begin), unless
    /// `skip_contract_checks` is true.
    ///
    /// This calls [`link_begin`](Wallet::link_begin), signs the resulting PSBT and finally
    /// calls [`link_end`](Wallet::link_end).
    ///
    /// A wallet with private keys is required.
    pub fn link(
        &mut self,
        online: Online,
        asset_id: String,
        linked_to_contract: String,
        fee_rate: u64,
        min_confirmations: u8,
        skip_contract_checks: bool,
    ) -> Result<OperationResult, Error> {
        info!(
            self.logger(),
            "Linking to contract: {}...", linked_to_contract
        );
        self.check_xprv()?;
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let mut begin_op_data = self.link_begin_impl(
            &txn,
            asset_id,
            linked_to_contract,
            fee_rate,
            min_confirmations,
            skip_contract_checks,
            false,
        )?;
        self.sign_psbt_impl(&mut begin_op_data.psbt, None)?;
        let res = self.end_begun(txn, &begin_op_data.psbt, |wallet, txn, psbt| {
            wallet.link_end_impl(txn, psbt)
        })?;
        info!(self.logger(), "Link completed");
        Ok(res)
    }

    /// Prepare the PSBT to link to the contract with ID `linked_to_contract`, with the provided
    /// `fee_rate` (in sat/vB).
    ///
    /// The link spends the link right, which the wallet needs to hold, and commits the contract it
    /// links to (`linkedToContract`), which can't be the same (linking) one. As there can only be
    /// at most one link right, a contract can be linked only once.
    ///
    /// The contract to link to needs to be known to the wallet, which checks it has been issued
    /// linked from the linking one (`linkedFromContract`). Set `skip_contract_checks` to skip
    /// these checks and link to a contract the wallet cannot check, e.g. one it doesn't know.
    ///
    /// If `dry_run` is true nothing is saved, neither to the wallet DB nor to the wallet
    /// directory: the operation is not persisted as [`TransferStatus::Initiated`] (the returned
    /// [`LinkBeginResult::batch_transfer_idx`] is None, and so is the fascia path of the details),
    /// no TXO is reserved and the returned PSBT cannot be completed with
    /// [`link_end`](Wallet::link_end), which fails with [`Error::UnknownTransfer`]. It only tells
    /// that the operation can be prepared, and how (e.g. with which inputs and fee).
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`link_end`](Wallet::link_end) function for broadcasting.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed and operation details.
    pub fn link_begin(
        &mut self,
        online: Online,
        asset_id: String,
        linked_to_contract: String,
        fee_rate: u64,
        min_confirmations: u8,
        skip_contract_checks: bool,
        dry_run: bool,
    ) -> Result<LinkBeginResult, Error> {
        info!(
            self.logger(),
            "Linking (begin) to contract: {}...", linked_to_contract
        );
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let begin_operation_data = self.link_begin_impl(
            &txn,
            asset_id,
            linked_to_contract,
            fee_rate,
            min_confirmations,
            skip_contract_checks,
            dry_run,
        )?;
        if !dry_run {
            self.update_backup_info(&txn, false)?;
        }
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Link (begin) completed");
        Ok(LinkBeginResult {
            psbt: begin_operation_data.psbt.to_string(),
            batch_transfer_idx: begin_operation_data.batch_transfer_idx,
            details: LinkDetails {
                fascia_path: self.begun_fascia_path(&begin_operation_data),
                min_confirmations,
                entropy: begin_operation_data.info_batch_transfer.entropy,
            },
        })
    }

    /// Complete the link operation by broadcasting the provided PSBT and saving the operation to
    /// DB.
    ///
    /// The provided PSBT, prepared with the [`link_begin`](Wallet::link_begin) function, needs to
    /// have already been signed.
    ///
    /// A consignment proving the link (with its full history) is also written to disk, at the
    /// `consignment_path` reported by [`list_transfers`](Wallet::list_transfers) for the link
    /// operation, so that it can be handed to third parties that need to verify it.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a [`OperationResult`].
    pub fn link_end(
        &mut self,
        online: Online,
        signed_psbt: String,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Linking (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let res = self.link_end_impl(&txn, &psbt)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Link (end) completed");
        Ok(res)
    }

    /// Prepare the PSBT to mint RGB assets, backed by tokens locked on the asset's bridge
    /// contract on the external chain, to the provided `recipient`, with the provided `fee_rate`
    /// (in sat/vB).
    ///
    /// The `recipient` assignment needs to be an [`Assignment::Fungible`], specifying the amount
    /// of assets to mint. The operation spends a mint right without allocating a new one, so
    /// each mint consumes a mint right. To avoid running out of them, the last settled mint right
    /// of the wallet cannot be spent, erroring with [`Error::LastMintRight`].
    ///
    /// The returned [`MintDetails::opid`] identifies the mint operation: the lock of the
    /// corresponding tokens on the external chain contract needs to commit to it. The consignment
    /// is posted right away, so the recipient can check the mint before the lock is made (see
    /// [`get_received_mint`](crate::wallet::RgbWalletOpsOffline::get_received_mint)), while it
    /// will be able to accept the transfer only once the lock exists on the external chain. As the
    /// consignment is posted before the operation is saved, should this fail after posting it
    /// (e.g. on a DB error), the recipient may check a mint this wallet doesn't know: no lock
    /// should be made for a mint before it's known that this call succeeded.
    ///
    /// The `min_confirmations` number determines the minimum number of confirmations needed for
    /// the transaction anchoring the transfer for it to be considered final and move (while
    /// refreshing) to the [`TransferStatus::Settled`] status.
    ///
    /// The lock has to be included on the external chain before the provided `before_block`, a
    /// block of the external chain chosen by the caller (e.g. the bridge operator), which the mint
    /// commits to: a lock included at or after it never confirms the mint, for anyone. It needs to
    /// leave at least a block for the lock after the latest one and to be at least
    /// [`EvmChain::min_mint_lock_blocks`] (leaving the lock time to be made and included) and at
    /// most [`EvmChain::max_mint_lock_blocks`] blocks after it (as recipients refuse mints
    /// committing to a further block), erroring with [`Error::InvalidBeforeBlock`] otherwise.
    ///
    /// The provided `before_block` is the mint's only expiration, no timestamp is involved: the
    /// `recipient` must have no expiration, erroring with [`Error::InvalidRecipientData`]
    /// otherwise. Its invoice expiration only bounds how long its proxy keeps the invoice and the
    /// consignment, so the consignment can't be posted once it has passed. The mint expires once
    /// its lock can no longer be included before `before_block`, as of the latest finalized block
    /// of the external chain: then the recipient fails it (at refresh) and the sender at
    /// [`mint_end`](Wallet::mint_end) or [`fail_transfers`](RgbWalletOpsOnline::fail_transfers).
    /// The lock should be made well before `before_block`, paying
    /// enough fees for it to be included in time, since a lock included after it doesn't mint
    /// anything.
    ///
    /// Signing of the returned PSBT needs to be carried out separately. The signed PSBT then needs
    /// to be fed to the [`mint_end`](Wallet::mint_end) function for broadcasting.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a PSBT ready to be signed and operation details.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_begin(
        &mut self,
        online: Online,
        asset_id: String,
        recipient: Recipient,
        before_block: u64,
        fee_rate: u64,
        min_confirmations: u8,
        sender_transport_endpoint: String,
    ) -> Result<MintBeginResult, Error> {
        info!(self.logger(), "Minting (begin)...");
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        let begin_op_data = self.mint_begin_impl(
            &txn,
            asset_id,
            recipient,
            before_block,
            fee_rate,
            min_confirmations,
            sender_transport_endpoint,
        )?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Minting (begin) completed");
        Ok(MintBeginResult {
            psbt: begin_op_data.psbt.to_string(),
            batch_transfer_idx: begin_op_data
                .batch_transfer_idx
                .expect("a mint is always saved, having no dry run"),
            details: MintDetails {
                fascia_path: self
                    .begun_fascia_path(&begin_op_data)
                    .expect("a mint is always saved, having no dry run"),
                min_confirmations,
                entropy: begin_op_data.info_batch_transfer.entropy,
                opid: begin_op_data.opid.expect("always set for mint"),
            },
        })
    }

    /// Complete the mint operation by broadcasting the provided PSBT and saving the transfer to
    /// DB.
    ///
    /// The provided PSBT, prepared with the [`mint_begin`](Wallet::mint_begin) function, needs
    /// to have already been signed.
    ///
    /// Before broadcasting, the wallet checks via the EVM RPC endpoint configured for the chain of
    /// the asset's bridge contract (erroring with [`Error::NoEvmRpcUrl`] if there's none) that a
    /// lock of the minted amount committing to the mint operation (see
    /// [`MintDetails::opid`]) is already recorded by the bridge contract as of a finalized block,
    /// included before the block the mint commits to (see [`mint_begin`](Wallet::mint_begin)),
    /// erroring with [`Error::MintLockNotFound`] otherwise, or with [`Error::MintLockExpired`]
    /// if it never will be. This enforces the safe operation order: begin,
    /// lock on the external chain, wait for the lock to be final, then end.
    ///
    /// A mint whose lock has expired (see [`mint_begin`](Wallet::mint_begin)) is failed, releasing
    /// its inputs, before erroring with [`Error::MintLockExpired`]. A mint whose lock is not
    /// confirmed yet is left as is, so this can be called again later, failing it once its lock
    /// has expired.
    ///
    /// A mint that has already failed or been ended errors with [`Error::CannotEndTransfer`].
    ///
    /// Once the lock is confirmed, the known circulating supply of the asset (see
    /// [`AssetBFA::known_circulating_supply`]) is updated to the one accounted by the bridge
    /// contract, if it can be read.
    ///
    /// This doesn't require the wallet to have private keys.
    ///
    /// Returns a [`OperationResult`].
    pub fn mint_end(
        &mut self,
        online: Online,
        signed_psbt: String,
    ) -> Result<OperationResult, Error> {
        info!(self.logger(), "Minting (end)...");
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txn = self.database().begin_transaction()?;
        let res = match self.mint_end_impl(&txn, &psbt) {
            Ok(res) => res,
            // the mint has been failed, which needs to be committed
            Err(e @ Error::MintLockExpired { .. }) => {
                self.update_backup_info(&txn, false)?;
                self.persist_and_commit(txn)?;
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        info!(self.logger(), "Minting (end) completed");
        Ok(res)
    }
}

#[cfg(feature = "vss")]
impl Wallet {
    /// Configure VSS backup for this wallet.
    pub fn configure_vss_backup(
        &mut self,
        config: super::vss::VssBackupConfig,
    ) -> Result<(), Error> {
        WalletBackup::configure_vss_backup(self, config)
    }

    /// Disable VSS auto-backup.
    pub fn disable_vss_auto_backup(&mut self) {
        WalletBackup::disable_vss_auto_backup(self)
    }

    /// Perform a VSS backup.
    pub async fn vss_backup(&self, client: &super::vss::VssBackupClient) -> Result<i64, Error> {
        WalletBackup::vss_backup(self, client).await
    }

    /// Get VSS backup info.
    pub async fn vss_backup_info(
        &self,
        client: &super::vss::VssBackupClient,
    ) -> Result<super::vss::VssBackupInfo, Error> {
        WalletBackup::vss_backup_info(self, client).await
    }

    /// Returns the configured VSS backup client, if any.
    ///
    /// This is the client constructed by [`configure_vss_backup`](Self::configure_vss_backup);
    /// callers can reuse it for manual backup operations instead of building a
    /// second client with the same configuration.
    pub fn vss_client(&self) -> Option<Arc<super::vss::VssBackupClient>> {
        WalletCore::vss_client(self).clone()
    }
}

/// What became of a swap this wallet is invalidating.
#[cfg(feature = "_online")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SwapInvalidationOutcome {
    /// Neither transaction has confirmed yet
    Pending,
    /// The invalidation confirmed and the swap was archived as cancelled
    Cancelled,
    /// The swap transaction got out first
    Settled,
}

#[cfg(feature = "_online")]
fn swap_validate_id(swap_id: &str) -> Result<(), Error> {
    if swap_id.is_empty() || !swap_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(swap_invalid("invalid swap ID"));
    }
    Ok(())
}

/// Read a swap state file from `dir`, which may be an archived swap.
#[cfg(feature = "_online")]
fn swap_read_state<T: serde::de::DeserializeOwned>(dir: &Path, file: &str) -> Option<T> {
    serde_json::from_str(&fs::read_to_string(dir.join(file)).ok()?).ok()
}

#[cfg(feature = "_online")]
fn psbt_fee(psbt: &Psbt) -> Result<u64, Error> {
    psbt.fee()
        .map(|fee| fee.to_sat())
        .map_err(|e| Error::Internal {
            details: e.to_string(),
        })
}
