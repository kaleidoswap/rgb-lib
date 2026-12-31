//! Public handles for the per-operation proxy keys. Keeping the root in the wallet
//! also works for watch-only wallets and keeps it independent of Bitcoin signing keys.
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::core::SCRIPT_PROXY_KEY_FILE;
use super::*;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ScriptKey {
    salt: [u8; 32],
    pub(super) public_key: [u8; 32],
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Invoice,
    Payment,
}

fn random_bytes() -> Result<[u8; 32], Error> {
    let mut bytes = [0; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Internal {
            details: s!("cannot generate script proxy key material"),
        })?;
    Ok(bytes)
}

impl ScriptKey {
    pub(super) fn new(
        wallet: &Wallet,
        role: Role,
        recipient: &str,
    ) -> Result<(Self, ed25519_dalek::SigningKey), Error> {
        let path = wallet.wallet_dir().join(SCRIPT_PROXY_KEY_FILE);
        if !path.try_exists()? {
            // Publish only a complete file, with owner-only permissions on Unix.
            // Concurrent creators must use the same winner and never overwrite it.
            let mut tmp = tempfile::NamedTempFile::new_in(wallet.wallet_dir())?;
            #[cfg(unix)]
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
            tmp.write_all(&random_bytes()?)?;
            tmp.as_file().sync_all()?;
            match tmp.persist_noclobber(&path) {
                Ok(_) => {
                    sync_dir(wallet.wallet_dir())?;
                    let txn = wallet.database().begin_transaction()?;
                    wallet.update_backup_info(&txn, false)?;
                    txn.commit()?;
                    wallet.trigger_auto_backup();
                }
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.error.into()),
            }
        }
        let salt = random_bytes()?;
        let key = Self::derive(wallet, role, recipient, &salt)?;
        Ok((
            Self {
                salt,
                public_key: key.verifying_key().to_bytes(),
            },
            key,
        ))
    }

    fn derive(
        wallet: &Wallet,
        role: Role,
        recipient: &str,
        salt: &[u8; 32],
    ) -> Result<ed25519_dalek::SigningKey, Error> {
        // Check the published file itself, including on restart and after restore.
        let mut file = fs::File::open(wallet.wallet_dir().join(SCRIPT_PROXY_KEY_FILE))?;
        let metadata = file.metadata()?;
        #[cfg(unix)]
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Internal {
                details: s!("script proxy key file must be accessible only to its owner"),
            });
        }
        if !metadata.is_file() || metadata.len() != 32 {
            return Err(Error::InvalidContentSignature);
        }
        let mut root = [0; 32];
        std::io::Read::read_exact(&mut file, &mut root)?;
        let domain: &[u8] = match role {
            Role::Invoice => b"rgb-lib/script-invoice/v1/",
            Role::Payment => b"rgb-lib/script-payment/v1/",
        };
        let mut seed = [0; 32];
        Hkdf::<Sha256>::new(Some(salt), &root)
            .expand_multi_info(&[domain, recipient.as_bytes()], &mut seed)
            .expect("HKDF expand to 32 bytes");
        Ok(ed25519_from_seed(&seed))
    }

    pub(super) fn open(
        &self,
        wallet: &Wallet,
        role: Role,
        recipient: &str,
    ) -> Result<ed25519_dalek::SigningKey, Error> {
        let key = Self::derive(wallet, role, recipient, &self.salt)?;
        if key.verifying_key().to_bytes() != self.public_key {
            return Err(Error::InvalidContentSignature);
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::test::get_test_wallet;

    #[cfg(unix)]
    #[test]
    fn script_key_requires_owner_only_access() {
        let wallet = get_test_wallet(false, None);
        let path = wallet.wallet_dir().join(SCRIPT_PROXY_KEY_FILE);
        let mut file = fs::File::create_new(path).unwrap();
        file.write_all(&[0; 32]).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        assert!(matches!(
            ScriptKey::new(&wallet, Role::Invoice, "recipient"),
            Err(Error::Internal { .. })
        ));
    }

    #[test]
    fn script_key_handle_is_wallet_role_and_recipient_bound() {
        let wallet = get_test_wallet(false, None);
        let other = get_test_wallet(false, None);
        let (handle, key) = ScriptKey::new(&wallet, Role::Invoice, "recipient").unwrap();
        let saved = serde_json::to_value(&handle).unwrap();
        assert_eq!(saved.as_object().unwrap().len(), 2);
        assert!(saved.get("salt").is_some());
        assert_eq!(
            saved["public_key"],
            serde_json::json!(key.verifying_key().to_bytes())
        );
        let handle: ScriptKey = serde_json::from_value(saved).unwrap();
        assert!(handle.open(&wallet, Role::Invoice, "recipient").is_ok());
        assert!(handle.open(&wallet, Role::Payment, "recipient").is_err());
        assert!(handle.open(&wallet, Role::Invoice, "other").is_err());
        assert!(handle.open(&other, Role::Invoice, "recipient").is_err());
        assert!(!other.wallet_dir().join(SCRIPT_PROXY_KEY_FILE).exists());
        ScriptKey::new(&other, Role::Invoice, "recipient").unwrap();
        assert!(handle.open(&other, Role::Invoice, "recipient").is_err());
        let (next, _) = ScriptKey::new(&wallet, Role::Invoice, "recipient").unwrap();
        assert_ne!(handle.public_key, next.public_key);
    }
}
