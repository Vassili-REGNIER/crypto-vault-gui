use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::domain::models::{DataKey, MasterKey, VaultConfig, VaultItemMetadata};
use crate::domain::ports::StorageProvider;
use crate::error::{Result, VaultError};
use crate::infrastructure::crypto;

/// Main service used by the vault.
pub struct VaultService<S: StorageProvider> {
    storage: S,
    master_key: Option<MasterKey>,
}

impl<S: StorageProvider> VaultService<S> {
    /// Creates a new service.
    #[must_use]
    pub const fn new(storage: S) -> Self {
        Self {
            storage,
            master_key: None,
        }
    }

    /// Returns true if the vault is initialized.
    pub fn is_initialized(&self) -> Result<bool> {
        self.storage.is_initialized()
    }

    /// Initializes the vault with a password.
    pub fn initialize(&mut self, password: &str) -> Result<()> {
        if self.is_initialized()? {
            return Err(VaultError::CryptoError(
                "Vault is already initialized".to_string(),
            ));
        }

        let app_salt = crypto::kdf::generate_app_salt();
        let password_hash = crypto::kdf::hash_password(password, &app_salt)?;

        let config = VaultConfig {
            app_salt: app_salt.clone(),
            password_hash,
        };

        self.storage.write_config(&config)?;

        let derived_key = crypto::kdf::derive_master_key(password, &app_salt)?;
        self.master_key = Some(MasterKey::new(derived_key));

        Ok(())
    }

    /// Returns true if the vault is unlocked.
    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    /// Unlocks the vault with a password.
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        let config = self.storage.read_config()?;

        crypto::kdf::verify_password(password, &config.password_hash)?;

        let derived_key = crypto::kdf::derive_master_key(password, &config.app_salt)?;
        self.master_key = Some(MasterKey::new(derived_key));

        Ok(())
    }

    /// Locks the vault.
    pub fn lock(&mut self) {
        self.master_key = None;
    }

    /// Lists all items.
    pub fn list_items(&self) -> Result<Vec<String>> {
        self.storage.list_items()
    }

    /// Encrypts data and stores it.
    pub fn encrypt_item(&self, item_name: &str, mut input_stream: impl Read) -> Result<()> {
        let master_key = self.master_key.as_ref().ok_or(VaultError::VaultLocked)?;

        let dek_bytes = crypto::cipher::generate_random_key();
        let data_key = DataKey::new(dek_bytes.clone());

        let (encrypted_dek, dek_nonce) =
            crypto::cipher::encrypt_dek(master_key.as_bytes(), &dek_bytes)?;

        let metadata = VaultItemMetadata {
            item_name: item_name.to_string(),
            created_at_timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| VaultError::CryptoError(format!("System clock error: {e}")))?
                .as_secs(),
            encrypted_dek,
            dek_nonce,
            salt: vec![], // Salt used for KDF is typically stored globally, not per-file
        };

        self.storage.write_metadata(item_name, &metadata)?;

        let mut output_stream = self.storage.get_write_stream(item_name)?;
        crypto::cipher::encrypt_stream(data_key.as_bytes(), &mut input_stream, &mut output_stream)?;

        Ok(())
    }

    /// Decrypts an item into the output stream.
    pub fn decrypt_item(&self, item_name: &str, mut output_stream: impl Write) -> Result<()> {
        let master_key = self.master_key.as_ref().ok_or(VaultError::VaultLocked)?;

        let metadata = self.storage.read_metadata(item_name)?;

        let dek_bytes = crypto::cipher::decrypt_dek(
            master_key.as_bytes(),
            &metadata.encrypted_dek,
            &metadata.dek_nonce,
        )?;
        let data_key = DataKey::new(dek_bytes);

        let mut input_stream = self.storage.get_read_stream(item_name)?;
        crypto::cipher::decrypt_stream(data_key.as_bytes(), &mut input_stream, &mut output_stream)?;

        Ok(())
    }

    /// Deletes an item.
    pub fn delete_item(&self, item_name: &str) -> Result<()> {
        self.storage.delete_item(item_name)
    }
}

#[cfg(test)]
#[allow(clippy::bool_assert_comparison)]
mod tests {
    use super::*;
    use crate::infrastructure::storage::LocalFsStorage;
    use std::io::Cursor;

    struct TestStorageContext {
        _tempdir: tempfile::TempDir,
        storage: LocalFsStorage,
    }

    fn temp_storage() -> Result<TestStorageContext> {
        let tempdir = tempfile::tempdir()?;
        let storage = LocalFsStorage::with_base_dir(tempdir.path().to_path_buf())?;
        Ok(TestStorageContext {
            _tempdir: tempdir,
            storage,
        })
    }

    #[test]
    fn initialize_marks_vault_initialized_and_unlocked() -> Result<()> {
        let context = temp_storage()?;
        let storage = context.storage;
        let mut service = VaultService::new(storage);

        assert_eq!(service.is_initialized()?, false);
        assert_eq!(service.is_unlocked(), false);

        service.initialize("password")?;

        assert_eq!(service.is_initialized()?, true);
        assert_eq!(service.is_unlocked(), true);
        Ok(())
    }

    #[test]
    fn unlock_works_with_correct_password() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().to_path_buf();

        {
            let storage = LocalFsStorage::with_base_dir(base.clone())?;
            let mut service = VaultService::new(storage);
            service.initialize("secret-pass")?;
        }

        let storage = LocalFsStorage::with_base_dir(base)?;
        let mut service = VaultService::new(storage);

        assert_eq!(service.is_unlocked(), false);

        service.unlock("secret-pass")?;

        assert_eq!(service.is_unlocked(), true);
        Ok(())
    }

    #[test]
    fn encrypt_and_decrypt_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().to_path_buf();

        let storage = LocalFsStorage::with_base_dir(base)?;
        let mut service = VaultService::new(storage);

        service.initialize("password")?;

        let item_name = "item1";
        let plaintext = b"hello vault";
        let mut input = Cursor::new(plaintext.to_vec());

        service.encrypt_item(item_name, &mut input)?;

        let mut output = Vec::new();
        service.decrypt_item(item_name, &mut output)?;

        assert_eq!(output, plaintext);
        Ok(())
    }

    #[test]
    fn delete_item_removes_it_from_list() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let base = dir.path().to_path_buf();

        let storage = LocalFsStorage::with_base_dir(base)?;
        let mut service = VaultService::new(storage);

        service.initialize("password")?;

        let item_name = "to_delete";
        let mut input = Cursor::new(b"temporary".to_vec());
        service.encrypt_item(item_name, &mut input)?;

        let items = service.list_items()?;
        assert_eq!(items.contains(&item_name.to_string()), true);

        service.delete_item(item_name)?;

        let items_after = service.list_items()?;
        assert_eq!(items_after.contains(&item_name.to_string()), false);
        Ok(())
    }
}
