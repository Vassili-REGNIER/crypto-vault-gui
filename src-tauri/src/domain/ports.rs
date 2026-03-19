use std::io::{Read, Write};

use crate::domain::models::VaultItemMetadata;
use crate::error::Result;

/// Trait for storage backends.
pub trait StorageProvider: Send + Sync {
    /// Opens a read stream for an item.
    fn get_read_stream(&self, item_name: &str) -> Result<Box<dyn Read>>;

    /// Opens a write stream for an item.
    fn get_write_stream(&self, item_name: &str) -> Result<Box<dyn Write>>;

    /// Lists all stored item names.
    fn list_items(&self) -> Result<Vec<String>>;

    /// Reads metadata for an item.
    fn read_metadata(&self, item_name: &str) -> Result<VaultItemMetadata>;

    /// Writes metadata for an item.
    fn write_metadata(&self, item_name: &str, metadata: &VaultItemMetadata) -> Result<()>;

    /// Deletes an item and its metadata.
    fn delete_item(&self, item_name: &str) -> Result<()>;

    /// Returns true if the vault is initialized.
    fn is_initialized(&self) -> Result<bool>;

    /// Reads the vault config.
    fn read_config(&self) -> Result<crate::domain::models::VaultConfig>;

    /// Writes the vault config.
    fn write_config(&self, config: &crate::domain::models::VaultConfig) -> Result<()>;
}
