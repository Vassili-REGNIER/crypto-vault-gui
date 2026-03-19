use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::PathBuf;

use crate::domain::models::{VaultConfig, VaultItemMetadata};
use crate::domain::ports::StorageProvider;
use crate::error::{Result, VaultError};

const DATA_EXTENSION: &str = "vault";
const METADATA_EXTENSION: &str = "meta";

const CONFIG_FILE: &str = "vault_config.json";

/// Storage that uses the local file system.
pub struct LocalFsStorage {
    base_dir: PathBuf,
}

impl LocalFsStorage {
    /// Creates a new storage instance.
    pub fn new() -> Result<Self> {
        let mut path = dirs::data_dir().ok_or(VaultError::SystemDirectoryNotFound)?;

        path.push("crypto-vault");
        path.push("storage");

        Self::with_base_dir(path)
    }

    /// Creates storage in a custom directory.
    pub fn with_base_dir(path: PathBuf) -> Result<Self> {
        if !path.exists() {
            fs::create_dir_all(&path)?;
        }

        Ok(Self { base_dir: path })
    }

    /// Builds a path for one file.
    fn get_file_path(&self, item_name: &str, extension: &str) -> PathBuf {
        self.base_dir.join(format!("{item_name}.{extension}"))
    }
}

impl StorageProvider for LocalFsStorage {
    fn get_read_stream(&self, item_name: &str) -> Result<Box<dyn Read>> {
        let path = self.get_file_path(item_name, DATA_EXTENSION);
        let file = File::open(path)?;

        Ok(Box::new(file))
    }

    fn get_write_stream(&self, item_name: &str) -> Result<Box<dyn Write>> {
        let path = self.get_file_path(item_name, DATA_EXTENSION);
        let file = File::create(path)?;

        Ok(Box::new(file))
    }

    fn list_items(&self) -> Result<Vec<String>> {
        let mut items = Vec::new();
        let entries = fs::read_dir(&self.base_dir)?;

        for entry in entries {
            let entry = entry?;
            let path = entry.path();

            if path.is_file() && path.extension().unwrap_or_default() == DATA_EXTENSION {
                if let Some(file_stem) = path.file_stem().and_then(|s| s.to_str()) {
                    items.push(file_stem.to_string());
                }
            }
        }
        items.sort_unstable();

        Ok(items)
    }

    fn read_metadata(&self, item_name: &str) -> Result<VaultItemMetadata> {
        let path = self.get_file_path(item_name, METADATA_EXTENSION);

        if !path.exists() {
            return Err(VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Metadata file not found",
            )));
        }

        let file = File::open(path)?;
        let metadata: VaultItemMetadata = serde_json::from_reader(file).map_err(|e| {
            VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to parse metadata: {e}"),
            ))
        })?;

        Ok(metadata)
    }

    fn write_metadata(&self, item_name: &str, metadata: &VaultItemMetadata) -> Result<()> {
        let path = self.get_file_path(item_name, METADATA_EXTENSION);
        let file = File::create(path)?;

        serde_json::to_writer_pretty(file, metadata).map_err(|e| {
            VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to serialize metadata: {e}"),
            ))
        })?;

        Ok(())
    }

    fn delete_item(&self, item_name: &str) -> Result<()> {
        let data_path = self.get_file_path(item_name, DATA_EXTENSION);
        let meta_path = self.get_file_path(item_name, METADATA_EXTENSION);

        if data_path.exists() {
            fs::remove_file(data_path)?;
        }
        if meta_path.exists() {
            fs::remove_file(meta_path)?;
        }

        Ok(())
    }

    fn is_initialized(&self) -> Result<bool> {
        Ok(self.base_dir.join(CONFIG_FILE).exists())
    }

    fn read_config(&self) -> Result<VaultConfig> {
        let path = self.base_dir.join(CONFIG_FILE);
        let file = File::open(path)?;

        let config: VaultConfig = serde_json::from_reader(file).map_err(|e| {
            VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to parse vault config: {e}"),
            ))
        })?;

        Ok(config)
    }

    fn write_config(&self, config: &VaultConfig) -> Result<()> {
        let path = self.base_dir.join(CONFIG_FILE);
        let file = File::create(path)?;

        serde_json::to_writer_pretty(file, config).map_err(|e| {
            VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to serialize vault config: {e}"),
            ))
        })?;

        Ok(())
    }
}
