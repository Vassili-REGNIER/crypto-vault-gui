use std::fmt;

use serde::{Deserialize, Serialize};

/// Represents the Master Key (KEK/Key Encryption Key) held in memory.
pub struct MasterKey {
    raw_key: Vec<u8>,
}

impl MasterKey {
    /// Creates a new `MasterKey` instance from a raw byte vector.
    #[must_use]
    pub const fn new(raw_key: Vec<u8>) -> Self {
        Self { raw_key }
    }

    /// Exposes the key material as a read-only byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw_key
    }
}

/// Enforces the RAII pattern to securely wipe the master key from memory
/// when the object goes out of scope
impl Drop for MasterKey {
    fn drop(&mut self) {
        for byte in &mut self.raw_key {
            *byte = 0;
        }
    }
}

/// Implements Debug manually to prevent leaking the secret key in application logs.
impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MasterKey([REDACTED])")
    }
}

/// Represents the Data Encryption Key (DEK) used for individual payloads.
pub struct DataKey {
    raw_key: Vec<u8>,
}

impl DataKey {
    /// Creates a new `DataKey` instance.
    #[must_use]
    pub const fn new(raw_key: Vec<u8>) -> Self {
        Self { raw_key }
    }

    /// Exposes the key material as a read-only byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw_key
    }
}

impl Drop for DataKey {
    fn drop(&mut self) {
        for byte in &mut self.raw_key {
            *byte = 0;
        }
    }
}

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DataKey([REDACTED])")
    }
}

/// Represents the public metadata associated with an encrypted vault item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItemMetadata {
    pub item_name: String,
    pub created_at_timestamp: u64,
    pub encrypted_dek: Vec<u8>,
    pub dek_nonce: Vec<u8>,
    pub salt: Vec<u8>,
}

/// Represents the global application configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub app_salt: String,
    pub password_hash: String,
}
