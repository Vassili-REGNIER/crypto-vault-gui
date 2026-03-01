use serde::Serialize;
use std::io;
use thiserror::Error;

/// Represents all possible errors that can occur within the Crypto Vault application.
#[derive(Error, Debug)]
pub enum VaultError {
    /// IO error wrapping standard library IO errors.
    #[error("Failed to perform I/O operation: {0}")]
    Io(#[from] io::Error),

    /// Cryptographic error indicating a failure during encryption or decryption.
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),

    /// Key derivation error indicating the password could not be processed.
    #[error("Failed to derive key from the provided material")]
    KeyDerivationFailed,

    // --- New Errors for the GUI and Storage ---

    /// Error returned when the OS specific data directory cannot be found.
    #[error("Could not locate the system data directory to create the vault")]
    SystemDirectoryNotFound,

    /// Error returned when trying to decrypt an item that doesn't exist.
    #[error("The requested vault item does not exist")]
    ItemNotFound,
}

/// Implements `Serialize` for `VaultError` so it can be sent to the Tauri frontend.
///
/// Tauri requires errors returned from commands to be serializable. We serialize
/// the error simply as its string representation (provided by `thiserror`).
impl Serialize for VaultError {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

/// A specialized Result type for the Crypto Vault application.
pub type Result<T> = std::result::Result<T, VaultError>;