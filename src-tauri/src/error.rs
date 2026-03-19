use serde::Serialize;
use std::{io, sync::PoisonError};
use thiserror::Error;

/// Main error type for the vault.
#[derive(Error, Debug)]
pub enum VaultError {
    /// Vault is locked.
    #[error("The vault is currently locked. Please unlock it first.")]
    VaultLocked,

    /// I/O error.
    #[error("Failed to perform I/O operation: {0}")]
    Io(#[from] io::Error),

    /// Crypto error.
    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),

    /// Key derivation error.
    #[error("Failed to derive key from the provided material")]
    KeyDerivationFailed,

    /// System directory error.
    #[error("Could not locate the system data directory to create the vault")]
    SystemDirectoryNotFound,

    /// Item not found.
    #[error("The requested vault item does not exist")]
    ItemNotFound,

    /// Invalid password.
    #[error("Invalid master password")]
    InvalidPassword,

    /// Mutex was poisoned by a panic.
    #[error("Concurrent state is poisoned and cannot be accessed safely")]
    StatePoisoned,

    /// Invalid chunk length while stream processing.
    #[error("Encrypted chunk length exceeds supported size")]
    InvalidChunkLength,

    /// Invalid KDF parameters.
    #[error("Invalid key derivation parameters: {0}")]
    InvalidKdfParams(String),

    /// Missing key material in derived hash output.
    #[error("Derived key is missing from Argon2 output")]
    MissingDerivedKey,
}

impl<T> From<PoisonError<T>> for VaultError {
    fn from(_: PoisonError<T>) -> Self {
        Self::StatePoisoned
    }
}

/// Simple serialized version of the error for the UI.
impl Serialize for VaultError {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let message = match self {
            Self::VaultLocked => "The vault is locked. Please unlock it first.",
            Self::Io(_) => "A storage error occurred.",
            Self::CryptoError(_) => "An encryption or decryption error occurred.",
            Self::KeyDerivationFailed => "Key derivation failed.",
            Self::SystemDirectoryNotFound => "Vault storage directory is not available.",
            Self::ItemNotFound => "The requested item does not exist.",
            Self::InvalidPassword => "Invalid master password.",
            Self::StatePoisoned => "Vault state is inconsistent due to a previous internal error.",
            Self::InvalidChunkLength => "Encrypted chunk is too large to process.",
            Self::InvalidKdfParams(_) => "Invalid key derivation parameters.",
            Self::MissingDerivedKey => "Failed to extract key material from key derivation output.",
        };

        serializer.serialize_str(message)
    }
}

/// Shortcut result type.
pub type Result<T> = std::result::Result<T, VaultError>;
