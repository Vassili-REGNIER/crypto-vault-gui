use aes_gcm::{
    aead::{Aead, KeyInit, OsRng, rand_core::RngCore},
    Aes256Gcm, Nonce,
};

use crate::error::{Result, VaultError};

const NONCE_LENGTH: usize = 12;

/// Encrypts the provided plaintext using AES-256-GCM.
///
/// Generates a random 12-byte nonce, encrypts the plaintext, and prepends
/// the nonce to the resulting ciphertext to allow decryption later.
///
/// # Arguments
///
/// * `key` - A 32-byte cryptographic key.
/// * `plaintext` - The raw data to be encrypted.
///
/// # Returns
///
/// A `Result` containing the nonce concatenated with the ciphertext.
pub fn encrypt_data(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| VaultError::CryptoError("Invalid key length".to_string()))?;

    let mut nonce_bytes = [0u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| VaultError::CryptoError(e.to_string()))?;

    let mut result = Vec::with_capacity(nonce_bytes.len() + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(result)
}

/// Decrypts the provided ciphertext using AES-256-GCM.
///
/// Expects the first 12 bytes of the input to be the nonce used during encryption,
/// followed by the actual ciphertext and authentication tag.
///
/// # Arguments
///
/// * `key` - A 32-byte cryptographic key.
/// * `encrypted_data` - The data to be decrypted, starting with a 12-byte nonce.
///
/// # Returns
///
/// A `Result` containing the decrypted plaintext.
pub fn decrypt_data(key: &[u8], encrypted_data: &[u8]) -> Result<Vec<u8>> {
    if encrypted_data.len() < NONCE_LENGTH {
        return Err(VaultError::CryptoError("Data too short to contain nonce".to_string()));
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| VaultError::CryptoError("Invalid key length".to_string()))?;

    let (nonce_bytes, ciphertext) = encrypted_data.split_at(NONCE_LENGTH);
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| VaultError::CryptoError(e.to_string()))?;

    Ok(plaintext)
}