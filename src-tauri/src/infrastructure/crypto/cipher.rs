use aes_gcm::aead::{rand_core::RngCore, Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use std::io::{Read, Write};

use crate::error::{Result, VaultError};

pub const KEY_LENGTH: usize = 32;
pub const NONCE_LENGTH: usize = 12;
pub const CHUNK_SIZE: usize = 65536;
const CHUNK_LENGTH_PREFIX_SIZE: usize = 4;

/// Generates a random key.
#[must_use]
pub fn generate_random_key() -> Vec<u8> {
    let mut key = vec![0u8; KEY_LENGTH];
    OsRng.fill_bytes(&mut key);
    key
}

/// Generates a random nonce.
#[must_use]
pub fn generate_nonce() -> [u8; NONCE_LENGTH] {
    let mut nonce = [0u8; NONCE_LENGTH];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Encrypts a data key with a master key.
pub fn encrypt_dek(master_key: &[u8], dek: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(master_key)
        .map_err(|e| VaultError::CryptoError(format!("Invalid master key length: {e}")))?;

    let nonce_bytes = generate_nonce();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let encrypted_dek = cipher
        .encrypt(nonce, dek)
        .map_err(|e| VaultError::CryptoError(format!("Failed to encrypt DEK: {e}")))?;

    Ok((encrypted_dek, nonce_bytes.to_vec()))
}

/// Decrypts a data key with a master key.
pub fn decrypt_dek(master_key: &[u8], encrypted_dek: &[u8], nonce_bytes: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(master_key)
        .map_err(|e| VaultError::CryptoError(format!("Invalid master key length: {e}")))?;

    let nonce = Nonce::from_slice(nonce_bytes);

    let decrypted_dek = cipher.decrypt(nonce, encrypted_dek).map_err(|_| {
        VaultError::CryptoError(
            "Failed to decrypt DEK. Incorrect password or corrupted metadata.".to_string(),
        )
    })?;

    Ok(decrypted_dek)
}

/// Encrypts a stream and writes the ciphertext.
pub fn encrypt_stream(dek: &[u8], input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|e| VaultError::CryptoError(format!("Invalid DEK length: {e}")))?;

    let base_nonce = generate_nonce();
    output.write_all(&base_nonce)?;

    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut chunk_index: u64 = 0;

    loop {
        let bytes_read = input.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }

        let mut chunk_nonce = base_nonce;
        for (i, byte) in chunk_index.to_le_bytes().iter().enumerate() {
            if i < NONCE_LENGTH {
                chunk_nonce[i] ^= byte;
            }
        }

        let nonce = Nonce::from_slice(&chunk_nonce);
        let ciphertext = cipher
            .encrypt(nonce, &buffer[..bytes_read])
            .map_err(|e| VaultError::CryptoError(format!("Chunk encryption failed: {e}")))?;

        let chunk_len =
            u32::try_from(ciphertext.len()).map_err(|_| VaultError::InvalidChunkLength)?;
        output.write_all(&chunk_len.to_le_bytes())?;
        output.write_all(&ciphertext)?;

        chunk_index += 1;
    }

    Ok(())
}

/// Decrypts an arbitrary data stream in chunks and writes the plaintext to an output stream.
pub fn decrypt_stream(dek: &[u8], input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|e| VaultError::CryptoError(format!("Invalid DEK length: {e}")))?;

    let mut base_nonce = [0u8; NONCE_LENGTH];
    input.read_exact(&mut base_nonce)?;

    let mut chunk_index: u64 = 0;

    loop {
        let mut len_buf = [0u8; CHUNK_LENGTH_PREFIX_SIZE];
        match input.read_exact(&mut len_buf) {
            Ok(()) => (),
            Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break, // Reached end of stream
            Err(e) => return Err(e.into()),
        }

        let chunk_len = u32::from_le_bytes(len_buf) as usize;
        let mut chunk_buffer = vec![0u8; chunk_len];
        input.read_exact(&mut chunk_buffer)?;

        let mut chunk_nonce = base_nonce;
        for (i, byte) in chunk_index.to_le_bytes().iter().enumerate() {
            if i < NONCE_LENGTH {
                chunk_nonce[i] ^= byte;
            }
        }

        let nonce = Nonce::from_slice(&chunk_nonce);
        let plaintext = cipher
            .decrypt(nonce, chunk_buffer.as_slice())
            .map_err(|_| {
                VaultError::CryptoError(
                    "Chunk decryption failed. Data may be corrupted.".to_string(),
                )
            })?;

        output.write_all(&plaintext)?;
        chunk_index += 1;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn encrypt_and_decrypt_dek_roundtrip() -> Result<()> {
        let master_key = vec![1u8; KEY_LENGTH];
        let dek = vec![2u8; KEY_LENGTH];

        let (encrypted, nonce) = encrypt_dek(&master_key, &dek)?;
        let decrypted = decrypt_dek(&master_key, &encrypted, &nonce)?;

        assert_eq!(decrypted, dek);
        Ok(())
    }

    #[test]
    fn encrypt_and_decrypt_stream_roundtrip() -> Result<()> {
        let dek = vec![3u8; KEY_LENGTH];
        let plaintext = b"hello secret data";

        let mut input = Cursor::new(plaintext.to_vec());
        let mut encrypted = Vec::new();

        encrypt_stream(&dek, &mut input, &mut encrypted)?;

        let mut encrypted_cursor = Cursor::new(encrypted);
        let mut decrypted = Vec::new();

        decrypt_stream(&dek, &mut encrypted_cursor, &mut decrypted)?;

        assert_eq!(decrypted, plaintext);
        Ok(())
    }
}
