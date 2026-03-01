use argon2::Argon2;
use crate::error::{Result, VaultError};

const KEY_LENGTH: usize = 32;

/// Derives a 32-byte cryptographic key from a provided password and a salt.
///
/// Uses the Argon2 algorithm to protect against brute-force and dictionary attacks.
/// 
/// # Arguments
///
/// * `password` - The secret password provided by the user.
/// * `salt` - A unique cryptographic salt to ensure unique keys even for identical passwords.
///
/// # Returns
///
/// A `Result` containing the 32-byte derived key.
pub fn derive_key(password: &[u8], salt: &[u8]) -> Result<[u8; KEY_LENGTH]> {
    let mut key = [0u8; KEY_LENGTH];
    
    Argon2::default()
        .hash_password_into(password, salt, &mut key)
        .map_err(|_| VaultError::KeyDerivationFailed)?;
        
    Ok(key)
}