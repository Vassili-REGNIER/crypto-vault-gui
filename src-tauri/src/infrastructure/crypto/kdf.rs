use crate::error::{Result, VaultError};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, Params,
};

pub const MASTER_KEY_LENGTH: usize = 32;
const ARGON2_MEMORY_COST: u32 = 65_536;
const ARGON2_TIME_COST: u32 = 3;
const ARGON2_LANES: u32 = 4;

/// Generates a cryptographically secure random salt for the application.
pub fn generate_app_salt() -> String {
    SaltString::generate(&mut OsRng).as_str().to_string()
}

/// Creates a secure verification hash for the master password.
pub fn hash_password(password: &str, salt: &str) -> Result<String> {
    let argon2 = Argon2::default();
    let salt_string = SaltString::from_b64(salt)
        .map_err(|e| VaultError::CryptoError(format!("Invalid salt format: {e}")))?;

    let hash = argon2
        .hash_password(password.as_bytes(), &salt_string)
        .map_err(|e| VaultError::CryptoError(format!("Password hashing failed: {e}")))?;

    Ok(hash.to_string())
}

/// Verifies a password against a stored hash.
pub fn verify_password(password: &str, stored_hash: &str) -> Result<()> {
    let parsed_hash = PasswordHash::new(stored_hash)
        .map_err(|e| VaultError::CryptoError(format!("Invalid stored hash: {e}")))?;

    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .map_err(|_| VaultError::InvalidPassword)?;

    Ok(())
}

/// Derives the Master Key (KEK) using the provided password and the stored application salt.
pub fn derive_master_key(password: &str, salt: &str) -> Result<Vec<u8>> {
    let salt_string = SaltString::from_b64(salt)
        .map_err(|e| VaultError::CryptoError(format!("Invalid salt format: {e}")))?;

    let params = Params::new(
        ARGON2_MEMORY_COST,
        ARGON2_TIME_COST,
        ARGON2_LANES,
        Some(MASTER_KEY_LENGTH),
    )
    .map_err(|e| VaultError::InvalidKdfParams(e.to_string()))?;

    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let hash = argon2
        .hash_password(password.as_bytes(), &salt_string)
        .map_err(|e| VaultError::CryptoError(format!("Key derivation failed: {e}")))?;

    let derived_key = hash.hash.ok_or(VaultError::MissingDerivedKey)?;
    Ok(derived_key.as_bytes().to_vec())
}

#[cfg(test)]
#[allow(clippy::bool_assert_comparison)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_password_ok() -> Result<()> {
        let password = "test-password";
        let salt = generate_app_salt();

        let hash = hash_password(password, &salt)?;
        let result = verify_password(password, &hash);

        assert_eq!(result.is_ok(), true);
        Ok(())
    }

    #[test]
    fn verify_password_fails_for_wrong_password() -> Result<()> {
        let password = "correct-password";
        let salt = generate_app_salt();

        let hash = hash_password(password, &salt)?;
        let result = verify_password("wrong-password", &hash);

        assert_eq!(result.is_err(), true);
        Ok(())
    }

    #[test]
    fn derive_master_key_has_expected_length_and_is_deterministic() -> Result<()> {
        let password = "master-pass";
        let salt = generate_app_salt();

        let k1 = derive_master_key(password, &salt)?;
        let k2 = derive_master_key(password, &salt)?;

        assert_eq!(k1.len(), MASTER_KEY_LENGTH);
        assert_eq!(k1, k2);
        Ok(())
    }
}
