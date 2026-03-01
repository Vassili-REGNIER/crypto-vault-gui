#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use std::fs;
use std::path::PathBuf;

use aes_gcm::aead::{rand_core::RngCore, OsRng};

use crypto_vault_gui_lib::{
    io::file_worker, 
    crypto::{cipher, kdf},
    error::{VaultError, Result}
};

const SALT_LENGTH: usize = 16;

/// Retrieves the application's secure storage directory.
///
/// Automatically resolves the correct application data path based on the operating system
/// and ensures the directory exists before returning.
///
/// # Returns
///
/// A `Result` containing the `PathBuf` to the storage directory, or an error message.
pub fn get_vault_dir() -> Result<PathBuf> {
    let mut path = dirs::data_dir().ok_or(VaultError::SystemDirectoryNotFound)?;
    path.push("crypto-vault");
    path.push("storage");

    if !path.exists() {
        fs::create_dir_all(&path)?;
    }

    Ok(path)
}

/// Retrieves a list of all encrypted files currently stored in the vault.
///
/// # Returns
///
/// A `Result` containing a vector of file names (as `String`), or an error message.
#[tauri::command]
fn list_vault_items() -> Result<Vec<String>> {
    let vault_dir = get_vault_dir()?;
    let mut items = Vec::new();

    let entries = fs::read_dir(vault_dir)?;

    for entry in entries.flatten() {
        if let Ok(file_type) = entry.file_type() {
            if file_type.is_file() {
                if let Some(name) = entry.file_name().to_str() {
                    items.push(name.to_string());
                }
            }
        }
    }

    Ok(items)
}

/// Generates a cryptographically secure random salt.
///
/// # Returns
///
/// A fixed-size array of bytes representing the salt.
fn generate_salt() -> [u8; SALT_LENGTH] {
    let mut salt = [0u8; SALT_LENGTH];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Encrypts data and saves it directly into the managed vault directory.
///
/// # Arguments
///
/// * `item_name` - The identifier name chosen by the user for this encrypted content.
/// * `plaintext` - The raw string data to be encrypted.
/// * `password` - The secret password used for key derivation.
///
/// # Returns
///
/// A `Result` indicating success.
#[tauri::command]
fn encrypt_and_store(item_name: String, plaintext: String, password: String) -> Result<String> {
    let mut target_path = get_vault_dir()?;
    target_path.push(format!("{}.vault", item_name));

    let salt = generate_salt();
    let key = kdf::derive_key(password.as_bytes(), &salt)?;
    let encrypted_data = cipher::encrypt_data(&key, plaintext.as_bytes())?;

    let mut final_data = Vec::with_capacity(SALT_LENGTH + encrypted_data.len());
    final_data.extend_from_slice(&salt);
    final_data.extend_from_slice(&encrypted_data);

    file_worker::write_file(&target_path, &final_data)?;

    Ok(format!("Successfully secured '{}' in the vault.", item_name))
}

/// Decrypts a managed file from the vault using the provided password.
///
/// # Arguments
///
/// * `item_name` - The exact name of the file to decrypt.
/// * `password` - The secret password required for decryption.
///
/// # Returns
///
/// A `Result` containing the decrypted string payload.
#[tauri::command]
fn decrypt_from_store(item_name: String, password: String) -> Result<String> {
    let mut target_path = get_vault_dir()?;
    target_path.push(item_name);

    if !target_path.exists() {
        return Err(VaultError::ItemNotFound);
    }

    let file_data = file_worker::read_file(&target_path)?;

    if file_data.len() < SALT_LENGTH {
        return Err(VaultError::CryptoError(
            "File is too small to contain a valid salt".to_string(),
        ));
    }

    let (salt, encrypted_payload) = file_data.split_at(SALT_LENGTH);

    let key = kdf::derive_key(password.as_bytes(), salt)?;
    let plaintext_bytes = cipher::decrypt_data(&key, encrypted_payload)?;

    let plaintext_string = String::from_utf8(plaintext_bytes)
        .map_err(|_| VaultError::CryptoError("Decrypted data is not valid UTF-8".to_string()))?;

    Ok(plaintext_string)
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            list_vault_items,
            encrypt_and_store,
            decrypt_from_store
        ])
        .run(tauri::generate_context!())
        .expect("Fatal error while initializing the Tauri application GUI");
}