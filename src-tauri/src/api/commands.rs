// src/api/commands.rs

use std::sync::Mutex;
use tauri::State;
use zeroize::Zeroize;

use crate::application::vault_service::VaultService;
use crate::error::{Result, VaultError};
use crate::infrastructure::storage::LocalFsStorage;

/// Shared state for Tauri commands.
type AppState<'a> = State<'a, Mutex<VaultService<LocalFsStorage>>>;

/// Unlocks the vault with a password.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn unlock_vault_cmd(mut password: String, state: AppState) -> Result<String> {
    let result = {
        let mut service = state.lock()?;
        service.unlock(&password)
    };

    password.zeroize();

    result.map(|()| String::from("Vault unlocked successfully"))
}

/// Locks the vault in memory.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn lock_vault_cmd(state: AppState) -> Result<String> {
    {
        let mut service = state.lock()?;
        service.lock();
    }

    Ok(String::from("Vault locked successfully"))
}

/// Encrypts a string and stores it.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn encrypt_and_store_cmd(
    item_name: String,
    plaintext: String,
    state: AppState,
) -> Result<String> {
    {
        let service = state.lock()?;
        service.encrypt_item(&item_name, plaintext.as_bytes())?;
    }

    Ok(format!("Successfully secured '{item_name}' in the vault."))
}

/// Decrypts an item and returns the plaintext string.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn decrypt_and_store_cmd(item_name: String, state: AppState) -> Result<String> {
    // A standard byte vector natively implements std::io::Write
    let mut plaintext_bytes = Vec::new();
    {
        let service = state.lock()?;
        service.decrypt_item(&item_name, &mut plaintext_bytes)?;
    }

    let plaintext_string = String::from_utf8(plaintext_bytes).map_err(|_| {
        VaultError::CryptoError(String::from("Decrypted payload is not valid UTF-8"))
    })?;

    Ok(plaintext_string)
}

/// Deletes an item from the vault.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn delete_vault_item_cmd(item_name: String, state: AppState) -> Result<String> {
    {
        let service = state.lock()?;
        service.delete_item(&item_name)?;
    }

    Ok(format!("Deleted '{item_name}' from the vault."))
}

/// Lists all encrypted item names.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn list_vault_items(state: AppState) -> Result<Vec<String>> {
    let service = state.lock()?;
    service.list_items()
}

/// Returns true if the vault is already initialized.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn is_vault_initialized_cmd(state: AppState) -> Result<bool> {
    let service = state.lock()?;
    service.is_initialized()
}

/// Initializes the vault with a new password.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn initialize_vault_cmd(mut password: String, state: AppState) -> Result<String> {
    let result = {
        let mut service = state.lock()?;
        service.initialize(&password)
    };

    password.zeroize();

    result.map(|()| String::from("Vault initialized successfully"))
}
