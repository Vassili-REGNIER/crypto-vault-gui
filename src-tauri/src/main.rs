// src/main.rs

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Mutex;

use crypto_vault_gui_lib::{
    api::commands, application::vault_service::VaultService,
    infrastructure::storage::LocalFsStorage,
};

fn main() {
    if let Err(error) = run_app() {
        eprintln!("Fatal error while initializing the application: {error}");
        std::process::exit(1);
    }
}

fn run_app() -> Result<(), Box<dyn std::error::Error>> {
    let storage_adapter = LocalFsStorage::new()?;

    let vault_service = VaultService::new(storage_adapter);

    let app_state = Mutex::new(vault_service);

    println!("Starting Crypto Vault application...");

    tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            commands::is_vault_initialized_cmd,
            commands::initialize_vault_cmd,
            commands::unlock_vault_cmd,
            commands::lock_vault_cmd,
            commands::encrypt_and_store_cmd,
            commands::decrypt_and_store_cmd,
            commands::delete_vault_item_cmd,
            commands::list_vault_items
        ])
        .run(tauri::generate_context!())?;

    Ok(())
}
