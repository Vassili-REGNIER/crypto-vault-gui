#![allow(clippy::bool_assert_comparison)]

use crypto_vault_gui_lib::application::vault_service::VaultService;
use crypto_vault_gui_lib::error::Result;
use crypto_vault_gui_lib::infrastructure::storage::LocalFsStorage;

#[test]
fn vault_end_to_end_initialize_encrypt_decrypt_delete() -> Result<()> {
    let tempdir = tempfile::tempdir()?;
    let storage = LocalFsStorage::with_base_dir(tempdir.path().to_path_buf())?;
    let mut service = VaultService::new(storage);

    service.initialize("e2e-passphrase")?;
    service.lock();
    service.unlock("e2e-passphrase")?;

    let item_name = "e2e-item";
    let plaintext = "portfolio secret";
    service.encrypt_item(item_name, plaintext.as_bytes())?;

    let mut decrypted_bytes = Vec::new();
    service.decrypt_item(item_name, &mut decrypted_bytes)?;
    assert_eq!(String::from_utf8_lossy(&decrypted_bytes), plaintext);

    let items = service.list_items()?;
    assert_eq!(items, vec![item_name.to_string()]);

    service.delete_item(item_name)?;
    let items_after = service.list_items()?;
    assert_eq!(items_after.is_empty(), true);

    Ok(())
}
