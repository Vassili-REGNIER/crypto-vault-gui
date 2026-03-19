const { invoke } = window.__TAURI__.core;

/**
 * SVG Icons used in the user interface.
 */
const icons = {
  shield: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  lock: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  unlock: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>',
  fileText: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/></svg>',
  eye: '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>'
};

let showDecrypted = false;
let isAppInitialized = false;
let hideDecryptedTimeoutId = null;

/**
 * Initializes the application lifecycle and DOM event listeners.
 */
document.addEventListener('DOMContentLoaded', async () => {
  document.getElementById('icon-shield').innerHTML = icons.shield;

  try {
    isAppInitialized = await invoke('is_vault_initialized_cmd');
    setupAuthUI();
  } catch (err) {
    showToast("Fatal error checking vault state", 'error');
  }

  setupAuthFlow();
  setupTabs();
  setupEncryptForm();
  setupLockButton();
});

function setupAuthUI() {
  const title = document.getElementById('auth-title');
  const desc = document.getElementById('auth-desc');
  const confirmField = document.getElementById('confirm-password-field');
  const confirmInput = document.getElementById('confirm-password');
  const btnAuth = document.getElementById('btn-auth');

  if (isAppInitialized) {
    title.textContent = 'Unlock Vault';
    desc.textContent = 'Enter your master password to access your data.';
    confirmField.hidden = true;
    confirmInput.removeAttribute('required');
    btnAuth.textContent = 'Unlock Vault';
  } else {
    title.textContent = 'Initialize Vault';
    desc.textContent = 'Create a strong master password to secure your new vault.';
    confirmField.hidden = false;
    confirmInput.setAttribute('required', 'true');
    btnAuth.textContent = 'Create Vault';
  }

  btnAuth.disabled = false;
  btnAuth.innerHTML = btnAuth.textContent;
}

function setupAuthFlow() {
  const form = document.getElementById('auth-form');
  const passwordInput = document.getElementById('master-password');
  const confirmInput = document.getElementById('confirm-password');
  const btnAuth = document.getElementById('btn-auth');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = passwordInput.value;

    if (!isAppInitialized && password !== confirmInput.value) {
      showToast('Passwords do not match.', 'error');
      return;
    }

    btnAuth.disabled = true;
    btnAuth.innerHTML = icons.lock + ' Processing...';

    try {
      if (isAppInitialized) {
        await invoke('unlock_vault_cmd', { password });
      } else {
        await invoke('initialize_vault_cmd', { password });
      }
      
      document.getElementById('auth-screen').hidden = true;
      document.getElementById('main-app').hidden = false;
      
      loadVaultItems();
      showToast(isAppInitialized ? 'Vault unlocked securely.' : 'Vault initialized securely.', 'success');
    } catch (err) {
      showToast(err, 'error');
      setupAuthUI();
    }
  });
}

/**
 * Configures the tab navigation between Encrypt and Decrypt views.
 */
function setupTabs() {
  const triggers = document.querySelectorAll('.tabs-trigger');
  const panels = document.querySelectorAll('.tabs-panel');

  triggers.forEach(trigger => {
    trigger.addEventListener('click', () => {
      const targetValue = trigger.getAttribute('data-value');

      triggers.forEach(t => t.setAttribute('aria-selected', 'false'));
      panels.forEach(p => p.setAttribute('aria-hidden', 'true'));

      trigger.setAttribute('aria-selected', 'true');
      const targetPanel = document.querySelector(`.tabs-panel[data-value="${targetValue}"]`);
      if (targetPanel) {
        targetPanel.setAttribute('aria-hidden', 'false');
      }

      if (targetValue === 'decrypt') {
        loadVaultItems();
      }
    });
  });
}

/**
 * Binds the encryption form to the Tauri backend.
 */
function setupEncryptForm() {
  const form = document.getElementById('encrypt-form');
  const btnEncrypt = document.getElementById('btn-encrypt');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const nameInput = document.getElementById('encrypt-name');
    const contentInput = document.getElementById('encrypt-content');

    btnEncrypt.disabled = true;
    btnEncrypt.innerHTML = icons.lock + ' Encrypting...';

    try {
      const response = await invoke('encrypt_and_store_cmd', {
        itemName: nameInput.value,
        plaintext: contentInput.value
      });

      showToast(response, 'success');
      form.reset();
    } catch (err) {
      showToast(err, 'error');
    } finally {
      btnEncrypt.disabled = false;
      btnEncrypt.innerHTML = 'Encrypt & Store';
    }
  });
}

function setupLockButton() {
  const btnLock = document.getElementById('btn-lock-vault');
  if (!btnLock) return;

  btnLock.addEventListener('click', async () => {
    btnLock.disabled = true;

    try {
      await invoke('lock_vault_cmd');

      const authScreen = document.getElementById('auth-screen');
      const mainApp = document.getElementById('main-app');
      const passwordInput = document.getElementById('master-password');
      const confirmInput = document.getElementById('confirm-password');
      const encryptForm = document.getElementById('encrypt-form');
      const vaultList = document.getElementById('vault-list');
      const decryptedTextarea = document.getElementById('decrypted-content');
      const decryptedBlock = document.getElementById('decrypted-block');
      const decryptEmpty = document.getElementById('decrypt-empty-state');
      const decryptActive = document.getElementById('decrypt-active-state');

      if (encryptForm) encryptForm.reset();
      if (vaultList) vaultList.innerHTML = '';
      if (decryptedTextarea) decryptedTextarea.value = '';
      if (decryptedBlock) decryptedBlock.hidden = true;
      if (decryptEmpty) decryptEmpty.hidden = false;
      if (decryptActive) decryptActive.hidden = true;
      if (passwordInput) passwordInput.value = '';
      if (confirmInput) confirmInput.value = '';

      authScreen.hidden = false;
      mainApp.hidden = true;

      isAppInitialized = true;
      setupAuthUI();
      showToast('Vault locked.', 'success');
    } catch (err) {
      showToast(err, 'error');
    } finally {
      btnLock.disabled = false;
    }
  });
}

/**
 * Fetches the list of encrypted items from the backend and populates the UI.
 */
async function loadVaultItems() {
  const listContainer = document.getElementById('vault-list');
  listContainer.innerHTML = '<p style="color:var(--muted-foreground); font-size: 0.875rem;">Loading items...</p>';

  try {
    const items = await invoke('list_vault_items');
    
    if (items.length === 0) {
      listContainer.innerHTML = '<p style="color:var(--muted-foreground); font-size: 0.875rem;">Your vault is empty.</p>';
      return;
    }

    listContainer.innerHTML = '';
    items.forEach(itemName => {
      const btn = document.createElement('button');
      btn.className = 'content-card';
      btn.innerHTML = `
        <div class="content-card-icon">${icons.fileText}</div>
        <div class="content-card-inner">
          <h3 class="content-card-title">${itemName}</h3>
          <p class="content-card-meta">Encrypted Payload</p>
        </div>
      `;
      btn.onclick = () => selectItemForDecryption(itemName, btn);
      listContainer.appendChild(btn);
    });
  } catch (err) {
    listContainer.innerHTML = '<p style="color:var(--destructive); font-size: 0.875rem;">Failed to load items.</p>';
    showToast(err, 'error');
  }
}

/**
 * Prepares the decryption view for a specific selected item.
 * * @param {string} itemName - The name of the file to decrypt.
 * @param {HTMLElement} btnElement - The UI button that was clicked.
 */
function selectItemForDecryption(itemName, btnElement) {
  document.querySelectorAll('.content-card').forEach(c => c.classList.remove('active'));
  btnElement.classList.add('active');

  document.getElementById('decrypt-empty-state').hidden = true;
  document.getElementById('decrypt-active-state').hidden = false;

  document.getElementById('decrypt-selected-name').textContent = itemName;
  
  const decryptedBlock = document.getElementById('decrypted-block');
  const decryptedTextarea = document.getElementById('decrypted-content');
  const btnDecrypt = document.getElementById('btn-decrypt');
  const btnDelete = document.getElementById('btn-delete');
  const btnCopy = document.getElementById('btn-copy-decrypted');
  const toggleVisibility = document.getElementById('toggle-decrypted');
  const formInner = document.getElementById('decrypt-form');

  decryptedBlock.hidden = true;
  decryptedTextarea.value = '';
  showDecrypted = false;
  clearHideDecryptedTimer();

  formInner.onsubmit = async (e) => {
    e.preventDefault();
    
    btnDecrypt.disabled = true;
    btnDecrypt.innerHTML = icons.unlock + ' Decrypting...';
    
    try {
      const plaintext = await invoke('decrypt_and_store_cmd', { itemName });
      
      showToast('Payload decrypted successfully.', 'success');
      showDecrypted = true;
      decryptedBlock.hidden = false;
      decryptedTextarea.value = plaintext;
      
      decryptedTextarea.style.display = 'block';
      updateVisibilityToggle();
      startHideDecryptedTimer(decryptedTextarea, updateVisibilityToggle);
    } catch (err) {
      showToast(err, 'error');
      decryptedBlock.hidden = true;
    } finally {
      btnDecrypt.disabled = false;
      btnDecrypt.innerHTML = 'Decrypt Payload';
    }
  };

  if (btnDelete) {
    btnDelete.onclick = async () => {
      const confirmed = window.confirm(`Delete '${itemName}' from the vault?`);
      if (!confirmed) return;

      btnDelete.disabled = true;

      try {
        const message = await invoke('delete_vault_item_cmd', { itemName });
        showToast(message, 'success');

        decryptedBlock.hidden = true;
        decryptedTextarea.value = '';
        clearHideDecryptedTimer();
        document.getElementById('decrypt-empty-state').hidden = false;
        document.getElementById('decrypt-active-state').hidden = true;

        document.querySelectorAll('.content-card').forEach(c => c.classList.remove('active'));
        await loadVaultItems();
      } catch (err) {
        showToast(err, 'error');
      } finally {
        btnDelete.disabled = false;
      }
    };
  }

  if (btnCopy) {
    btnCopy.onclick = async () => {
      if (!decryptedTextarea.value) {
        showToast('Nothing to copy.', 'error');
        return;
      }

      try {
        await navigator.clipboard.writeText(decryptedTextarea.value);
        showToast('Decrypted content copied to clipboard.', 'success');
      } catch (err) {
        showToast('Failed to copy content.', 'error');
      }
    };
  }

  toggleVisibility.onclick = () => {
    showDecrypted = !showDecrypted;
    decryptedTextarea.style.display = showDecrypted ? 'block' : 'none';
    updateVisibilityToggle();
  };

  function updateVisibilityToggle() {
    toggleVisibility.innerHTML = showDecrypted ? icons.eyeOff : icons.eye;
    toggleVisibility.title = showDecrypted ? 'Hide Content' : 'Show Content';
  }
}

function clearHideDecryptedTimer() {
  if (hideDecryptedTimeoutId !== null) {
    clearTimeout(hideDecryptedTimeoutId);
    hideDecryptedTimeoutId = null;
  }
}

function startHideDecryptedTimer(textarea, updateVisibilityToggle) {
  clearHideDecryptedTimer();

  hideDecryptedTimeoutId = setTimeout(() => {
    showDecrypted = false;
    textarea.style.display = 'none';
    updateVisibilityToggle();
    showToast('Decrypted content was hidden for your security.', 'success');
  }, 30000);
}

/**
 * Displays a temporary toast notification on the screen.
 * * @param {string} message - The message to display.
 * @param {string} type - The toast variant ('success' or 'error').
 */
function showToast(message, type = 'success') {
  const existing = document.querySelector('.toast');
  if (existing) existing.remove();

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  
  document.body.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 300);
  }, 3000);
}