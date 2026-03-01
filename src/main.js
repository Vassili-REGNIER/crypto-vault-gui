const { invoke } = window.__TAURI__.core;

/**
 * SVG Icons used in the user interface.
 */
const icons = {
  shield: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  lock: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  fileText: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/><path d="M10 5H8"/></svg>',
  unlock: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>',
  eye: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-4.905"/><path d="m2 2 20 20"/></svg>'
};

/**
 * Displays a toast notification on the screen.
 *
 * @param {string} message - The message to display.
 * @param {string} [type='success'] - The styling type for the toast ('success' or 'error').
 */
function showToast(message, type = 'success') {
  const existing = document.getElementById('toast-container');
  if (existing) existing.remove();
  const div = document.createElement('div');
  div.id = 'toast-container';
  div.className = `toast ${type}`;
  div.textContent = message;
  document.body.appendChild(div);
  setTimeout(() => div.remove(), 3000);
}

/**
 * Escapes HTML characters to mitigate cross-site scripting (XSS) risks.
 *
 * @param {string} s - The raw string input.
 * @returns {string} The escaped string.
 */
function escapeHtml(s) {
  const div = document.createElement('div');
  div.textContent = s;
  return div.innerHTML;
}

/**
 * Initializes the user interface layout and default components.
 */
function initUI() {
  document.getElementById('icon-shield').innerHTML = icons.shield;
  document.getElementById('icon-empty-file').innerHTML = icons.fileText;
  document.getElementById('btn-encrypt').innerHTML = icons.lock + ' Encrypt';
  document.getElementById('btn-decrypt').innerHTML = icons.unlock + ' Decrypt';
}

/**
 * Binds event listeners to handle the tab navigation functionality.
 */
function initTabs() {
  const triggers = document.querySelectorAll('.tabs-trigger');
  const panels = document.querySelectorAll('.tabs-panel');
  triggers.forEach((trig) => {
    trig.addEventListener('click', () => {
      const value = trig.getAttribute('data-value');
      triggers.forEach(t => t.setAttribute('aria-selected', t.getAttribute('data-value') === value));
      panels.forEach(p => p.setAttribute('aria-hidden', p.getAttribute('data-value') !== value));
      if (value === 'decrypt') renderDecryptTab();
    });
  });
}

/**
 * Configures the encryption form and handles submission to the backend.
 */
function initEncryptTab() {
  const encryptForm = document.getElementById('encrypt-form');
  const contentTextarea = document.getElementById('content');
  const nameInput = document.getElementById('name');
  const passwordInput = document.getElementById('password');
  const btnEncrypt = document.getElementById('btn-encrypt');

  encryptForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const content = contentTextarea.value.trim();
    const name = nameInput.value.trim();
    const password = passwordInput.value;

    if (!content) {
      showToast('Please provide content to encrypt.', 'error');
      return;
    }

    btnEncrypt.disabled = true;
    btnEncrypt.innerHTML = icons.lock + ' Encrypting...';
    
    try {
      const response = await invoke('encrypt_and_store', { 
        itemName: name, 
        plaintext: content, 
        password: password 
      });
      
      showToast(response, 'success');
      encryptForm.reset();
      renderDecryptTab();
    } catch (err) {
      showToast(err, 'error');
    } finally {
      btnEncrypt.disabled = false;
      btnEncrypt.innerHTML = icons.lock + ' Encrypt';
    }
  });
}

let selectedFileName = null;
let showDecrypted = false;

/**
 * Fetches the encrypted files list from the backend and renders the decryption tab.
 */
async function renderDecryptTab() {
  const listEl = document.getElementById('decrypt-list');
  const formEl = document.getElementById('decrypt-form-wrap');
  const emptyAll = document.getElementById('decrypt-empty-all');
  const listTitle = document.getElementById('decrypt-list-title');

  try {
    const items = await invoke('list_vault_items');

    if (items.length === 0) {
      emptyAll.hidden = false;
      formEl.hidden = true;
      return;
    }

    emptyAll.hidden = true;
    formEl.hidden = false;
    listTitle.textContent = `Encrypted Items (${items.length})`;

    listEl.innerHTML = items.map(filename => {
      const displayName = filename.replace(/\.vault$/, '');
      const isSelected = selectedFileName === filename;
      
      return `
        <div class="content-card ${isSelected ? 'selected' : ''}" data-filename="${escapeHtml(filename)}">
          <div class="content-card-inner">
            <div>
              <h4>${escapeHtml(displayName)}</h4>
              <p class="content-card-meta">Secured File</p>
            </div>
          </div>
        </div>`;
    }).join('');

    listEl.querySelectorAll('.content-card').forEach(el => {
      el.addEventListener('click', () => {
        selectedFileName = el.dataset.filename;
        renderDecryptForm();
        renderDecryptTab();
      });
    });

  } catch (error) {
    showToast("Failed to load vault items.", "error");
  }
}

/**
 * Initializes the decryption form logic for the currently selected item.
 */
function renderDecryptForm() {
  const placeholder = document.getElementById('decrypt-placeholder');
  const formInner = document.getElementById('decrypt-form-inner');
  const selectedNameLabel = document.getElementById('decrypt-selected-name');
  const passwordInput = document.getElementById('decrypt-password');
  const btnDecrypt = document.getElementById('btn-decrypt');
  const decryptedBlock = document.getElementById('decrypted-block');
  const decryptedTextarea = document.getElementById('decrypted-content');
  const toggleVisibility = document.getElementById('toggle-decrypted');

  if (!selectedFileName) {
    placeholder.hidden = false;
    formInner.hidden = true;
    return;
  }

  placeholder.hidden = true;
  formInner.hidden = false;
  selectedNameLabel.textContent = selectedFileName.replace(/\.vault$/, '');
  
  passwordInput.value = '';
  decryptedBlock.hidden = true;
  decryptedTextarea.value = '';
  showDecrypted = false;

  formInner.onsubmit = async (e) => {
    e.preventDefault();
    const password = passwordInput.value;
    
    btnDecrypt.disabled = true;
    btnDecrypt.innerHTML = icons.unlock + ' Decrypting...';
    
    try {
      const plaintext = await invoke('decrypt_from_store', { 
        itemName: selectedFileName, 
        password: password 
      });
      
      showToast('Decryption successful.', 'success');
      showDecrypted = true;
      decryptedBlock.hidden = false;
      decryptedTextarea.value = plaintext;
      
      updateVisibilityToggle();
    } catch (err) {
      showToast(err, 'error');
      decryptedBlock.hidden = true;
    } finally {
      btnDecrypt.disabled = false;
      btnDecrypt.innerHTML = icons.unlock + ' Decrypt';
    }
  };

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

/**
 * Bootstraps the application on document load.
 */
document.addEventListener('DOMContentLoaded', () => {
  initUI();
  initTabs();
  initEncryptTab();
  renderDecryptTab();
});