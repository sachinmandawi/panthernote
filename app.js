/**
 * PANTHERNOTE - Zero-Knowledge Password Manager Engine
 * Database: Private GitHub Repository (`sachinmandawi/panthernote-db`)
 * Session Handling: Tab Session Persistence via SessionStorage (Persists on F5 Refresh)
 * Features: AES-256-GCM Zero-Knowledge, Dedicated Live 2FA Authenticator Section, 1-Click Preview,
 * Encrypted File Attachments (Max 10MB), Custom Tags System
 */

(function () {
  'use strict';

  // --- SECURE CONTEXT GUARD ---
  if (window.isSecureContext === false || !window.crypto || !window.crypto.subtle) {
    document.addEventListener('DOMContentLoaded', () => {
      document.body.innerHTML = `
        <div style="display:flex; height:100vh; background:#0f172a; color:#f8fafc; font-family:sans-serif; align-items:center; justify-content:center; text-align:center; padding:2rem;">
          <div style="max-width:500px; background:rgba(239, 68, 68, 0.1); border:1px solid rgba(239, 68, 68, 0.3); padding:2rem; border-radius:12px;">
            <h1 style="color:#ef4444; margin-bottom:1rem; font-size:1.5rem;"><i class="fa-solid fa-triangle-exclamation"></i> Insecure Connection Detected</h1>
            <p style="color:#94a3b8; line-height:1.6; font-size:1rem;">PantherNote is a Zero-Knowledge Password Manager that relies on the Web Crypto API to encrypt your data locally. Modern browsers strictly disable this API on insecure connections to protect you.</p>
            <p style="color:#f8fafc; margin-top:1.5rem; font-weight:600;">Please access this site over <span style="color:#10b981;">HTTPS</span> or localhost to continue.</p>
          </div>
        </div>
      `;
    });
    return;
  }

  // Private GitHub DB Configuration
  const GITHUB_CONFIG = {
    owner: '', // dynamically resolved
    repo: 'panthernote-db',
    path: 'vault.json',
    getToken: function () {
      return localStorage.getItem('cipher_gh_token');
    }
  };

  // --- CRYPTOGRAPHIC HELPERS (Web Crypto API) ---
  const CryptoEngine = {
    generateSalt: function () {
      return window.crypto.getRandomValues(new Uint8Array(16));
    },

    generateIV: function () {
      return window.crypto.getRandomValues(new Uint8Array(12));
    },

    deriveKey: async function (password, salt) {
      let saltBuffer = salt;
      if (typeof salt === 'string') {
        saltBuffer = this.base64ToBuffer(salt);
      }
      const enc = new TextEncoder();
      const keyMaterial = await window.crypto.subtle.importKey(
        'raw',
        enc.encode(password),
        'PBKDF2',
        false,
        ['deriveKey']
      );

      return await window.crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: saltBuffer,
          iterations: 100000,
          hash: 'SHA-256'
        },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
    },

    encryptData: async function (dataObj, key) {
      const iv = this.generateIV();
      const enc = new TextEncoder();
      const encodedData = enc.encode(JSON.stringify(dataObj));

      const encryptedBuffer = await window.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        encodedData
      );

      return {
        ciphertext: this.bufferToBase64(encryptedBuffer),
        iv: this.bufferToBase64(iv)
      };
    },

    decryptData: async function (encryptedObj, key) {
      const ciphertextBuffer = this.base64ToBuffer(encryptedObj.ciphertext);
      const ivBuffer = this.base64ToBuffer(encryptedObj.iv);

      const decryptedBuffer = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: ivBuffer },
        key,
        ciphertextBuffer
      );

      const dec = new TextDecoder();
      return JSON.parse(dec.decode(decryptedBuffer));
    },

    createKeyVerifier: async function (key) {
      const enc = new TextEncoder();
      const testBuffer = enc.encode("PANTHERNOTE_VERIFY_KEY_OK");
      const iv = this.generateIV();
      const cipher = await window.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        testBuffer
      );
      return {
        ciphertext: this.bufferToBase64(cipher),
        iv: this.bufferToBase64(iv)
      };
    },

    verifyKey: async function (verifierObj, key) {
      try {
        const cipherBuffer = this.base64ToBuffer(verifierObj.ciphertext);
        const ivBuffer = this.base64ToBuffer(verifierObj.iv);
        const decrypted = await window.crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: ivBuffer },
          key,
          cipherBuffer
        );
        const dec = new TextDecoder();
        const text = dec.decode(decrypted);
        return text === "PANTHERNOTE_VERIFY_KEY_OK" || text === "CIPHERVAULT_VERIFY_KEY_OK";
      } catch (e) {
        return false;
      }
    },

    bufferToBase64: function (buffer) {
      const bytes = new Uint8Array(buffer);
      let binary = '';
      for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
      }
      return window.btoa(binary);
    },

    base64ToBuffer: function (base64) {
      const binary = window.atob(base64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes.buffer;
    }
  };

  // --- LIVE 2FA TOTP AUTHENTICATOR ENGINE (RFC 6238 / RFC 4226) ---
  const TOTPEngine = {
    _keyCache: new Map(),

    base32ToBytes: function (base32Str) {
      const base32chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
      const cleanStr = base32Str.toUpperCase().replace(/[^A-Z2-7]/g, '');
      let bits = '';
      for (let i = 0; i < cleanStr.length; i++) {
        const val = base32chars.indexOf(cleanStr.charAt(i));
        if (val !== -1) {
          bits += val.toString(2).padStart(5, '0');
        }
      }
      const bytes = new Uint8Array(Math.floor(bits.length / 8));
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(bits.substr(i * 8, 8), 2);
      }
      return bytes;
    },

    generateTOTP: async function (secretBase32) {
      if (!secretBase32 || !secretBase32.trim()) return null;
      try {
        const cleanSecret = secretBase32.trim().toUpperCase();
        let cryptoKey = this._keyCache.get(cleanSecret);
        if (!cryptoKey) {
          const keyBytes = this.base32ToBytes(cleanSecret);
          if (keyBytes.length === 0) return null;
          cryptoKey = await window.crypto.subtle.importKey(
            'raw',
            keyBytes,
            { name: 'HMAC', hash: { name: 'SHA-1' } },
            false,
            ['sign']
          );
          this._keyCache.set(cleanSecret, cryptoKey);
        }

        const epoch = Math.floor(Date.now() / 1000);
        const timeCounter = Math.floor(epoch / 30);
        const secondsLeft = 30 - (epoch % 30);

        const timeBuffer = new ArrayBuffer(8);
        const timeView = new DataView(timeBuffer);
        timeView.setBigUint64(0, BigInt(timeCounter), false);

        const signature = await window.crypto.subtle.sign('HMAC', cryptoKey, timeBuffer);
        const hmac = new Uint8Array(signature);

        const offset = hmac[hmac.length - 1] & 0x0f;
        const binary =
          ((hmac[offset] & 0x7f) << 24) |
          ((hmac[offset + 1] & 0xff) << 16) |
          ((hmac[offset + 2] & 0xff) << 8) |
          (hmac[offset + 3] & 0xff);

        const otp = (binary % 1000000).toString().padStart(6, '0');
        const formattedOtp = otp.substr(0, 3) + ' ' + otp.substr(3, 3);

        return {
          code: formattedOtp,
          rawCode: otp,
          secondsLeft: secondsLeft,
          percentLeft: Math.round((secondsLeft / 30) * 100)
        };
      } catch (err) {
        console.warn('TOTP calculation error:', err);
        return null;
      }
    }
  };

  // --- PRIVATE GITHUB REPO DATABASE API ---
  const GitHubDB = {
    getHeaders: function () {
      return {
        'Authorization': `Bearer ${GITHUB_CONFIG.getToken()}`,
        'Accept': 'application/vnd.github.v3+json',
        'Content-Type': 'application/json'
      };
    },

    initUser: async function () {
      if (GITHUB_CONFIG.owner) return GITHUB_CONFIG.owner;
      const res = await fetch('https://api.github.com/user', { headers: this.getHeaders(), cache: 'no-store' });
      if (res.status === 401) {
        localStorage.removeItem('cipher_gh_token');
        window.location.reload();
        return;
      }
      if (!res.ok) throw new Error(`GitHub User API HTTP ${res.status}`);
      const data = await res.json();
      GITHUB_CONFIG.owner = data.login;

      // Update DB status card with real user details
      const repoNameEl = document.getElementById('db-repo-name');
      const repoLinkEl = document.getElementById('db-repo-link');
      const repoUrl = `https://github.com/${data.login}/panthernote-db`;
      if (repoNameEl) repoNameEl.textContent = `${data.login}/panthernote-db`;
      if (repoLinkEl) repoLinkEl.href = repoUrl;

      return data.login;
    },

    createRepoIfNotExists: async function () {
      if (!GITHUB_CONFIG.owner) await this.initUser();
      const checkRes = await fetch(`https://api.github.com/repos/${GITHUB_CONFIG.owner}/${GITHUB_CONFIG.repo}`, { headers: this.getHeaders(), cache: 'no-store' });
      if (checkRes.ok) return;
      if (checkRes.status !== 404) throw new Error(`GitHub Repo Check HTTP ${checkRes.status}`);

      const res = await fetch('https://api.github.com/user/repos', {
        method: 'POST',
        headers: this.getHeaders(),
        body: JSON.stringify({ name: GITHUB_CONFIG.repo, private: true, description: "PantherNote Encrypted Database" })
      });
      if (!res.ok) throw new Error(`GitHub Create Repo HTTP ${res.status}`);
    },

    fetchVaultFile: async function () {
      if (!GITHUB_CONFIG.owner) await this.initUser();
      const url = `https://api.github.com/repos/${GITHUB_CONFIG.owner}/${GITHUB_CONFIG.repo}/contents/${GITHUB_CONFIG.path}?nocache=${Date.now()}`;
      const res = await fetch(url, { headers: this.getHeaders(), cache: 'no-store' });
      // 404 = new user, no vault yet — return null gracefully instead of throwing
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`GitHub API HTTP ${res.status}`);
      const data = await res.json();
      
      let contentStr = '';
      if (data.content && data.content.trim() !== '') {
        contentStr = new TextDecoder().decode(Uint8Array.from(atob(data.content.replace(/\n|\r/g, '')), c => c.charCodeAt(0)));
      } else if (data.sha) {
        // Large file (>1MB) fallback: fetch via git/blobs endpoint
        const blobUrl = `https://api.github.com/repos/${GITHUB_CONFIG.owner}/${GITHUB_CONFIG.repo}/git/blobs/${data.sha}?nocache=${Date.now()}`;
        const blobRes = await fetch(blobUrl, { headers: this.getHeaders(), cache: 'no-store' });
        if (!blobRes.ok) throw new Error(`GitHub Blob API HTTP ${blobRes.status}`);
        const blobData = await blobRes.json();
        contentStr = new TextDecoder().decode(Uint8Array.from(atob(blobData.content.replace(/\n|\r/g, '')), c => c.charCodeAt(0)));
      } else {
        throw new Error('No content or sha returned from GitHub DB');
      }

      return {
        sha: data.sha,
        payload: JSON.parse(contentStr)
      };
    },

    saveVaultFile: async function (encryptedPayload, sha) {
      await this.createRepoIfNotExists();
      const url = `https://api.github.com/repos/${GITHUB_CONFIG.owner}/${GITHUB_CONFIG.repo}/contents/${GITHUB_CONFIG.path}`;
      const jsonStr = JSON.stringify(encryptedPayload, null, 2);
      const contentBase64 = window.btoa(Array.from(new TextEncoder().encode(jsonStr)).map(b => String.fromCharCode(b)).join(''));
      
      const body = {
        message: `Sync vault updates - ${new Date().toLocaleString()}`,
        content: contentBase64,
        ...(sha ? { sha } : {})
      };

      const res = await fetch(url, {
        method: 'PUT',
        headers: this.getHeaders(),
        body: JSON.stringify(body)
      });

      if (!res.ok) throw new Error(`GitHub Save HTTP ${res.status}`);
      const resData = await res.json();
      return resData.content.sha;
    }
  };

  // --- PASSWORD GENERATOR ---
  const Generator = {
    CHARSETS: {
      uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      lowercase: 'abcdefghijklmnopqrstuvwxyz',
      numbers: '0123456789',
      symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?',
      similar: 'il1Lo0O'
    },

    generate: function (options) {
      const length = options.length || 20;
      let pool = '';

      if (options.uppercase) pool += this.CHARSETS.uppercase;
      if (options.lowercase) pool += this.CHARSETS.lowercase;
      if (options.numbers) pool += this.CHARSETS.numbers;
      if (options.symbols) pool += this.CHARSETS.symbols;

      if (options.avoidSimilar && pool) {
        for (let char of this.CHARSETS.similar) {
          pool = pool.replaceAll(char, '');
        }
      }

      if (!pool) pool = this.CHARSETS.lowercase + this.CHARSETS.numbers;

      const randomValues = new Uint32Array(length);
      window.crypto.getRandomValues(randomValues);

      let password = '';
      for (let i = 0; i < length; i++) {
        password += pool[randomValues[i] % pool.length];
      }

      return password;
    },

    calculateStrength: function (password) {
      if (!password || password.trim() === '') return { score: 'weak', text: 'Empty', entropy: 0, crackTime: 'Instant' };

      let poolSize = 0;
      if (/[a-z]/.test(password)) poolSize += 26;
      if (/[A-Z]/.test(password)) poolSize += 26;
      if (/[0-9]/.test(password)) poolSize += 10;
      if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

      const entropy = Math.round(password.length * Math.log2(poolSize || 1));
      
      let crackTime = 'Instant';
      if (entropy >= 100) crackTime = 'Trillions of Years';
      else if (entropy >= 80) crackTime = 'Millions of Years';
      else if (entropy >= 65) crackTime = 'Thousands of Years';
      else if (entropy >= 50) crackTime = 'Several Years';
      else if (entropy >= 35) crackTime = 'Days to Months';
      else if (entropy >= 20) crackTime = 'Minutes to Hours';

      let score = 'weak';
      let text = 'Weak';
      if (entropy >= 80) { score = 'strong'; text = 'Military Grade'; }
      else if (entropy >= 60) { score = 'good'; text = 'Strong'; }
      else if (entropy >= 40) { score = 'fair'; text = 'Fair'; }

      return { score, text, entropy, crackTime };
    }
  };

  // --- STATE MANAGEMENT ---
  const state = window.state = {
    masterKey: null,
    vaultItems: [],
    currentCategory: 'all',
    selectedTag: null,
    currentViewMode: 'grid',
    searchQuery: '',
    sortBy: 'custom',
    autoLockTimer: null,
    autoLockMinutes: 0,
    outdatedPasswordDays: 30,
    outdatedDaysUpdatedAt: 0,
    tagColors: {},
    tagColorsUpdatedAt: 0,
    navHistory: [],
    activeSettingsSubcat: 'menu',
    _ignoreNextPopState: 0,
    fileSha: null,
    saltBase64: null,
    verifierObj: null,
    cachedPayload: null,
    totpTimer: null,
    isSyncBroken: false,
    customCategories: [],
    customOrders: {},
    selectedItemIds: new Set(),
    previewHistory: [],
    currentPreviewId: null,
    editingLinkedIds: [],
    editingBlocks: [],
    editingParentId: null,
    editingLocked: false,
    activeFieldKeys: new Set(),
    _pendingSessionRestore: null
  };

  // Auto-resize textareas
  document.querySelectorAll('textarea.auto-expand').forEach(textarea => {
    textarea.addEventListener('input', function() {
      this.style.height = 'auto';
      this.style.height = this.scrollHeight + 'px';
    });
  });

  // --- DOM ELEMENTS ---
  const DOM = {
    authOverlay: document.getElementById('auth-overlay'),
    setupForm: document.getElementById('setup-form'),
    unlockForm: document.getElementById('unlock-form'),
    githubAuthStep: document.getElementById('github-auth-step'),
    btnGithubLogin: document.getElementById('btn-github-login'),
    setupUser: document.getElementById('setup-username'),
    setupPass: document.getElementById('setup-password'),
    setupConfirm: document.getElementById('setup-confirm'),
    unlockUser: document.getElementById('unlock-username'),
    unlockPass: document.getElementById('unlock-password'),
    unlockError: document.getElementById('unlock-error'),
    masterBar: document.getElementById('master-strength-bar'),
    masterLabel: document.getElementById('master-strength-label'),
    app: document.getElementById('app'),

    // Mobile Navigation Drawer
    sidebar: document.getElementById('sidebar'),
    btnSidebarHome: document.getElementById('btn-sidebar-home'),
    mobileMenuToggle: document.getElementById('mobile-menu-toggle'),
    mobileMenuClose: document.getElementById('mobile-menu-close'),
    mobileBackdrop: document.getElementById('mobile-backdrop'),

    // Nav
    navItems: document.querySelectorAll('.sidebar-nav .nav-item[data-category]'),
    navAuth: document.getElementById('nav-authenticator'),
    navGen: document.getElementById('nav-generator'),
    navSec: document.getElementById('nav-security'),
    navSet: document.getElementById('nav-settings'),
    navDev: document.getElementById('nav-developer'),
    btnLockNow: document.getElementById('btn-lock-now'),
    sidebarTagsContainer: document.getElementById('sidebar-tags-nav'),
    sidebarTagsNav: document.getElementById('sidebar-tags-nav'),

    // Views
    viewVault: document.getElementById('view-vault'),
    viewPreview: document.getElementById('view-preview'),
    viewAuth: document.getElementById('view-authenticator'),
    viewGen: document.getElementById('view-generator'),
    viewSec: document.getElementById('view-security'),
    viewSet: document.getElementById('view-settings'),
    viewDev: document.getElementById('view-developer'),

    // Stats
    statTotal: document.getElementById('stat-total'),
    statScore: document.getElementById('stat-score'),
    statReused: document.getElementById('stat-reused'),
    statWeak: document.getElementById('stat-weak-count'),

    // Counts
    countAll: document.getElementById('count-all'),
    countLogin: document.getElementById('count-login'),
    countCard: document.getElementById('count-card'),
    countBank: document.getElementById('count-bank'),
    countNote: document.getElementById('count-note'),
    countFav: document.getElementById('count-favorite'),
    countArchive: document.getElementById('count-archive'),
    countTrash: document.getElementById('count-trash'),
    countWeakBadge: document.getElementById('count-weak'),

    // Vault Header & Items
    currentCatTitle: document.getElementById('current-category-title'),
    itemsCounter: document.getElementById('items-counter'),
    searchInput: document.getElementById('search-input'),
    clearSearch: document.getElementById('clear-search'),
    sortSelect: document.getElementById('sort-select'),
    btnViewGrid: document.getElementById('btn-view-grid'),
    btnViewList: document.getElementById('btn-view-list'),
    btnViewTable: document.getElementById('btn-view-table'),
    itemsContainer: document.getElementById('vault-items-container'),
    emptyState: document.getElementById('empty-state'),
    btnEmptyAdd: document.getElementById('btn-empty-add'),

    // Quick actions
    btnAddItem: document.getElementById('btn-add-item'),
    btnAdd2fa: document.getElementById('btn-add-2fa'),


    // Generator elements
    genResult: document.getElementById('gen-result'),
    btnRegen: document.getElementById('btn-regen'),
    btnCopyGen: document.getElementById('btn-copy-gen'),
    genLength: document.getElementById('gen-length'),
    genLengthVal: document.getElementById('gen-length-val'),
    genUpper: document.getElementById('gen-uppercase'),
    genLower: document.getElementById('gen-lowercase'),
    genNum: document.getElementById('gen-numbers'),
    genSym: document.getElementById('gen-symbols'),
    genAvoid: document.getElementById('gen-avoid-similar'),
    genStrengthBadge: document.getElementById('gen-strength-badge'),
    genEntropyVal: document.getElementById('gen-entropy-val'),
    genCrackTime: document.getElementById('gen-crack-time'),

    // Settings
    settingAutolock: document.getElementById('setting-autolock'),
    btnExportEncrypted: document.getElementById('btn-export-encrypted'),
    btnExportCsv: document.getElementById('btn-export-csv'),
    btnTriggerImport: document.getElementById('btn-trigger-import'),
    importFileInput: document.getElementById('import-file-input'),
    dangerWipeInput: document.getElementById('danger-wipe-confirm-input'),
    btnDangerWipe: document.getElementById('btn-danger-wipe'),

    // Modal Item
    viewPreview: document.getElementById('view-preview'),
    viewItemEdit: document.getElementById('view-item-edit'),
    modalItemTitle: document.getElementById('modal-item-title'),
    itemForm: document.getElementById('item-form'),
    itemId: document.getElementById('item-id'),
    itemType: document.getElementById('item-type'),
    itemTitleInput: document.getElementById('item-title-input'),
    itemUsername: document.getElementById('item-username'),
    itemEmail: document.getElementById('item-email'),
    itemMobile: document.getElementById('item-mobile'),
    itemPassword: document.getElementById('item-password'),
    itemTotp: document.getElementById('item-totp'),
    itemUrl: document.getElementById('item-url'),
    itemBackupCodes: document.getElementById('item-backup-codes'),
    itemCardholder: document.getElementById('item-cardholder'),
    itemCardnumber: document.getElementById('item-cardnumber'),
    itemExp: document.getElementById('item-exp'),
    itemCvv: document.getElementById('item-cvv'),
    itemBankname: document.getElementById('item-bankname'),
    itemAccountno: document.getElementById('item-accountno'),
    itemIfsc: document.getElementById('item-ifsc'),
    itemPin: document.getElementById('item-pin'),
    itemNotes: document.getElementById('item-notes'),
    itemTags: document.getElementById('item-tags'),
    itemIcon: document.getElementById('item-icon'),
    customFieldsContainer: document.getElementById('custom-fields-container'),
    btnAddCustomField: document.getElementById('btn-add-custom-field'),
    btnModalGen: document.getElementById('btn-modal-gen'),
    itemStrengthBar: document.getElementById('item-strength-bar'),

    // Toast
    toastContainer: document.getElementById('toast-container'),
    vaultStatsGrid: document.querySelector('#view-vault .stats-grid'),

    // Custom Category Elements
    btnAddCategory: document.getElementById('btn-add-category'),
    sidebarCustomCategoriesContainer: document.getElementById('sidebar-custom-categories-container')
  };

  // --- Custom Fields Logic ---
  function createCustomFieldRow(label = '', value = '', isSecret = false) {
    const div = document.createElement('div');
    div.className = 'custom-field-row';
    div.innerHTML = `
      <input type="text" class="cf-label" placeholder="Field Name (e.g. PIN)" value="${escapeHtml(label)}">
      <input type="${isSecret ? 'password' : 'text'}" class="cf-value" placeholder="Value" value="${escapeHtml(value)}">
      <div class="cf-controls">
        <label class="cf-secret-toggle" title="Hide value">
          <input type="checkbox" class="cf-secret" ${isSecret ? 'checked' : ''}> Secret
        </label>
        <button type="button" class="btn-icon text-danger remove-cf" title="Remove Field">
          <i class="fa-solid fa-trash"></i>
        </button>
      </div>
    `;
    return div;
  }

  if (DOM.btnAddCustomField) {
    DOM.btnAddCustomField.addEventListener('click', () => {
      if (DOM.customFieldsContainer) {
        if (typeof pushEditorUndoSnapshot === 'function') pushEditorUndoSnapshot();
        DOM.customFieldsContainer.appendChild(createCustomFieldRow());
        if (typeof commitEditorStableSnapshot === 'function') commitEditorStableSnapshot();
      }
    });
  }

  if (DOM.customFieldsContainer) {
    DOM.customFieldsContainer.addEventListener('click', (e) => {
      const removeBtn = e.target.closest('.remove-cf');
      if (removeBtn) {
        if (typeof pushEditorUndoSnapshot === 'function') pushEditorUndoSnapshot();
        removeBtn.closest('.custom-field-row').remove();
        if (typeof commitEditorStableSnapshot === 'function') commitEditorStableSnapshot();
      }
    });
    DOM.customFieldsContainer.addEventListener('change', (e) => {
      if (e.target.classList.contains('cf-secret')) {
        if (typeof pushEditorUndoSnapshot === 'function') pushEditorUndoSnapshot();
        const row = e.target.closest('.custom-field-row');
        const valInput = row.querySelector('.cf-value');
        valInput.type = e.target.checked ? 'password' : 'text';
        if (typeof commitEditorStableSnapshot === 'function') commitEditorStableSnapshot();
      }
    });
  }

  // --- MOBILE DRAWER HANDLERS ---
  function openMobileMenu() {
    if (window.innerWidth <= 992 && DOM.app) {
      DOM.app.classList.remove('sidebar-collapsed');
    }
    if (DOM.sidebar) DOM.sidebar.classList.add('mobile-open');
    if (DOM.mobileBackdrop) DOM.mobileBackdrop.classList.add('active');
  }

  function closeMobileMenu() {
    if (DOM.sidebar && document.activeElement && DOM.sidebar.contains(document.activeElement)) {
      if (typeof document.activeElement.blur === 'function') document.activeElement.blur();
    }
    if (DOM.sidebar) DOM.sidebar.classList.remove('mobile-open');
    if (DOM.mobileBackdrop) DOM.mobileBackdrop.classList.remove('active');
  }

  // --- TOAST NOTIFICATIONS ---
  function showToast(message, type = 'info', subtitle = '') {
    if (!DOM.toastContainer) return;
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    let iconClass = 'fa-info';
    if (type === 'success') iconClass = 'fa-check';
    if (type === 'error') iconClass = 'fa-xmark';
    if (type === 'warning') iconClass = 'fa-triangle-exclamation';

    toast.innerHTML = `
      <div class="toast-icon"><i class="fa-solid ${iconClass}"></i></div>
      <div class="toast-body">
        <div class="toast-title">${escapeHtml(message)}</div>
        ${subtitle ? `<div class="toast-subtitle">${escapeHtml(subtitle)}</div>` : ''}
      </div>
      <button type="button" class="toast-close" title="Close"><i class="fa-solid fa-xmark"></i></button>
    `;
    const closeBtn = toast.querySelector('.toast-close');
    if (closeBtn) closeBtn.addEventListener('click', () => toast.remove());
    DOM.toastContainer.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(12px) scale(0.94)';
      toast.style.transition = 'all 0.35s cubic-bezier(0.16, 1, 0.3, 1)';
      setTimeout(() => toast.remove(), 350);
    }, 3500);
  }

  function updateLastSyncTime() {
    const el = document.getElementById('db-last-sync-time');
    if (el) {
      const nowStr = new Date().toLocaleTimeString('en-IN', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: true
      });
      el.innerHTML = `Last Synced: <strong style="color:#f8fafc;">${nowStr}</strong>`;
    }
  }

  // --- MASTER LOCK & PRIVATE GITHUB DB SYNC ---
  async function checkMasterStatus() {
    const cached = localStorage.getItem('cipher_offline_vault');
    const cachedSha = localStorage.getItem('cipher_offline_sha');
    const hasToken = !!GITHUB_CONFIG.getToken();

    // Hide all forms first
    if (DOM.githubAuthStep) DOM.githubAuthStep.classList.add('hidden');
    if (DOM.setupForm) DOM.setupForm.classList.add('hidden');
    if (DOM.unlockForm) DOM.unlockForm.classList.add('hidden');

    // No token & no cache → show GitHub login step
    if (!hasToken && !cached) {
      if (DOM.githubAuthStep) DOM.githubAuthStep.classList.remove('hidden');
      return;
    }

    // Has cache → instantly show unlock form (returning user)
    if (cached) {
      try {
        const payload = JSON.parse(cached);
        state.fileSha = cachedSha || null;
        state.saltBase64 = payload.salt;
        state.verifierObj = payload.verifier;
        state.cachedPayload = payload;
        if (DOM.setupForm) DOM.setupForm.classList.add('hidden');
        if (DOM.unlockForm) DOM.unlockForm.classList.remove('hidden');
        const titleEl = document.getElementById('auth-title');
        const subEl = document.getElementById('auth-subtitle');
        if (titleEl) titleEl.textContent = 'PantherNote Login';
        if (subEl) subEl.textContent = 'Cached DB Ready';
      } catch(e) {}
    } else {
      // Has token but no cache → show loading spinner while fetching from GitHub
      const titleEl = document.getElementById('auth-title');
      const subEl = document.getElementById('auth-subtitle');
      if (titleEl) titleEl.textContent = 'Connecting...';
      if (subEl) subEl.innerHTML = '<i class="fa-solid fa-spinner fa-spin" style="margin-right:0.4rem;"></i>Checking your GitHub vault...';
    }

    // Fetch from GitHub (background for cached users, awaited for uncached users)
    const fetchPromise = GitHubDB.fetchVaultFile().then(async remote => {
      // null = 404 → no vault file exists → new user
      if (!remote || !remote.payload) {
        if (!cached) {
          // Confirmed new user — show setup form now
          if (DOM.setupForm) DOM.setupForm.classList.remove('hidden');
          const titleEl = document.getElementById('auth-title');
          const subEl = document.getElementById('auth-subtitle');
          if (titleEl) titleEl.textContent = 'Create Your Vault';
          if (subEl) subEl.textContent = 'Set your master password to get started';
        }
        return;
      }

      // Got remote vault → returning user (even on new device with no cache)
      state.fileSha = remote.sha;
      state.saltBase64 = remote.payload.salt;
      state.verifierObj = remote.payload.verifier;
      state.cachedPayload = remote.payload;
      localStorage.setItem('cipher_offline_vault', JSON.stringify(remote.payload));
      localStorage.setItem('cipher_offline_sha', remote.sha);

      const dbBadge = document.getElementById('db-status-badge');
      const dbDot = document.getElementById('db-status-dot');
      if (dbBadge) {
        dbBadge.innerHTML = `<i class="fa-solid fa-circle-check"></i> CONNECTED & ENCRYPTED`;
        dbBadge.className = 'badge-pill strong';
        dbBadge.style.background = 'rgba(16,185,129,0.2)';
        dbBadge.style.color = '#10b981';
      }
      if (dbDot) dbDot.className = 'status-dot green';

      // Always show unlock form once we have remote data
      if (DOM.setupForm) DOM.setupForm.classList.add('hidden');
      if (DOM.unlockForm) DOM.unlockForm.classList.remove('hidden');
      const titleEl = document.getElementById('auth-title');
      const subEl = document.getElementById('auth-subtitle');
      if (titleEl) titleEl.textContent = 'PantherNote Login';
      if (subEl) subEl.textContent = 'Private GitHub DB Connected';

      if (state.masterKey && cached) {
        await loadVaultFromGitHub(state.masterKey);
        if (DOM.authOverlay && !DOM.authOverlay.classList.contains('active')) renderVault();
      }
    }).catch(err => {
      console.warn('GitHub DB fetch error:', err);
      const dbBadge = document.getElementById('db-status-badge');
      const dbDot = document.getElementById('db-status-dot');
      if (dbBadge) {
        dbBadge.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> OFFLINE / DISCONNECTED`;
        dbBadge.className = 'badge-pill warning';
        dbBadge.style.background = 'rgba(245,158,11,0.2)';
        dbBadge.style.color = '#f59e0b';
      }
      if (dbDot) dbDot.className = 'status-dot yellow';
      if (cached) {
        // Returning user gone offline — show unlock form with cache
        if (DOM.unlockForm) DOM.unlockForm.classList.remove('hidden');
        showToast('Offline Mode Active', 'warning', 'Using your last cached vault session.');
      } else {
        // No cache, no network → show GitHub login to reconnect
        if (DOM.githubAuthStep) DOM.githubAuthStep.classList.remove('hidden');
        const titleEl = document.getElementById('auth-title');
        if (titleEl) titleEl.textContent = 'Connection Failed';
      }
    });

    // For uncached users: MUST await fetch before continuing (prevents flash)
    if (!cached) {
      try { await fetchPromise; } catch(e) {}
    }

    const savedPass = localStorage.getItem('cipher_active_pass') || sessionStorage.getItem('cipher_active_pass');
    if (savedPass && state.saltBase64 && state.verifierObj) {
      try {
        const salt = CryptoEngine.base64ToBuffer(state.saltBase64);
        const key = await CryptoEngine.deriveKey(savedPass, new Uint8Array(salt));
        const isValid = await CryptoEngine.verifyKey(state.verifierObj, key);
        if (isValid) {
          state.masterKey = key;
          await loadVaultFromGitHub(key);
          unlockVault();
          return;
        }
      } catch(e) {}
    }

    if (DOM.unlockUser) DOM.unlockUser.value = '';
    if (DOM.unlockPass) DOM.unlockPass.value = '';
  }

  async function handleSetup(e) {
      if (e) e.preventDefault();
      const user = DOM.setupUser ? DOM.setupUser.value.trim() : '';
      const pass = DOM.setupPass ? DOM.setupPass.value : '';
      const confirm = DOM.setupConfirm ? DOM.setupConfirm.value : '';

      if (pass.length < 8) {
        showToast('Master password must be at least 8 characters!', 'error');
        return;
      }
      if (pass !== confirm) {
        showToast('Passwords do not match!', 'error');
        return;
      }

      try {
        const salt = CryptoEngine.generateSalt();
        state.saltBase64 = CryptoEngine.bufferToBase64(salt);
        const key = await CryptoEngine.deriveKey(pass, salt);
        state.verifierObj = await CryptoEngine.createKeyVerifier(key);
        state.masterKey = key;
        state.vaultItems = [];
        state.fileSha = null;

        localStorage.setItem('cipher_active_pass', pass);
        sessionStorage.setItem('cipher_active_pass', pass);
        
        const payload = {
          salt: state.saltBase64,
          verifier: state.verifierObj,
          vault: []
        };
        localStorage.setItem('cipher_offline_vault', JSON.stringify(payload));

        if (GITHUB_CONFIG.getToken()) {
          try {
            await saveVaultToGitHub();
          } catch(e) {
            console.warn('GitHub sync skipped during setup:', e);
          }
        }

        if (DOM.setupForm) DOM.setupForm.classList.add('hidden');
        unlockVault();
        showToast('Vault initialized successfully!', 'success');
      } catch (err) {
        showToast('Failed to initialize vault: ' + err.message, 'error');
        console.error('Setup Error:', err);
      }
    }

    async function handleUnlock(e) {
      if (e) e.preventDefault();
      const user = DOM.unlockUser ? DOM.unlockUser.value.trim() : '';
      const pass = DOM.unlockPass ? DOM.unlockPass.value.trim() : '';
      if (DOM.unlockError) DOM.unlockError.classList.add('hidden');

      try {
        if (GITHUB_CONFIG.owner && user.toLowerCase() !== GITHUB_CONFIG.owner.toLowerCase()) {
          if (DOM.unlockError) DOM.unlockError.classList.remove('hidden');
          return;
        }

        if (!state.saltBase64 || !state.verifierObj) {
          const cached = localStorage.getItem('cipher_offline_vault');
          if (cached) {
            try {
              const payload = JSON.parse(cached);
              state.saltBase64 = payload.salt;
              state.verifierObj = payload.verifier;
              state.cachedPayload = payload;
            } catch(err) {}
          }
        }

        if (!state.saltBase64 || !state.verifierObj) {
          const remote = await GitHubDB.fetchVaultFile();
          if (remote && remote.payload) {
            state.fileSha = remote.sha;
            state.saltBase64 = remote.payload.salt;
            state.verifierObj = remote.payload.verifier;
            state.cachedPayload = remote.payload;
            localStorage.setItem('cipher_offline_vault', JSON.stringify(remote.payload));
            localStorage.setItem('cipher_offline_sha', remote.sha);
          }
        }

        if (!state.saltBase64 || !state.verifierObj) {
          showToast('Session expired. Please sign in with GitHub to fetch your vault.', 'warning');
          if (DOM.githubAuthStep) DOM.githubAuthStep.classList.remove('hidden');
          if (DOM.unlockForm) DOM.unlockForm.classList.add('hidden');
          return;
        }

        const salt = CryptoEngine.base64ToBuffer(state.saltBase64);
        const key = await CryptoEngine.deriveKey(pass, new Uint8Array(salt));
        const isValid = await CryptoEngine.verifyKey(state.verifierObj, key);

        if (isValid) {
          state.masterKey = key;
          localStorage.setItem('cipher_active_pass', pass);
          sessionStorage.setItem('cipher_active_pass', pass);
          await loadVaultFromGitHub(key);
          unlockVault();
          showToast(`Unlocked! Synced with Private Repo (panthernote-db)`, 'success');
        } else {
          if (DOM.unlockError) DOM.unlockError.classList.remove('hidden');
        }
      } catch (err) {
        console.error('Unlock Error:', err);
        if (DOM.unlockError) DOM.unlockError.classList.remove('hidden');
      }
    }

    async function loadVaultFromGitHub(key) {
    try {
      let payload = state.cachedPayload;
      if (!payload || !payload.vault) {
        const remote = await GitHubDB.fetchVaultFile();
        state.fileSha = remote.sha;
        payload = remote.payload;
        state.cachedPayload = payload;
      }

      if (payload && payload.vault && payload.vault.ciphertext) {
        let decrypted = await CryptoEngine.decryptData(payload.vault, key);
        let items = [];
        if (Array.isArray(decrypted)) {
          items = decrypted;
          state.customOrders = {};
          state.customCategories = [];
        } else if (decrypted && Array.isArray(decrypted.items)) {
          items = decrypted.items;
          state.customOrders = decrypted.customOrders || {};
          state.customCategories = decrypted.customCategories || [];
        }

        items.forEach(i => {
          if (typeof i.tags === 'string') {
            i.tags = i.tags.split(/[,#\s]+/).map(t => t.trim()).filter(Boolean);
          }
          if (!Array.isArray(i.tags)) {
            i.tags = [];
          }
        });
        state.vaultItems = items;
        // Auto-purge trash items older than 30 days on every vault load
        await purgeExpiredTrashItems();
      } else {
        state.vaultItems = [];
      }
      updateLastSyncTime();
    } catch (err) {
      showToast('Error loading from Private GitHub DB', 'error');
      state.isSyncBroken = true;
    }
  }

  
  // --- LOCAL STORAGE PERSISTENCE & OPTIONAL GITHUB SYNC ---
  function saveLocalData() {
    try {
      if (state.vaultItems) {
        localStorage.setItem('cipher_local_vault_items', JSON.stringify(state.vaultItems));
      }
      if (state.customCategories) {
        localStorage.setItem('cipher_custom_categories', JSON.stringify(state.customCategories));
      }
      if (state.customOrders) {
        localStorage.setItem('cipher_custom_orders', JSON.stringify(state.customOrders));
      }
    } catch (e) {
      console.error('Error saving local vault:', e);
    }
  }

  function encodeUtf8Base64(str) {
    const bytes = new TextEncoder().encode(str);
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return window.btoa(binary);
  }

  function decodeUtf8Base64(b64) {
    const clean = String(b64 || '').replace(/\s+/g, '');
    const binary = window.atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  }

  function getItemVersionTime(item) {
    if (!item) return 0;
    return Math.max(
      getTimeVal(item.updatedAt),
      getTimeVal(item.deletedAt),
      getTimeVal(item.createdAt)
    );
  }

  function normalizeSyncItem(item) {
    if (!item || typeof item !== 'object') return item;
    const copy = { ...item };
    if (typeof copy.tags === 'string') {
      copy.tags = copy.tags.split(/[,#\s]+/).map(t => t.trim().replace(/^#/, '').toLowerCase()).filter(Boolean);
    } else if (!Array.isArray(copy.tags)) {
      copy.tags = [];
    }
    if (!Array.isArray(copy.customFields)) copy.customFields = [];
    if (!Array.isArray(copy.linkedIds)) copy.linkedIds = [];
    if (!Array.isArray(copy.blocks)) copy.blocks = [];
    if (!Array.isArray(copy.passwordHistory)) copy.passwordHistory = [];
    if (!Array.isArray(copy.editHistory)) copy.editHistory = [];
    if (copy.parentId === undefined) copy.parentId = null;
    copy.locked = !!copy.locked;
    return copy;
  }

  function mergeVaultStates(localItems, localCats, localOrders, remoteData) {
    const remoteItems = Array.isArray(remoteData?.items) ? remoteData.items.map(normalizeSyncItem) : [];
    const remoteCats = Array.isArray(remoteData?.categories)
      ? remoteData.categories
      : (Array.isArray(remoteData?.customCategories) ? remoteData.customCategories : []);
    const remoteOrders = (remoteData?.customOrders && typeof remoteData.customOrders === 'object')
      ? remoteData.customOrders
      : {};

    const itemMap = new Map();
    remoteItems.forEach(ri => {
      if (ri && ri.id !== undefined && ri.id !== null) {
        itemMap.set(String(ri.id), ri);
      }
    });
    (localItems || []).map(normalizeSyncItem).forEach(li => {
      if (!li || li.id === undefined || li.id === null) return;
      const key = String(li.id);
      const existing = itemMap.get(key);
      if (!existing || getItemVersionTime(li) >= getItemVersionTime(existing)) {
        itemMap.set(key, li);
      }
    });

    const catMap = new Map();
    remoteCats.forEach(rc => {
      if (rc && rc.id !== undefined && rc.id !== null) catMap.set(String(rc.id), { ...rc });
    });
    (localCats || []).forEach(lc => {
      if (!lc || lc.id === undefined || lc.id === null) return;
      const key = String(lc.id);
      const existing = catMap.get(key);
      if (!existing || getTimeVal(lc.updatedAt || lc.createdAt) >= getTimeVal(existing.updatedAt || existing.createdAt)) {
        catMap.set(key, { ...lc });
      }
    });

    const mergedOrders = {};
    const allOrderKeys = new Set([...Object.keys(remoteOrders), ...Object.keys(localOrders || {})]);
    allOrderKeys.forEach(k => {
      const lArr = Array.isArray(localOrders?.[k]) ? localOrders[k].map(String) : [];
      const rArr = Array.isArray(remoteOrders?.[k]) ? remoteOrders[k].map(String) : [];
      mergedOrders[k] = Array.from(new Set([...lArr, ...rArr]));
    });

    const mergedItems = Array.from(itemMap.values());
    const mergedCats = Array.from(catMap.values());

    const remoteFingerprint = JSON.stringify({ items: remoteItems, categories: remoteCats, customOrders: remoteOrders });
    const mergedFingerprint = JSON.stringify({ items: mergedItems, categories: mergedCats, customOrders: mergedOrders });
    const localFingerprint = JSON.stringify({
      items: (localItems || []).map(normalizeSyncItem),
      categories: localCats || [],
      customOrders: localOrders || {}
    });

    return {
      items: mergedItems,
      categories: mergedCats,
      customOrders: mergedOrders,
      hasRemoteDiff: mergedFingerprint !== remoteFingerprint,
      hasLocalChanges: mergedFingerprint !== localFingerprint
    };
  }

  async function resolveGitHubSyncIdentity(token) {
    let username = localStorage.getItem('cipher_gh_username');
    if (username) return username;

    const userRes = await fetch('https://api.github.com/user', {
      headers: {
        'Authorization': `Bearer ${token}`,
        'Accept': 'application/vnd.github.v3+json'
      },
      cache: 'no-store'
    });
    if (!userRes.ok) {
      throw new Error(`GitHub auth failed (HTTP ${userRes.status})`);
    }
    const userData = await userRes.json();
    username = userData.login;
    if (username) {
      localStorage.setItem('cipher_gh_username', username);
      updateGitHubSyncStatusUI();
    }
    return username;
  }

  async function fetchPlainRemoteVault(token, username) {
    const url = `https://api.github.com/repos/${username}/panthernote-db/contents/vault.json?nocache=${Date.now()}`;
    const getRes = await fetch(url, {
      headers: {
        'Authorization': `Bearer ${token}`,
        'Accept': 'application/vnd.github.v3+json'
      },
      cache: 'no-store'
    });

    if (getRes.status === 404) {
      return { exists: false, sha: null, data: null };
    }
    if (!getRes.ok) {
      throw new Error(`GitHub fetch failed (HTTP ${getRes.status})`);
    }

    const fileData = await getRes.json();
    let contentStr = '';
    if (fileData.content && fileData.content.trim() !== '') {
      contentStr = decodeUtf8Base64(fileData.content);
    } else if (fileData.sha) {
      const blobRes = await fetch(`https://api.github.com/repos/${username}/panthernote-db/git/blobs/${fileData.sha}?nocache=${Date.now()}`, {
        headers: {
          'Authorization': `Bearer ${token}`,
          'Accept': 'application/vnd.github.v3+json'
        },
        cache: 'no-store'
      });
      if (!blobRes.ok) throw new Error(`GitHub blob fetch failed (HTTP ${blobRes.status})`);
      const blobData = await blobRes.json();
      contentStr = decodeUtf8Base64(blobData.content);
    }

    let parsed = null;
    if (contentStr && contentStr.trim()) {
      parsed = JSON.parse(contentStr);
    }
    return { exists: true, sha: fileData.sha, data: parsed };
  }

  let syncQueue = Promise.resolve();

  function syncVaultToGitHub(silent = false, options = {}) {
    const task = syncQueue.then(() => executeSyncVault(silent, options));
    syncQueue = task.catch(() => {});
    return task;
  }

  async function executeSyncVault(silent = false, options = {}) {
    const token = localStorage.getItem('cipher_gh_token');
    if (!token) return { ok: false, reason: 'no_token' };

    const mode = options.mode === 'push' ? 'push' : 'merge';

    try {
      const username = await resolveGitHubSyncIdentity(token);
      if (!username) throw new Error('Unable to resolve GitHub account');

      const repoCheck = await fetch(`https://api.github.com/repos/${username}/panthernote-db`, {
        headers: {
          'Authorization': `Bearer ${token}`,
          'Accept': 'application/vnd.github.v3+json'
        },
        cache: 'no-store'
      });
      if (repoCheck.status === 404) {
        const createRes = await fetch('https://api.github.com/user/repos', {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Accept': 'application/vnd.github.v3+json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            name: 'panthernote-db',
            description: 'PantherNote Encrypted Password & Vault Database',
            private: true,
            auto_init: true
          })
        });
        if (!createRes.ok) throw new Error(`Failed to create panthernote-db (HTTP ${createRes.status})`);
      }

      const attemptSync = async (isRetry = false) => {
        const remote = await fetchPlainRemoteVault(token, username);
        if (remote.sha) state.fileSha = remote.sha;

        if (mode === 'merge' && remote.exists && remote.data && remote.data.vault && remote.data.salt && !Array.isArray(remote.data.items)) {
          if (!silent) showToast('Remote vault.json uses encrypted master-key format.', 'warning');
          return { ok: false, reason: 'encrypted_format' };
        }

        const localItems = Array.isArray(state.vaultItems) ? state.vaultItems : [];
        const localCats = Array.isArray(state.customCategories) ? state.customCategories : [];
        const localOrders = state.customOrders || {};

        let itemsToPush = localItems;
        let catsToPush = localCats;
        let ordersToPush = localOrders;
        let shouldPush = true;

        const remoteSettings = (remote.data && remote.data.settings && typeof remote.data.settings === 'object') ? remote.data.settings : null;
        if (remoteSettings && remoteSettings.outdatedPasswordDays !== undefined) {
          const remoteSetTs = getTimeVal(remoteSettings.updatedAt);
          if (localItems.length === 0 || remoteSetTs > (state.outdatedDaysUpdatedAt || 0)) {
            await applyOutdatedPasswordSetting(remoteSettings.outdatedPasswordDays, {
              notify: false,
              sync: false,
              refreshUI: false,
              updatedAt: remoteSetTs || Date.now()
            });
          }
        }
        if (remoteSettings && remoteSettings.tagColors && typeof remoteSettings.tagColors === 'object') {
          const remoteTagColorsTs = getTimeVal(remoteSettings.tagColorsUpdatedAt);
          if (Object.keys(state.tagColors || {}).length === 0 || remoteTagColorsTs > (state.tagColorsUpdatedAt || 0)) {
            state.tagColors = normalizeTagColorsMap(remoteSettings.tagColors);
            state.tagColorsUpdatedAt = remoteTagColorsTs || Date.now();
            localStorage.setItem('cipher_tag_colors', JSON.stringify(state.tagColors));
            localStorage.setItem('cipher_tag_colors_updated_at', String(state.tagColorsUpdatedAt));
          }
        }

        const remoteEpoch = Number(remote.data?.vaultEpoch) || 0;
        const localEpoch = parseInt(localStorage.getItem('cipher_vault_epoch') || '0', 10) || 0;

        if (mode === 'merge' && remote.exists && remote.data && Array.isArray(remote.data.items)) {
          if (remoteEpoch > localEpoch) {
            const preservedNew = (localItems || []).map(normalizeSyncItem).filter(li => {
              const ts = Math.max(getTimeVal(li.createdAt), getTimeVal(li.updatedAt));
              return ts >= remoteEpoch;
            });
            const remoteIds = new Set((remote.data.items || []).map(i => String(i.id)));
            const extrasToAdd = preservedNew.filter(li => !remoteIds.has(String(li.id)));
            state.vaultItems = [
              ...remote.data.items.map(normalizeSyncItem),
              ...extrasToAdd
            ];
            state.customCategories = Array.isArray(remote.data.categories)
              ? remote.data.categories
              : (Array.isArray(remote.data.customCategories) ? remote.data.customCategories : []);
            state.customOrders = (remote.data.customOrders && typeof remote.data.customOrders === 'object')
              ? remote.data.customOrders
              : {};
            localStorage.setItem('cipher_vault_epoch', String(remoteEpoch));
            saveLocalData();
            await refreshViewsAfterSync();
            if (extrasToAdd.length === 0) {
              localStorage.setItem('cipher_last_sync_at', String(Date.now()));
              updateLastSyncTimeUI();
              updateGitHubSyncStatusUI();
              if (!silent) {
                showToast(`Synced! Loaded ${state.vaultItems.length} item(s) from GitHub`, 'success');
              }
              return { ok: true, pulled: true, count: state.vaultItems.length, resetSynced: true };
            }
            itemsToPush = state.vaultItems;
            catsToPush = state.customCategories;
            ordersToPush = state.customOrders;
            shouldPush = true;
          } else if (localItems.length === 0 && localCats.length === 0) {
            state.vaultItems = remote.data.items.map(normalizeSyncItem);
            state.customCategories = Array.isArray(remote.data.categories)
              ? remote.data.categories
              : (Array.isArray(remote.data.customCategories) ? remote.data.customCategories : []);
            state.customOrders = (remote.data.customOrders && typeof remote.data.customOrders === 'object')
              ? remote.data.customOrders
              : {};
            if (remoteEpoch > 0) {
              localStorage.setItem('cipher_vault_epoch', String(remoteEpoch));
            }
            saveLocalData();
            await refreshViewsAfterSync();
            shouldPush = false;
            localStorage.setItem('cipher_last_sync_at', String(Date.now()));
            updateLastSyncTimeUI();
            updateGitHubSyncStatusUI();
            if (!silent) {
              showToast(`Synced! Loaded ${state.vaultItems.length} item(s) from GitHub`, 'success');
            }
            return { ok: true, pulled: true, count: state.vaultItems.length };
          } else {
            const merged = mergeVaultStates(localItems, localCats, localOrders, remote.data);
            itemsToPush = merged.items;
            catsToPush = merged.categories;
            ordersToPush = merged.customOrders;

            if (merged.hasLocalChanges) {
              state.vaultItems = merged.items;
              state.customCategories = merged.categories;
              state.customOrders = merged.customOrders;
              saveLocalData();
              await refreshViewsAfterSync();
            }

            const remoteDays = remoteSettings && remoteSettings.outdatedPasswordDays !== undefined
              ? normalizeOutdatedDays(remoteSettings.outdatedPasswordDays)
              : null;
            const remoteTagColorsJson = remoteSettings && remoteSettings.tagColors
              ? JSON.stringify(normalizeTagColorsMap(remoteSettings.tagColors))
              : '{}';
            const localTagColorsJson = JSON.stringify(normalizeTagColorsMap(state.tagColors || {}));
            const settingsDiffer = ((state.outdatedDaysUpdatedAt || 0) > 0 && remoteDays !== getOutdatedPasswordDays()) ||
              ((state.tagColorsUpdatedAt || 0) > 0 && remoteTagColorsJson !== localTagColorsJson);
            shouldPush = merged.hasRemoteDiff || settingsDiffer;
          }
        }

        const effectiveEpoch = Math.max(
          parseInt(localStorage.getItem('cipher_vault_epoch') || '0', 10) || 0,
          Number(remote.data?.vaultEpoch) || 0
        );
        if (effectiveEpoch > 0) {
          localStorage.setItem('cipher_vault_epoch', String(effectiveEpoch));
        }

        if (!shouldPush) {
          localStorage.setItem('cipher_last_sync_at', String(Date.now()));
          updateLastSyncTimeUI();
          updateGitHubSyncStatusUI();
          if (!silent) showToast('Vault is already up to date with GitHub!', 'success');
          return { ok: true, upToDate: true };
        }

        const vaultPayload = {
          version: '1.0.0',
          updatedAt: Date.now(),
          vaultEpoch: effectiveEpoch,
          items: itemsToPush,
          categories: catsToPush,
          customOrders: ordersToPush,
          settings: {
            outdatedPasswordDays: getOutdatedPasswordDays(),
            updatedAt: state.outdatedDaysUpdatedAt || 0,
            tagColors: normalizeTagColorsMap(state.tagColors || {}),
            tagColorsUpdatedAt: state.tagColorsUpdatedAt || 0
          }
        };

        const contentStr = JSON.stringify(vaultPayload, null, 2);
        const contentBase64 = encodeUtf8Base64(contentStr);

        const putRes = await fetch(`https://api.github.com/repos/${username}/panthernote-db/contents/vault.json`, {
          method: 'PUT',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Accept': 'application/vnd.github.v3+json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            message: `vault sync: ${new Date().toISOString()}`,
            content: contentBase64,
            sha: remote.sha || undefined
          })
        });

        if (putRes.status === 409 && !isRetry) {
          return await attemptSync(true);
        }
        if (!putRes.ok) {
          throw new Error(`GitHub Save HTTP ${putRes.status}`);
        }

        const putData = await putRes.json();
        if (putData && putData.content && putData.content.sha) {
          state.fileSha = putData.content.sha;
        }
        localStorage.setItem('cipher_last_sync_at', String(Date.now()));
        updateLastSyncTimeUI();
        updateGitHubSyncStatusUI();
        if (!silent) showToast('Synced to GitHub successfully!', 'success');
        return { ok: true, pushed: true, count: itemsToPush.length };
      };

      try {
        return await attemptSync(false);
      } finally {
        if (state._pendingSessionRestore) {
          await resolvePendingSessionRestore(true);
        }
      }
    } catch (err) {
      console.warn('Background GitHub sync error:', err);
      if (!silent) showToast(err.message || 'Sync failed: Check network/token', 'error');
      return { ok: false, error: err.message };
    }
  }

  async function saveVaultToGitHub() {
    saveLocalData();
    await syncVaultToGitHub(true, { mode: 'push' });
  }

  function updateLastSyncTimeUI() {
    const timeEl = document.getElementById('db-last-sync-time');
    if (timeEl) {
      const savedTs = parseInt(localStorage.getItem('cipher_last_sync_at') || '0', 10);
      const label = savedTs
        ? new Date(savedTs).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
        : 'Pending';
      timeEl.innerHTML = `Last Synced: <strong style="color:#f8fafc;">${label}</strong>`;
    }
  }

  function updateGitHubSyncStatusUI() {
    const token = localStorage.getItem('cipher_gh_token');
    const username = localStorage.getItem('cipher_gh_username');

    const connectedPanel = document.getElementById('gh-sync-connected-panel');
    const tokenPanel = document.getElementById('gh-sync-token-panel');
    const statusDot = document.getElementById('db-status-dot');
    const statusBadge = document.getElementById('db-status-badge');
    const accountUserEl = document.getElementById('db-account-username');
    const repoLinkEl = document.getElementById('db-repo-link');
    const repoNameEl = document.getElementById('db-repo-name');

    const menuCloudStatus = document.getElementById('settings-menu-cloud-status');

    if (token) {
      const displayUser = username || 'github-user';
      if (connectedPanel) connectedPanel.classList.remove('hidden');
      if (tokenPanel) tokenPanel.classList.add('hidden');
      if (statusDot) { statusDot.className = 'status-dot green'; statusDot.style.background = '#10b981'; }
      if (statusBadge) {
        statusBadge.className = 'badge-pill strong';
        statusBadge.style.cssText = 'background:rgba(16,185,129,0.2); color:#10b981; border:1px solid rgba(16,185,129,0.3); padding:0.4rem 0.85rem; font-size:0.8rem;';
        statusBadge.innerHTML = '<i class="fa-solid fa-circle-check"></i> SYNCED TO GITHUB';
      }
      if (menuCloudStatus) {
        menuCloudStatus.textContent = username ? `Synced (@${username})` : 'Synced';
        menuCloudStatus.style.cssText = 'background:rgba(16,185,129,0.18); color:#10b981; border:1px solid rgba(16,185,129,0.35);';
      }
      if (accountUserEl) accountUserEl.textContent = username ? `@${username}` : 'Connected';
      if (repoNameEl) repoNameEl.textContent = `${displayUser}/panthernote-db`;
      if (repoLinkEl) repoLinkEl.href = `https://github.com/${displayUser}/panthernote-db`;
      updateLastSyncTimeUI();
    } else {
      if (connectedPanel) connectedPanel.classList.add('hidden');
      if (tokenPanel) tokenPanel.classList.remove('hidden');
      if (statusDot) { statusDot.className = 'status-dot'; statusDot.style.background = '#64748b'; }
      if (statusBadge) {
        statusBadge.className = 'badge-pill';
        statusBadge.style.cssText = 'background:rgba(100,116,139,0.2); color:#94a3b8; border:1px solid rgba(100,116,139,0.3); padding:0.4rem 0.85rem; font-size:0.8rem;';
        statusBadge.innerHTML = '<i class="fa-solid fa-hard-drive"></i> LOCAL STORAGE ONLY';
      }
      if (menuCloudStatus) {
        menuCloudStatus.textContent = 'Local Only';
        menuCloudStatus.style.cssText = '';
      }
    }
  }

  async function handleConnectGitHubToken() {
    const input = document.getElementById('input-gh-token');
    const token = input ? input.value.trim() : '';

    if (!token || token.length < 15) {
      showToast('Please enter a valid GitHub Token (ghp_...)', 'error');
      return;
    }

    const btn = document.getElementById('btn-connect-gh-token');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Connecting...';
    }

    try {
      // 1. Verify User
      const userRes = await fetch('https://api.github.com/user', {
        headers: {
          'Authorization': `Bearer ${token}`,
          'Accept': 'application/vnd.github.v3+json'
        }
      });

      if (!userRes.ok) {
        throw new Error('Invalid GitHub Token or permission denied');
      }

      const userData = await userRes.json();
      const username = userData.login;

      // 2. Check or Create panthernote-db private repo
      const repoCheck = await fetch(`https://api.github.com/repos/${username}/panthernote-db`, {
        headers: {
          'Authorization': `Bearer ${token}`,
          'Accept': 'application/vnd.github.v3+json'
        }
      });

      if (repoCheck.status === 404) {
        // Create repo
        await fetch('https://api.github.com/user/repos', {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Accept': 'application/vnd.github.v3+json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            name: 'panthernote-db',
            description: 'PantherNote Encrypted Password & Vault Database',
            private: true,
            auto_init: true
          })
        });
      }

      localStorage.setItem('cipher_gh_token', token);
      localStorage.setItem('cipher_gh_username', username);

      if (input) input.value = '';
      updateGitHubSyncStatusUI();
      showToast(`Connected to @${username}!`, 'success');

      // Pull & merge remote vault cleanly (never overwrite cloud with empty local state)
      await syncVaultToGitHub(false, { mode: 'merge' });
    } catch (err) {
      showToast(err.message || 'Failed to connect GitHub', 'error');
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<i class="fa-solid fa-plug"></i> Connect & Sync';
      }
    }
  }

  function handleDisconnectGitHub() {
    if (confirm('Disconnect GitHub Cloud Sync? Your data will remain 100% safe in local storage.')) {
      localStorage.removeItem('cipher_gh_token');
      localStorage.removeItem('cipher_gh_username');
      localStorage.removeItem('cipher_last_sync_at');
      state.fileSha = null;
      updateGitHubSyncStatusUI();
      showToast('Switched to Local Storage mode', 'info');
    }
  }

  // Deprecated old save
  async function _deprecatedSave() {
    if (!state.masterKey) return;
    if (state.isSyncBroken) {
      showToast('CRITICAL: Sync disabled due to a previous load error to prevent data loss. Please refresh the page.', 'error');
      return;
    }
    let payload = null;
    try {
      showToast('Syncing with Private GitHub Repo...', 'info');
      const vaultData = {
        items: state.vaultItems,
        customOrders: state.customOrders,
        customCategories: state.customCategories || []
      };
      const encryptedVault = await CryptoEngine.encryptData(vaultData, state.masterKey);
      
      payload = {
        version: '1.0',
        updatedAt: new Date().toISOString(),
        salt: state.saltBase64,
        verifier: state.verifierObj,
        vault: encryptedVault
      };

      const newSha = await GitHubDB.saveVaultFile(payload, state.fileSha);
      state.fileSha = newSha;
      state.cachedPayload = payload; // Update in-memory payload cache!
      localStorage.setItem('cipher_offline_vault', JSON.stringify(payload));
      localStorage.setItem('cipher_offline_sha', newSha);
      updateLastSyncTime();
      showToast('Successfully synced to Private GitHub DB!', 'success');
    } catch (err) {
      console.error('GitHub Sync Error:', err);
      // Fallback: save to local cache so offline changes are preserved temporarily
      if (payload) {
        state.cachedPayload = payload;
        localStorage.setItem('cipher_offline_vault', JSON.stringify(payload));
      }
      showToast('Saved offline. Sync failed!', 'warning');
    }
  }

  async function unlockVault() {
    if (DOM.authOverlay) DOM.authOverlay.classList.remove('active');
    if (DOM.app) DOM.app.classList.remove('blur-content');
    const lp = document.getElementById('landing-page');
    if (lp) lp.classList.remove('active');

    await restoreActivePageFromSession({ hasPendingSync: false });
    resetAutoLockTimer();
    startTOTPTimer();
    
    // Proactive Stale Password Check
    const staleThreshold = getOutdatedPasswordDays();
    const staleCount = staleThreshold > 0 ? state.vaultItems.filter(item => !item.deleted && !item.archived && isItemPasswordOutdated(item)).length : 0;

    if (staleCount > 0) {
      setTimeout(() => {
        showToast(`Security Alert: ${staleCount} password(s) are outdated (> ${staleThreshold} days). Check Health Audit!`, 'error');
      }, 1500);
    }
  }

  const DEFAULT_OUTDATED_PASSWORD_DAYS = 30;
  const OUTDATED_DAY_PRESETS = [30, 60, 90, 180, 365, 0];

  function normalizeOutdatedDays(val) {
    if (val === null || val === undefined || val === '') return DEFAULT_OUTDATED_PASSWORD_DAYS;
    const n = parseInt(val, 10);
    if (!Number.isFinite(n) || !OUTDATED_DAY_PRESETS.includes(n)) return DEFAULT_OUTDATED_PASSWORD_DAYS;
    return n;
  }

  function getOutdatedPasswordDays() {
    return normalizeOutdatedDays(state.outdatedPasswordDays);
  }

  function isItemPasswordOutdated(item) {
    if (!item || item.type !== 'login' || !item.password || !item.password.trim()) return false;
    const thresholdDays = getOutdatedPasswordDays();
    if (thresholdDays === 0) return false;
    const pwdTime = item.passwordUpdatedAt || item.updatedAt || item.createdAt || Date.now();
    const daysOld = (Date.now() - pwdTime) / (1000 * 60 * 60 * 24);
    return daysOld >= thresholdDays;
  }

  function updateOutdatedDaysUI() {
    const days = getOutdatedPasswordDays();
    const badge = document.getElementById('outdated-days-badge');
    const menuBadge = document.getElementById('settings-menu-security-status');
    const hint = document.getElementById('outdated-days-hint');
    const presetButtons = document.querySelectorAll('.outdated-preset-btn');

    presetButtons.forEach(btn => {
      const btnDays = parseInt(btn.dataset.days, 10);
      btn.classList.toggle('active', btnDays === days);
    });

    const labelText = days === 0
      ? 'Never (Disabled)'
      : (days === DEFAULT_OUTDATED_PASSWORD_DAYS ? '30 Days (Default)' : `${days} Days`);

    if (badge) badge.textContent = `Active: ${labelText}`;
    if (menuBadge) menuBadge.textContent = labelText;

    if (hint) {
      if (days === 0) {
        hint.textContent = 'Outdated password alerts are disabled. Health Audit still checks weak and reused passwords.';
      } else {
        hint.textContent = `Login passwords unchanged for ${days}+ days are flagged as Outdated in Health Audit (Default: 30 days).`;
      }
    }
  }

  async function applyOutdatedPasswordSetting(newDays, options = {}) {
    const {
      persist = true,
      notify = true,
      sync = true,
      refreshUI = true,
      updatedAt = Date.now()
    } = options;

    const cleanDays = normalizeOutdatedDays(newDays);
    state.outdatedPasswordDays = cleanDays;
    state.outdatedDaysUpdatedAt = updatedAt;

    if (persist) {
      localStorage.setItem('cipher_outdated_days', String(cleanDays));
      localStorage.setItem('cipher_outdated_days_updated_at', String(updatedAt));
    }

    updateOutdatedDaysUI();

    if (refreshUI) {
      updateCountsAndStats();
      if (DOM.viewSec && DOM.viewSec.classList.contains('active')) {
        renderSecurityAudit();
      }
    }

    if (notify) {
      const msg = cleanDays === 0
        ? 'Outdated password alerts disabled'
        : `Outdated password threshold set to ${cleanDays} ${cleanDays === 1 ? 'day' : 'days'}`;
      showToast(msg, 'success');
    }

    if (sync && localStorage.getItem('cipher_gh_token')) {
      syncVaultToGitHub(true, { mode: 'merge' });
    }
  }

  // --- NOTION COLOR-CODED TAGS SYSTEM ---
  const NOTION_TAG_COLORS = [
    { key: 'red', label: 'Red', hex: '#ef4444' },
    { key: 'orange', label: 'Orange', hex: '#f97316' },
    { key: 'amber', label: 'Amber', hex: '#f59e0b' },
    { key: 'green', label: 'Green', hex: '#10b981' },
    { key: 'teal', label: 'Teal', hex: '#14b8a6' },
    { key: 'blue', label: 'Blue', hex: '#3b82f6' },
    { key: 'purple', label: 'Purple', hex: '#a855f7' },
    { key: 'pink', label: 'Pink', hex: '#ec4899' },
    { key: 'gray', label: 'Slate', hex: '#94a3b8' }
  ];

  const DEFAULT_TAG_COLOR_MAP = {
    gmail: 'red',
    mail: 'red',
    apps: 'blue',
    social: 'purple',
    microsoft: 'teal',
    banking: 'green',
    bank: 'green',
    finance: 'green',
    entertainment: 'amber',
    gaming: 'amber',
    passwords: 'pink',
    security: 'pink',
    wifi: 'orange',
    network: 'orange',
    cctv: 'blue',
    work: 'purple',
    personal: 'teal'
  };

  function normalizeTagColorsMap(raw) {
    const out = {};
    if (!raw || typeof raw !== 'object') return out;
    const validKeys = new Set(NOTION_TAG_COLORS.map(c => c.key));
    Object.keys(raw).forEach(k => {
      const tag = String(k || '').replace(/^#/, '').trim().toLowerCase();
      const val = String(raw[k] || '').trim().toLowerCase();
      if (tag && validKeys.has(val)) out[tag] = val;
    });
    return out;
  }

  function getTagColorKey(tag) {
    const clean = String(tag || '').replace(/^#/, '').trim().toLowerCase();
    if (!clean) return 'gray';
    if (state.tagColors && state.tagColors[clean]) return state.tagColors[clean];
    if (DEFAULT_TAG_COLOR_MAP[clean]) return DEFAULT_TAG_COLOR_MAP[clean];
    const autoPalette = ['red', 'orange', 'amber', 'green', 'teal', 'blue', 'purple', 'pink'];
    let hash = 0;
    for (let i = 0; i < clean.length; i++) {
      hash = ((hash << 5) - hash) + clean.charCodeAt(i);
      hash |= 0;
    }
    return autoPalette[Math.abs(hash) % autoPalette.length];
  }

  function getTagColorHex(tag) {
    const key = getTagColorKey(tag);
    const found = NOTION_TAG_COLORS.find(c => c.key === key);
    return found ? found.hex : '#94a3b8';
  }

  function getTagBadgeClass(tag, extra = '') {
    return `tag-badge notion-tag-${getTagColorKey(tag)}${extra ? ' ' + extra : ''}`;
  }

  function setTagColor(tag, colorKey) {
    const clean = String(tag || '').replace(/^#/, '').trim().toLowerCase();
    if (!clean) return;
    if (!state.tagColors || typeof state.tagColors !== 'object') state.tagColors = {};
    state.tagColors[clean] = colorKey;
    state.tagColorsUpdatedAt = Date.now();
    localStorage.setItem('cipher_tag_colors', JSON.stringify(state.tagColors));
    localStorage.setItem('cipher_tag_colors_updated_at', String(state.tagColorsUpdatedAt));
  }

  function getAllVaultTagsSorted() {
    const tagSet = new Set();
    (state.vaultItems || []).forEach(i => {
      if (i && Array.isArray(i.tags)) {
        i.tags.forEach(t => {
          const clean = String(t || '').replace(/^#/, '').trim().toLowerCase();
          if (clean) tagSet.add(clean);
        });
      }
    });
    return Array.from(tagSet).sort();
  }

  function formatDateTime(timestamp) {
    if (!timestamp || isNaN(timestamp)) return 'Recently';
    const d = new Date(timestamp);
    return d.toLocaleDateString('en-IN', { month: 'short', day: 'numeric', year: 'numeric' }) +
      ' · ' +
      d.toLocaleTimeString('en-IN', { hour: 'numeric', minute: '2-digit' });
  }

  function formatRelativeAgeLabel(timestamp) {
    if (!timestamp || isNaN(timestamp)) return '';
    const diffDays = Math.floor((Date.now() - Number(timestamp)) / (1000 * 60 * 60 * 24));
    if (diffDays <= 0) return 'Updated today';
    if (diffDays === 1) return '1 day ago';
    return `${diffDays} days ago`;
  }

  function lockVault() {
    if (typeof editorHistoryState !== 'undefined') {
      if (editorHistoryState.typingTimer) {
        clearTimeout(editorHistoryState.typingTimer);
        editorHistoryState.typingTimer = null;
      }
      if (editorHistoryState.draftTimer) {
        clearTimeout(editorHistoryState.draftTimer);
        editorHistoryState.draftTimer = null;
      }
      editorHistoryState.pendingDraft = null;
      if (typeof updateEditorDraftStatusUI === 'function') updateEditorDraftStatusUI('hidden');
      if (typeof hideEditorDraftBanner === 'function') hideEditorDraftBanner();
    }
    state.masterKey = null;
    state.vaultItems = [];
    localStorage.removeItem('cipher_active_pass');
    sessionStorage.removeItem('cipher_active_pass');
    if (DOM.authOverlay) DOM.authOverlay.classList.add('active');
    if (DOM.app) DOM.app.classList.add('blur-content');
    const lp = document.getElementById('landing-page');
    if (lp) lp.classList.remove('active');
    
    checkMasterStatus();
    if (state.autoLockTimer) clearTimeout(state.autoLockTimer);
    if (state.totpTimer) clearInterval(state.totpTimer);
    showToast('Logged out successfully!', 'info');
  }

  let lastAutoLockReset = 0;
  function resetAutoLockTimer(force = false) {
    const now = Date.now();
    if (!force && (now - lastAutoLockReset < 2000)) return;
    lastAutoLockReset = now;

    if (state.autoLockTimer) clearTimeout(state.autoLockTimer);
    if (state.autoLockMinutes > 0) {
      state.autoLockTimer = setTimeout(() => {
        lockVault();
      }, state.autoLockMinutes * 60 * 1000);
    }
  }

  // --- LIVE TOTP TICK TIMER ---
  function startTOTPTimer() {
    if (state.totpTimer) clearInterval(state.totpTimer);
    state.totpTimer = setInterval(async () => {
      const totpElements = document.querySelectorAll('[data-totp-secret]');
      if (totpElements.length === 0) return;

      for (let el of totpElements) {
        const secret = el.dataset.totpSecret;
        const result = await TOTPEngine.generateTOTP(secret);
        if (result) {
          const codeEl = el.querySelector('.totp-code-display');
          const fillEl = el.querySelector('.totp-progress-fill');
          const secEl = el.querySelector('.totp-sec-countdown');

          if (codeEl) codeEl.textContent = result.code;
          if (secEl) secEl.textContent = `${result.secondsLeft}s`;
          if (fillEl) {
            fillEl.style.width = `${result.percentLeft}%`;
            fillEl.classList.toggle('warning', result.secondsLeft <= 5);
          }

          const btnCopy = el.querySelector('.btn-copy-totp-dedicated, .btn-copy-totp-card, .btn-copy-totp-val');
          if (btnCopy) btnCopy.dataset.val = result.rawCode;
        }
      }
    }, 1000);
  }

  // --- DEDICATED 2FA AUTHENTICATOR VIEW RENDERER ---
  async function render2FAAuthenticatorView() {
    const container = document.getElementById('authenticator-grid-container');
    if (!container) return;

    const totpItems = state.vaultItems.filter(i => i.totp && i.totp.trim() !== '' && !i.deleted && !i.archived);
    container.innerHTML = '';

    if (totpItems.length === 0) {
      container.innerHTML = `
        <div class="empty-state glass-panel" style="grid-column: 1 / -1; padding: 3rem 1.5rem; text-align: center; border-radius: var(--radius-xl); width: 100%;">
          <div class="empty-icon" style="font-size: 2.5rem; color: var(--accent-cyan); margin-bottom: 1rem;">
            <i class="fa-solid fa-shield-halved"></i>
          </div>
          <h3 style="font-size: 1.25rem; color: #fff;">No 2FA Keys Configured Yet</h3>
          <p class="sub-text mt-2" style="max-width: 420px; margin: 0.5rem auto 0 auto;">Add a 2FA Secret Key (e.g. JBSWY3DPEHPK3PXP) to any Login item or click below to create one.</p>
          <button type="button" class="btn btn-primary mt-4" id="btn-empty-2fa-add">
            <i class="fa-solid fa-plus"></i> Add First 2FA Key
          </button>
        </div>
      `;
      const btn = container.querySelector('#btn-empty-2fa-add');
      if (btn) btn.addEventListener('click', () => openAddModal({ initialFields: ['totp'] }));
      return;
    }

    for (let item of totpItems) {
      const totpData = await TOTPEngine.generateTOTP(item.totp);
      const codeDisplay = totpData ? totpData.code : '------';
      const rawCode = totpData ? totpData.rawCode : '';
      const pctLeft = totpData ? totpData.percentLeft : 100;
      const secLeft = totpData ? totpData.secondsLeft : 30;

      const card = document.createElement('div');
      card.className = 'setting-card glass-panel';
      card.style.border = '1px solid var(--bg-hover)';
      card.style.background = 'var(--bg-hover)';
      card.setAttribute('data-totp-secret', item.totp);

      card.innerHTML = `
        <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.85rem; width:100%;">
          <div style="display:flex; align-items:center; gap:0.75rem; flex:1; overflow:hidden;">
            <div style="width:40px; height:40px; border-radius:10px; background:var(--bg-hover); border:1px solid var(--border-color); color:var(--accent-cyan); display:flex; align-items:center; justify-content:center; font-size:1.15rem; flex-shrink:0;">
              ${getIconHtml(item)}
            </div>
            <div style="overflow:hidden; min-width:0;">
              <h4 style="margin:0; font-size:1.05rem; color:#fff; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${escapeHtml(item.title)}</h4>
              <span style="font-size:0.8rem; color:var(--text-muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; display:block;">${escapeHtml(item.username || 'No Username')}</span>
            </div>
          </div>
          <span class="totp-sec-countdown badge-pill good" style="font-size:0.78rem; flex-shrink:0; padding:0.25rem 0.65rem;">${secLeft}s</span>
        </div>

        <div class="totp-auth-code-box">
          <span class="totp-code-display">${codeDisplay}</span>
          <button type="button" class="btn btn-primary btn-copy-totp-dedicated totp-auth-copy-btn" data-val="${rawCode}">
            <i class="fa-regular fa-copy"></i> Copy
          </button>
        </div>

        <div class="totp-progress-bg">
          <div class="totp-progress-fill" style="width:${pctLeft}%;"></div>
        </div>
      `;

      card.querySelector('.btn-copy-totp-dedicated').addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(rawCode, '2FA OTP Code copied!');
      });

      container.appendChild(card);
    }
  }


  let _brandSvgUid = 0;

  const BRAND_SVG_TEMPLATES = {
    'brand-svg-gmail': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="#4285F4" d="M2.5 8.5V17.5C2.5 18.33 3.17 19 4 19H6.5V11.5L2.5 8.5Z"/><path fill="#34A853" d="M17.5 11.5V19H20C20.83 19 21.5 18.33 21.5 17.5V8.5L17.5 11.5Z"/><path fill="#EA4335" d="M6.5 11.5L12 15.6L17.5 11.5V6.6L12 10.7L6.5 6.6V11.5Z"/><path fill="#C5221F" d="M2.5 8.5V6.8C2.5 5.42 4.08 4.62 5.2 5.46L6.5 6.45V11.5L2.5 8.5Z"/><path fill="#FBBC04" d="M21.5 8.5V6.8C21.5 5.42 19.92 4.62 18.8 5.46L17.5 6.45V11.5L21.5 8.5Z"/></svg>`,
    'brand-svg-google': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="#4285F4" d="M21.6 12.23c0-.71-.06-1.4-.18-2.05H12v3.88h5.38a4.6 4.6 0 0 1-2 3.02v2.51h3.23c1.89-1.74 2.99-4.3 2.99-7.36Z"/><path fill="#34A853" d="M12 22c2.7 0 4.96-.9 6.61-2.42l-3.23-2.51c-.9.6-2.04.96-3.38.96-2.6 0-4.8-1.76-5.58-4.12H3.08v2.59A10 10 0 0 0 12 22Z"/><path fill="#FBBC05" d="M6.42 13.91a6.01 6.01 0 0 1 0-3.82V7.5H3.08a10 10 0 0 0 0 9l3.34-2.59Z"/><path fill="#EA4335" d="M12 5.97c1.47 0 2.79.51 3.82 1.5l2.87-2.87C16.95 2.99 14.7 2 12 2a10 10 0 0 0-8.92 5.5l3.34 2.59C7.2 7.73 9.4 5.97 12 5.97Z"/></svg>`,
    'brand-svg-gauth': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="10" y="2.2" width="4" height="19.6" rx="2" fill="#9AA0A6"/><rect x="10" y="2.2" width="4" height="9.8" rx="2" fill="#4285F4"/><rect x="10" y="2.2" width="4" height="19.6" rx="2" fill="#EA4335" transform="rotate(60 12 12)"/><rect x="10" y="2.2" width="4" height="9.8" rx="2" fill="#FBBC04" transform="rotate(60 12 12)"/><rect x="10" y="2.2" width="4" height="19.6" rx="2" fill="#34A853" transform="rotate(-60 12 12)"/><rect x="10" y="2.2" width="4" height="9.8" rx="2" fill="#4285F4" transform="rotate(-60 12 12)"/><circle cx="12" cy="12" r="2.6" fill="#181B24"/></svg>`,
    'brand-svg-microsoft': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2.5" y="2.5" width="8.7" height="8.7" rx="1" fill="#F25022"/><rect x="12.8" y="2.5" width="8.7" height="8.7" rx="1" fill="#7FBA00"/><rect x="2.5" y="12.8" width="8.7" height="8.7" rx="1" fill="#00A4EF"/><rect x="12.8" y="12.8" width="8.7" height="8.7" rx="1" fill="#FFB900"/></svg>`,
    'brand-svg-telegram': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10.2" fill="#24A1DE"/><path fill="#FFFFFF" d="M16.95 7.75L5.95 12c-.75.3-.74.72-.14.91l2.82.88 6.53-4.12c.31-.19.59-.09.36.12l-5.29 4.78-.21 3.04c.3 0 .44-.14.61-.3l1.46-1.42 3.03 2.24c.56.31.96.15 1.1-.52l1.99-9.37c.2-.82-.31-1.19-.86-.95Z"/></svg>`,
    'brand-svg-instagram': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnIg{{UID}}" x1="2" y1="22" x2="22" y2="2" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#FD5949"/><stop offset="45%" stop-color="#D6249F"/><stop offset="100%" stop-color="#285AEB"/></linearGradient></defs><rect x="2" y="2" width="20" height="20" rx="5.5" fill="url(#pnIg{{UID}})"/><rect x="5.5" y="5.5" width="13" height="13" rx="3.8" fill="none" stroke="#FFFFFF" stroke-width="1.75"/><circle cx="12" cy="12" r="3.1" fill="none" stroke="#FFFFFF" stroke-width="1.75"/><circle cx="16.1" cy="7.9" r="1.05" fill="#FFFFFF"/></svg>`,
    'brand-svg-snapchat': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#FFFC00"/><path fill="#FFFFFF" stroke="#111111" stroke-width="1.15" stroke-linejoin="round" d="M12 5.4c-2.3 0-3.8 1.55-3.8 3.7 0 .58.08 1.12.11 1.33-.35.1-.78-.04-1.08.18-.28.2-.22.64.15.83.48.24.98.33 1.02.72-.27.84-1.05 1.72-2.25 2.15-.29.1-.35.46-.09.64.64.42 1.46.5 1.92.78.18.18.21.62.48.72.37.13.94-.22 1.62-.22.68 0 1.06.56 1.92.56s1.24-.56 1.92-.56c.68 0 1.25.35 1.62.22.27-.1.3-.54.48-.72.46-.28 1.28-.36 1.92-.78.26-.18.2-.54-.09-.64-1.2-.43-1.98-1.31-2.25-2.15.04-.39.54-.48 1.02-.72.37-.19.43-.63.15-.83-.3-.22-.73-.08-1.08-.18.03-.21.11-.75.11-1.33 0-2.15-1.5-3.7-3.8-3.7Z"/></svg>`,
    'brand-svg-paypal': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#FFFFFF"/><path fill="#003087" d="M8.8 6h4.9c2.2 0 3.6 1.1 3.3 3.2-.35 2.5-2.05 3.85-4.4 3.85H10.9l-.7 4.45H7.2L8.8 6Z"/><path fill="#009CDE" d="M10.4 8.6h4.2c1.85 0 3.1.95 2.8 2.8-.35 2.2-1.85 3.4-3.95 3.4h-1.6l-.65 3.95H8.55l1.85-10.15Z"/></svg>`,
    'brand-svg-wise': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#9FE870"/><path fill="#163300" d="M7.2 17.6L10.3 7.6H6.6L8.2 5.2H17.6L16.75 7.6H12.9L11.55 11.7H15.55L14.75 14H10.8L9.65 17.6H7.2Z"/></svg>`,
    'brand-svg-metamask': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><polygon fill="#E2761B" points="3.2,3.2 10.4,7.2 9.1,10.8 4.4,10.6"/><polygon fill="#E2761B" points="20.8,3.2 13.6,7.2 14.9,10.8 19.6,10.6"/><polygon fill="#F6851B" points="9.1,7.0 14.9,7.0 16.5,11.6 12,15.6 7.5,11.6"/><polygon fill="#E4761B" points="4.4,10.6 7.5,11.6 8.8,15.5 3.6,15.2"/><polygon fill="#E4761B" points="19.6,10.6 16.5,11.6 15.2,15.5 20.4,15.2"/><polygon fill="#CD6116" points="3.6,15.2 8.8,15.5 10.2,18.8 5.4,19.4"/><polygon fill="#CD6116" points="20.4,15.2 15.2,15.5 13.8,18.8 18.6,19.4"/><polygon fill="#F5E1CE" points="8.8,15.5 12,14.8 15.2,15.5 13.8,19.6 10.2,19.6"/><polygon fill="#233447" points="10.6,17.8 13.4,17.8 12,19.8"/><polygon fill="#161616" points="8.3,12.1 10.1,12.6 8.8,13.5"/><polygon fill="#161616" points="15.7,12.1 13.9,12.6 15.2,13.5"/></svg>`,
    'brand-svg-proton': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnPr{{UID}}" x1="2" y1="4" x2="22" y2="20" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#8B5CF6"/><stop offset="100%" stop-color="#6D4AFF"/></linearGradient></defs><rect x="2" y="2" width="20" height="20" rx="5.5" fill="url(#pnPr{{UID}})"/><path fill="#DDD6FE" d="M5.5 8.2v8.1c0 .7.6 1.2 1.2 1.2h10.6c.7 0 1.2-.5 1.2-1.2V8.2l-6.5 4.85L5.5 8.2Z"/><path fill="#FFFFFF" d="M5.5 8.2l6.5 4.85L18.5 8.2c0-.65-.55-1.2-1.2-1.2H6.7c-.65 0-1.2.55-1.2 1.2Z"/></svg>`,
    'brand-svg-simplelogin': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnSl{{UID}}" x1="2" y1="2" x2="22" y2="22" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#EC4899"/><stop offset="100%" stop-color="#8B5CF6"/></linearGradient></defs><rect x="2" y="2" width="20" height="20" rx="5.5" fill="url(#pnSl{{UID}})"/><path fill="#FFFFFF" d="M12 5.2l5.8 2.1v4.2c0 3.6-2.5 6.4-5.8 7.5-3.3-1.1-5.8-3.9-5.8-7.5V7.3L12 5.2Z"/><path fill="url(#pnSl{{UID}})" d="M8.5 9.8l3.5 2.4 3.5-2.4v3.8c0 .4-.3.7-.7.7H9.2c-.4 0-.7-.3-.7-.7V9.8Z"/></svg>`,
    'brand-svg-dashlane': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="#0E353D" stroke="#00D09C" stroke-width="1.3" d="M12 2.4L4.2 5.3v5.6c0 4.9 3.3 9.3 7.8 10.7 4.5-1.4 7.8-5.8 7.8-10.7V5.3L12 2.4Z"/><path fill="#00D09C" d="M9.1 7.8h3.4c2.5 0 4.1 1.65 4.1 4.2s-1.6 4.2-4.1 4.2H9.1V7.8Zm2.2 2v4.4h1.15c1.25 0 1.95-.82 1.95-2.2s-.7-2.2-1.95-2.2H11.3Z"/></svg>`,
    'brand-svg-adobe': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="4.5" fill="#EB1000"/><polygon fill="#FFFFFF" points="14.2,5.8 18.8,5.8 18.8,18.2"/><polygon fill="#FFFFFF" points="9.8,5.8 5.2,5.8 5.2,18.2"/><polygon fill="#FFFFFF" points="12,10.5 14.9,18.2 12.8,18.2 12,15.9 10.1,15.9"/></svg>`,
    'brand-svg-epic': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="#1E2028" stroke="#E5E7EB" stroke-width="1.5" stroke-linejoin="round" d="M4.8 3.2h14.4v11.8c0 2.55-7.2 5.7-7.2 5.7s-7.2-3.15-7.2-5.7V3.2Z"/><rect x="8" y="6" width="8" height="1.6" fill="#FFFFFF"/><path fill="#FFFFFF" d="M8.5 9.2h7v1.7h-4.7v1.3h4v1.6h-4v1.4h4.8v1.7h-7.1V9.2Z"/></svg>`,
    'brand-svg-steam': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnSt{{UID}}" x1="12" y1="2" x2="12" y2="22" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#171A21"/><stop offset="100%" stop-color="#1B4D7E"/></linearGradient></defs><circle cx="12" cy="12" r="10.2" fill="url(#pnSt{{UID}})" stroke="#66C0F4" stroke-width="1.1"/><circle cx="14.8" cy="9.2" r="3.2" fill="#FFFFFF"/><circle cx="14.8" cy="9.2" r="1.75" fill="#171A21"/><circle cx="8.6" cy="15" r="2.35" fill="#FFFFFF"/><circle cx="8.6" cy="15" r="1.2" fill="#171A21"/><path fill="#FFFFFF" d="M12 7.6l-3.9 5.5 2.5 1.8 4.4-3.7-3-3.6ZM2.1 11.4l5.4 2.3-1 2.2-4.8-2.1Z"/></svg>`,
    'brand-svg-sbi': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#00B5EF"/><circle cx="12" cy="10.4" r="2.5" fill="#141824"/><rect x="10.9" y="12.2" width="2.2" height="9.8" fill="#141824"/></svg>`,
    'brand-svg-phonepe': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10.2" fill="#5F259F"/><text x="12" y="16.5" text-anchor="middle" fill="#FFFFFF" font-family="sans-serif" font-weight="800" font-size="13">पे</text></svg>`,
    'brand-svg-indie': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnIn{{UID}}" x1="2" y1="2" x2="22" y2="22" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#9B1C31"/><stop offset="100%" stop-color="#E11D48"/></linearGradient></defs><rect x="2" y="2" width="20" height="20" rx="5.5" fill="url(#pnIn{{UID}})"/><rect x="10.4" y="10.2" width="3.2" height="7.8" rx="1.4" fill="#FFFFFF"/><circle cx="12" cy="6.8" r="1.9" fill="#FDA4AF"/></svg>`,
    'brand-svg-jio': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10.2" fill="#0F3CC9"/><text x="12" y="15.1" text-anchor="middle" fill="#FFFFFF" font-family="Arial,sans-serif" font-weight="900" font-size="8.8" letter-spacing="-0.3">Jio</text></svg>`,
    'brand-svg-picsart': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnPa{{UID}}" x1="3" y1="21" x2="21" y2="3" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#FF2970"/><stop offset="100%" stop-color="#8C1EFF"/></linearGradient></defs><circle cx="12" cy="10.2" r="6.8" fill="url(#pnPa{{UID}})"/><circle cx="12" cy="10.2" r="3.1" fill="#181B24"/><rect x="5.2" y="10.2" width="3.7" height="10.2" rx="1.8" fill="url(#pnPa{{UID}})"/></svg>`,
    'brand-svg-terabox': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnTb{{UID}}" x1="2" y1="2" x2="22" y2="22" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#00B8FF"/><stop offset="100%" stop-color="#2563EB"/></linearGradient></defs><rect x="2" y="2" width="20" height="20" rx="5.5" fill="url(#pnTb{{UID}})"/><path fill="#FFFFFF" d="M7.5 16.8h9.2c1.8 0 3.1-1.2 3.1-2.85 0-1.5-1.15-2.7-2.65-2.85-.45-2.3-2.5-4-4.95-4-2.1 0-3.9 1.2-4.65 3.05-1.9.2-3.35 1.7-3.35 3.6 0 1.75 1.45 3.05 3.3 3.05Z"/><path fill="#2563EB" d="M9.5 11.1h5v1.35h-1.75v3.25h-1.5v-3.25H9.5V11.1Z"/></svg>`,
    'brand-svg-camscanner': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5" fill="#0F2E3E" stroke="#00C4B3" stroke-width="1.1"/><path fill="#00C4B3" d="M2 16.5L7.5 22H4.2C2.9 22 2 21.1 2 19.8V16.5Z"/><rect x="4.5" y="11.3" width="15" height="1.5" rx="0.75" fill="#00C4B3" opacity="0.85"/><text x="12" y="14.9" text-anchor="middle" fill="#FFFFFF" font-family="Arial,sans-serif" font-weight="800" font-size="8.6">CS</text></svg>`,
    'brand-svg-vivo': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#415FFF"/><path fill="#FFFFFF" d="M7.6 16.5h9c1.65 0 2.9-1.15 2.9-2.75 0-1.45-1.1-2.6-2.55-2.75-.42-2.15-2.3-3.75-4.65-3.75-1.98 0-3.7 1.15-4.4 2.9-1.8.2-3.15 1.6-3.15 3.4 0 1.68 1.35 2.95 2.85 2.95Z"/><path fill="#415FFF" d="M9.7 10.6l2.3 3.7 2.3-3.7h-1.4l-.9 1.6-.9-1.6H9.7Z"/></svg>`,
    'brand-svg-cod': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#18181B" stroke="#F59E0B" stroke-width="1.6"/><circle cx="12" cy="12" r="5.5" fill="none" stroke="#F59E0B" stroke-width="1.3"/><path stroke="#F59E0B" stroke-width="1.6" stroke-linecap="round" d="M12 3.5V6.5M12 17.5V20.5M3.5 12H6.5M17.5 12H20.5"/><circle cx="12" cy="12" r="1.8" fill="#EF4444"/></svg>`,
    'brand-svg-mars': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#DC2626"/><path fill="#FFFFFF" d="M6.2 17.5V6.5h2.7l3.1 4.95L15.1 6.5h2.7v11h-2.55v-6.7l-3.25 4.95-3.25-4.95v6.7H6.2Z"/></svg>`,
    'brand-svg-dmss': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#0284C7"/><path fill="#FFFFFF" d="M6 12.2c0-3.3 2.7-6 6-6s6 2.7 6 6v1.8c0 1.4-1.1 2.5-2.5 2.5h-7c-1.4 0-2.5-1.1-2.5-2.5v-1.8Z"/><circle cx="12" cy="12.2" r="3" fill="#0F172A"/><circle cx="12" cy="12.2" r="1.2" fill="#38BDF8"/></svg>`,
    'brand-svg-smartpss': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#0D9488"/><rect x="4.8" y="5.8" width="14.4" height="9.8" rx="1.6" fill="#FFFFFF"/><polygon fill="#0D9488" points="10.4,8.6 15,10.7 10.4,12.8"/><rect x="8.5" y="17.1" width="7" height="1.7" rx="0.85" fill="#FFFFFF"/></svg>`,
    'brand-svg-broadcam': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" fill="#0284C7"/><circle cx="12" cy="11.2" r="4.8" fill="#FFFFFF"/><circle cx="12" cy="11.2" r="2.2" fill="#0F172A"/><circle cx="17.4" cy="6.6" r="1.6" fill="#EF4444"/><rect x="7.8" y="17.3" width="8.4" height="1.8" rx="0.9" fill="#FFFFFF"/></svg>`,
    'brand-svg-linkshortify': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="pnLs{{UID}}" x1="2" y1="2" x2="22" y2="22" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#10B981"/><stop offset="100%" stop-color="#6366F1"/></linearGradient></defs><rect x="2" y="2" width="20" height="20" rx="5.5" fill="url(#pnLs{{UID}})"/><path fill="none" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M10 13.8a3.6 3.6 0 0 0 5.1 0l2.1-2.1a3.6 3.6 0 0 0-5.1-5.1l-1.2 1.2M14 10.2a3.6 3.6 0 0 0-5.1 0l-2.1 2.1a3.6 3.6 0 0 0 5.1 5.1l1.2-1.2"/></svg>`,
    'brand-svg-cctv': `<svg class="brand-svg-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="2" width="20" height="20" rx="5.5" fill="#1E293B" stroke="#475569" stroke-width="1"/><path fill="#E2E8F0" d="M5.2 8.8l9.8-3.2 2.4 5.2-9.5 3.1a1.2 1.2 0 0 1-1.45-.68L4.7 10.15a1.1 1.1 0 0 1 .5-1.35Z"/><path stroke="#94A3B8" stroke-width="1.8" stroke-linecap="round" fill="none" d="M10.5 13.2v3.6H6.2"/><circle cx="17.2" cy="14.5" r="1.8" fill="#EF4444"/></svg>`
  };

  function renderIconGlyphHtml(iconId = '', fallbackStyle = '') {
    if (!iconId) iconId = 'fa-folder';
    const rawId = String(iconId).trim();
    if (Object.prototype.hasOwnProperty.call(BRAND_SVG_TEMPLATES, rawId)) {
      const uid = ++_brandSvgUid;
      return BRAND_SVG_TEMPLATES[rawId].replace(/\{\{UID\}\}/g, String(uid));
    }
    const brandStyle = getBrandColorStyle(rawId);
    const styleStr = brandStyle || fallbackStyle || '';
    return `<i class="${formatIconClass(rawId)}" style="${styleStr}"></i>`;
  }

  function getBrandColorStyle(iconId = '') {
    if (!iconId) return '';
    const id = iconId.toLowerCase();

    // Developer & Cloud Platforms
    if (id.includes('render')) return 'color:#46E3B7;';
    if (id.includes('heroku')) return 'color:#6762A6;';
    if (id.includes('vercel')) return 'color:#FFFFFF;';
    if (id.includes('netlify')) return 'color:#00C7B7;';
    if (id.includes('supabase')) return 'color:#3ECF8E;';
    if (id.includes('firebase')) return 'color:#FFCA28;';
    if (id.includes('mongodb') || id.includes('mongo')) return 'color:#47A248;';
    if (id.includes('postman')) return 'color:#FF6C37;';
    if (id.includes('sentry')) return 'color:#362D59;';

    // Neobanks & Banks
    if (id.includes('slice')) return 'color:#8000FF;';
    if (id.includes('jupiter')) return 'color:#00D2A0;';
    if (id.includes('sbi')) return 'color:#00AEEF;';
    if (id.includes('hdfc')) return 'color:#004C8F;';
    if (id.includes('icici')) return 'color:#F37021;';
    if (id.includes('axis')) return 'color:#97144D;';
    if (id.includes('kotak')) return 'color:#EE1C25;';
    if (id.includes('paytm')) return 'color:#00BAF2;';
    if (id.includes('phonepe')) return 'color:#A855F7;';
    if (id.includes('cred')) return 'color:#FFFFFF;';
    if (id.includes('fi.money') || id.includes('fi-money')) return 'color:#00D084;';
    if (id.includes('niyo')) return 'color:#0052FF;';
    if (id.includes('idfc')) return 'color:#990000;';
    if (id.includes('baroda')) return 'color:#F24E1E;';
    if (id.includes('truecaller')) return 'color:#0087FF;';
    if (id.includes('github')) return 'color:#ffffff;';
    if (id.includes('x-twitter')) return 'color:#ffffff;';
    if (id.includes('twitter')) return 'color:#1DA1F2;';
    if (id.includes('instagram')) return 'color:#E4405F; background: -webkit-linear-gradient(45deg, #f09433, #e6683c, #dc2743, #cc2366, #bc1888); -webkit-background-clip: text; -webkit-text-fill-color: transparent;';
    if (id.includes('google') && !id.includes('drive') && !id.includes('pay')) return 'color:#4285F4;';
    if (id.includes('youtube')) return 'color:#FF0000;';
    if (id.includes('facebook') || id.includes('meta')) return 'color:#1877F2;';
    if (id.includes('whatsapp')) return 'color:#25D366;';
    if (id.includes('telegram')) return 'color:#24A1DE;';
    if (id.includes('discord')) return 'color:#5865F2;';
    if (id.includes('linkedin')) return 'color:#0A66C2;';
    if (id.includes('spotify')) return 'color:#1DB954;';
    if (id.includes('reddit')) return 'color:#FF4500;';
    if (id.includes('pinterest')) return 'color:#E60023;';
    if (id.includes('snapchat')) return 'color:#FFFC00; text-shadow: 0 0 2px #000;';
    if (id.includes('tiktok')) return 'color:#ffffff; text-shadow: -1px -1px 0 #25F4EE, 1px 1px 0 #FE2C55;';
    if (id.includes('twitch')) return 'color:#9146FF;';
    if (id.includes('amazon')) return 'color:#FF9900;';
    if (id.includes('microsoft') || id.includes('windows')) return 'color:#00A4EF;';
    if (id.includes('chrome')) return 'color:#4285F4;';
    if (id.includes('firefox')) return 'color:#FF7139;';
    if (id.includes('paypal')) return 'color:#009CDE;';
    if (id.includes('stripe')) return 'color:#635BFF;';
    if (id.includes('bitcoin') || id.includes('btc')) return 'color:#F7931A;';
    if (id.includes('ethereum') || id.includes('eth')) return 'color:#627EEA;';
    if (id.includes('gitlab')) return 'color:#FC6D26;';
    if (id.includes('bitbucket')) return 'color:#205081;';
    if (id.includes('docker')) return 'color:#2496ED;';
    if (id.includes('python')) return 'color:#3776AB;';
    if (id.includes('js') || id.includes('javascript')) return 'color:#F7DF1E;';
    if (id.includes('react')) return 'color:#61DAFB;';
    if (id.includes('node')) return 'color:#339933;';
    if (id.includes('vue')) return 'color:#4FC08D;';
    if (id.includes('angular')) return 'color:#DD0031;';
    if (id.includes('wordpress')) return 'color:#21759B;';
    if (id.includes('shopify')) return 'color:#96BF48;';
    if (id.includes('notion')) return 'color:#ffffff;';
    if (id.includes('trello')) return 'color:#0079BF;';
    if (id.includes('medium')) return 'color:#ffffff;';
    if (id.includes('quora')) return 'color:#B92B27;';
    if (id.includes('vimeo')) return 'color:#1AB7EA;';
    if (id.includes('soundcloud')) return 'color:#FF5500;';
    if (id.includes('npm')) return 'color:#CB3837;';
    if (id.includes('dribbble')) return 'color:#EA4C89;';
    if (id.includes('figma')) return 'color:#F24E1E;';
    if (id.includes('slack')) return 'color:#E01E5A;';
    if (id.includes('steam')) return 'color:#66C0F4;';
    if (id.includes('playstation')) return 'color:#003791;';
    if (id.includes('xbox')) return 'color:#107C41;';
    if (id.includes('visa')) return 'color:#1A1F71;';
    if (id.includes('mastercard')) return 'color:#EB001B;';
    if (id.includes('airbnb')) return 'color:#FF5A5F;';
    // Utility & General Category Icons - Vibrant Curated HSL Palette (No Plain White!)
    if (id.includes('star') || id.includes('crown') || id.includes('award') || id.includes('certificate')) return 'color:#f59e0b;';
    if (id.includes('heart') || id.includes('favorite')) return 'color:#ec4899;';
    if (id.includes('fire') || id.includes('hot') || id.includes('flame') || id.includes('trash')) return 'color:#ef4444;';
    if (id.includes('bolt') || id.includes('zap') || id.includes('battery') || id.includes('plug')) return 'color:#eab308;';
    if (id.includes('folder')) return 'color:#8b5cf6;';
    if (id.includes('lock') || id.includes('shield') || id.includes('key') || id.includes('padlock') || id.includes('check')) return 'color:#10b981;';
    if (id.includes('globe') || id.includes('cloud') || id.includes('wifi') || id.includes('network') || id.includes('link')) return 'color:#06b6d4;';
    if (id.includes('briefcase') || id.includes('building') || id.includes('store') || id.includes('shop') || id.includes('office') || id.includes('handshake')) return 'color:#3b82f6;';
    if (id.includes('chart') || id.includes('graph') || id.includes('calculator') || id.includes('receipt') || id.includes('invoice') || id.includes('stamp')) return 'color:#10b981;';
    if (id.includes('laptop') || id.includes('terminal') || id.includes('code') || id.includes('bug') || id.includes('robot') || id.includes('microchip') || id.includes('server') || id.includes('database')) return 'color:#6366f1;';
    if (id.includes('user') || id.includes('users') || id.includes('profile') || id.includes('people') || id.includes('address') || id.includes('id-card')) return 'color:#a855f7;';
    if (id.includes('bell') || id.includes('tag') || id.includes('bookmark') || id.includes('flag') || id.includes('sun') || id.includes('lightbulb')) return 'color:#f97316;';
    if (id.includes('house') || id.includes('home') || id.includes('compass') || id.includes('target') || id.includes('bullseye')) return 'color:#38bdf8;';
    if (id.includes('desktop') || id.includes('tv') || id.includes('hard-drive') || id.includes('sim-card') || id.includes('floppy') || id.includes('keyboard')) return 'color:#818cf8;';

    return 'color:#8b5cf6;';
  }

  function extractHostnameFromUrl(rawUrl = '') {
    const cleaned = String(rawUrl || '').trim();
    if (!cleaned) return '';
    try {
      const normalized = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
      const u = new URL(normalized);
      return u.hostname.toLowerCase().replace(/^www\./, '');
    } catch (_) {
      return '';
    }
  }

  function containsWordPhrase(haystackLower, phraseLower) {
    if (!haystackLower || !phraseLower) return false;
    const re = new RegExp(`(?:^|[^a-z0-9])${escapeRegExp(phraseLower)}(?:$|[^a-z0-9])`);
    return re.test(haystackLower);
  }

  function matchBrandIconForItem(item) {
    if (!item) return null;
    const titleLower = String(item.title || '').trim().toLowerCase();
    const host = extractHostnameFromUrl(item.url || '');

    if (host) {
      const domainMatch = CATEGORY_ICONS.find(b => Array.isArray(b.domains) && b.domains.some(d => host === d || host.endsWith('.' + d)));
      if (domainMatch) return domainMatch;
    }

    if (titleLower) {
      const titleMatch = CATEGORY_ICONS.find(b => {
        if (Array.isArray(b.matchTerms) && b.matchTerms.length > 0) {
          return b.matchTerms.some(term => containsWordPhrase(titleLower, term.toLowerCase()));
        }
        if (b.id.startsWith('brand-svg-') || b.id.includes('fa-brands') || b.id.includes('brand-')) {
          return containsWordPhrase(titleLower, b.name.toLowerCase());
        }
        return false;
      });
      if (titleMatch) return titleMatch;
    }

    return null;
  }

  function getIconHtml(item) {
    if (!item) return '<i class="fa-solid fa-globe"></i>';

    // 1. If item has custom chosen icon, use authentic brand SVG or FontAwesome glyph
    if (item.icon) {
      return renderIconGlyphHtml(item.icon);
    }

    // 2. Fallback based on item.type for cards, bank accounts & notes
    if (item.type === 'card') return '<i class="fa-regular fa-credit-card" style="color:var(--accent-purple);"></i>';
    if (item.type === 'bank') return '<i class="fa-solid fa-building-columns" style="color:var(--accent-purple);"></i>';
    if (item.type === 'note') return '<i class="fa-regular fa-note-sticky" style="color:var(--accent-purple);"></i>';

    if (state.customCategories) {
      const cat = state.customCategories.find(c => c.id === item.type);
      if (cat) return renderIconGlyphHtml(cat.icon || 'fa-folder', `color:${escapeHtml(cat.color || '#8b5cf6')};`);
    }

    // 3. Auto-detect exact brand icon from URL domain or word-bounded Title (never raw substring collisions)
    const matchedBrand = matchBrandIconForItem(item);
    if (matchedBrand) {
      return renderIconGlyphHtml(matchedBrand.id);
    }

    // 4. Real domain favicon fallback when URL points to an external site
    const host = extractHostnameFromUrl(item.url || '');
    if (host && host.includes('.') && host !== 'localhost') {
      const favUrl = `https://www.google.com/s2/favicons?domain=${encodeURIComponent(host)}&sz=64`;
      return `<img class="brand-domain-favicon" src="${favUrl}" alt="" referrerpolicy="no-referrer">`;
    }

    return '<i class="fa-solid fa-globe" style="color:var(--text-muted);"></i>';
  }

  // --- @MENTION CROSS-LINKING & BACKLINKS HELPERS ---
  function escapeRegExp(str) {
    return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function extractMentionTitles(item) {
    if (!item) return [];
    const found = new Set();
    const regex = /@\[([^\]\n]+)\]/g;
    const scanText = (txt) => {
      if (!txt || typeof txt !== 'string') return;
      let m;
      regex.lastIndex = 0;
      while ((m = regex.exec(txt)) !== null) {
        const t = m[1].trim();
        if (t) found.add(t);
      }
    };
    scanText(item.notes);
    if (Array.isArray(item.customFields)) {
      item.customFields.forEach(cf => {
        if (cf && !cf.isSecret && cf.value) scanText(cf.value);
      });
    }
    if (Array.isArray(item.blocks)) {
      item.blocks.forEach(b => {
        if (!b || b.type === 'secret') return;
        if (b.content) scanText(b.content);
        if (b.title) scanText(b.title);
      });
    }
    return Array.from(found);
  }

  function findItemByMentionTitle(rawTitle) {
    if (!rawTitle || !Array.isArray(state.vaultItems)) return null;
    const q = String(rawTitle).trim().toLowerCase();
    if (!q) return null;
    return (
      state.vaultItems.find(i => !i.deleted && (i.title || '').trim().toLowerCase() === q) ||
      state.vaultItems.find(i => (i.title || '').trim().toLowerCase() === q) ||
      null
    );
  }

  function getItemOutgoingLinkIds(item) {
    if (!item || !Array.isArray(state.vaultItems)) return [];
    const ids = new Set();
    if (Array.isArray(item.linkedIds)) {
      item.linkedIds.forEach(lid => {
        const target = state.vaultItems.find(i => String(i.id) === String(lid) && !i.deleted);
        if (target && target.id !== item.id) ids.add(target.id);
      });
    }
    extractMentionTitles(item).forEach(title => {
      const target = findItemByMentionTitle(title);
      if (target && !target.deleted && target.id !== item.id) ids.add(target.id);
    });
    return Array.from(ids);
  }

  function getItemBacklinks(targetItem) {
    if (!targetItem || !Array.isArray(state.vaultItems)) return [];
    const targetTitleLower = (targetItem.title || '').trim().toLowerCase();
    return state.vaultItems.filter(other => {
      if (!other || other.deleted || other.id === targetItem.id) return false;
      if (Array.isArray(other.linkedIds) && other.linkedIds.some(lid => String(lid) === String(targetItem.id))) {
        return true;
      }
      if (!targetTitleLower) return false;
      const mentioned = extractMentionTitles(other);
      return mentioned.some(t => t.toLowerCase() === targetTitleLower);
    });
  }

  function getItemTotalLinksCount(item) {
    if (!item) return 0;
    const allIds = new Set(getItemOutgoingLinkIds(item));
    getItemBacklinks(item).forEach(b => allIds.add(b.id));
    return allIds.size;
  }

  function getItemOutgoingMentions(item) {
    if (!item || !Array.isArray(state.vaultItems)) return [];
    const seen = new Set();
    const targets = [];
    extractMentionTitles(item).forEach(title => {
      const target = findItemByMentionTitle(title);
      if (target && !target.deleted && String(target.id) !== String(item.id) && !seen.has(String(target.id))) {
        seen.add(String(target.id));
        targets.push(target);
      }
    });
    return targets;
  }

  function buildMentionExcerpt(rawText, mentionNeedle, maxLen = 74) {
    const clean = String(rawText || '').replace(/@\[([^\]\n]+)\]/g, '@$1').replace(/\s+/g, ' ').trim();
    if (!clean) return '';
    const cleanNeedle = String(mentionNeedle || '').replace(/^@\[([^\]]+)\]$/, '@$1');
    const idx = cleanNeedle ? clean.toLowerCase().indexOf(cleanNeedle.toLowerCase()) : -1;
    if (idx === -1) return clean.length > maxLen ? clean.slice(0, maxLen - 1) + '…' : clean;
    const start = Math.max(0, idx - 20);
    const slice = clean.slice(start, start + maxLen);
    return (start > 0 ? '…' : '') + slice + (start + maxLen < clean.length ? '…' : '');
  }

  function getBacklinkMatchContext(sourceItem, targetItem) {
    if (!sourceItem || !targetItem) return 'Linked via Relations';
    const targetTitle = (targetItem.title || '').trim();
    const needle = targetTitle ? `@[${targetTitle}]` : '';

    if (needle && sourceItem.notes && sourceItem.notes.toLowerCase().includes(needle.toLowerCase())) {
      return `Notes: "${buildMentionExcerpt(sourceItem.notes, needle)}"`;
    }
    if (needle && Array.isArray(sourceItem.blocks)) {
      const blockLabels = {
        heading1: 'Heading',
        heading2: 'Heading',
        heading3: 'Heading',
        checklist: 'Checklist',
        toggle: 'Toggle',
        callout: 'Callout',
        code: 'Code',
        text: 'Text'
      };
      for (const b of sourceItem.blocks) {
        if (!b || b.type === 'secret') continue;
        const hitText = (b.content && b.content.toLowerCase().includes(needle.toLowerCase()))
          ? b.content
          : ((b.title && b.title.toLowerCase().includes(needle.toLowerCase())) ? b.title : '');
        if (hitText) {
          const lbl = blockLabels[b.type] || 'Block';
          return `${lbl}: "${buildMentionExcerpt(hitText, needle)}"`;
        }
      }
    }
    if (needle && Array.isArray(sourceItem.customFields)) {
      for (const cf of sourceItem.customFields) {
        if (cf && !cf.isSecret && cf.value && cf.value.toLowerCase().includes(needle.toLowerCase())) {
          return `${cf.label || 'Field'}: "${buildMentionExcerpt(cf.value, needle)}"`;
        }
      }
    }
    if (Array.isArray(sourceItem.linkedIds) && sourceItem.linkedIds.some(lid => String(lid) === String(targetItem.id))) {
      return 'Linked via Linked Items relation';
    }
    return 'Referenced page';
  }

  function renderBacklinksGridHtml(backlinks, targetItem) {
    return `
      <div class="backlinks-grid">
        ${backlinks.map(bk => {
          const sub = bk.username || bk.email || getItemCategoryDisplayName(bk.type);
          const ctx = getBacklinkMatchContext(bk, targetItem);
          return `
            <button type="button" class="backlink-card" data-mention-id="${escapeHtml(bk.id)}" title="Jump to ${escapeHtml(bk.title)}">
              <div class="backlink-icon">${getIconHtml(bk)}</div>
              <div class="backlink-info">
                <span class="backlink-title">${escapeHtml(bk.title)}</span>
                <span class="backlink-sub">${escapeHtml(getItemCategoryDisplayName(bk.type))}${sub && sub !== getItemCategoryDisplayName(bk.type) ? ' · ' + escapeHtml(sub) : ''}</span>
                <span class="backlink-context"><i class="fa-solid fa-quote-left" style="font-size:0.6rem; opacity:0.7;"></i><span>${escapeHtml(ctx)}</span></span>
              </div>
              <i class="fa-solid fa-arrow-right" style="font-size:0.75rem; color:var(--text-dim); flex-shrink:0;"></i>
            </button>
          `;
        }).join('')}
      </div>
    `;
  }

  function renderEditorBacklinksSection(itemOverride = null) {
    const sec = document.getElementById('editor-backlinks-section');
    if (!sec) return;
    const itemId = itemOverride ? itemOverride.id : (DOM.itemId ? DOM.itemId.value : '');
    const targetItem = itemOverride || (itemId ? state.vaultItems.find(i => String(i.id) === String(itemId)) : null);
    if (!targetItem) {
      sec.innerHTML = '';
      sec.classList.add('hidden');
      return;
    }
    const backlinks = getItemBacklinks(targetItem);
    if (backlinks.length === 0) {
      sec.innerHTML = '';
      sec.classList.add('hidden');
      return;
    }

    sec.innerHTML = `
      <div class="backlinks-header">
        <i class="fa-solid fa-diagram-project" style="color:var(--accent-cyan);"></i>
        <span>Linked in (Backlinks)</span>
        <span class="backlinks-count-pill">${backlinks.length}</span>
      </div>
      ${renderBacklinksGridHtml(backlinks, targetItem)}
    `;
    sec.classList.remove('hidden');

    sec.querySelectorAll('[data-mention-id]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const tid = btn.dataset.mentionId;
        if (!tid) return;
        flushEditorDraftNow();
        openPreviewModal(tid, { pushHistory: true });
      });
    });
  }

  function guardItemUnlocked(item, actionLabel = 'modify this page') {
    if (!item || !item.locked) return true;
    showToast(`"${item.title}" is locked — unlock it first to ${actionLabel}.`, 'warning');
    return false;
  }

  function syncEditorLockedInputs() {
    const canvas = document.getElementById('notion-page-canvas');
    if (!canvas || !DOM.itemForm) return;
    const locked = !!state.editingLocked;
    canvas.classList.toggle('is-page-locked', locked);

    DOM.itemForm.querySelectorAll('input:not([type="hidden"]), textarea').forEach(el => {
      if (el.type === 'checkbox' || el.type === 'radio') {
        el.disabled = locked;
      } else {
        el.readOnly = locked;
      }
    });
    DOM.itemForm.querySelectorAll('select').forEach(sel => {
      sel.disabled = locked;
    });
    canvas.querySelectorAll('.notion-gutter-drag').forEach(btn => {
      btn.draggable = !locked;
    });

    const saveBtn = document.getElementById('btn-item-edit-save');
    if (saveBtn) {
      saveBtn.disabled = locked;
      saveBtn.innerHTML = locked
        ? '<i class="fa-solid fa-lock"></i> Page Locked'
        : '<i class="fa-solid fa-floppy-disk"></i> Save Item';
    }
  }

  async function setEditorLockedMode(locked, opts = {}) {
    const nextLocked = !!locked;
    state.editingLocked = nextLocked;

    const banner = document.getElementById('editor-locked-banner');
    if (banner) banner.classList.toggle('hidden', !nextLocked);

    const lockBtn = document.getElementById('btn-editor-lock');
    if (lockBtn) {
      lockBtn.classList.toggle('is-locked', nextLocked);
      lockBtn.setAttribute('aria-pressed', nextLocked ? 'true' : 'false');
      lockBtn.title = nextLocked ? 'Unlock Page (Enable editing)' : 'Lock Page (Read-only protection)';
      lockBtn.innerHTML = `<i class="fa-solid fa-${nextLocked ? 'lock' : 'lock-open'}"></i>`;
    }

    if (nextLocked) {
      closeNotionBlockMenu();
      closeNotionBlockContextMenu();
      closeMentionAutocomplete();
      closeLinkedItemPopover();
      closeFormatToolbar();
    }

    syncEditorLockedInputs();
    updateEditorUndoButtons();

    if (opts.persist && DOM.itemId && DOM.itemId.value) {
      const idx = state.vaultItems.findIndex(i => String(i.id) === String(DOM.itemId.value));
      if (idx !== -1 && !!state.vaultItems[idx].locked !== nextLocked) {
        const target = state.vaultItems[idx];
        target.locked = nextLocked;
        target.updatedAt = Date.now();
        if (!Array.isArray(target.editHistory)) target.editHistory = [];
        target.editHistory.push({
          date: Date.now(),
          action: nextLocked ? 'Page Locked' : 'Page Unlocked',
          fields: ['Page Lock']
        });
        if (target.editHistory.length > 15) target.editHistory = target.editHistory.slice(-15);
        saveLocalData();
        renderVault();
        saveVaultToGitHub(true);
      }
    }
  }

  async function togglePageLock(id) {
    const idx = state.vaultItems.findIndex(i => String(i.id) === String(id));
    if (idx === -1) return;
    const item = state.vaultItems[idx];
    item.locked = !item.locked;
    item.updatedAt = Date.now();
    if (!Array.isArray(item.editHistory)) item.editHistory = [];
    item.editHistory.push({
      date: Date.now(),
      action: item.locked ? 'Page Locked' : 'Page Unlocked',
      fields: ['Page Lock']
    });
    if (item.editHistory.length > 15) item.editHistory = item.editHistory.slice(-15);

    saveLocalData();
    await renderVault();
    if (DOM.viewPreview && DOM.viewPreview.classList.contains('active') && String(state.currentPreviewId) === String(item.id)) {
      await openPreviewModal(item.id, {
        skipHistoryPush: true,
        preserveScroll: true,
        restorePreviewHistory: state.previewHistory
      });
    }
    if (DOM.viewItemEdit && DOM.viewItemEdit.classList.contains('active') && DOM.itemId && String(DOM.itemId.value) === String(item.id)) {
      await setEditorLockedMode(!!item.locked, { persist: false });
    }
    showToast(item.locked ? `Locked "${item.title}" (read-only)` : `Unlocked "${item.title}"`, item.locked ? 'info' : 'success');
    await saveVaultToGitHub();
  }

  function syncRenamedItemMentions(oldTitle, newTitle) {
    const oldClean = (oldTitle || '').trim();
    const newClean = (newTitle || '').trim();
    if (!oldClean || !newClean || oldClean === newClean) return;
    const pattern = new RegExp(`@\\[${escapeRegExp(oldClean)}\\]`, 'gi');
    const replacement = `@[${newClean}]`;
    state.vaultItems.forEach(v => {
      if (v.notes && pattern.test(v.notes)) {
        pattern.lastIndex = 0;
        v.notes = v.notes.replace(pattern, replacement);
      }
      if (Array.isArray(v.customFields)) {
        v.customFields.forEach(cf => {
          if (cf && !cf.isSecret && cf.value && pattern.test(cf.value)) {
            pattern.lastIndex = 0;
            cf.value = cf.value.replace(pattern, replacement);
          }
        });
      }
      if (Array.isArray(v.blocks)) {
        v.blocks.forEach(b => {
          if (!b || b.type === 'secret') return;
          if (b.content && pattern.test(b.content)) {
            pattern.lastIndex = 0;
            b.content = b.content.replace(pattern, replacement);
          }
          if (b.title && pattern.test(b.title)) {
            pattern.lastIndex = 0;
            b.title = b.title.replace(pattern, replacement);
          }
        });
      }
    });
  }

  function formatInlineMarkdownSegment(rawPlain) {
    if (!rawPlain) return '';
    let html = escapeHtml(rawPlain);
    const codeTokens = [];
    html = html.replace(/`([^`\n]+)`/g, (_, inner) => {
      const idx = codeTokens.length;
      codeTokens.push(`<code class="pn-inline-code">${inner}</code>`);
      return `\u0000PNCODE${idx}\u0000`;
    });
    html = html.replace(/\*\*([^*\n]+)\*\*/g, '<strong class="pn-inline-bold">$1</strong>');
    html = html.replace(/==([^=\n]+)==/g, '<mark class="pn-inline-mark">$1</mark>');
    html = html.replace(/~~([^~\n]+)~~/g, '<del class="pn-inline-strike">$1</del>');
    html = html.replace(/(^|[^\*])\*([^*\n]+)\*(?!\*)/g, '$1<em class="pn-inline-italic">$2</em>');
    html = html.replace(/\u0000PNCODE(\d+)\u0000/g, (_, idxStr) => codeTokens[Number(idxStr)] || '');
    return html;
  }

  function formatRichTextWithMentions(rawText, isShared = false) {
    if (!rawText) return '';
    const str = String(rawText);
    const tokenRegex = /(@\[[^\]\n]+\]|https?:\/\/[^\s<]+)/g;
    let out = '';
    let lastIdx = 0;
    let match;

    while ((match = tokenRegex.exec(str)) !== null) {
      if (match.index > lastIdx) {
        out += formatInlineMarkdownSegment(str.slice(lastIdx, match.index));
      }
      const token = match[0];
      if (token.startsWith('@[')) {
        const rawTitle = token.slice(2, -1).trim();
        if (isShared) {
          out += `<span class="mention-pill is-static"><i class="fa-solid fa-at"></i><span>${escapeHtml(rawTitle)}</span></span>`;
        } else {
          const target = findItemByMentionTitle(rawTitle);
          if (target && !target.deleted) {
            out += `<button type="button" class="mention-pill" data-mention-id="${escapeHtml(target.id)}" title="Open ${escapeHtml(target.title)}">${getIconHtml(target)}<span>${escapeHtml(target.title)}</span></button>`;
          } else if (target && target.deleted) {
            out += `<button type="button" class="mention-pill is-trashed" data-mention-id="${escapeHtml(target.id)}" title="In Trash: ${escapeHtml(target.title)}"><i class="fa-solid fa-trash-can"></i><span>${escapeHtml(target.title)}</span></button>`;
          } else {
            out += `<span class="mention-pill is-missing" title="Referenced item not found"><i class="fa-regular fa-circle-question"></i><span>${escapeHtml(rawTitle)}</span></span>`;
          }
        }
      } else {
        const safeUrl = escapeHtml(token);
        out += `<span style="display:inline-block; margin:0.1rem 0;"><a href="${safeUrl}" target="_blank" rel="noopener noreferrer" style="color:var(--accent-purple); text-decoration:underline; vertical-align:middle;">${safeUrl}</a><button type="button" class="btn-icon btn-copy-inline-url" data-val="${safeUrl}" title="Copy Link" style="background:rgba(255,255,255,0.08); border:none; color:var(--text-muted); cursor:pointer; font-size:0.75rem; padding:0.15rem 0.35rem; border-radius:4px; margin-left:0.35rem; vertical-align:middle; transition:all 0.2s ease;"><i class="fa-regular fa-copy"></i></button></span>`;
      }
      lastIdx = tokenRegex.lastIndex;
    }

    if (lastIdx < str.length) {
      out += formatInlineMarkdownSegment(str.slice(lastIdx));
    }
    return out;
  }

  function formatCardNoteSnippet(rawText) {
    if (!rawText) return '';
    const str = String(rawText);
    const regex = /@\[([^\]\n]+)\]/g;
    let out = '';
    let lastIdx = 0;
    let m;
    while ((m = regex.exec(str)) !== null) {
      if (m.index > lastIdx) out += escapeHtml(str.slice(lastIdx, m.index));
      out += `<span class="card-mention-inline">@${escapeHtml(m[1].trim())}</span>`;
      lastIdx = regex.lastIndex;
    }
    if (lastIdx < str.length) out += escapeHtml(str.slice(lastIdx));
    return out;
  }

  async function generateItemPreviewHtml(item, options = {}) {
    const isShared = !!options.isShared;
    let rowsHtml = '';

    function createDetailRow(label, value, isSecret = false, allowRichMentions = false) {
      if (!value) return '';
      const rowId = 'prev_val_' + Math.random().toString(36).substr(2, 6);
      const isMonospace = isSecret || label.toLowerCase().includes('pin');
      let displayHtml;
      if (isSecret) {
        displayHtml = '••••••••••••';
      } else if (label === 'Website URL') {
        const extHref = normalizeExternalUrl(value);
        displayHtml = extHref
          ? `<a href="${escapeHtml(extHref)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent-purple); text-decoration:underline; word-break:break-all;">${escapeHtml(value)}</a>`
          : escapeHtml(value);
      } else {
        displayHtml = allowRichMentions ? formatRichTextWithMentions(value, isShared) : escapeHtml(value);
      }
      return `
        <div class="preview-row">
          <span style="font-size:0.65rem; color:var(--text-muted); opacity:0.6; text-transform:uppercase; font-weight:600; letter-spacing:0.05em; display:block; margin-bottom:0.15rem;">${escapeHtml(label)}</span>
          <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem;">
            <span id="${rowId}" style="font-family:${isMonospace ? 'var(--font-mono)' : 'inherit'}; font-size:1.1rem; color:var(--text-light); word-break:break-all; overflow-wrap:anywhere; flex:1; min-width:0; padding-right:0.5rem;">${displayHtml}</span>
            <div class="preview-actions" style="display:flex; gap:0.25rem; flex-shrink:0;">
              ${isSecret ? `
                <button type="button" class="btn-icon btn-toggle-row-vis" data-target="${rowId}" data-real="${escapeHtml(value)}" title="Show/Hide" style="background:transparent; border:none; color:var(--text-muted);">
                  <i class="fa-regular fa-eye"></i>
                </button>
              ` : ''}
              <button type="button" class="btn-icon btn-copy-row-val" data-val="${escapeHtml(value)}" title="Copy" style="background:transparent; border:none; color:var(--text-muted);">
                <i class="fa-regular fa-copy"></i>
              </button>
            </div>
          </div>
        </div>
      `;
    }

    const isCard = (item.type === 'card');
    const isBank = (item.type === 'bank');
    const isNote = (item.type === 'note');
    const isLoginOrCustom = (!isCard && !isBank && !isNote);
    const hasBlocks = Array.isArray(item.blocks) && item.blocks.length > 0;
    const hasCardData = !!(item.cardholder || item.cardnumber || item.exp || item.cvv);
    const hasBankData = !!(item.bankname || item.accountno || item.ifsc || item.pin);

    if (!isShared && item.locked) {
      rowsHtml += `
        <div class="preview-locked-notice">
          <div class="preview-locked-notice-left">
            <i class="fa-solid fa-lock"></i>
            <span>Page locked against accidental edits · 1-click Copy &amp; 2FA remain active.</span>
          </div>
          <button type="button" id="btn-preview-banner-unlock" class="editor-locked-unlock-btn" data-item-id="${escapeHtml(item.id)}">
            <i class="fa-solid fa-lock-open"></i> Unlock
          </button>
        </div>
      `;
    }

    if (item.username) rowsHtml += createDetailRow('Username', item.username);
    if (item.email) rowsHtml += createDetailRow('Email', item.email);
    if (item.mobile) rowsHtml += createDetailRow('Mobile Number', item.mobile);
    if (item.password) rowsHtml += createDetailRow('Password', item.password, true);

    if (item.totp) {
      const totpData = await TOTPEngine.generateTOTP(item.totp);
      const codeDisplay = totpData ? totpData.code : '------';
      const rawCode = totpData ? totpData.rawCode : '';
      const secLeft = totpData ? totpData.secondsLeft : 30;

      rowsHtml += `
        <div data-totp-secret="${escapeHtml(item.totp)}" class="preview-row">
          <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.15rem;">
            <span style="font-size:0.65rem; color:var(--text-muted); opacity:0.6; text-transform:uppercase; font-weight:600; letter-spacing:0.05em;">
              LIVE 2FA <span class="totp-sec-countdown" style="font-weight:400; text-transform:none;">(${secLeft}s)</span>
            </span>
          </div>
          <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem;">
            <span class="totp-code-display" style="font-family:var(--font-mono); font-size:1.25rem; color:var(--text-light); font-weight:600; letter-spacing:0.15em; word-break:break-all;">${codeDisplay}</span>
            <div class="preview-actions" style="display:flex; gap:0.25rem; flex-shrink:0;">
              <button type="button" class="btn-icon btn-copy-totp-val" data-val="${rawCode}" title="Copy 2FA Code" style="background:transparent; border:none; color:var(--text-muted);">
                <i class="fa-regular fa-copy"></i>
              </button>
            </div>
          </div>
        </div>
      `;
    }

    if (item.url) rowsHtml += createDetailRow('Website URL', item.url);

    if (item.backupCodes) {
      rowsHtml += `
        <div class="preview-row">
          <span style="font-size:0.65rem; color:var(--text-muted); opacity:0.6; text-transform:uppercase; font-weight:600; letter-spacing:0.05em; display:block; margin-bottom:0.15rem;">BACKUP CODES</span>
          <div style="display:flex; align-items:flex-start; justify-content:space-between; gap:0.5rem;">
            <span style="font-family:var(--font-mono); font-size:1rem; color:var(--text-light); white-space:pre-wrap; word-break:break-all; line-height:1.5;">${escapeHtml(item.backupCodes)}</span>
            <div class="preview-actions" style="display:flex; gap:0.25rem; flex-shrink:0;">
              <button type="button" class="btn-icon btn-copy-row-val" data-val="${escapeHtml(item.backupCodes)}" title="Copy All Codes" style="background:transparent; border:none; color:var(--text-muted);">
                <i class="fa-regular fa-copy"></i>
              </button>
            </div>
          </div>
        </div>
      `;
    }

    if (isCard || hasCardData) {
      let rawNum = (item.cardnumber || '').replace(/\s+/g, '');
      let displayNum = rawNum.replace(/(.{4})/g, '$1 ').trim();
      if (!displayNum) displayNum = '•••• •••• •••• ••••';

      rowsHtml += `
        <div class="cc-3d-wrapper" data-flip-card="true" style="user-select:none;">
          <div class="cc-inner">
            <div class="cc-front">
              <div style="display:flex; justify-content:space-between; align-items:flex-start; width:100%; margin-bottom:1.5rem;">
                <div class="cc-chip"></div>
                <div class="cc-contactless" style="color:#fff;"><i class="fa-solid fa-wifi" style="transform:rotate(90deg); font-size:1.5rem; opacity:0.8;"></i></div>
              </div>
              <div style="margin-top:auto;">
                <div class="cc-number">${escapeHtml(displayNum)}</div>
                <div class="cc-details">
                  <div style="flex:1;">
                    <div class="cc-label">Cardholder</div>
                    <div class="cc-value">${escapeHtml(item.cardholder || 'YOUR NAME')}</div>
                  </div>
                  <div style="text-align:center; padding:0 0.5rem;">
                    <div class="cc-label">Valid Thru</div>
                    <div class="cc-value">${escapeHtml(item.exp || 'MM/YY')}</div>
                  </div>
                </div>
              </div>
            </div>
            <div class="cc-back">
              <div class="cc-stripe"></div>
              <div class="cc-cvv-box">
                <span style="font-size:0.6rem; color:#666; margin-right:auto; letter-spacing:0.1em; text-transform:uppercase;">CVV</span>
                ${escapeHtml(item.cvv || '•••')}
              </div>
              <div style="padding:1.5rem 1.5rem 0 1.5rem; color:#fff; opacity:0.4; font-size:0.55rem; text-align:center; margin-top:auto; line-height:1.4;">
                This card is strictly non-transferable and remains the property of the issuing entity. If found, please return to the nearest bank branch.
              </div>
            </div>
          </div>
          <div style="position:absolute; inset:0; z-index:10; background:transparent;"></div>
        </div>
      `;

      if (item.cardholder) rowsHtml += createDetailRow('Cardholder Name', item.cardholder);
      if (item.cardnumber) rowsHtml += createDetailRow('Card Number', item.cardnumber);
      if (item.exp) rowsHtml += createDetailRow('Expiry Date', item.exp);
      if (item.cvv) rowsHtml += createDetailRow('CVV Security Code', item.cvv, true);
    }

    if (isBank || hasBankData) {
      if (item.bankname) rowsHtml += createDetailRow('Bank Name', item.bankname);
      if (item.accountno) rowsHtml += createDetailRow('Account Number', item.accountno);
      if (item.ifsc) rowsHtml += createDetailRow('IFSC / Routing Code', item.ifsc);
      if (item.pin) rowsHtml += createDetailRow('ATM / UPI PIN', item.pin, true);
    }

    if (item.notes) {
      rowsHtml += `
        <div class="preview-row">
          <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:0.25rem;">
            <span style="font-size:0.65rem; color:var(--text-muted); opacity:0.6; text-transform:uppercase; font-weight:600; letter-spacing:0.05em;">
              SECURE NOTE
            </span>
            <button type="button" class="btn-icon btn-copy-row-val preview-actions" data-val="${escapeHtml(item.notes)}" title="Copy Note Content" style="background:transparent; border:none; color:var(--text-muted);">
              <i class="fa-regular fa-copy"></i>
            </button>
          </div>
          <div style="font-family:inherit; font-size:1.05rem; color:var(--text-light); line-height:1.6; white-space:pre-wrap; word-break:break-word; overflow-wrap:anywhere;">${formatRichTextWithMentions(item.notes, isShared)}</div>
        </div>
      `;
    }

    if (hasBlocks) {
      const blocksHtml = item.blocks.map(b => {
        if (!b || !b.type) return '';
        if (b.type === 'divider') return '<div class="notion-divider-line"></div>';
        if (b.type === 'heading1') return b.content ? `<h3 class="notion-prev-h1">${formatRichTextWithMentions(b.content, isShared)}</h3>` : '';
        if (b.type === 'heading2') return b.content ? `<h4 class="notion-prev-h2">${formatRichTextWithMentions(b.content, isShared)}</h4>` : '';
        if (b.type === 'heading3') return b.content ? `<h5 class="notion-prev-h3">${formatRichTextWithMentions(b.content, isShared)}</h5>` : '';
        if (b.type === 'text') return b.content ? `<div class="notion-prev-text">${formatRichTextWithMentions(b.content, isShared)}</div>` : '';
        if (b.type === 'checklist') {
          const isChecked = !!b.checked;
          return `
            <div class="notion-prev-checklist ${isChecked ? 'is-checked' : ''}" data-preview-check-row="${escapeHtml(b.id || '')}">
              <button type="button" class="notion-prev-check-toggle ${isChecked ? 'checked' : ''}" ${(isShared || item.locked) ? 'disabled' : ''} data-item-id="${escapeHtml(item.id)}" data-block-id="${escapeHtml(b.id || '')}" aria-label="Toggle checklist item">
                ${isChecked ? '<i class="fa-solid fa-check"></i>' : ''}
              </button>
              <span class="notion-prev-checklist-label">${formatRichTextWithMentions(b.content || '', isShared)}</span>
            </div>
          `;
        }
        if (b.type === 'code') {
          return `
            <div class="notion-prev-code">
              <div class="notion-code-head">
                <span>Code</span>
                <button type="button" class="btn-icon btn-copy-row-val" data-val="${escapeHtml(b.content || '')}" title="Copy Code" style="width:24px; height:24px; background:transparent; border:none; color:var(--text-muted);">
                  <i class="fa-regular fa-copy"></i>
                </button>
              </div>
              <pre>${escapeHtml(b.content || '')}</pre>
            </div>
          `;
        }
        if (b.type === 'secret') {
          return createDetailRow(b.label || 'Secret', b.value || '', true);
        }
        if (b.type === 'toggle') {
          const tOpen = !!b.open;
          return `
            <div class="notion-prev-toggle-card">
              <button type="button" class="notion-prev-toggle-btn ${tOpen ? 'is-open' : ''}">
                <i class="fa-solid fa-caret-right"></i>
                <span>${formatRichTextWithMentions(b.title || 'Toggle section', isShared)}</span>
              </button>
              <div class="notion-prev-toggle-body ${tOpen ? '' : 'hidden'}">${formatRichTextWithMentions(b.content || '', isShared)}</div>
            </div>
          `;
        }
        if (b.type === 'callout') {
          const toneClass = b.tone && b.tone !== 'default' ? `tone-${escapeHtml(b.tone)}` : '';
          return `
            <div class="notion-callout-box ${toneClass}">
              <span style="font-size:1.05rem; flex-shrink:0;">${escapeHtml(b.icon || '💡')}</span>
              <div class="notion-prev-text" style="flex:1; min-width:0;">${formatRichTextWithMentions(b.content || '', isShared)}</div>
            </div>
          `;
        }
        if (b.type === 'subpage') {
          const child = b.targetId
            ? state.vaultItems.find(v => String(v.id) === String(b.targetId) && !v.deleted)
            : null;
          if (!child && !(b.title || '').trim()) return '';
          const titleTxt = child ? child.title : b.title;
          const iconHtml = child ? getIconHtml(child) : '<i class="fa-regular fa-file-lines"></i>';
          if (child && !isShared) {
            return `
              <button type="button" class="notion-prev-subpage-link" data-subpage-id="${escapeHtml(child.id)}">
                <span class="notion-prev-subpage-left">
                  <span class="notion-prev-subpage-icon">${iconHtml}</span>
                  <span class="notion-prev-subpage-title">${escapeHtml(titleTxt)}</span>
                </span>
                <i class="fa-solid fa-arrow-right" style="font-size:0.75rem; color:var(--text-dim);"></i>
              </button>
            `;
          }
          return `
            <div class="notion-prev-subpage-link" style="cursor:default;">
              <span class="notion-prev-subpage-left">
                <span class="notion-prev-subpage-icon">${iconHtml}</span>
                <span class="notion-prev-subpage-title">${escapeHtml(titleTxt)}</span>
              </span>
            </div>
          `;
        }
        return '';
      }).filter(Boolean).join('');

      if (blocksHtml) {
        rowsHtml += `<div class="notion-preview-blocks">${blocksHtml}</div>`;
      }
    }

    if (isLoginOrCustom && !rowsHtml && !item.customFields?.length) {
      rowsHtml += createDetailRow('Username', '');
    }

    // NOTION PAGE & PASSWORD HISTORY TIMELINE (Collapsible)
    if (!isShared) {
      const passRevs = Array.isArray(item.passwordHistory) ? [...item.passwordHistory].reverse() : [];
      const editRevs = Array.isArray(item.editHistory) ? [...item.editHistory].reverse() : [];
      const totalRevs = passRevs.length + editRevs.length;
      const pwdRefTs = item.passwordUpdatedAt || item.updatedAt || item.createdAt;
      const ageLabel = item.password ? formatRelativeAgeLabel(pwdRefTs) : '';
      const isCurrentlyOutdated = isItemPasswordOutdated(item);

      let passRevsHtml = '';
      if (passRevs.length > 0) {
        passRevsHtml = passRevs.map((hist, revIdx) => {
          const origIdx = item.passwordHistory.length - 1 - revIdx;
          const hId = 'hist_val_' + Math.random().toString(36).substr(2, 6);
          const st = hist.password ? Generator.calculateStrength(hist.password) : null;
          return `
            <div class="history-timeline-item">
              <span class="history-timeline-dot dot-password"></span>
              <div class="history-event-header">
                <span class="history-event-title">
                  <span>Previous Password</span>
                  ${st ? `<span class="badge-pill ${st.score}" style="font-size:0.65rem; padding:0.1rem 0.42rem;">${escapeHtml(st.text)}</span>` : ''}
                </span>
                <span class="history-event-date">${formatDateTime(hist.date)}</span>
              </div>
              <div class="history-pass-box">
                <div class="history-pass-left">
                  <span id="${hId}" class="history-pass-secret">••••••••••••</span>
                </div>
                <div class="history-pass-actions">
                  <button type="button" class="btn-icon btn-toggle-row-vis" data-target="${hId}" data-real="${escapeHtml(hist.password || '')}" title="Show/Hide Password" style="width:26px; height:26px;">
                    <i class="fa-regular fa-eye"></i>
                  </button>
                  <button type="button" class="btn-icon btn-copy-row-val" data-val="${escapeHtml(hist.password || '')}" title="Copy Previous Password" style="width:26px; height:26px;">
                    <i class="fa-regular fa-copy"></i>
                  </button>
                  <button type="button" class="btn-restore-hist-pass" data-item-id="${escapeHtml(item.id)}" data-hist-index="${origIdx}" ${item.locked ? 'disabled title="Unlock page to restore password"' : 'title="Restore as active password"'}>
                    <i class="fa-solid fa-rotate-left"></i>
                    <span>Restore</span>
                  </button>
                </div>
              </div>
            </div>
          `;
        }).join('');
      }

      let editRevsHtml = '';
      if (editRevs.length > 0) {
        editRevsHtml = editRevs.map(ev => {
          const isPwd = ev.action && (ev.action.includes('Password'));
          const dotCls = isPwd ? 'dot-password' : 'dot-edit';
          const fieldsChips = Array.isArray(ev.fields) && ev.fields.length > 0
            ? `<div class="history-field-chips">${ev.fields.map(f => `<span class="history-field-chip">${escapeHtml(f)}</span>`).join('')}</div>`
            : '';
          return `
            <div class="history-timeline-item">
              <span class="history-timeline-dot ${dotCls}"></span>
              <div class="history-event-header">
                <span class="history-event-title">${escapeHtml(ev.action || 'Details Updated')}</span>
                <span class="history-event-date">${formatDateTime(ev.date)}</span>
              </div>
              ${fieldsChips}
            </div>
          `;
        }).join('');
      }

      const summaryPill = totalRevs > 0
        ? `${totalRevs} ${totalRevs === 1 ? 'revision' : 'revisions'}`
        : (ageLabel || 'Timeline');

      rowsHtml += `
        <div class="preview-history-card">
          <button type="button" class="history-accordion-trigger" id="btn-toggle-history-timeline" aria-expanded="false">
            <span class="history-trigger-left">
              <i class="fa-solid fa-clock-rotate-left" style="color:var(--accent-purple);"></i>
              <span>Activity & Password History</span>
            </span>
            <span class="history-trigger-meta">
              <span class="history-count-pill">${escapeHtml(summaryPill)}</span>
              <i class="fa-solid fa-chevron-down history-chevron"></i>
            </span>
          </button>
          <div class="history-timeline-panel hidden" id="preview-history-timeline-panel">
            <div class="history-timeline-list">
              <div class="history-timeline-item">
                <span class="history-timeline-dot dot-current"></span>
                <div class="history-event-header">
                  <span class="history-event-title">
                    <span>Current Version</span>
                    ${isCurrentlyOutdated ? '<span class="badge-pill audit-pill-outdated" style="font-size:0.65rem; padding:0.1rem 0.45rem;">Outdated</span>' : ''}
                  </span>
                  <span class="history-event-date">${formatDateTime(item.updatedAt || item.createdAt)}</span>
                </div>
                ${ageLabel ? `<div style="font-size:0.75rem; color:var(--text-muted);">Active password status: <strong style="color:#e2e8f0;">${escapeHtml(ageLabel)}</strong></div>` : ''}
              </div>
              ${passRevsHtml}
              ${editRevsHtml}
              ${editRevs.some(ev => /created|duplicated/i.test(ev.action || '')) ? '' : `
              <div class="history-timeline-item">
                <span class="history-timeline-dot dot-created"></span>
                <div class="history-event-header">
                  <span class="history-event-title">Item Created</span>
                  <span class="history-event-date">${formatDateTime(item.createdAt || item.updatedAt)}</span>
                </div>
              </div>`}
            </div>
          </div>
        </div>
      `;
    }

    if (item.customFields && Array.isArray(item.customFields) && item.customFields.length > 0) {
      item.customFields.forEach(cf => {
        rowsHtml += createDetailRow(cf.label || 'Custom Field', cf.value, cf.isSecret, !cf.isSecret);
      });
    }

    if (!isShared) {
      const explicitLinked = Array.isArray(item.linkedIds)
        ? item.linkedIds
            .map(lid => state.vaultItems.find(v => String(v.id) === String(lid) && !v.deleted && v.id !== item.id))
            .filter(Boolean)
        : [];
      const explicitSet = new Set(explicitLinked.map(v => String(v.id)));
      const inlineMentions = getItemOutgoingMentions(item).filter(m => !explicitSet.has(String(m.id)));
      const combinedOutgoing = [...explicitLinked, ...inlineMentions];
      const backlinks = getItemBacklinks(item);

      if (combinedOutgoing.length > 0 || backlinks.length > 0) {
        rowsHtml += `<div class="preview-relations-block">`;

        if (combinedOutgoing.length > 0) {
          rowsHtml += `
            <div>
              <div class="backlinks-header">
                <i class="fa-solid fa-link" style="color:var(--accent-purple);"></i>
                <span>Linked &amp; Mentioned</span>
                <span class="backlinks-count-pill">${combinedOutgoing.length}</span>
              </div>
              <div style="display:flex; flex-wrap:wrap; gap:0.45rem;">
                ${combinedOutgoing.map(li => `
                  <button type="button" class="mention-pill" data-mention-id="${escapeHtml(li.id)}" title="Open ${escapeHtml(li.title)}">
                    ${getIconHtml(li)}
                    <span>${escapeHtml(li.title)}</span>
                  </button>
                `).join('')}
              </div>
            </div>
          `;
        }

        if (backlinks.length > 0) {
          rowsHtml += `
            <div>
              <div class="backlinks-header">
                <i class="fa-solid fa-diagram-project" style="color:var(--accent-cyan);"></i>
                <span>Linked in (Backlinks)</span>
                <span class="backlinks-count-pill">${backlinks.length}</span>
              </div>
              ${renderBacklinksGridHtml(backlinks, item)}
            </div>
          `;
        }

        rowsHtml += `</div>`;
      }
    }

    if (!isShared) {
      const directChildren = (state.vaultItems || []).filter(
        v => v && !v.deleted && v.parentId && String(v.parentId) === String(item.id)
      );
      rowsHtml += `
        <div class="notion-subpages-section">
          <div class="notion-subpages-header">
            <div class="backlinks-header" style="margin-bottom:0;">
              <i class="fa-regular fa-folder-open" style="color:var(--accent-purple);"></i>
              <span>Sub-pages</span>
              <span class="backlinks-count-pill">${directChildren.length}</span>
            </div>
            ${!item.locked ? `
              <button type="button" id="btn-preview-add-subpage" class="btn-preview-add-subpage" data-parent-id="${escapeHtml(item.id)}" data-parent-type="${escapeHtml(item.type || 'login')}">
                <i class="fa-solid fa-plus"></i> Add Sub-page
              </button>
            ` : ''}
          </div>
          ${directChildren.length > 0 ? `
            <div class="notion-subpages-list">
              ${directChildren.map(ch => `
                <button type="button" class="notion-prev-subpage-link" data-subpage-id="${escapeHtml(ch.id)}" title="Open ${escapeHtml(ch.title)}">
                  <span class="notion-prev-subpage-left">
                    <span class="notion-prev-subpage-icon">${getIconHtml(ch)}</span>
                    <span class="notion-prev-subpage-title">${escapeHtml(ch.title)}</span>
                  </span>
                  <i class="fa-solid fa-arrow-right" style="font-size:0.75rem; color:var(--text-dim);"></i>
                </button>
              `).join('')}
            </div>
          ` : `<div style="font-size:0.76rem; color:var(--text-dim);">${item.locked ? 'No nested sub-pages. Unlock page to add one.' : 'No nested sub-pages yet. Click "+ Add Sub-page" or use /subpage while editing.'}</div>`}
        </div>
      `;
    }

    if (!isShared || (item.tags && item.tags.length > 0)) {
      const tagBadges = (item.tags && item.tags.length > 0)
        ? item.tags.map(t => `<span class="${getTagBadgeClass(t)}">#${escapeHtml(t)}</span>`).join(' ')
        : '<span style="font-size:0.75rem; color:var(--text-dim);">No labels assigned</span>';
      rowsHtml += `
        <div style="margin-top:0.45rem;">
          <span style="font-size:0.75rem; color:#94a3b8; text-transform:uppercase; font-weight:600; display:block; margin-bottom:0.4rem;">Labels</span>
          <div style="display:flex; align-items:center; flex-wrap:wrap; gap:0.35rem;">
            ${tagBadges}
            ${(!isShared && !item.locked) ? `<button type="button" id="btn-preview-quick-label" class="btn-quick-tag-trigger" data-item-id="${escapeHtml(item.id)}" title="Edit Labels"><i class="fa-solid fa-plus"></i><span>Labels</span></button>` : ''}
          </div>
        </div>
      `;
    }

    if (item.updatedAt) {
      rowsHtml += `
        <div style="font-size:0.75rem; color:#64748b; margin-top:0.5rem; text-align:right;">
          Last modified: ${formatDate(item.updatedAt)}
        </div>
      `;
    }
    
    return rowsHtml;
  }

  function bindPreviewActionListeners(contentEl) {
    if (!contentEl) return;
    
    contentEl.querySelectorAll('.btn-copy-row-val').forEach(btn => {
      btn.addEventListener('click', () => copyToClipboard(btn.dataset.val, 'Copied to clipboard!', btn));
    });

    contentEl.querySelectorAll('.btn-copy-totp-val').forEach(btn => {
      btn.addEventListener('click', () => copyToClipboard(btn.dataset.val, '2FA Code copied!', btn));
    });

    contentEl.querySelectorAll('.btn-copy-inline-url').forEach(btn => {
      btn.addEventListener('click', () => copyToClipboard(btn.dataset.val, 'Link copied!', btn));
    });

    contentEl.querySelectorAll('.btn-toggle-row-vis').forEach(btn => {
      let shown = false;
      btn.addEventListener('click', () => {
        shown = !shown;
        const target = document.getElementById(btn.dataset.target);
        if (target) target.textContent = shown ? btn.dataset.real : '••••••••••••';
        const icon = btn.querySelector('i');
        if (icon) icon.className = shown ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
      });
    });
    // Card flip on click
    contentEl.querySelectorAll('[data-flip-card]').forEach(wrapper => {
      wrapper.addEventListener('click', (e) => {
        // Only flip if click was NOT on a button/icon inside the card
        if (e.target.closest('button, a, [data-val]')) return;
        wrapper.classList.toggle('flipped');
      });
    });

    // @Mention & Backlink navigation
    contentEl.querySelectorAll('[data-mention-id]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const targetId = btn.dataset.mentionId;
        if (targetId) {
          openPreviewModal(targetId, { pushHistory: true });
        }
      });
    });

    // Activity & Password History Timeline toggle + Restore
    const histToggle = contentEl.querySelector('#btn-toggle-history-timeline');
    const histPanel = contentEl.querySelector('#preview-history-timeline-panel');
    if (histToggle && histPanel) {
      histToggle.addEventListener('click', () => {
        const willOpen = histPanel.classList.contains('hidden');
        histPanel.classList.toggle('hidden', !willOpen);
        histToggle.classList.toggle('open', willOpen);
        histToggle.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      });
    }

    contentEl.querySelectorAll('.btn-restore-hist-pass').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const itemId = btn.dataset.itemId;
        const histIdx = parseInt(btn.dataset.histIndex, 10);
        await restorePasswordFromHistory(itemId, histIdx);
      });
    });

    const btnPreviewLabel = contentEl.querySelector('#btn-preview-quick-label');
    if (btnPreviewLabel) {
      btnPreviewLabel.addEventListener('click', (e) => {
        e.stopPropagation();
        const item = state.vaultItems.find(i => String(i.id) === String(btnPreviewLabel.dataset.itemId));
        if (!guardItemUnlocked(item, 'edit labels')) return;
        openQuickLabelPopover(btnPreviewLabel.dataset.itemId, btnPreviewLabel);
      });
    }

    const btnBannerUnlock = contentEl.querySelector('#btn-preview-banner-unlock');
    if (btnBannerUnlock) {
      btnBannerUnlock.addEventListener('click', (e) => {
        e.stopPropagation();
        if (btnBannerUnlock.dataset.itemId) togglePageLock(btnBannerUnlock.dataset.itemId);
      });
    }

    contentEl.querySelectorAll('.notion-prev-check-toggle').forEach(btn => {
      btn.addEventListener('click', async () => {
        if (btn.disabled) return;
        const itemId = btn.dataset.itemId;
        const blockId = btn.dataset.blockId;
        const item = state.vaultItems.find(i => String(i.id) === String(itemId));
        if (!item || !Array.isArray(item.blocks)) return;
        if (!guardItemUnlocked(item, 'toggle checklist items')) return;
        const blk = item.blocks.find(b => b && String(b.id) === String(blockId));
        if (!blk) return;

        blk.checked = !blk.checked;
        item.updatedAt = Date.now();

        btn.classList.toggle('checked', blk.checked);
        btn.innerHTML = blk.checked ? '<i class="fa-solid fa-check"></i>' : '';
        const row = btn.closest('.notion-prev-checklist');
        if (row) row.classList.toggle('is-checked', blk.checked);

        saveLocalData();
        syncVaultToGitHub(true);
      });
    });

    contentEl.querySelectorAll('.notion-prev-toggle-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const body = btn.nextElementSibling;
        if (!body) return;
        const willOpen = body.classList.contains('hidden');
        body.classList.toggle('hidden', !willOpen);
        btn.classList.toggle('is-open', willOpen);
      });
    });

    contentEl.querySelectorAll('[data-subpage-id]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const subId = btn.dataset.subpageId;
        if (subId) openPreviewModal(subId, { pushHistory: true });
      });
    });

    const btnAddSubpage = contentEl.querySelector('#btn-preview-add-subpage');
    if (btnAddSubpage) {
      btnAddSubpage.addEventListener('click', (e) => {
        e.stopPropagation();
        const pItem = state.vaultItems.find(i => String(i.id) === String(btnAddSubpage.dataset.parentId));
        if (!guardItemUnlocked(pItem, 'add sub-pages')) return;
        openAddModal({
          parentId: btnAddSubpage.dataset.parentId || null,
          defaultType: btnAddSubpage.dataset.parentType || 'login'
        });
      });
    }
  }

  function getItemCategoryDisplayName(type) {
    if (!type || type === 'login') return 'Login';
    if (type === 'card') return 'Debit Card';
    if (type === 'bank') return 'Bank Account';
    if (type === 'note') return 'Secure Note';

    if (state.customCategories && Array.isArray(state.customCategories)) {
      const customCat = state.customCategories.find(c => c.id === type);
      if (customCat && customCat.name) {
        return customCat.name;
      }
    }

    return type;
  }

  function getItemAncestorChain(item) {
    const chain = [];
    const seen = new Set();
    let curr = item;
    while (curr && curr.parentId && !seen.has(String(curr.id))) {
      seen.add(String(curr.id));
      const parent = (state.vaultItems || []).find(v => String(v.id) === String(curr.parentId) && !v.deleted);
      if (!parent || seen.has(String(parent.id))) break;
      chain.unshift(parent);
      curr = parent;
    }
    return chain;
  }

  function renderPreviewBreadcrumbs(currentItem) {
    const navEl = document.getElementById('preview-breadcrumbs');
    if (!navEl || !currentItem) return;

    const catKey = currentItem.type || 'login';
    const catLabel = getItemCategoryDisplayName(catKey);
    const ancestors = getItemAncestorChain(currentItem);

    const ancestorIds = new Set(ancestors.map(a => String(a.id)));
    const extraHops = (state.previewHistory || []).filter(
      h => h && String(h.id) !== String(currentItem.id) && !ancestorIds.has(String(h.id))
    );

    let html = `
      <button type="button" class="breadcrumb-btn" data-crumb-vault="all" title="Back to All Items">
        <i class="fa-solid fa-vault"></i><span>All Items</span>
      </button>
      <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
      <button type="button" class="breadcrumb-btn" data-crumb-category="${escapeHtml(catKey)}" title="View ${escapeHtml(catLabel)}">
        <span>${escapeHtml(catLabel)}</span>
      </button>
    `;

    extraHops.forEach((crumb, idx) => {
      html += `
        <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
        <button type="button" class="breadcrumb-btn" data-crumb-history="${escapeHtml(crumb.id)}" data-crumb-hist-idx="${idx}" title="${escapeHtml(crumb.title)}">
          <span>${escapeHtml(crumb.title)}</span>
        </button>
      `;
    });

    ancestors.forEach(anc => {
      html += `
        <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
        <button type="button" class="breadcrumb-btn" data-crumb-item="${escapeHtml(anc.id)}" title="Open ${escapeHtml(anc.title)}">
          <span>${escapeHtml(anc.title)}</span>
        </button>
      `;
    });

    html += `
      <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
      <span class="breadcrumb-current">${escapeHtml(currentItem.title || 'Untitled')}</span>
    `;

    navEl.innerHTML = html;
    navEl.classList.remove('hidden');

    navEl.querySelector('[data-crumb-vault]')?.addEventListener('click', () => {
      pushNavSnapshot();
      state.previewHistory = [];
      state.currentPreviewId = null;
      state.currentCategory = 'all';
      state.selectedTag = null;
      sessionStorage.setItem('cipher_active_category', 'all');
      sessionStorage.removeItem('cipher_active_tag');
      setSidebarActiveForState('view-vault');
      switchView(DOM.viewVault);
      renderVault();
    });

    navEl.querySelector('[data-crumb-category]')?.addEventListener('click', () => {
      pushNavSnapshot();
      state.previewHistory = [];
      state.currentPreviewId = null;
      state.currentCategory = catKey;
      state.selectedTag = null;
      sessionStorage.setItem('cipher_active_category', catKey);
      sessionStorage.removeItem('cipher_active_tag');
      setSidebarActiveForState('view-vault');
      switchView(DOM.viewVault);
      renderVault();
    });

    navEl.querySelectorAll('[data-crumb-item]').forEach(btn => {
      btn.addEventListener('click', () => {
        const targetId = btn.dataset.crumbItem;
        if (targetId) openPreviewModal(targetId, { pushHistory: false, skipHistoryPush: true });
      });
    });

    navEl.querySelectorAll('[data-crumb-history]').forEach(btn => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.dataset.crumbHistIdx, 10);
        const targetId = btn.dataset.crumbHistory;
        if (!targetId) return;
        pushNavSnapshot();
        state.previewHistory = state.previewHistory.slice(0, Math.max(0, idx));
        openPreviewModal(targetId, { fromBack: true, skipHistoryPush: true });
      });
    });
  }

  function renderEditorBreadcrumbs() {
    const navEl = document.getElementById('editor-breadcrumbs');
    if (!navEl) return;
    const catKey = (DOM.itemType && DOM.itemType.value) ? DOM.itemType.value : 'login';
    const catLabel = getItemCategoryDisplayName(catKey);
    const parentItem = state.editingParentId
      ? (state.vaultItems || []).find(v => String(v.id) === String(state.editingParentId) && !v.deleted)
      : null;
    const ancestors = parentItem ? [...getItemAncestorChain(parentItem), parentItem] : [];
    const fallbackTitle = (DOM.itemId && !DOM.itemId.value && state.editingParentId) ? 'New Sub-page' : 'New Page';
    const currentTitle = (DOM.itemTitleInput && DOM.itemTitleInput.value.trim()) ? DOM.itemTitleInput.value.trim() : fallbackTitle;

    let html = `
      <button type="button" class="breadcrumb-btn" data-ed-crumb-vault="all" title="Back to All Items">
        <i class="fa-solid fa-vault"></i><span>All Items</span>
      </button>
      <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
      <button type="button" class="breadcrumb-btn" data-ed-crumb-cat="${escapeHtml(catKey)}" title="View ${escapeHtml(catLabel)}">
        <span>${escapeHtml(catLabel)}</span>
      </button>
    `;

    ancestors.forEach(anc => {
      html += `
        <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
        <button type="button" class="breadcrumb-btn" data-ed-crumb-item="${escapeHtml(anc.id)}" title="Open ${escapeHtml(anc.title)}">
          <span>${escapeHtml(anc.title)}</span>
        </button>
      `;
    });

    html += `
      <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
      <span class="breadcrumb-current">${escapeHtml(currentTitle)}</span>
    `;

    navEl.innerHTML = html;
    navEl.classList.remove('hidden');

    navEl.querySelector('[data-ed-crumb-vault]')?.addEventListener('click', () => {
      flushEditorDraftNow();
      state.currentCategory = 'all';
      state.selectedTag = null;
      sessionStorage.setItem('cipher_active_category', 'all');
      sessionStorage.removeItem('cipher_active_tag');
      setSidebarActiveForState('view-vault');
      switchView(DOM.viewVault);
      renderVault();
    });

    navEl.querySelector('[data-ed-crumb-cat]')?.addEventListener('click', () => {
      flushEditorDraftNow();
      state.currentCategory = catKey;
      state.selectedTag = null;
      sessionStorage.setItem('cipher_active_category', catKey);
      sessionStorage.removeItem('cipher_active_tag');
      setSidebarActiveForState('view-vault');
      switchView(DOM.viewVault);
      renderVault();
    });

    navEl.querySelectorAll('[data-ed-crumb-item]').forEach(btn => {
      btn.addEventListener('click', () => {
        const targetId = btn.dataset.edCrumbItem;
        if (targetId) {
          flushEditorDraftNow();
          openPreviewModal(targetId);
        }
      });
    });
  }

  // --- PREVIEW LOGIC (Inline Detail View) ---
  async function openPreviewModal(id, opts = {}) {
    const item = state.vaultItems.find(i => String(i.id) === String(id));
    if (!item) return;

    if (!opts.skipHistoryPush) {
      pushNavSnapshot();
    }

    if (Array.isArray(opts.restorePreviewHistory)) {
      state.previewHistory = opts.restorePreviewHistory.map(h => ({ ...h }));
    } else if (!opts.pushHistory && !opts.fromBack) {
      state.previewHistory = [];
    } else if (opts.pushHistory && state.currentPreviewId && String(state.currentPreviewId) !== String(item.id)) {
      const prevItem = state.vaultItems.find(i => String(i.id) === String(state.currentPreviewId));
      if (prevItem) {
        const existingIdx = state.previewHistory.findIndex(h => String(h.id) === String(prevItem.id));
        if (existingIdx !== -1) {
          state.previewHistory = state.previewHistory.slice(0, existingIdx);
        }
        state.previewHistory.push({ id: prevItem.id, title: prevItem.title });
        if (state.previewHistory.length > 6) state.previewHistory.shift();
      }
    }
    state.currentPreviewId = item.id;

    const iconEl = document.getElementById('preview-icon');
    const titleEl = document.getElementById('preview-title');
    const catBadge = document.getElementById('preview-cat-badge');
    const contentEl = document.getElementById('preview-body-content');
    const editBtn = document.getElementById('btn-preview-edit');
    const backBtn = document.getElementById('btn-preview-back');

    renderPreviewBreadcrumbs(item);

    let iconHtml = getIconHtml(item);
    if (iconEl) iconEl.innerHTML = iconHtml;

    if (titleEl) titleEl.textContent = item.title;
    if (catBadge) catBadge.textContent = getItemCategoryDisplayName(item.type).toUpperCase();
    const lockBadge = document.getElementById('preview-locked-badge');
    if (lockBadge) lockBadge.classList.toggle('hidden', !item.locked);

    if (contentEl) {
      contentEl.innerHTML = await generateItemPreviewHtml(item);
      bindPreviewActionListeners(contentEl);
    }

    const lockBtn = document.getElementById('btn-preview-lock');
    if (lockBtn) {
      lockBtn.classList.toggle('hidden', !!item.deleted);
      lockBtn.classList.toggle('is-locked', !!item.locked);
      lockBtn.setAttribute('aria-pressed', item.locked ? 'true' : 'false');
      lockBtn.title = item.locked ? 'Unlock Page (Allow editing)' : 'Lock Page (Read-only protection)';
      lockBtn.innerHTML = `<i class="fa-solid fa-${item.locked ? 'lock' : 'lock-open'}"></i>`;
      lockBtn.onclick = () => togglePageLock(item.id);
    }

    if (editBtn) {
      editBtn.title = item.locked ? 'View Read-Only (Locked)' : 'Edit';
      editBtn.onclick = () => {
        openEditModal(item.id);
      };
    }

    const dupBtn = document.getElementById('btn-preview-duplicate');
    if (dupBtn) {
      dupBtn.classList.toggle('hidden', !!item.deleted);
      dupBtn.onclick = () => {
        duplicateItem(item.id, { openAfter: true });
      };
    }

    const shareBtn = document.getElementById('btn-preview-share');
    if (shareBtn) {
      shareBtn.onclick = () => {
        generateShareLink(item.id);
      };
    }

    if (backBtn) {
      backBtn.onclick = () => {
        navigateBack();
      };
    }

    switchView(DOM.viewPreview, { preserveScroll: !!opts.preserveScroll });
    if (opts.scrollToRelations && contentEl) {
      const relBlock = contentEl.querySelector('.preview-relations-block');
      if (relBlock) {
        requestAnimationFrame(() => relBlock.scrollIntoView({ behavior: 'smooth', block: 'start' }));
      }
    } else if (!opts.preserveScroll) {
      const scroller = document.querySelector('.content-scroll');
      if (scroller) scroller.scrollTop = 0;
    }
  }


  
  // --- HIGH-PERFORMANCE DYNAMIC DRAG AUTO-SCROLLER ---
  const DragAutoScroller = window.DragAutoScroller = (() => {
    let scrollInterval = null;
    let scrollVelocity = 0;
    let targetContainer = null;

    function getScrollContainer(el) {
      if (targetContainer && targetContainer.isConnected) return targetContainer;
      let curr = el;
      while (curr && curr !== document.body && curr !== document.documentElement) {
        const style = window.getComputedStyle(curr);
        if (style.overflowY === 'auto' || style.overflowY === 'scroll') {
          targetContainer = curr;
          return curr;
        }
        curr = curr.parentElement;
      }
      targetContainer = document.querySelector('.content-scroll') || document.documentElement;
      return targetContainer;
    }

    function update(clientY, sourceEl) {
      const container = getScrollContainer(sourceEl);
      if (!container) return;

      const rect = (container && container.getBoundingClientRect)
        ? container.getBoundingClientRect()
        : { top: 0, bottom: window.innerHeight };

      const edgeMargin = 140;
      const topThreshold = Math.max(0, rect.top) + edgeMargin;
      const bottomThreshold = Math.min(window.innerHeight, rect.bottom) - edgeMargin;

      if (clientY < topThreshold) {
        // Dragging near top -> Scroll UP
        const ratio = Math.max(0, (topThreshold - clientY) / edgeMargin);
        scrollVelocity = -Math.round(6 + ratio * 28);
        start(container);
      } else if (clientY > bottomThreshold) {
        // Dragging near bottom -> Scroll DOWN
        const ratio = Math.max(0, (clientY - bottomThreshold) / edgeMargin);
        scrollVelocity = Math.round(6 + ratio * 28);
        start(container);
      } else {
        stop();
      }
    }

    function start(container) {
      if (scrollInterval) return;
      scrollInterval = setInterval(() => {
        if (!scrollVelocity) {
          stop();
          return;
        }
        const scrollTarget = container || targetContainer || document.querySelector('.content-scroll') || document.documentElement;
        if (scrollTarget && scrollTarget !== document.documentElement && scrollTarget !== document.body) {
          scrollTarget.scrollTop += scrollVelocity;
        } else {
          window.scrollBy({ top: scrollVelocity, behavior: 'auto' });
        }
      }, 16);
    }

    function stop() {
      if (scrollInterval) {
        clearInterval(scrollInterval);
        scrollInterval = null;
      }
      scrollVelocity = 0;
      targetContainer = null;
    }

    return { update, stop };
  })();

  async function handleDropReorder(draggedId, targetId) {
    window.handleDropReorder = handleDropReorder;
    const container = DOM.itemsContainer;
    const cards = Array.from(container.querySelectorAll('.item-card'));
    
    let draggedCard = null;
    let targetCard = null;
    let draggedIdx = -1;
    let targetIdx = -1;
    
    cards.forEach((c, idx) => {
      if (c.dataset.id === draggedId) { draggedCard = c; draggedIdx = idx; }
      if (c.dataset.id === targetId) { targetCard = c; targetIdx = idx; }
    });
    
    if (!draggedCard || !targetCard) return;
    
    // Move in DOM visually
    if (draggedIdx < targetIdx) {
      targetCard.parentNode.insertBefore(draggedCard, targetCard.nextSibling);
    } else {
      targetCard.parentNode.insertBefore(draggedCard, targetCard);
    }
    
    // Save new DOM order for this specific view
    let viewKey = 'all';
    if (state.selectedTag) {
      viewKey = 'label:' + state.selectedTag;
    } else if (state.currentCategory !== 'all') {
      viewKey = 'category:' + state.currentCategory;
    }
    
    const newCards = Array.from(container.querySelectorAll('.item-card'));
    if (!state.customOrders) state.customOrders = {};
    state.customOrders[viewKey] = newCards.map(c => String(c.dataset.id));
    
    state.sortBy = 'custom';
    const sortSelect = document.getElementById('sort-select');
    if (sortSelect) sortSelect.value = 'custom';
    
    showToast('Vault order updated', 'info');
    await saveVaultToGitHub();
  }

  // --- HORIZONTAL BULK ACTION TOOLBAR (Option 3) ---
  function updateBulkActionToolbar() {
    const toolbar = document.getElementById('bulk-action-toolbar');
    const countBadge = document.getElementById('bulk-count-badge');
    const selectAllText = document.getElementById('bulk-select-all-text');
    const trashText = document.getElementById('bulk-trash-text');

    if (!toolbar) return;

    const count = state.selectedItemIds ? state.selectedItemIds.size : 0;
    const itemsContainer = DOM.itemsContainer;
    if (count === 0) {
      toolbar.classList.add('hidden');
      if (itemsContainer) itemsContainer.classList.remove('selection-mode');
      document.querySelectorAll('.item-card.selected').forEach(c => c.classList.remove('selected'));
      return;
    }

    if (itemsContainer) itemsContainer.classList.add('selection-mode');

    toolbar.classList.remove('hidden');
    if (countBadge) countBadge.textContent = `${count} Selected`;

    const visibleItems = getFilteredAndSortedItems();
    const allSelected = visibleItems.length > 0 && visibleItems.every(i => state.selectedItemIds.has(i.id));

    if (selectAllText) {
      selectAllText.textContent = allSelected ? 'Deselect All' : 'Select All';
    }

    const isTrashView = (state.currentCategory === 'trash');
    const isFavoriteView = (state.currentCategory === 'favorite');
    const isArchiveView = (state.currentCategory === 'archive');

    const btnMoveWrapper = document.querySelector('.bulk-dropdown-wrapper');
    const btnPin = document.getElementById('btn-bulk-pin');
    const pinText = document.getElementById('bulk-pin-text');
    const btnArchive = document.getElementById('btn-bulk-archive');
    const archiveText = document.getElementById('bulk-archive-text');
    const btnRestore = document.getElementById('btn-bulk-restore');

    // Get selected item objects to check mixed selection states (Idea 2)
    const selectedObjects = state.vaultItems ? state.vaultItems.filter(i => state.selectedItemIds.has(i.id)) : [];
    const allSelectedArePinned = selectedObjects.length > 0 && selectedObjects.every(i => i.favorite);
    const allSelectedAreArchived = selectedObjects.length > 0 && selectedObjects.every(i => i.archived);

    if (isTrashView) {
      if (btnMoveWrapper) btnMoveWrapper.classList.add('hidden');
      if (btnPin) btnPin.classList.add('hidden');
      if (btnArchive) btnArchive.classList.add('hidden');
      if (btnRestore) btnRestore.classList.remove('hidden');
      if (trashText) trashText.textContent = 'Delete Permanently';
    } else {
      if (btnMoveWrapper) btnMoveWrapper.classList.remove('hidden');
      if (btnRestore) btnRestore.classList.add('hidden');
      if (trashText) trashText.textContent = 'Trash';

      // Pin Button Intelligence (Idea 1 + Idea 2)
      if (isArchiveView) {
        if (btnPin) btnPin.classList.add('hidden');
      } else {
        if (btnPin) {
          btnPin.classList.remove('hidden');
          const pinIcon = btnPin.querySelector('i');
          if (isFavoriteView || allSelectedArePinned) {
            if (pinText) pinText.textContent = 'Unpin';
            if (pinIcon) pinIcon.className = 'fa-regular fa-star';
          } else {
            if (pinText) pinText.textContent = 'Pin';
            if (pinIcon) pinIcon.className = 'fa-solid fa-star';
          }
        }
      }

      // Archive Button Intelligence (Idea 1 + Idea 2)
      if (isFavoriteView) {
        if (btnArchive) btnArchive.classList.add('hidden');
      } else {
        if (btnArchive) {
          btnArchive.classList.remove('hidden');
          const archiveIcon = btnArchive.querySelector('i');
          if (isArchiveView || allSelectedAreArchived) {
            if (archiveText) archiveText.textContent = 'Unarchive';
            if (archiveIcon) archiveIcon.className = 'fa-solid fa-box-open';
          } else {
            if (archiveText) archiveText.textContent = 'Archive';
            if (archiveIcon) archiveIcon.className = 'fa-solid fa-box-archive';
          }
        }
      }
    }
  }

  function setupBulkActionToolbarEvents() {
    const btnSelectAll = document.getElementById('btn-bulk-select-all');
    const btnMove = document.getElementById('btn-bulk-move');
    const moveFlyout = document.getElementById('bulk-move-flyout');
    const btnPin = document.getElementById('btn-bulk-pin');
    const btnArchive = document.getElementById('btn-bulk-archive');
    const btnRestore = document.getElementById('btn-bulk-restore');
    const btnTrash = document.getElementById('btn-bulk-trash');
    const btnCancel = document.getElementById('btn-bulk-cancel');

    if (btnRestore) {
      btnRestore.addEventListener('click', async () => {
        if (!state.selectedItemIds || state.selectedItemIds.size === 0) return;
        let count = 0;
        state.vaultItems.forEach(i => {
          if (state.selectedItemIds.has(i.id)) {
            i.deleted = false;
            delete i.deletedAt;
            i.updatedAt = Date.now();
            count++;
          }
        });
        showToast(`Restored ${count} item(s) from Trash`, 'success');
        state.selectedItemIds.clear();
        renderVault();
        await saveVaultToGitHub();
      });
    }

    if (btnCancel) {
      btnCancel.addEventListener('click', () => {
        state.selectedItemIds.clear();
        updateBulkActionToolbar();
        renderVault();
      });
    }

    if (btnSelectAll) {
      btnSelectAll.addEventListener('click', () => {
        const visibleItems = getFilteredAndSortedItems();
        const allSelected = visibleItems.length > 0 && visibleItems.every(i => state.selectedItemIds.has(i.id));
        if (allSelected) {
          state.selectedItemIds.clear();
        } else {
          visibleItems.forEach(i => state.selectedItemIds.add(i.id));
        }
        updateBulkActionToolbar();
        renderVault();
      });
    }

    if (btnPin) {
      btnPin.addEventListener('click', async () => {
        if (!state.selectedItemIds || state.selectedItemIds.size === 0) return;
        const selectedItems = state.vaultItems.filter(i => state.selectedItemIds.has(i.id));
        const allPinned = selectedItems.every(i => i.favorite);
        const targetPinState = !allPinned;
        selectedItems.forEach(i => {
          i.favorite = targetPinState;
          i.updatedAt = Date.now();
        });
        showToast(targetPinState ? `Pinned ${selectedItems.length} item(s) to top` : `Unpinned ${selectedItems.length} item(s)`, 'success');
        state.selectedItemIds.clear();
        renderVault();
        await saveVaultToGitHub();
      });
    }

    if (btnArchive) {
      btnArchive.addEventListener('click', async () => {
        if (!state.selectedItemIds || state.selectedItemIds.size === 0) return;
        const selectedItems = state.vaultItems.filter(i => state.selectedItemIds.has(i.id));
        const unlockedItems = selectedItems.filter(i => !i.locked);
        const lockedCount = selectedItems.length - unlockedItems.length;
        if (unlockedItems.length === 0) {
          showToast('Selected page(s) are locked — unlock first to archive', 'warning');
          return;
        }
        const allArchived = unlockedItems.every(i => i.archived);
        const targetArchiveState = !allArchived;
        unlockedItems.forEach(i => {
          i.archived = targetArchiveState;
          i.updatedAt = Date.now();
        });
        const skipMsg = lockedCount > 0 ? ` (${lockedCount} locked skipped)` : '';
        showToast((targetArchiveState ? `Archived ${unlockedItems.length} item(s)` : `Unarchived ${unlockedItems.length} item(s)`) + skipMsg, 'success');
        state.selectedItemIds.clear();
        renderVault();
        await saveVaultToGitHub();
      });
    }

    if (btnTrash) {
      btnTrash.addEventListener('click', async () => {
        if (!state.selectedItemIds || state.selectedItemIds.size === 0) return;
        const selectedItems = state.vaultItems.filter(i => state.selectedItemIds.has(i.id));
        const unlockedSet = new Set(selectedItems.filter(i => !i.locked).map(i => String(i.id)));
        const lockedCount = selectedItems.length - unlockedSet.size;
        if (unlockedSet.size === 0) {
          showToast('Selected page(s) are locked — unlock first to delete/trash', 'warning');
          return;
        }
        const isTrashView = state.currentCategory === 'trash';
        if (isTrashView) {
          if (!confirm(`Permanently delete ${unlockedSet.size} unlocked item(s)? This cannot be undone.`)) return;
          state.vaultItems = state.vaultItems.filter(i => !unlockedSet.has(String(i.id)));
          showToast(`Deleted ${unlockedSet.size} item(s)${lockedCount > 0 ? ` (${lockedCount} locked skipped)` : ''}`, 'info');
        } else {
          state.vaultItems.forEach(i => {
            if (unlockedSet.has(String(i.id))) {
              i.deleted = true;
              i.deletedAt = Date.now();
              i.updatedAt = Date.now();
            }
          });
          showToast(`Moved ${unlockedSet.size} item(s) to Trash${lockedCount > 0 ? ` (${lockedCount} locked skipped)` : ''}`, lockedCount > 0 ? 'warning' : 'success');
        }
        state.selectedItemIds.clear();
        renderVault();
        await saveVaultToGitHub();
      });
    }

    if (btnMove && moveFlyout) {
      btnMove.addEventListener('click', (e) => {
        e.stopPropagation();
        const isHidden = moveFlyout.classList.contains('hidden');
        if (!isHidden) {
          moveFlyout.classList.add('hidden');
          return;
        }

        // Render category options
        const categories = [
          { id: 'login', name: 'Logins', icon: 'fa-key' },
          { id: 'card', name: 'Debit / Credit Cards', icon: 'fa-credit-card' },
          { id: 'bank', name: 'Bank Accounts', icon: 'fa-building-columns' },
          { id: 'note', name: 'Secure Notes', icon: 'fa-note-sticky' },
          ...(state.customCategories || [])
        ];

        moveFlyout.innerHTML = categories.map(cat => `
          <button type="button" class="bulk-move-item" data-cat="${escapeHtml(cat.id)}">
            ${renderIconGlyphHtml(cat.icon || 'fa-folder', `color:${escapeHtml(cat.color || 'var(--text-muted)')};`)}
            <span>${escapeHtml(cat.name)}</span>
          </button>
        `).join('');

        moveFlyout.querySelectorAll('.bulk-move-item').forEach(b => {
          b.addEventListener('click', async (evt) => {
            evt.stopPropagation();
            const targetCat = b.dataset.cat;
            let movedCount = 0;
            let lockedSkipCount = 0;
            state.vaultItems.forEach(i => {
              if (state.selectedItemIds.has(i.id)) {
                if (i.locked) {
                  lockedSkipCount++;
                } else {
                  i.type = targetCat;
                  i.updatedAt = Date.now();
                  movedCount++;
                }
              }
            });
            moveFlyout.classList.add('hidden');
            if (movedCount === 0) {
              showToast('Selected page(s) are locked — unlock first to move', 'warning');
              return;
            }
            showToast(`Moved ${movedCount} item(s)${lockedSkipCount > 0 ? ` (${lockedSkipCount} locked skipped)` : ''}`, lockedSkipCount > 0 ? 'warning' : 'success');
            state.selectedItemIds.clear();
            renderVault();
            await saveVaultToGitHub();
          });
        });

        moveFlyout.style.left = '0';
        moveFlyout.style.right = 'auto';
        moveFlyout.style.top = 'calc(100% + 6px)';
        moveFlyout.style.bottom = 'auto';
        moveFlyout.classList.remove('hidden');

        const flyRect = moveFlyout.getBoundingClientRect();
        if (flyRect.right > window.innerWidth - 12) {
          moveFlyout.style.left = 'auto';
          moveFlyout.style.right = '0';
          const recheck = moveFlyout.getBoundingClientRect();
          if (recheck.left < 12) {
            moveFlyout.style.right = `${recheck.left - 12}px`;
          }
        }
        if (flyRect.bottom > window.innerHeight - 12) {
          const btnRect = btnMove.getBoundingClientRect();
          if (btnRect.top > window.innerHeight - btnRect.bottom) {
            moveFlyout.style.top = 'auto';
            moveFlyout.style.bottom = 'calc(100% + 6px)';
            moveFlyout.style.maxHeight = `${Math.max(120, btnRect.top - 16)}px`;
          } else {
            moveFlyout.style.maxHeight = `${Math.max(120, window.innerHeight - btnRect.bottom - 16)}px`;
          }
        }
      });

      document.addEventListener('click', (e) => {
        if (!e.target.closest('#btn-bulk-move') && !e.target.closest('#bulk-move-flyout')) {
          moveFlyout.classList.add('hidden');
        }
      });
    }
  }

  // --- RENDER VAULT ITEMS ---
  async function renderVault() {
    window.renderVault = renderVault;
    const items = getFilteredAndSortedItems();
    updateCountsAndStats();
    updateBulkActionToolbar();

    if (DOM.vaultStatsGrid) {
      if ((!state.currentCategory || state.currentCategory === 'all') && !state.searchQuery && !state.selectedTag) {
        DOM.vaultStatsGrid.style.display = '';
      } else {
        DOM.vaultStatsGrid.style.display = 'none';
      }
    }

    if (!DOM.itemsContainer) return;
    DOM.itemsContainer.innerHTML = '';

    if (items.length === 0) {
      DOM.itemsContainer.classList.add('hidden');
      if (DOM.emptyState) {
        const emptyTitleEl = DOM.emptyState.querySelector('h3');
        const emptyDescEl = DOM.emptyState.querySelector('p');
        const cat = state.currentCategory || 'all';
        const hasFilter = !!((state.searchQuery || '').trim() || state.selectedTag);
        let hideEmptyAdd = false;
        if (hasFilter) {
          if (emptyTitleEl) emptyTitleEl.textContent = 'No Matching Items Found';
          if (emptyDescEl) emptyDescEl.textContent = 'Try clearing your search query or selected label filter.';
          hideEmptyAdd = true;
        } else if (cat === 'trash') {
          if (emptyTitleEl) emptyTitleEl.textContent = 'Trash Is Empty';
          if (emptyDescEl) emptyDescEl.textContent = 'Deleted items are kept here for 30 days before permanent removal.';
          hideEmptyAdd = true;
        } else if (cat === 'archive') {
          if (emptyTitleEl) emptyTitleEl.textContent = 'Archive Is Empty';
          if (emptyDescEl) emptyDescEl.textContent = 'Archived items stay safely stored here out of your active vault.';
          hideEmptyAdd = true;
        } else if (cat === 'favorite') {
          if (emptyTitleEl) emptyTitleEl.textContent = 'No Starred Favorites Yet';
          if (emptyDescEl) emptyDescEl.textContent = 'Pin important items to keep them quickly accessible at the top.';
          hideEmptyAdd = true;
        } else {
          if (emptyTitleEl) emptyTitleEl.textContent = 'No Items Found';
          if (emptyDescEl) emptyDescEl.textContent = 'Your vault is empty in this category or no search matches were found.';
        }
        if (DOM.btnEmptyAdd) DOM.btnEmptyAdd.classList.toggle('hidden', hideEmptyAdd);
        DOM.emptyState.classList.remove('hidden');
      }
      return;
    }

    DOM.itemsContainer.classList.remove('hidden');
    if (DOM.emptyState) DOM.emptyState.classList.add('hidden');

    if (state.currentViewMode === 'list') {
      DOM.itemsContainer.classList.add('list-view');
      DOM.itemsContainer.classList.remove('table-view');
    } else if (state.currentViewMode === 'table') {
      DOM.itemsContainer.classList.remove('list-view');
      DOM.itemsContainer.classList.add('table-view');
    } else {
      DOM.itemsContainer.classList.remove('list-view', 'table-view');
    }

    const fragment = document.createDocumentFragment();

    // Trash warning banner
    if (state.currentCategory === 'trash') {
      const banner = document.createElement('div');
      banner.style.cssText = `
        grid-column: 1 / -1;
        display: flex;
        align-items: center;
        gap: 0.85rem;
        padding: 0.85rem 1.1rem;
        border-radius: 12px;
        background: rgba(245,158,11,0.1);
        border: 1px solid rgba(245,158,11,0.3);
        color: #f59e0b;
        font-size: 0.85rem;
        margin-bottom: 0.65rem;
      `;
      banner.innerHTML = `
        <i class="fa-solid fa-triangle-exclamation" style="font-size:1.1rem; flex-shrink:0;"></i>
        <span>
          <strong>Items in Trash are permanently deleted after 30 days.</strong>
          Restore items before the deadline to keep them.
        </span>
      `;
      fragment.appendChild(banner);
    }

    if (state.currentViewMode === 'table') {
      fragment.appendChild(createVaultDatabaseTable(items));
      DOM.itemsContainer.appendChild(fragment);
      return;
    }

    const cards = await Promise.all(items.map(item => createItemCard(item)));
    cards.forEach(card => fragment.appendChild(card));
    DOM.itemsContainer.appendChild(fragment);
  }

  function createVaultDatabaseTable(items) {
    const reuseMap = {};
    (state.vaultItems || []).forEach(v => {
      if (v && !v.deleted && !v.archived && v.password && v.password.trim()) {
        reuseMap[v.password] = (reuseMap[v.password] || 0) + 1;
      }
    });

    const childCountMap = {};
    const itemById = new Map();
    (state.vaultItems || []).forEach(v => {
      if (v && v.id !== undefined && v.id !== null) {
        itemById.set(String(v.id), v);
        if (v.parentId && !v.deleted) {
          const pKey = String(v.parentId);
          childCountMap[pKey] = (childCountMap[pKey] || 0) + 1;
        }
      }
    });

    const wrap = document.createElement('div');
    wrap.className = 'vault-table-wrap';
    const visibleAllSelected = items.length > 0 && items.every(i => state.selectedItemIds.has(i.id));

    const rowsHtml = items.map(item => {
      const accountVal = item.username || item.email || item.mobile || item.bankname || item.accountno || '';
      const secretVal = item.password || item.pin || item.cvv || '';
      const safeUrl = normalizeExternalUrl(item.url);
      const displayHost = safeUrl ? safeUrl.replace(/^https?:\/\//i, '').replace(/\/$/, '') : '';
      const isSelected = state.selectedItemIds.has(item.id);

      const st = item.password ? Generator.calculateStrength(item.password) : null;
      const isWeak = st && (st.score === 'weak' || st.score === 'fair');
      const reuseCount = (item.password && reuseMap[item.password] > 1) ? reuseMap[item.password] : 0;
      const isOutdated = isItemPasswordOutdated(item);

      const statusBadges = [];
      if (isWeak) statusBadges.push('<span class="badge-pill audit-pill-weak">Weak</span>');
      if (reuseCount > 1) statusBadges.push(`<span class="badge-pill audit-pill-reused">Reused ×${reuseCount}</span>`);
      if (isOutdated) statusBadges.push('<span class="badge-pill audit-pill-outdated">Outdated</span>');
      if (statusBadges.length === 0 && item.password) {
        statusBadges.push(`<span class="strength-text">${escapeHtml(st.text)}</span>`);
      }

      const tagsList = Array.isArray(item.tags) ? item.tags : [];
      const tagsHtml = tagsList.map(tag => `<button type="button" class="${getTagBadgeClass(tag, state.selectedTag === tag ? 'active' : '')}" data-tag="${escapeHtml(tag)}">#${escapeHtml(tag)}</button>`).join('');

      const parentItem = item.parentId ? itemById.get(String(item.parentId)) : null;
      const childCount = childCountMap[String(item.id)] || 0;
      const linkCount = getItemTotalLinksCount(item);
      const subParts = [];
      if (parentItem && !parentItem.deleted) subParts.push(`↳ in ${parentItem.title}`);
      if (childCount > 0) subParts.push(`${childCount} sub-page${childCount > 1 ? 's' : ''}`);
      if (linkCount > 0) subParts.push(`${linkCount} link${linkCount > 1 ? 's' : ''}`);
      const subText = subParts.length > 0 ? subParts.join(' · ') : getItemCategoryDisplayName(item.type);

      return `
        <tr class="vault-db-row${isSelected ? ' selected' : ''}" data-item-id="${escapeHtml(item.id)}">
          <td class="vault-table-check-col">
            <input type="checkbox" class="vault-table-cb" data-item-id="${escapeHtml(item.id)}" ${isSelected ? 'checked' : ''} aria-label="Select ${escapeHtml(item.title)}">
          </td>
          <td>
            <button type="button" class="vault-table-title-btn btn-table-preview" data-item-id="${escapeHtml(item.id)}">
              <span class="vault-table-icon">${getIconHtml(item)}</span>
              <span class="vault-table-title-meta">
                <span class="vault-table-title-text" style="display:inline-flex; align-items:center; gap:0.35rem;">${escapeHtml(item.title)}${item.locked ? '<i class="fa-solid fa-lock vault-table-lock-icon" title="Locked Page"></i>' : ''}</span>
                <span class="vault-table-submeta">${escapeHtml(subText)}</span>
              </span>
            </button>
          </td>
          <td>
            ${accountVal ? `
              <div class="vault-table-cell-flex">
                <span class="vault-table-ellipsis" title="${escapeHtml(accountVal)}">${escapeHtml(accountVal)}</span>
                <button type="button" class="vault-table-mini-btn btn-table-copy" data-val="${escapeHtml(accountVal)}" data-label="Account copied!" title="Copy Account">
                  <i class="fa-regular fa-copy"></i>
                </button>
              </div>
            ` : '<span style="color:var(--text-dim);">—</span>'}
          </td>
          <td>
            ${secretVal ? `
              <div class="vault-table-cell-flex">
                <span class="vault-table-secret" data-masked="true">••••••••</span>
                <button type="button" class="vault-table-mini-btn btn-table-eye" data-secret="${escapeHtml(secretVal)}" title="Show/Hide Password">
                  <i class="fa-regular fa-eye"></i>
                </button>
                <button type="button" class="vault-table-mini-btn btn-table-copy" data-val="${escapeHtml(secretVal)}" data-label="Code copied to clipboard!" title="Copy Secret">
                  <i class="fa-regular fa-copy"></i>
                </button>
              </div>
            ` : '<span style="color:var(--text-dim);">—</span>'}
          </td>
          <td>
            ${safeUrl ? `
              <div class="vault-table-cell-flex">
                <a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" class="vault-table-url-link" title="${escapeHtml(safeUrl)}">${escapeHtml(displayHost)}</a>
              </div>
            ` : '<span style="color:var(--text-dim);">—</span>'}
          </td>
          <td>
            <div class="vault-table-tags-wrap">
              ${tagsHtml}
              <button type="button" class="vault-table-mini-btn btn-table-label" data-item-id="${escapeHtml(item.id)}" title="Add Label">
                <i class="fa-solid fa-plus"></i>
              </button>
            </div>
          </td>
          <td>
            <div class="vault-table-status-wrap">${statusBadges.join('') || '<span style="color:var(--text-dim);">—</span>'}</div>
          </td>
          <td style="white-space:nowrap; color:var(--text-dim); font-size:0.78rem;">${escapeHtml(formatDate(item.updatedAt))}</td>
          <td>
            <div class="vault-table-actions">
              ${!item.deleted ? `
                <button type="button" class="vault-table-mini-btn btn-table-lock ${item.locked ? 'is-locked' : ''}" data-item-id="${escapeHtml(item.id)}" title="${item.locked ? 'Unlock Page' : 'Lock Page'}">
                  <i class="fa-solid fa-${item.locked ? 'lock' : 'lock-open'}"></i>
                </button>
              ` : ''}
              <button type="button" class="vault-table-mini-btn btn-table-edit" data-item-id="${escapeHtml(item.id)}" title="${item.locked ? 'View Read-Only (Locked)' : 'Edit Page'}">
                <i class="fa-solid fa-pen-to-square"></i>
              </button>
              <button type="button" class="vault-table-mini-btn btn-table-duplicate" data-item-id="${escapeHtml(item.id)}" title="Duplicate Page">
                <i class="fa-regular fa-clone"></i>
              </button>
              <button type="button" class="vault-table-mini-btn btn-table-share" data-item-id="${escapeHtml(item.id)}" title="Share Securely">
                <i class="fa-solid fa-share-nodes"></i>
              </button>
              ${item.deleted ? `
                <button type="button" class="vault-table-mini-btn btn-table-restore" data-item-id="${escapeHtml(item.id)}" title="Restore from Trash">
                  <i class="fa-solid fa-trash-can-arrow-up"></i>
                </button>
                <button type="button" class="vault-table-mini-btn btn-table-wipe text-danger" data-item-id="${escapeHtml(item.id)}" title="Delete Forever">
                  <i class="fa-solid fa-fire"></i>
                </button>
              ` : `
                <button type="button" class="vault-table-mini-btn btn-table-trash" data-item-id="${escapeHtml(item.id)}" title="Move to Trash">
                  <i class="fa-solid fa-trash"></i>
                </button>
              `}
            </div>
          </td>
        </tr>
      `;
    }).join('');

    wrap.innerHTML = `
      <table class="vault-db-table">
        <thead>
          <tr>
            <th class="vault-table-check-col">
              <input type="checkbox" id="table-select-all-cb" class="vault-table-cb" ${visibleAllSelected ? 'checked' : ''} aria-label="Select all visible items">
            </th>
            <th>
              <button type="button" class="vault-table-sort-btn ${state.sortBy === 'title' ? 'active' : ''}" data-table-sort="title">
                <span>Page</span><i class="fa-solid fa-arrow-down-a-z"></i>
              </button>
            </th>
            <th>Account</th>
            <th>Password</th>
            <th>Website</th>
            <th>Labels</th>
            <th>
              <button type="button" class="vault-table-sort-btn ${state.sortBy === 'strength' ? 'active' : ''}" data-table-sort="strength">
                <span>Security</span><i class="fa-solid fa-shield-halved"></i>
              </button>
            </th>
            <th>
              <button type="button" class="vault-table-sort-btn ${state.sortBy === 'updated' ? 'active' : ''}" data-table-sort="updated">
                <span>Updated</span><i class="fa-regular fa-clock"></i>
              </button>
            </th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    `;

    wrap.querySelector('#table-select-all-cb')?.addEventListener('change', (e) => {
      const check = !!e.target.checked;
      if (check) {
        items.forEach(i => state.selectedItemIds.add(i.id));
      } else {
        items.forEach(i => state.selectedItemIds.delete(i.id));
      }
      renderVault();
    });

    wrap.querySelectorAll('.vault-table-cb[data-item-id]').forEach(cb => {
      cb.addEventListener('change', (e) => {
        const target = items.find(i => String(i.id) === String(cb.dataset.itemId));
        if (!target) return;
        const row = cb.closest('.vault-db-row');
        if (e.target.checked) {
          state.selectedItemIds.add(target.id);
          row?.classList.add('selected');
        } else {
          state.selectedItemIds.delete(target.id);
          row?.classList.remove('selected');
        }
        updateBulkActionToolbar();
      });
    });

    wrap.querySelectorAll('[data-table-sort]').forEach(btn => {
      btn.addEventListener('click', () => {
        const mode = btn.dataset.tableSort;
        if (!mode) return;
        state.sortBy = mode;
        sessionStorage.setItem('cipher_sort_by', mode);
        if (DOM.sortSelect) {
          DOM.sortSelect.value = mode;
          DOM.sortSelect.dispatchEvent(new Event('change'));
        } else {
          renderVault();
        }
      });
    });

    wrap.querySelectorAll('.btn-table-lock').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        togglePageLock(btn.dataset.itemId);
      });
    });
    wrap.querySelectorAll('.btn-table-preview').forEach(btn => {
      btn.addEventListener('click', () => openPreviewModal(btn.dataset.itemId));
    });
    wrap.querySelectorAll('.btn-table-edit').forEach(btn => {
      btn.addEventListener('click', () => openEditModal(btn.dataset.itemId));
    });
    wrap.querySelectorAll('.btn-table-duplicate').forEach(btn => {
      btn.addEventListener('click', () => duplicateItem(btn.dataset.itemId));
    });
    wrap.querySelectorAll('.btn-table-share').forEach(btn => {
      btn.addEventListener('click', () => generateShareLink(btn.dataset.itemId));
    });
    wrap.querySelectorAll('.btn-table-trash').forEach(btn => {
      btn.addEventListener('click', () => moveToTrash(btn.dataset.itemId));
    });
    wrap.querySelectorAll('.btn-table-restore').forEach(btn => {
      btn.addEventListener('click', () => restoreFromTrash(btn.dataset.itemId));
    });
    wrap.querySelectorAll('.btn-table-wipe').forEach(btn => {
      btn.addEventListener('click', () => deleteItem(btn.dataset.itemId));
    });
    wrap.querySelectorAll('.btn-table-label').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        openQuickLabelPopover(btn.dataset.itemId, btn);
      });
    });
    wrap.querySelectorAll('.btn-table-copy').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(btn.dataset.val, btn.dataset.label || 'Copied!', btn);
      });
    });
    wrap.querySelectorAll('.btn-table-eye').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const secretSpan = btn.closest('td')?.querySelector('.vault-table-secret');
        if (!secretSpan) return;
        const isMasked = secretSpan.dataset.masked !== 'false';
        secretSpan.textContent = isMasked ? (btn.dataset.secret || '') : '••••••••';
        secretSpan.dataset.masked = isMasked ? 'false' : 'true';
        const ic = btn.querySelector('i');
        if (ic) ic.className = isMasked ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
      });
    });
    wrap.querySelectorAll('.tag-badge[data-tag]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const tag = btn.dataset.tag;
        pushNavSnapshot();
        state.selectedTag = state.selectedTag === tag ? null : tag;
        if (state.selectedTag) sessionStorage.setItem('cipher_active_tag', state.selectedTag);
        else sessionStorage.removeItem('cipher_active_tag');
        setSidebarActiveForState('view-vault');
        renderVault();
      });
    });

    return wrap;
  }

  async function createItemCard(item) {
    const card = document.createElement('div');
    card.className = 'item-card glass-panel' + (state.selectedItemIds.has(item.id) ? ' selected' : '');
    card.dataset.id = item.id;
    
    if (!state.searchQuery) {
      card.setAttribute('draggable', 'true');
      
      // Desktop HTML5 Drag & Drop
      card.addEventListener('dragstart', (e) => {
        if (e.target.closest('button, a, input, select, .card-dropdown-wrapper')) {
          e.preventDefault();
          return;
        }
        card.dataset.isDragging = 'true';
        card.classList.add('dragging');
        window._draggedCardElement = card;
        if (e.dataTransfer) {
          e.dataTransfer.setData('text/plain', String(item.id));
          e.dataTransfer.effectAllowed = 'move';
        }
      });
      
      card.addEventListener('dragend', (e) => {
        card.classList.remove('dragging');
        DragAutoScroller.stop();
        window._draggedCardElement = null;
        document.querySelectorAll('.item-card').forEach(c => c.classList.remove('drag-over'));
        setTimeout(() => { delete card.dataset.isDragging; }, 150);
      });
      
      card.addEventListener('dragover', (e) => {
        e.preventDefault();
        if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
        card.classList.add('drag-over');
        DragAutoScroller.update(e.clientY, card);
      });
      
      card.addEventListener('dragleave', (e) => {
        if (!card.contains(e.relatedTarget)) {
          card.classList.remove('drag-over');
        }
      });
      
      card.addEventListener('drop', (e) => {
        e.preventDefault();
        DragAutoScroller.stop();
        window._draggedCardElement = null;
        card.classList.remove('drag-over');
        const draggedId = e.dataTransfer ? e.dataTransfer.getData('text/plain') : '';
        if (draggedId && draggedId !== String(item.id)) {
          handleDropReorder(draggedId, String(item.id));
        }
      });

      // Mobile / Touch Drag & Drop (Super Smooth)
      let touchTimer = null;
      let touchDragged = false;
      let touchCurrentTarget = null;
      let startX = 0;
      let startY = 0;

      card.addEventListener('touchstart', (e) => {
        if (e.touches.length > 1 || e.target.closest('button, a, input, select, .card-dropdown-wrapper')) return;

        const touch = e.touches[0];
        startX = touch.clientX;
        startY = touch.clientY;

        touchTimer = setTimeout(() => {
          touchDragged = true;
          card.classList.add('dragging');
          if (navigator.vibrate) navigator.vibrate(30);
        }, 140);
      }, { passive: true });

      card.addEventListener('touchmove', (e) => {
        const touch = e.touches[0];
        
        if (!touchDragged) {
          const dist = Math.hypot(touch.clientX - startX, touch.clientY - startY);
          if (dist > 12) {
            clearTimeout(touchTimer); // Quick scroll gesture detected
          }
          return;
        }

        if (e.cancelable) e.preventDefault();

        DragAutoScroller.update(touch.clientY, card);
        const elem = document.elementFromPoint(touch.clientX, touch.clientY);
        if (elem) {
          const targetCard = elem.closest('.item-card');
          document.querySelectorAll('.item-card').forEach(c => {
            if (c !== card && c === targetCard) {
              c.classList.add('drag-over');
              touchCurrentTarget = c;
            } else {
              c.classList.remove('drag-over');
            }
          });
        }
      }, { passive: false });

      card.addEventListener('touchend', () => {
        clearTimeout(touchTimer);
        DragAutoScroller.stop();
        if (touchDragged) {
          card.classList.remove('dragging');
          document.querySelectorAll('.item-card').forEach(c => c.classList.remove('drag-over'));

          if (touchCurrentTarget && touchCurrentTarget !== card) {
            const targetId = touchCurrentTarget.dataset.id;
            if (targetId) {
              handleDropReorder(String(item.id), String(targetId));
            }
          }
        }
        touchDragged = false;
        touchCurrentTarget = null;
      });

      card.addEventListener('touchcancel', () => {
        clearTimeout(touchTimer);
        card.classList.remove('dragging');
        document.querySelectorAll('.item-card').forEach(c => c.classList.remove('drag-over'));
        touchDragged = false;
        touchCurrentTarget = null;
      });
    }

    let iconHtml = getIconHtml(item);

    let maskedCardSub = '';
    if (item.cardnumber) {
      const digits = String(item.cardnumber).replace(/\s+/g, '');
      maskedCardSub = digits.length >= 4 ? `•••• •••• •••• ${digits.slice(-4)}` : '•••• ••••';
    }
    let subText = [item.username, item.email].filter(Boolean).join(' • ') || maskedCardSub || item.accountno || item.bankname || 'Secure Item';
    let displayPass = item.password ? '••••••••••••' : (item.cvv ? '•••' : (item.pin ? '••••' : 'Encrypted Data'));
    const copySecretLabel = item.password ? 'Copy Password' : (item.pin ? 'Copy PIN' : (item.cvv ? 'Copy CVV' : 'Copy Secret'));

    let totpHtml = '';
    if (item.totp) {
      const totpData = await TOTPEngine.generateTOTP(item.totp);
      const codeDisplay = totpData ? totpData.code : '------';
      const rawCode = totpData ? totpData.rawCode : '';
      const pctLeft = totpData ? totpData.percentLeft : 100;
      const secLeft = totpData ? totpData.secondsLeft : 30;

      totpHtml = `
        <div class="totp-box" data-totp-secret="${escapeHtml(item.totp)}">
          <div class="totp-header">
            <span><i class="fa-solid fa-shield-halved"></i> 2FA Code</span>
            <span class="totp-sec-countdown">${secLeft}s</span>
          </div>
          <div class="totp-code-row">
            <span class="totp-code-display">${codeDisplay}</span>
            <button type="button" class="btn-icon btn-copy-totp-card" data-val="${rawCode}" title="Copy 2FA Code">
              <i class="fa-regular fa-copy"></i>
            </button>
          </div>
          <div class="totp-progress-bg">
            <div class="totp-progress-fill" style="width:${pctLeft}%;"></div>
          </div>
        </div>
      `;
    }

    let tagsHtml = `<div style="display:flex; align-items:center; flex-wrap:wrap; gap:0.3rem; margin-top:0.2rem;">`;
    if (item.tags && item.tags.length > 0) {
      tagsHtml += item.tags.map(t => `<span class="${getTagBadgeClass(t, state.selectedTag === t ? 'active' : '')}" data-tag="${escapeHtml(t)}">#${escapeHtml(t)}</span>`).join('');
    }
    if (!item.deleted) {
      tagsHtml += `<button type="button" class="btn-quick-tag-trigger btn-card-add-label" title="Quick Manage Labels"><i class="fa-solid fa-plus"></i><span>Label</span></button>`;
    }
    tagsHtml += `</div>`;


    const isLoginOrCustom = (item.type === 'login' || !['card', 'bank', 'note'].includes(item.type));
    const linkCount = getItemTotalLinksCount(item);
    const parentItem = item.parentId
      ? (state.vaultItems || []).find(v => String(v.id) === String(item.parentId) && !v.deleted)
      : null;

    card.innerHTML = `
      <div class="item-header">
        <div class="item-card-checkbox" title="Select Item">
          <i class="fa-solid fa-check"></i>
        </div>
        <div class="item-favicon" style="cursor:pointer;" title="Click to View Details">${iconHtml}</div>
        <div class="item-title-block" style="cursor:pointer;" title="Click to View Details">
          <div class="item-title" style="display:flex; align-items:center; gap:0.35rem; flex-wrap:wrap;">
            <span>${escapeHtml(item.title)}</span>
            ${item.favorite ? '<button type="button" class="btn-card-star-inline" title="Unpin from Top" aria-label="Unpin from Top"><i class="fa-solid fa-star"></i></button>' : ''}
            ${item.locked ? '<i class="fa-solid fa-lock card-lock-icon" title="Page Locked (Read-Only)"></i>' : ''}
            ${parentItem ? `<span class="card-parent-pill" title="Sub-page in ${escapeHtml(parentItem.title)}">↳ ${escapeHtml(parentItem.title)}</span>` : ''}
          </div>
          <div class="item-sub">${escapeHtml(subText)}</div>
        </div>
        <div class="card-dropdown-wrapper">
          <button type="button" class="btn-icon btn-card-menu" title="More Actions">
            <i class="fa-solid fa-ellipsis-vertical"></i>
          </button>
          <div class="card-dropdown-menu hidden">
            <div class="card-menu-main-panel">
              ${item.deleted ? `
                <button type="button" class="dropdown-item btn-restore"><i class="fa-solid fa-rotate-left"></i> Restore Item</button>
                <div class="dropdown-divider"></div>
                <button type="button" class="dropdown-item btn-wipe text-danger"><i class="fa-solid fa-fire"></i> Delete Forever</button>
              ` : `
                <button type="button" class="dropdown-item btn-star ${item.favorite ? 'active' : ''}">
                  <i class="fa-${item.favorite ? 'solid' : 'regular'} fa-star"></i>
                  <span>${item.favorite ? 'Unpin from Top' : 'Pin to Top'}</span>
                </button>
                <button type="button" class="dropdown-item btn-lock-toggle ${item.locked ? 'active' : ''}">
                  <i class="fa-solid fa-${item.locked ? 'lock-open' : 'lock'}"></i>
                  <span>${item.locked ? 'Unlock Page' : 'Lock Page'}</span>
                </button>
                <button type="button" class="dropdown-item btn-manage-labels">
                  <i class="fa-solid fa-tags"></i>
                  <span>Manage Labels</span>
                </button>
                <button type="button" class="dropdown-item btn-edit">
                  <i class="fa-solid fa-pen-to-square"></i>
                  <span>${item.locked ? 'View Read-Only' : 'Edit Item'}</span>
                </button>
                <button type="button" class="dropdown-item btn-duplicate">
                  <i class="fa-regular fa-clone"></i>
                  <span>Duplicate Item</span>
                </button>
                <button type="button" class="dropdown-item btn-move-item">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="width:14px; height:14px; flex-shrink:0;">
                    <path d="M5 19V9a2 2 0 0 1 2-2h12"></path>
                    <polyline points="15 3 19 7 15 11"></polyline>
                  </svg>
                  <span>Move to</span>
                </button>
                <button type="button" class="dropdown-item btn-share">
                  <i class="fa-solid fa-share-nodes"></i>
                  <span>Share Securely</span>
                </button>
                ${(isLoginOrCustom || item.username) && item.username ? `<button type="button" class="dropdown-item btn-copy-username" data-val="${escapeHtml(item.username)}"><i class="fa-regular fa-copy"></i> Copy Username</button>` : ''}
                ${(isLoginOrCustom || item.url) && item.url ? `<button type="button" class="dropdown-item btn-launch-url" data-val="${escapeHtml(item.url)}"><i class="fa-solid fa-arrow-up-right-from-square"></i> Launch URL</button>` : ''}
                <div class="dropdown-divider"></div>
                <button type="button" class="dropdown-item btn-archive">
                  <i class="fa-solid fa-box-archive"></i>
                  <span>${item.archived ? 'Unarchive Item' : 'Archive Item'}</span>
                </button>
                <button type="button" class="dropdown-item btn-delete text-danger">
                  <i class="fa-solid fa-trash"></i>
                  <span>Move to Trash</span>
                </button>
              `}
            </div>

            <!-- INLINE NOTION MOVE TO SUBMENU PANEL -->
            <div class="card-menu-move-panel hidden" style="width: 185px; padding: 0.15rem;">
              <div style="display:flex; align-items:center; justify-content:space-between; padding: 0.15rem 0.2rem 0.35rem 0.2rem; border-bottom: 1px solid rgba(255,255,255,0.08); margin-bottom: 0.35rem;">
                <button type="button" class="btn-move-back-panel" style="background:transparent; border:none; color:var(--text-muted); cursor:pointer; font-size:0.78rem; font-weight:600; display:flex; align-items:center; gap:0.35rem; font-family:inherit; padding:0;">
                  <i class="fa-solid fa-arrow-left"></i>
                  <span>Move to</span>
                </button>
              </div>

              <!-- Search Bar -->
              <div style="display:flex; align-items:center; gap:0.35rem; background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.12); border-radius:5px; padding:0.2rem 0.45rem; height:24px; box-sizing:border-box; margin-bottom:0.35rem;">
                <i class="fa-solid fa-magnifying-glass" style="font-size:0.7rem; color:var(--text-dim);"></i>
                <input type="text" class="card-move-search-input" placeholder="Move to..." style="background:transparent; border:none; color:var(--text-main); font-size:0.75rem; outline:none; width:100%; font-family:inherit; height:100%;">
              </div>

              <!-- Dynamic Categories Options List -->
              <div class="card-move-options-list" style="max-height: 180px; overflow-y: auto; display: flex; flex-direction: column; gap: 0.15rem; padding-right: 0.1rem;">
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="item-body" title="Click to View Details">
        ${item.type === 'note' && item.notes ? `
          <div style="font-family:var(--font-mono); font-size:0.85rem; color:#f8fafc; line-height:1.5; white-space:pre-wrap; word-break:break-word; overflow-wrap:anywhere; max-height:85px; overflow:hidden; width:100%; flex: 1; min-width: 0;">${formatCardNoteSnippet(item.notes)}</div>
        ` : `
          <span class="item-pass-hidden" id="pass-text-${item.id}">${displayPass}</span>
          <div class="item-card-btns">
            ${item.password || item.pin || item.cvv ? `
              <button type="button" class="btn-icon btn-toggle-vis" data-id="${item.id}" title="Toggle Show/Hide">
                <i class="fa-regular fa-eye"></i>
              </button>
              <button type="button" class="btn-icon btn-copy-pass" data-id="${item.id}" title="${copySecretLabel}">
                <i class="fa-regular fa-copy"></i>
              </button>
            ` : ''}
            ${(isLoginOrCustom || item.url) && item.url && normalizeExternalUrl(item.url) ? `
              <a href="${escapeHtml(normalizeExternalUrl(item.url))}" target="_blank" rel="noopener noreferrer" class="btn-icon btn-card-ext-link" title="Open Link">
                <i class="fa-solid fa-arrow-up-right-from-square"></i>
              </a>
            ` : ''}
          </div>
        `}
      </div>

      ${totpHtml}
      ${tagsHtml}

      <div class="item-footer">
        <span>Updated ${formatDate(item.updatedAt)}</span>
        <div style="display:flex; align-items:center; gap:0.45rem;">
          ${linkCount > 0 ? `<button type="button" class="card-link-count" title="View ${linkCount} linked item(s) / backlink(s)"><i class="fa-solid fa-link"></i> ${linkCount}</button>` : ''}
          ${item.password ? `<span class="strength-text">${Generator.calculateStrength(item.password).text}</span>` : ''}
        </div>
      </div>
    `;

    const cb = card.querySelector('.item-card-checkbox');
    if (cb) {
      cb.addEventListener('click', (e) => {
        e.stopPropagation();
        if (state.selectedItemIds.has(item.id)) {
          state.selectedItemIds.delete(item.id);
          card.classList.remove('selected');
        } else {
          state.selectedItemIds.add(item.id);
          card.classList.add('selected');
        }
        updateBulkActionToolbar();
      });
    }

    card.querySelector('.item-favicon').addEventListener('click', (e) => { 
      e.stopPropagation(); 
      if (card.dataset.isDragging === 'true') return;
      openPreviewModal(item.id); 
    });
    card.querySelector('.item-title-block').addEventListener('click', (e) => { 
      e.stopPropagation(); 
      if (card.dataset.isDragging === 'true') return;
      openPreviewModal(item.id); 
    });
    card.querySelector('.item-body').addEventListener('click', (e) => {
      if (e.target.closest('.btn-toggle-vis') || e.target.closest('.btn-copy-pass') || e.target.closest('a')) return;
      if (card.dataset.isDragging === 'true') return;
      openPreviewModal(item.id);
    });

    const btnInlineStar = card.querySelector('.btn-card-star-inline');
    if (btnInlineStar) {
      btnInlineStar.addEventListener('click', (e) => {
        e.stopPropagation();
        toggleFavorite(item.id);
      });
    }

    card.querySelectorAll('.tag-badge').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const tag = btn.dataset.tag;
        pushNavSnapshot();
        state.selectedTag = state.selectedTag === tag ? null : tag;
        if (state.selectedTag) {
          sessionStorage.setItem('cipher_active_tag', state.selectedTag);
        } else {
          sessionStorage.removeItem('cipher_active_tag');
        }
        setSidebarActiveForState('view-vault');
        renderVault();
      });
    });

    const btnCardExtLink = card.querySelector('.btn-card-ext-link');
    if (btnCardExtLink) {
      btnCardExtLink.addEventListener('click', (e) => e.stopPropagation());
    }

    const btnCardAddLabel = card.querySelector('.btn-card-add-label');
    if (btnCardAddLabel) {
      btnCardAddLabel.addEventListener('click', (e) => {
        e.stopPropagation();
        openQuickLabelPopover(item.id, btnCardAddLabel);
      });
    }

    const btnCardLinkCount = card.querySelector('.card-link-count');
    if (btnCardLinkCount) {
      btnCardLinkCount.addEventListener('click', (e) => {
        e.stopPropagation();
        openPreviewModal(item.id, { scrollToRelations: true });
      });
    }

    const totpCopyBtn = card.querySelector('.btn-copy-totp-card');
    if (totpCopyBtn) {
      totpCopyBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(totpCopyBtn.dataset.val, '2FA Code copied!');
      });
    }

    const menuBtn = card.querySelector('.btn-card-menu');
    const menuDropdown = card.querySelector('.card-dropdown-menu');

    const mainPanel = card.querySelector('.card-menu-main-panel');
    const movePanel = card.querySelector('.card-menu-move-panel');
    const btnMoveBack = card.querySelector('.btn-move-back-panel');
    const moveSearchInput = card.querySelector('.card-move-search-input');

    const resetMenuPanels = () => {
      if (mainPanel) mainPanel.classList.remove('hidden');
      if (movePanel) movePanel.classList.add('hidden');
      if (moveSearchInput) moveSearchInput.value = '';
    };

    const positionCardMenu = () => {
      if (!menuBtn || !menuDropdown) return;
      menuDropdown.classList.remove('open-up');
      menuDropdown.style.position = 'fixed';
      menuDropdown.style.marginTop = '0';
      menuDropdown.style.marginBottom = '0';
      menuDropdown.style.right = 'auto';
      menuDropdown.style.bottom = 'auto';
      menuDropdown.style.left = '0px';
      menuDropdown.style.top = '0px';
      menuDropdown.style.maxHeight = '';
      menuDropdown.style.zIndex = '10005';

      const anchorRect = menuBtn.getBoundingClientRect();
      const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
      const topBound = (headerRect ? headerRect.bottom : 0) + 8;
      const bottomBound = window.innerHeight - 10;

      const menuW = Math.min(menuDropdown.offsetWidth || 180, window.innerWidth - 20);
      const naturalH = Math.min(340, menuDropdown.scrollHeight || 220);

      const spaceBelow = Math.max(0, bottomBound - anchorRect.bottom - 6);
      const spaceAbove = Math.max(0, anchorRect.top - topBound - 6);

      if (naturalH <= spaceBelow || spaceBelow >= spaceAbove) {
        const avail = Math.max(110, Math.min(340, spaceBelow));
        menuDropdown.style.top = `${Math.round(anchorRect.bottom + 6)}px`;
        menuDropdown.style.maxHeight = `${Math.round(avail)}px`;
      } else {
        const avail = Math.max(110, Math.min(340, spaceAbove));
        const finalH = Math.min(naturalH, avail);
        menuDropdown.style.top = `${Math.round(Math.max(topBound, anchorRect.top - finalH - 6))}px`;
        menuDropdown.style.maxHeight = `${Math.round(avail)}px`;
      }

      let left = anchorRect.right - menuW;
      if (left < 10) left = Math.max(10, anchorRect.left);
      if (left + menuW > window.innerWidth - 10) {
        left = Math.max(10, window.innerWidth - menuW - 10);
      }
      menuDropdown.style.left = `${Math.round(left)}px`;
    };

    if (menuBtn && menuDropdown) {
      menuBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        document.querySelectorAll('.card-dropdown-menu').forEach(m => {
          if (m !== menuDropdown) {
            m.classList.add('hidden');
            const parentCard = m.closest('.item-card');
            if (parentCard) parentCard.classList.remove('dropdown-open');
          }
        });
        resetMenuPanels();
        const isHidden = menuDropdown.classList.toggle('hidden');
        const parentCard = card;
        if (parentCard) {
          if (!isHidden) {
            parentCard.classList.add('dropdown-open');
            positionCardMenu();
          } else {
            parentCard.classList.remove('dropdown-open');
          }
        }
      });
    }

    const btnStar = card.querySelector('.btn-star');
    if (btnStar) {
      btnStar.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        toggleFavorite(item.id);
      });
    }

    const btnLockToggle = card.querySelector('.btn-lock-toggle');
    if (btnLockToggle) {
      btnLockToggle.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        card.classList.remove('dropdown-open');
        togglePageLock(item.id);
      });
    }

    const btnManageLabels = card.querySelector('.btn-manage-labels');
    if (btnManageLabels) {
      btnManageLabels.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        card.classList.remove('dropdown-open');
        const anchorEl = card.querySelector('.btn-card-add-label') || card.querySelector('.btn-card-menu') || card;
        openQuickLabelPopover(item.id, anchorEl);
      });
    }

    const btnEdit = card.querySelector('.btn-edit');
    if (btnEdit) {
      btnEdit.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        openEditModal(item.id);
      });
    }

    const btnDuplicate = card.querySelector('.btn-duplicate');
    if (btnDuplicate) {
      btnDuplicate.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        card.classList.remove('dropdown-open');
        duplicateItem(item.id, { openAfter: false });
      });
    }

    const btnMoveItem = card.querySelector('.btn-move-item');
    if (btnMoveItem && mainPanel && movePanel) {
      btnMoveItem.addEventListener('click', (e) => {
        e.stopPropagation();
        mainPanel.classList.add('hidden');
        movePanel.classList.remove('hidden');
        renderInlineCardMoveOptions(item, movePanel);
        positionCardMenu();
        if (moveSearchInput) {
          moveSearchInput.value = '';
          setTimeout(() => moveSearchInput.focus({ preventScroll: true }), 50);
        }
      });
    }

    if (btnMoveBack && mainPanel && movePanel) {
      btnMoveBack.addEventListener('click', (e) => {
        e.stopPropagation();
        resetMenuPanels();
        positionCardMenu();
      });
    }

    if (moveSearchInput && movePanel) {
      moveSearchInput.addEventListener('input', (e) => {
        renderInlineCardMoveOptions(item, movePanel, e.target.value);
      });
      moveSearchInput.addEventListener('click', (e) => e.stopPropagation());
    }

    const btnShare = card.querySelector('.btn-share');
    if (btnShare) {
      btnShare.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        generateShareLink(item.id);
      });
    }

    const btnDel = card.querySelector('.btn-delete');
    if (btnDel) {
      btnDel.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        moveToTrash(item.id);
      });
    }

    const btnArchive = card.querySelector('.btn-archive');
    if (btnArchive) {
      btnArchive.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        toggleArchive(item.id);
      });
    }

    const btnRestore = card.querySelector('.btn-restore');
    if (btnRestore) {
      btnRestore.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        restoreFromTrash(item.id);
      });
    }

    const btnWipe = card.querySelector('.btn-wipe');
    if (btnWipe) {
      btnWipe.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        deleteItem(item.id);
      });
    }

    const btnCopyUser = card.querySelector('.btn-copy-username');
    if (btnCopyUser) {
      btnCopyUser.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        copyToClipboard(btnCopyUser.dataset.val, 'Username copied!');
      });
    }

    const btnLaunch = card.querySelector('.btn-launch-url');
    if (btnLaunch) {
      btnLaunch.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        const safeHref = normalizeExternalUrl(btnLaunch.dataset.val);
        if (safeHref) {
          window.open(safeHref, '_blank', 'noopener,noreferrer');
        } else {
          showToast('Invalid website URL', 'warning');
        }
      });
    }

    const secretVal = item.password || item.pin || item.cvv;
    if (secretVal) {
      const copyBtn = card.querySelector('.btn-copy-pass');
      if (copyBtn) {
        copyBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          copyToClipboard(secretVal, 'Copied to clipboard!');
        });
      }
      
      const toggleVisBtn = card.querySelector('.btn-toggle-vis');
      if (toggleVisBtn) {
        let isVis = false;
        toggleVisBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          isVis = !isVis;
          const targetSpan = document.getElementById(`pass-text-${item.id}`);
          if (targetSpan) targetSpan.textContent = isVis ? secretVal : '••••••••••••';
          const icon = toggleVisBtn.querySelector('i');
          if (icon) icon.className = isVis ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
        });
      }
    }

    return card;
  }

  function getFilteredAndSortedItems() {
    let items = [...state.vaultItems];

    const cat = state.currentCategory;
    const isTrash = (cat === 'trash');
    const isArchive = (cat === 'archive');

    items = items.filter(item => {
      // Trash view logic
      if (isTrash) return item.deleted === true;
      if (item.deleted === true) return false;

      // Archive view logic
      if (isArchive) return item.archived === true;
      if (item.archived === true && cat !== 'favorite' && !state.selectedTag) return false;

      // Other category logic
      if (cat === 'favorite') return item.favorite === true;
      if (cat !== 'all' && cat !== 'trash' && cat !== 'archive') return item.type === cat;
      
      return true;
    });

    if (state.selectedTag) {
      items = items.filter(i => i.tags && i.tags.includes(state.selectedTag));
    }

    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      items = items.filter(i => 
        (i.title && i.title.toLowerCase().includes(q)) ||
        (i.username && i.username.toLowerCase().includes(q)) ||
        (i.email && i.email.toLowerCase().includes(q)) ||
        (i.mobile && i.mobile.toLowerCase().includes(q)) ||
        (i.bankname && i.bankname.toLowerCase().includes(q)) ||
        (i.accountno && i.accountno.toLowerCase().includes(q)) ||
        (i.url && i.url.toLowerCase().includes(q)) ||
        (i.customFields && i.customFields.some(cf => 
          (cf.label && cf.label.toLowerCase().includes(q)) || 
          (cf.value && cf.value.toLowerCase().includes(q))
        )) ||
        (i.notes && i.notes.toLowerCase().includes(q)) ||
        (Array.isArray(i.blocks) && i.blocks.some(b =>
          b && b.type !== 'secret' && (
            (b.content && b.content.toLowerCase().includes(q)) ||
            (b.title && b.title.toLowerCase().includes(q))
          )
        )) ||
        (i.tags && i.tags.some(t => t.toLowerCase().includes(q))) ||
        (Array.isArray(i.linkedIds) && i.linkedIds.some(lid => {
          const tItem = state.vaultItems.find(v => String(v.id) === String(lid));
          return tItem && tItem.title && tItem.title.toLowerCase().includes(q);
        }))
      );
    }

    items.sort((a, b) => {
      if (state.sortBy === 'custom') {
        let viewKey = 'all';
        if (state.selectedTag) {
          viewKey = 'label:' + state.selectedTag;
        } else if (state.currentCategory !== 'all') {
          viewKey = 'category:' + state.currentCategory;
        }
        const orderList = (state.customOrders && state.customOrders[viewKey]) ? state.customOrders[viewKey] : [];
        let idxA = orderList.indexOf(String(a.id));
        let idxB = orderList.indexOf(String(b.id));
        if (idxA === -1) idxA = 999999;
        if (idxB === -1) idxB = 999999;
        
        if (idxA !== idxB) return idxA - idxB;
        // fallback to created date if not found in custom order
        return getTimeVal(b.createdAt) - getTimeVal(a.createdAt);
      }
      if (state.sortBy === 'title') return (a.title || '').localeCompare(b.title || '');
      if (state.sortBy === 'created') return getTimeVal(b.createdAt) - getTimeVal(a.createdAt);
      if (state.sortBy === 'strength') {
        const strA = a.password ? Generator.calculateStrength(a.password).entropy : 0;
        const strB = b.password ? Generator.calculateStrength(b.password).entropy : 0;
        return strB - strA;
      }
      return getTimeVal(b.updatedAt) - getTimeVal(a.updatedAt);
    });

    return items;
  }

  function updateCountsAndStats() {
    const all = state.vaultItems;
    const notDeleted = state.vaultItems.filter(i => !i.deleted);
    const countAll = notDeleted.filter(i => !i.archived).length;
    const countLogin = notDeleted.filter(i => !i.archived && i.type === 'login').length;
    const countCard = notDeleted.filter(i => !i.archived && i.type === 'card').length;
    const countBank = notDeleted.filter(i => !i.archived && i.type === 'bank').length;
    const countNote = notDeleted.filter(i => !i.archived && i.type === 'note').length;
    const countFav = notDeleted.filter(i => !i.archived && i.favorite).length;
    const countArchive = notDeleted.filter(i => i.archived).length;
    const countTrash = state.vaultItems.filter(i => i.deleted).length;

    if (DOM.countAll) DOM.countAll.textContent = countAll;
    if (DOM.countLogin) DOM.countLogin.textContent = countLogin;
    if (DOM.countCard) DOM.countCard.textContent = countCard;
    if (DOM.countBank) DOM.countBank.textContent = countBank;
    if (DOM.countNote) DOM.countNote.textContent = countNote;
    if (DOM.countFav) DOM.countFav.textContent = countFav;
    if (DOM.countArchive) DOM.countArchive.textContent = countArchive;
    if (DOM.countTrash) DOM.countTrash.textContent = countTrash;


    if (DOM.sidebarTagsContainer) {
      const tagSet = new Set();
      all.forEach(item => {
        if (!item.deleted && !item.archived && item.tags) {
          if (Array.isArray(item.tags)) {
            item.tags.forEach(t => { if(t) tagSet.add(String(t).replace(/^#/, '').trim().toLowerCase()) });
          } else if (typeof item.tags === 'string') {
            item.tags.split(/[,#\s]+/).forEach(t => {
              if (t) tagSet.add(t.trim().toLowerCase());
            });
          }
        }
      });

      if (tagSet.size === 0) {
        DOM.sidebarTagsContainer.innerHTML = `<span style="font-size:0.75rem; color:var(--text-dim);">No tags created yet</span>`;
      } else {
        DOM.sidebarTagsContainer.innerHTML = Array.from(tagSet).sort().map(t => `
          <span class="${getTagBadgeClass(t, state.selectedTag === t ? 'active' : '')}" data-tag="${escapeHtml(t)}">#${escapeHtml(t)}</span>
        `).join('');

        DOM.sidebarTagsContainer.querySelectorAll('.tag-badge').forEach(b => {
          b.addEventListener('click', () => {
            const tag = b.dataset.tag;
            const nextTag = state.selectedTag === tag ? null : tag;
            pushNavSnapshot();
            state.selectedTag = nextTag;
            if (state.selectedTag) {
              sessionStorage.setItem('cipher_active_tag', state.selectedTag);
            } else {
              sessionStorage.removeItem('cipher_active_tag');
            }
            setSidebarActiveForState('view-vault');
            if (typeof switchView === 'function' && DOM.viewVault) switchView(DOM.viewVault);
            if (typeof closeMobileMenu === 'function') closeMobileMenu();
            renderVault();
          });
        });
      }
    }

    let weakCount = 0;
    const passMap = {};
    let reusedCount = 0;
    const activeHealthItems = notDeleted.filter(i => !i.archived);

    activeHealthItems.forEach(item => {
      if (item.password && item.password.trim() !== '') {
        const st = Generator.calculateStrength(item.password);
        const isStale = isItemPasswordOutdated(item);
        if (st.score === 'weak' || st.score === 'fair' || isStale) weakCount++;

        passMap[item.password] = (passMap[item.password] || 0) + 1;
      }
    });

    Object.values(passMap).forEach(cnt => {
      if (cnt > 1) reusedCount += (cnt - 1);
    });

    const scorePct = countAll === 0 ? 100 : Math.max(0, Math.round(100 - (weakCount * 12) - (reusedCount * 15)));

    if (DOM.statTotal) DOM.statTotal.textContent = countAll;
    if (DOM.statScore) DOM.statScore.textContent = `${scorePct}%`;
    if (DOM.statReused) DOM.statReused.textContent = reusedCount;
    if (DOM.statWeak) DOM.statWeak.textContent = weakCount;
    if (DOM.countWeakBadge) DOM.countWeakBadge.textContent = weakCount;

    const catTitles = {
      all: 'All Items',
      login: 'Logins & Passwords',
      card: 'Debit Cards',
      bank: 'Bank Accounts',
      note: 'Secure Notes',
      favorite: 'Favorite Items',
      archive: 'Archive',
      trash: 'Trash'
    };
    let titleText = catTitles[state.currentCategory] || 'Vault Items';
    if (state.customCategories) {
      const customCat = state.customCategories.find(c => c.id === state.currentCategory);
      if (customCat) titleText = customCat.name;
    }
    if (state.selectedTag) titleText += ` (#${state.selectedTag})`;

    const shownCount = getFilteredAndSortedItems().length;
    if (DOM.currentCatTitle) DOM.currentCatTitle.textContent = titleText;
    if (DOM.itemsCounter) DOM.itemsCounter.textContent = `${shownCount} ${shownCount === 1 ? 'item' : 'items'} displayed`;

    renderCustomCategoriesSidebar();
  }

  function formatIconClass(iconStr) {
    if (!iconStr) return 'fa-solid fa-folder';
    const s = String(iconStr).trim();
    if (s.includes('fa-brands') || s.includes('fa-regular') || s.includes('fa-solid')) {
      return s;
    }
    return `fa-solid ${s}`;
  }

  // --- NOTION VISUAL ICON PICKER DATASET (300+ ICONS) ---
  const CATEGORY_ICONS = [
    // Official App & Web Service Brand Logos (Ordered Specific-Before-Generic)
    { id: 'brand-svg-gmail', name: 'Gmail', tags: 'gmail google email mail inbox', domains: ['mail.google.com', 'gmail.com'], matchTerms: ['gmail'] },
    { id: 'brand-svg-gauth', name: 'Google Authenticator', tags: 'google authenticator 2fa totp otp', domains: ['authenticator.google.com'], matchTerms: ['google authenticator', 'authenticator'] },
    { id: 'brand-svg-google', name: 'Google', tags: 'google search workspace', domains: ['google.com', 'accounts.google.com'], matchTerms: ['google'] },
    { id: 'brand-svg-microsoft', name: 'Microsoft', tags: 'microsoft live outlook windows azure office', domains: ['microsoft.com', 'account.microsoft.com', 'live.com', 'outlook.com'], matchTerms: ['microsoft', 'outlook'] },
    { id: 'brand-svg-proton', name: 'Proton Mail', tags: 'proton protonmail email encrypted', domains: ['proton.me', 'protonmail.com'], matchTerms: ['proton mail', 'protonmail', 'proton'] },
    { id: 'brand-svg-simplelogin', name: 'SimpleLogin', tags: 'simplelogin simple login email alias', domains: ['simplelogin.io'], matchTerms: ['simplelogin', 'simple login'] },
    { id: 'brand-svg-dashlane', name: 'Dashlane', tags: 'dashlane daslane password manager', domains: ['dashlane.com'], matchTerms: ['dashlane', 'daslane'] },
    { id: 'brand-svg-wise', name: 'Wise', tags: 'wise transferwise finance bank', domains: ['wise.com'], matchTerms: ['wise', 'wise account'] },
    { id: 'brand-svg-paypal', name: 'PayPal', tags: 'paypal payment wallet finance', domains: ['paypal.com'], matchTerms: ['paypal'] },
    { id: 'brand-svg-metamask', name: 'MetaMask', tags: 'metamask crypto web3 wallet ethereum', domains: ['metamask.io'], matchTerms: ['metamask'] },
    { id: 'brand-svg-adobe', name: 'Adobe', tags: 'adobe id creative cloud pdf', domains: ['adobe.com', 'account.adobe.com'], matchTerms: ['adobe', 'adobe id'] },
    { id: 'brand-svg-instagram', name: 'Instagram', tags: 'instagram insta social photo', domains: ['instagram.com'], matchTerms: ['instagram'] },
    { id: 'brand-svg-telegram', name: 'Telegram', tags: 'telegram chat messenger social', domains: ['telegram.org', 'web.telegram.org', 't.me'], matchTerms: ['telegram'] },
    { id: 'brand-svg-snapchat', name: 'Snapchat', tags: 'snapchat snap social chat', domains: ['snapchat.com'], matchTerms: ['snapchat'] },
    { id: 'fa-brands fa-discord', name: 'Discord', tags: 'discord chat voice gaming social', domains: ['discord.com'], matchTerms: ['discord'] },
    { id: 'fa-brands fa-x-twitter', name: 'X / Twitter', tags: 'x twitter social', domains: ['x.com', 'twitter.com'], matchTerms: ['x (twitter)', 'twitter', 'x'] },
    { id: 'fa-brands fa-amazon', name: 'Amazon', tags: 'amazon prime shopping aws', domains: ['amazon.com', 'amazon.in'], matchTerms: ['amazon'] },
    { id: 'brand-svg-sbi', name: 'SBI / Yono', tags: 'sbi yono state bank india banking', domains: ['onlinesbi.sbi', 'sbi.co.in'], matchTerms: ['sbi', 'yono', 'yono sbi'] },
    { id: 'brand-svg-phonepe', name: 'PhonePe', tags: 'phonepe upi payments india', domains: ['phonepe.com'], matchTerms: ['phonepe'] },
    { id: 'brand-svg-indie', name: 'Indie', tags: 'indie indusind bank banking', domains: ['indie.indusind.com'], matchTerms: ['indie'] },
    { id: 'brand-svg-jio', name: 'Jio Finance', tags: 'jio jiofinance finance telecom banking', domains: ['jio.com'], matchTerms: ['jio finance', 'jio'] },
    { id: 'brand-svg-steam', name: 'Steam', tags: 'steam valve games store gaming', domains: ['steampowered.com', 'store.steampowered.com'], matchTerms: ['steam'] },
    { id: 'brand-svg-epic', name: 'Epic Games', tags: 'epic games store gaming fortnite', domains: ['epicgames.com'], matchTerms: ['epic', 'epic games'] },
    { id: 'brand-svg-cod', name: 'Call of Duty', tags: 'call of duty cod activision gaming', domains: ['callofduty.com'], matchTerms: ['call of duty', 'cod'] },
    { id: 'brand-svg-picsart', name: 'PicsArt', tags: 'picsart photo editor app', domains: ['picsart.com'], matchTerms: ['picsart'] },
    { id: 'brand-svg-terabox', name: 'TeraBox', tags: 'terabox cloud drive storage', domains: ['terabox.com'], matchTerms: ['terabox'] },
    { id: 'brand-svg-camscanner', name: 'CamScanner', tags: 'camscanner pdf scanner app', domains: ['camscanner.com'], matchTerms: ['camscanner'] },
    { id: 'brand-svg-vivo', name: 'Vivo Cloud', tags: 'vivo vivo cloud phone backup', domains: ['vivo.com'], matchTerms: ['vivo cloud', 'vivo'] },
    { id: 'brand-svg-mars', name: 'Mars By GHC', tags: 'mars ghc grooming wellness', domains: ['marsghc.com'], matchTerms: ['mars by ghc', 'mars'] },
    { id: 'brand-svg-dmss', name: 'DMSS', tags: 'dmss dahua cctv camera security', matchTerms: ['dmss'] },
    { id: 'brand-svg-smartpss', name: 'SmartPSS-Lite', tags: 'smartpss smartpss-lite dahua vms cctv', matchTerms: ['smartpss-lite', 'smartpss'] },
    { id: 'brand-svg-broadcam', name: 'Broadcam', tags: 'broadcam camera stream webcam', matchTerms: ['broadcam'] },
    { id: 'brand-svg-linkshortify', name: 'Link Shortify', tags: 'link shortify url shortener links', matchTerms: ['link shortify', 'linkshortify'] },
    { id: 'brand-svg-cctv', name: 'CCTV Camera', tags: 'cctv camera dvr nvr security', matchTerms: ['cctv camera', 'cctv'] },
    { id: 'fa-wifi', name: 'WiFi Router', tags: 'wifi router internet network', matchTerms: ['wifi', 'wi-fi'] },
    { id: 'fa-solid fa-building-columns brand-sbi', name: 'Bank', tags: 'bank banking account finance', matchTerms: ['bank'] },

    // Cloud & Developer Platforms
    { id: 'fa-solid fa-cloud-arrow-up brand-render', name: 'Render', tags: 'render render.com deploy host', domains: ['render.com'], matchTerms: ['render'] },
    { id: 'fa-solid fa-server brand-heroku', name: 'Heroku', tags: 'heroku heroku.com paas', domains: ['heroku.com'], matchTerms: ['heroku'] },
    { id: 'fa-solid fa-caret-up brand-vercel', name: 'Vercel', tags: 'vercel vercel.com nextjs', domains: ['vercel.com'], matchTerms: ['vercel'] },
    { id: 'fa-solid fa-diagram-project brand-netlify', name: 'Netlify', tags: 'netlify netlify.com hosting', domains: ['netlify.com'], matchTerms: ['netlify'] },
    { id: 'fa-solid fa-bolt brand-supabase', name: 'Supabase', tags: 'supabase supabase.com postgres', domains: ['supabase.com'], matchTerms: ['supabase'] },
    { id: 'fa-solid fa-fire-flame-curved brand-firebase', name: 'Firebase', tags: 'firebase database auth', domains: ['firebase.google.com'], matchTerms: ['firebase'] },
    { id: 'fa-solid fa-leaf brand-mongodb', name: 'MongoDB', tags: 'mongodb nosql database', domains: ['mongodb.com'], matchTerms: ['mongodb'] },
    { id: 'fa-solid fa-paper-plane brand-postman', name: 'Postman', tags: 'postman api', domains: ['postman.com'], matchTerms: ['postman'] },

    // Neobanks & Indian Banking
    { id: 'fa-solid fa-pizza-slice brand-slice', name: 'Slice Bank', tags: 'slice slice.bank.in neobank', domains: ['sliceit.com', 'slice.bank.in'], matchTerms: ['slice'] },
    { id: 'fa-solid fa-rocket brand-jupiter', name: 'Jupiter Money', tags: 'jupiter jupiter.money neobank', domains: ['jupiter.money'], matchTerms: ['jupiter'] },
    { id: 'fa-solid fa-money-check-dollar brand-hdfc', name: 'HDFC Bank', tags: 'hdfc hdfcbank bank card', domains: ['hdfcbank.com'], matchTerms: ['hdfc'] },
    { id: 'fa-solid fa-piggy-bank brand-icici', name: 'ICICI Bank', tags: 'icici icicibank bank card', domains: ['icicibank.com'], matchTerms: ['icici'] },
    { id: 'fa-solid fa-wallet brand-axis', name: 'Axis Bank', tags: 'axis axisbank bank card', domains: ['axisbank.com'], matchTerms: ['axis bank', 'axis'] },
    { id: 'fa-solid fa-shield-halved brand-cred', name: 'CRED', tags: 'cred cred.club credit card rewards', domains: ['cred.club'], matchTerms: ['cred'] },
    { id: 'fa-solid fa-qrcode brand-paytm', name: 'Paytm / Paytm Bank', tags: 'paytm paytmbank upi wallet', domains: ['paytm.com'], matchTerms: ['paytm'] },
    { id: 'fa-solid fa-bolt brand-fi', name: 'Fi Money', tags: 'fi fi.money neobank', domains: ['fi.money'], matchTerms: ['fi money'] },
    { id: 'fa-solid fa-plane-departure brand-niyo', name: 'Niyo Global', tags: 'niyo goniyo travel card', domains: ['goniyo.com'], matchTerms: ['niyo'] },

    // Other Popular Platforms
    { id: 'fa-solid fa-phone-volume brand-truecaller', name: 'Truecaller', tags: 'truecaller caller id', domains: ['truecaller.com'], matchTerms: ['truecaller'] },
    { id: 'fa-brands fa-github', name: 'GitHub', tags: 'github code repo git', domains: ['github.com'], matchTerms: ['github'] },
    { id: 'fa-brands fa-facebook', name: 'Facebook', tags: 'facebook fb meta social', domains: ['facebook.com'], matchTerms: ['facebook'] },
    { id: 'fa-brands fa-linkedin', name: 'LinkedIn', tags: 'linkedin work job social', domains: ['linkedin.com'], matchTerms: ['linkedin'] },
    { id: 'fa-brands fa-youtube', name: 'YouTube', tags: 'youtube video media social', domains: ['youtube.com'], matchTerms: ['youtube'] },
    { id: 'fa-brands fa-whatsapp', name: 'WhatsApp', tags: 'whatsapp chat message', domains: ['whatsapp.com'], matchTerms: ['whatsapp'] },
    { id: 'fa-brands fa-spotify', name: 'Spotify', tags: 'spotify music audio streaming', domains: ['spotify.com'], matchTerms: ['spotify'] },
    { id: 'fa-brands fa-reddit', name: 'Reddit', tags: 'reddit forum discussion', domains: ['reddit.com'], matchTerms: ['reddit'] },
    { id: 'fa-brands fa-twitch', name: 'Twitch', tags: 'twitch stream gaming', domains: ['twitch.tv'], matchTerms: ['twitch'] },
    { id: 'fa-brands fa-tiktok', name: 'TikTok', tags: 'tiktok video short social', domains: ['tiktok.com'], matchTerms: ['tiktok'] },
    { id: 'fa-brands fa-apple', name: 'Apple', tags: 'apple mac iphone icloud', domains: ['apple.com', 'icloud.com'], matchTerms: ['apple', 'icloud'] },
    { id: 'fa-brands fa-chrome', name: 'Chrome', tags: 'chrome browser', matchTerms: ['chrome'] },
    { id: 'fa-brands fa-firefox', name: 'Firefox', tags: 'firefox mozilla browser', domains: ['mozilla.org'], matchTerms: ['firefox'] },
    { id: 'fa-brands fa-stripe', name: 'Stripe', tags: 'stripe payment checkout', domains: ['stripe.com'], matchTerms: ['stripe'] },
    { id: 'fa-brands fa-bitcoin', name: 'Bitcoin', tags: 'bitcoin btc crypto', matchTerms: ['bitcoin'] },
    { id: 'fa-brands fa-ethereum', name: 'Ethereum', tags: 'ethereum eth crypto', matchTerms: ['ethereum'] },
    { id: 'fa-brands fa-dribbble', name: 'Dribbble', tags: 'dribbble design portfolio', domains: ['dribbble.com'], matchTerms: ['dribbble'] },
    { id: 'fa-brands fa-figma', name: 'Figma', tags: 'figma design ui mockup', domains: ['figma.com'], matchTerms: ['figma'] },
    { id: 'fa-brands fa-slack', name: 'Slack', tags: 'slack chat work team', domains: ['slack.com'], matchTerms: ['slack'] },
    { id: 'fa-solid fa-book-bookmark brand-notion', name: 'Notion', tags: 'notion notes wiki workspace', domains: ['notion.so'], matchTerms: ['notion'] },
    { id: 'fa-brands fa-trello', name: 'Trello', tags: 'trello kanban board tasks', domains: ['trello.com'], matchTerms: ['trello'] },
    { id: 'fa-brands fa-pinterest', name: 'Pinterest', tags: 'pinterest pin board', domains: ['pinterest.com'], matchTerms: ['pinterest'] },
    { id: 'fa-brands fa-medium', name: 'Medium', tags: 'medium blog article', domains: ['medium.com'], matchTerms: ['medium'] },
    { id: 'fa-brands fa-quora', name: 'Quora', tags: 'quora qa social', domains: ['quora.com'], matchTerms: ['quora'] },
    { id: 'fa-brands fa-vimeo', name: 'Vimeo', tags: 'vimeo video stream', domains: ['vimeo.com'], matchTerms: ['vimeo'] },
    { id: 'fa-brands fa-soundcloud', name: 'SoundCloud', tags: 'soundcloud music audio', domains: ['soundcloud.com'], matchTerms: ['soundcloud'] },
    { id: 'fa-brands fa-gitlab', name: 'GitLab', tags: 'gitlab code repo git', domains: ['gitlab.com'], matchTerms: ['gitlab'] },
    { id: 'fa-brands fa-bitbucket', name: 'Bitbucket', tags: 'bitbucket code repo git', domains: ['bitbucket.org'], matchTerms: ['bitbucket'] },
    { id: 'fa-brands fa-docker', name: 'Docker', tags: 'docker container devops', domains: ['docker.com'], matchTerms: ['docker'] },
    { id: 'fa-brands fa-aws', name: 'AWS', tags: 'aws amazon cloud', domains: ['aws.amazon.com'], matchTerms: ['aws'] },
    { id: 'fa-brands fa-npm', name: 'npm', tags: 'npm node package', domains: ['npmjs.com'], matchTerms: ['npm'] },
    { id: 'fa-brands fa-python', name: 'Python', tags: 'python py code', matchTerms: ['python'] },
    { id: 'fa-brands fa-js', name: 'JavaScript', tags: 'javascript js web', matchTerms: ['javascript'] },
    { id: 'fa-brands fa-react', name: 'React', tags: 'react ui web', matchTerms: ['react'] },
    { id: 'fa-brands fa-node', name: 'NodeJS', tags: 'node nodejs server', matchTerms: ['nodejs'] },

    // General & Interface
    { id: 'fa-folder', name: 'Folder', tags: 'general file directory' },
    { id: 'fa-folder-open', name: 'Open Folder', tags: 'file directory open' },
    { id: 'fa-house', name: 'Home', tags: 'main house home' },
    { id: 'fa-star', name: 'Star', tags: 'favorite pin bookmark' },
    { id: 'fa-heart', name: 'Heart', tags: 'favorite love personal' },
    { id: 'fa-sun', name: 'Sun', tags: 'light day mode' },
    { id: 'fa-moon', name: 'Moon', tags: 'dark night mode' },
    { id: 'fa-bolt', name: 'Zap', tags: 'power fast energy' },
    { id: 'fa-fire', name: 'Hot', tags: 'flame trending hot' },
    { id: 'fa-lightbulb', name: 'Idea', tags: 'bulb thought brain' },
    { id: 'fa-bookmark', name: 'Bookmark', tags: 'save link tag' },
    { id: 'fa-tag', name: 'Tag', tags: 'label mark price' },
    { id: 'fa-tags', name: 'Tags', tags: 'labels categories' },
    { id: 'fa-bell', name: 'Bell', tags: 'alert notification' },
    { id: 'fa-circle-check', name: 'Success', tags: 'check verified done' },
    { id: 'fa-circle-info', name: 'Info', tags: 'help detail info' },
    { id: 'fa-circle-question', name: 'Help', tags: 'question faq support' },
    { id: 'fa-eye', name: 'Eye', tags: 'view show visible' },
    { id: 'fa-gear', name: 'Gear', tags: 'settings config system' },
    { id: 'fa-gears', name: 'Gears', tags: 'settings config engine' },
    { id: 'fa-sliders', name: 'Sliders', tags: 'filter controls adjust' },
    { id: 'fa-wrench', name: 'Wrench', tags: 'tools repair maintain' },
    { id: 'fa-screwdriver-wrench', name: 'Tools', tags: 'fix setup build' },
    { id: 'fa-hammer', name: 'Hammer', tags: 'build admin dev' },
    { id: 'fa-infinity', name: 'Infinity', tags: 'forever unlimited' },
    { id: 'fa-compass', name: 'Compass', tags: 'explore navigate search' },
    { id: 'fa-crosshairs', name: 'Target', tags: 'aim goal focus' },
    { id: 'fa-bullseye', name: 'Bullseye', tags: 'goal target hit' },
    { id: 'fa-flag', name: 'Flag', tags: 'mark report country' },
    { id: 'fa-trash', name: 'Trash', tags: 'delete bin clear' },
    { id: 'fa-arrows-rotate', name: 'Sync', tags: 'refresh reload sync' },
    { id: 'fa-share-nodes', name: 'Share', tags: 'social link share' },
    { id: 'fa-magnifying-glass', name: 'Search', tags: 'find search glass' },
    { id: 'fa-paperclip', name: 'Attach', tags: 'clip attachment file' },
    { id: 'fa-link', name: 'Link', tags: 'url website chain' },

    // Work, Office & Business
    { id: 'fa-briefcase', name: 'Briefcase', tags: 'work office business job' },
    { id: 'fa-building', name: 'Building', tags: 'company corporate office' },
    { id: 'fa-store', name: 'Store', tags: 'shop vendor business' },
    { id: 'fa-shop', name: 'Shop', tags: 'retail market business' },
    { id: 'fa-address-card', name: 'Card ID', tags: 'contact profile card' },
    { id: 'fa-id-card', name: 'Identity Card', tags: 'id badge profile' },
    { id: 'fa-user-gear', name: 'User Admin', tags: 'account settings manager' },
    { id: 'fa-people-group', name: 'Team Group', tags: 'team members staff' },
    { id: 'fa-users', name: 'Users', tags: 'people team users' },
    { id: 'fa-user', name: 'User Profile', tags: 'account me person' },
    { id: 'fa-handshake', name: 'Handshake', tags: 'deal agreement partner' },
    { id: 'fa-chart-line', name: 'Chart Line', tags: 'growth stocks chart' },
    { id: 'fa-chart-pie', name: 'Chart Pie', tags: 'pie chart metrics' },
    { id: 'fa-chart-bar', name: 'Chart Bar', tags: 'bar graph stats' },
    { id: 'fa-chart-column', name: 'Column Graph', tags: 'stats columns report' },
    { id: 'fa-stamp', name: 'Stamp', tags: 'official approved legal' },
    { id: 'fa-signature', name: 'Signature', tags: 'sign contract agreement' },
    { id: 'fa-calculator', name: 'Calculator', tags: 'math finance accounting' },
    { id: 'fa-clipboard', name: 'Clipboard', tags: 'notes task todo' },
    { id: 'fa-clipboard-check', name: 'Checked Task', tags: 'todo done finished' },
    { id: 'fa-clipboard-list', name: 'Todo List', tags: 'tasks list plan' },
    { id: 'fa-file-invoice', name: 'Invoice', tags: 'bill payment invoice' },
    { id: 'fa-receipt', name: 'Receipt', tags: 'tax bill receipt' },
    { id: 'fa-award', name: 'Award', tags: 'prize badge win' },
    { id: 'fa-certificate', name: 'Certificate', tags: 'degree certified pass' },
    { id: 'fa-crown', name: 'Crown', tags: 'vip premium king' },

    // Tech, Dev & Cloud
    { id: 'fa-laptop-code', name: 'Code Laptop', tags: 'dev code script programming' },
    { id: 'fa-terminal', name: 'Terminal', tags: 'cli bash command dev' },
    { id: 'fa-server', name: 'Server', tags: 'host node infra cloud' },
    { id: 'fa-database', name: 'Database', tags: 'sql mongo redis db' },
    { id: 'fa-cloud', name: 'Cloud', tags: 'aws gcp storage drive' },
    { id: 'fa-cloud-arrow-up', name: 'Upload Cloud', tags: 'upload backup sync' },
    { id: 'fa-cloud-arrow-down', name: 'Download Cloud', tags: 'download fetch sync' },
    { id: 'fa-network-wired', name: 'Network', tags: 'ip lan router infra' },
    { id: 'fa-code-branch', name: 'Git Branch', tags: 'git repo github branch' },
    { id: 'fa-code', name: 'Code Snippet', tags: 'html css js dev' },
    { id: 'fa-cube', name: 'Docker Cube', tags: 'container module docker' },
    { id: 'fa-cubes', name: 'Kubernetes', tags: 'k8s microservices' },
    { id: 'fa-bug', name: 'Bug', tags: 'error debug test qa' },
    { id: 'fa-robot', name: 'AI Robot', tags: 'ai bot gpt chat' },
    { id: 'fa-microchip', name: 'Microchip', tags: 'cpu hardware processor' },
    { id: 'fa-wifi', name: 'WiFi Router', tags: 'internet connection wifi' },
    { id: 'fa-globe', name: 'Globe Web', tags: 'domain site website' },
    { id: 'fa-mobile-screen', name: 'Mobile Screen', tags: 'phone app android ios' },
    { id: 'fa-laptop', name: 'Laptop', tags: 'computer mac pc' },
    { id: 'fa-desktop', name: 'Desktop Monitor', tags: 'screen monitor PC' },
    { id: 'fa-tv', name: 'TV Screen', tags: 'display television monitor' },
    { id: 'fa-hard-drive', name: 'Hard Drive', tags: 'storage disk ssd' },
    { id: 'fa-sim-card', name: 'SIM Card', tags: 'mobile sim data' },
    { id: 'fa-floppy-disk', name: 'Floppy Disk', tags: 'save backup disk' },
    { id: 'fa-keyboard', name: 'Keyboard', tags: 'typing input key' },
    { id: 'fa-satellite-dish', name: 'Satellite Dish', tags: 'signal space data' },
    { id: 'fa-plug', name: 'Power Plug', tags: 'electricity socket api' },
    { id: 'fa-battery-full', name: 'Battery', tags: 'power charge full' },

    // Security, Vault & Credentials
    { id: 'fa-lock', name: 'Padlock', tags: 'secure lock private' },
    { id: 'fa-lock-open', name: 'Unlocked', tags: 'open unlocked public' },
    { id: 'fa-key', name: 'Key', tags: 'password api passkey' },
    { id: 'fa-shield-halved', name: 'Shield 2FA', tags: 'security 2fa protection' },
    { id: 'fa-user-shield', name: 'User Shield', tags: 'account identity safe' },
    { id: 'fa-fingerprint', name: 'Fingerprint', tags: 'biometric touchid auth' },
    { id: 'fa-passport', name: 'Passport', tags: 'govt visa document' },
    { id: 'fa-file-contract', name: 'File Legal', tags: 'terms contract doc' },
    { id: 'fa-file-shield', name: 'File Encrypted', tags: 'pdf secret protected' },
    { id: 'fa-vault', name: 'Vault Chest', tags: 'master safe secret' },
    { id: 'fa-user-secret', name: 'Incognito', tags: 'secret privacy ghost' },
    { id: 'fa-mask', name: 'Anonymous Mask', tags: 'hide private mask' },

    // Money, Banking & Finance
    { id: 'fa-coins', name: 'Coins Crypto', tags: 'crypto bitcoin token' },
    { id: 'fa-wallet', name: 'Wallet', tags: 'cash wallet pay' },
    { id: 'fa-credit-card', name: 'Credit Card', tags: 'debit card visa master' },
    { id: 'fa-building-columns', name: 'Bank Columns', tags: 'bank account vault' },
    { id: 'fa-piggy-bank', name: 'Piggy Savings', tags: 'deposit savings save' },
    { id: 'fa-money-bill-wave', name: 'Cash Dollar', tags: 'cash money bill' },
    { id: 'fa-sack-dollar', name: 'Dollar Sack', tags: 'wealth assets money' },
    { id: 'fa-money-bill-transfer', name: 'Money Transfer', tags: 'remittance send pay' },
    { id: 'fa-dollar-sign', name: 'Dollar Sign', tags: 'usd currency money' },
    { id: 'fa-euro-sign', name: 'Euro Sign', tags: 'eur euro money' },
    { id: 'fa-sterling-sign', name: 'Pound Sign', tags: 'gbp pound money' },
    { id: 'fa-yen-sign', name: 'Yen Sign', tags: 'jpy cny yen' },
    { id: 'fa-indian-rupee-sign', name: 'Rupee Sign', tags: 'inr rupee india' },
    { id: 'fa-scale-balanced', name: 'Balance Scale', tags: 'tax audit legal' },

    // Gaming, Esports & Fun
    { id: 'fa-gamepad', name: 'Gamepad', tags: 'gaming play steam console' },
    { id: 'fa-dice-d20', name: 'Dice D20', tags: 'rpg board game' },
    { id: 'fa-dice', name: 'Dice', tags: 'game luck random' },
    { id: 'fa-vr-cardboard', name: 'VR Headset', tags: 'ar vr 3d metaverse' },
    { id: 'fa-headset', name: 'Headset Mic', tags: 'discord gaming voice' },
    { id: 'fa-trophy', name: 'Trophy', tags: 'win prize rank' },
    { id: 'fa-medal', name: 'Medal', tags: 'award achievement pass' },
    { id: 'fa-chess', name: 'Chess Board', tags: 'strategy chess game' },
    { id: 'fa-chess-king', name: 'Chess King', tags: 'king strategy win' },
    { id: 'fa-chess-knight', name: 'Chess Knight', tags: 'knight tactics game' },
    { id: 'fa-ghost', name: 'Ghost Pacman', tags: 'game retro fun' },
    { id: 'fa-dragon', name: 'Dragon Myth', tags: 'rpg fantasy game' },
    { id: 'fa-puzzle-piece', name: 'Puzzle Piece', tags: 'problem plugin addon' },
    { id: 'fa-bowling-ball', name: 'Bowling', tags: 'sport game fun' },
    { id: 'fa-hat-wizard', name: 'Wizard Hat', tags: 'magic fantasy auto' },

    // Media, Arts, Music & Video
    { id: 'fa-film', name: 'Film Movies', tags: 'cinema tv stream' },
    { id: 'fa-video', name: 'Video Camera', tags: 'youtube video rec' },
    { id: 'fa-clapperboard', name: 'Clapperboard', tags: 'movie scene studio' },
    { id: 'fa-music', name: 'Music Note', tags: 'song spotify audio' },
    { id: 'fa-headphones', name: 'Headphones', tags: 'audio podcast listen' },
    { id: 'fa-microphone', name: 'Microphone', tags: 'mic voice rec podcast' },
    { id: 'fa-radio', name: 'Radio', tags: 'fm broadcast stream' },
    { id: 'fa-camera', name: 'Camera Photo', tags: 'pic photo image' },
    { id: 'fa-image', name: 'Single Photo', tags: 'picture photo asset' },
    { id: 'fa-images', name: 'Photo Gallery', tags: 'album photos media' },
    { id: 'fa-newspaper', name: 'Newspaper', tags: 'press news article' },
    { id: 'fa-book', name: 'Book', tags: 'read study manual' },
    { id: 'fa-book-open', name: 'Open Book', tags: 'reading guide docs' },
    { id: 'fa-palette', name: 'Color Palette', tags: 'design art UI UX' },
    { id: 'fa-compact-disc', name: 'CD Disc', tags: 'album audio media' },
    { id: 'fa-icons', name: 'Icons', tags: 'symbols vector set' },

    // Travel, Places & Vehicles
    { id: 'fa-plane', name: 'Airplane', tags: 'flight flight travel' },
    { id: 'fa-plane-departure', name: 'Takeoff Flight', tags: 'trip departure travel' },
    { id: 'fa-car', name: 'Car Automobile', tags: 'vehicle drive auto' },
    { id: 'fa-car-side', name: 'Car Side', tags: 'sedan auto vehicle' },
    { id: 'fa-motorcycle', name: 'Motorcycle', tags: 'bike moto scooter' },
    { id: 'fa-bicycle', name: 'Bicycle', tags: 'cycle bike sport' },
    { id: 'fa-bus', name: 'Bus Transit', tags: 'bus transport travel' },
    { id: 'fa-train', name: 'Train Metro', tags: 'rail subway transit' },
    { id: 'fa-subway', name: 'Subway', tags: 'metro underground train' },
    { id: 'fa-ship', name: 'Passenger Ship', tags: 'cruise sea ocean' },
    { id: 'fa-anchor', name: 'Ship Anchor', tags: 'nautical boat sea' },
    { id: 'fa-hotel', name: 'Hotel Resort', tags: 'stay room holiday' },
    { id: 'fa-umbrella-beach', name: 'Beach Umbrella', tags: 'vacation sun sea' },
    { id: 'fa-route', name: 'Route Map', tags: 'road trip path' },
    { id: 'fa-map-location-dot', name: 'Map Location', tags: 'gps pin place' },
    { id: 'fa-location-dot', name: 'Pin Location', tags: 'marker place spot' },
    { id: 'fa-rocket', name: 'Rocket Launch', tags: 'space launch fast' },
    { id: 'fa-shuttle-space', name: 'Space Shuttle', tags: 'space NASA orbit' },
    { id: 'fa-helicopter', name: 'Helicopter', tags: 'air choppper flight' },
    { id: 'fa-truck', name: 'Delivery Truck', tags: 'shipping cargo logistics' },

    // Shopping & E-Commerce
    { id: 'fa-cart-shopping', name: 'Shopping Cart', tags: 'buy store shop' },
    { id: 'fa-basket-shopping', name: 'Grocery Basket', tags: 'market food buy' },
    { id: 'fa-bag-shopping', name: 'Shopping Bag', tags: 'retail fashion buy' },
    { id: 'fa-gift', name: 'Gift Box', tags: 'present coupon offer' },
    { id: 'fa-tag', name: 'Price Tag', tags: 'offer discount sale' },
    { id: 'fa-tags', name: 'Multiple Tags', tags: 'categories labels sale' },
    { id: 'fa-barcode', name: 'Barcode', tags: 'product scan code' },
    { id: 'fa-qrcode', name: 'QR Code', tags: 'scan pay QR' },
    { id: 'fa-percent', name: 'Percent Off', tags: 'discount sale offer' },
    { id: 'fa-box', name: 'Package Box', tags: 'delivery parcel product' },
    { id: 'fa-boxes-stacked', name: 'Stacked Boxes', tags: 'inventory stock warehouse' },
    { id: 'fa-truck-fast', name: 'Fast Delivery', tags: 'express dispatch delivery' },

    // Food, Drink & Dining
    { id: 'fa-utensils', name: 'Spoon Fork', tags: 'food restaurant eat' },
    { id: 'fa-mug-hot', name: 'Hot Coffee', tags: 'coffee tea cafe break' },
    { id: 'fa-mug-saucer', name: 'Tea Cup', tags: 'cafe tea drink saucer' },
    { id: 'fa-pizza-slice', name: 'Pizza Slice', tags: 'food fastfood order' },
    { id: 'fa-burger', name: 'Hamburger', tags: 'food fastfood eat' },
    { id: 'fa-wine-glass', name: 'Wine Glass', tags: 'drink bar party' },
    { id: 'fa-beer-mug-empty', name: 'Beer Mug', tags: 'pub pub drink' },
    { id: 'fa-apple-whole', name: 'Fresh Apple', tags: 'fruit food health' },
    { id: 'fa-cake-candles', name: 'Birthday Cake', tags: 'party birthday celebration' },
    { id: 'fa-ice-cream', name: 'Ice Cream', tags: 'sweet dessert food' },

    // Health, Fitness & Medical
    { id: 'fa-hospital', name: 'Hospital Building', tags: 'health medical doctor' },
    { id: 'fa-user-doctor', name: 'Doctor Profile', tags: 'physician health doc' },
    { id: 'fa-stethoscope', name: 'Stethoscope', tags: 'doctor checkup medical' },
    { id: 'fa-pills', name: 'Pills Medicine', tags: 'pharmacy med health' },
    { id: 'fa-suitcase-medical', name: 'Medical Kit', tags: 'firstaid emergency kit' },
    { id: 'fa-dumbbell', name: 'Dumbbell Weight', tags: 'gym fitness workout' },
    { id: 'fa-person-running', name: 'Running Sport', tags: 'run cardio exercise' },
    { id: 'fa-person-biking', name: 'Biking Sport', tags: 'cycle exercise workout' },
    { id: 'fa-heart-pulse', name: 'Heart Pulse', tags: 'ecg health vital' },
    { id: 'fa-brain', name: 'Brain Mind', tags: 'mind thought ai' },

    // Home, Nature & Everyday
    { id: 'fa-house-chimney', name: 'Home Chimney', tags: 'house residence property' },
    { id: 'fa-bed', name: 'Hotel Bed', tags: 'sleep room rest' },
    { id: 'fa-tree', name: 'Tree Nature', tags: 'forest eco green' },
    { id: 'fa-leaf', name: 'Eco Leaf', tags: 'nature organic plant' },
    { id: 'fa-seedling', name: 'Sprout Plant', tags: 'growth plant eco' },
    { id: 'fa-paw', name: 'Pet Paw', tags: 'dog cat animal pet' },
    { id: 'fa-dog', name: 'Dog Pet', tags: 'puppy animal pet' },
    { id: 'fa-cat', name: 'Cat Pet', tags: 'kitten animal pet' },
    { id: 'fa-cloud-sun', name: 'Weather Sun', tags: 'sunny weather forecast' },
    { id: 'fa-cloud-rain', name: 'Weather Rain', tags: 'rain storm weather' },
    { id: 'fa-snowflake', name: 'Snowflake', tags: 'cold winter ice' },
    { id: 'fa-droplet', name: 'Water Drop', tags: 'liquid rain drop' },
    { id: 'fa-feather', name: 'Feather', tags: 'write light feather' },
    { id: 'fa-graduation-cap', name: 'Graduation Cap', tags: 'degree university school' },
    { id: 'fa-school', name: 'School Building', tags: 'education study school' },
    { id: 'fa-envelope', name: 'Email Envelope', tags: 'mail letter message' },
    { id: 'fa-envelope-open', name: 'Open Mail', tags: 'read email letter' },
    { id: 'fa-paper-plane', name: 'Paper Plane', tags: 'send telegram message' },
    { id: 'fa-comments', name: 'Chat Bubbles', tags: 'discussion forum comments' },
    { id: 'fa-message', name: 'Single Message', tags: 'sms text chat' },
    { id: 'fa-phone', name: 'Telephone', tags: 'call contact mobile' },

    // Symbols & Badges
    { id: 'fa-hashtag', name: 'Hashtag Symbol', tags: 'tag hash topic' },
    { id: 'fa-plus', name: 'Plus Add', tags: 'create new add' },
    { id: 'fa-minus', name: 'Minus Sub', tags: 'remove subtract' },
    { id: 'fa-check', name: 'Checkmark', tags: 'done ok true' },
    { id: 'fa-xmark', name: 'X Mark', tags: 'close cancel false' },
    { id: 'fa-arrow-up', name: 'Arrow Up', tags: 'up top ascending' },
    { id: 'fa-arrow-down', name: 'Arrow Down', tags: 'down bottom descending' },
    { id: 'fa-arrow-left', name: 'Arrow Left', tags: 'back prev left' },
    { id: 'fa-arrow-right', name: 'Arrow Right', tags: 'next forward right' }
  ];

  function renderIconPickerGrid(filterQuery = '') {
    const grid = document.getElementById('icon-grid-container');
    const selectedInput = document.getElementById('cat-icon-select');
    if (!grid) return;

    const query = filterQuery.trim().toLowerCase();
    const filtered = CATEGORY_ICONS.filter(icon => 
      !query || icon.name.toLowerCase().includes(query) || icon.tags.toLowerCase().includes(query) || icon.id.toLowerCase().includes(query)
    );

    if (filtered.length === 0) {
      grid.innerHTML = `<div style="grid-column: 1 / -1; padding: 1rem; text-align: center; color: var(--text-dim); font-size: 0.8rem;">No matching icons found</div>`;
      return;
    }

    const currentIcon = selectedInput ? selectedInput.value : 'fa-folder';


    grid.innerHTML = filtered.map(icon => `
        <button type="button" class="icon-picker-btn ${icon.id === currentIcon ? 'active' : ''}" data-icon-id="${icon.id}" title="${escapeHtml(icon.name)}" style="display:inline-flex; align-items:center; justify-content:center;">
          ${renderIconGlyphHtml(icon.id)}
        </button>
      `).join('');


    grid.querySelectorAll('.icon-picker-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        selectCategoryIcon(btn.dataset.iconId);
        const popover = document.getElementById('icon-picker-popover');
        if (popover) popover.classList.add('hidden');
      });
    });
  }

  function selectCategoryIcon(iconId) {
    const hiddenInput = document.getElementById('cat-icon-select');
    const previewEl = document.getElementById('selected-icon-preview');
    const labelEl = document.getElementById('selected-icon-label');
    const colorValEl = document.getElementById('cat-color-val');
    const color = colorValEl ? colorValEl.value : '#8b5cf6';

    const iconData = CATEGORY_ICONS.find(i => i.id === iconId) || { id: iconId, name: 'Folder' };
    if (hiddenInput) hiddenInput.value = iconData.id;

    if (previewEl) {
      previewEl.innerHTML = renderIconGlyphHtml(iconData.id, `color:${color};`);
    }
    if (labelEl) {
      labelEl.textContent = iconData.name;
    }

    renderIconPickerGrid();
  }

  // --- ITEM CARD ICON PICKER FUNCTIONS ---
  function setItemIconValue(iconId = '', name = '') {
    const input = document.getElementById('item-icon');
    const preview = document.getElementById('item-icon-preview');
    const label = document.getElementById('item-icon-label');

    if (input) input.value = iconId || '';
    if (preview) {
      preview.innerHTML = iconId ? renderIconGlyphHtml(iconId) : '<i class="fa-solid fa-globe"></i>';
    }
    if (label) {
      if (name) {
        label.textContent = name;
      } else if (iconId) {
        const found = CATEGORY_ICONS.find(i => i.id === iconId);
        label.textContent = found ? found.name : 'Custom';
      } else {
        label.textContent = 'Auto Icon';
      }
    }
  }

  function renderItemIconGrid(query = '') {
    const grid = document.getElementById('item-icon-grid');
    if (!grid) return;

    const q = query.trim().toLowerCase();
    const filtered = CATEGORY_ICONS.filter(i => !q || i.name.toLowerCase().includes(q) || i.tags.toLowerCase().includes(q) || i.id.toLowerCase().includes(q));

    grid.innerHTML = '';
    if (filtered.length === 0) {
      grid.innerHTML = '<div style="grid-column: span 6; text-align:center; padding:1rem; color:var(--text-dim); font-size:0.75rem;">No logos found</div>';
      return;
    }

    filtered.forEach(icon => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn-icon-tile';
      btn.title = icon.name;
      btn.style.cssText = `
        width: 100%; aspect-ratio: 1; min-height: 36px; max-height: 38px; border-radius: 8px; border: 1px solid rgba(255,255,255,0.08);
        background: rgba(255,255,255,0.04); color: #fff; display: flex; align-items: center; justify-content: center;
        font-size: 1rem; cursor: pointer; transition: all 0.15s ease; box-sizing: border-box; padding: 0;
      `;
      btn.innerHTML = renderIconGlyphHtml(icon.id);

      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        setItemIconValue(icon.id, icon.name);
        const popover = document.getElementById('item-icon-popover');
        if (popover) popover.classList.add('hidden');
      });

      grid.appendChild(btn);
    });
  }

  let lastSidebarMenuOpenAt = 0;
  let lastSidebarScrollTop = 0;

  function markSidebarMenuOpened() {
    lastSidebarMenuOpenAt = Date.now();
    lastSidebarScrollTop = DOM.sidebar ? DOM.sidebar.scrollTop : 0;
  }

  function adjustInlineCreatePanelPosition(isIconOpen = false) {
    const panel = document.getElementById('inline-create-category-panel');
    const btnAddCat = document.getElementById('btn-add-category');
    if (!panel || !btnAddCat) return;

    const rect = btnAddCat.getBoundingClientRect();
    const panelWidth = Math.min(220, window.innerWidth - 20);
    panel.style.position = 'fixed';
    panel.style.width = `${panelWidth}px`;
    panel.style.zIndex = '100000';

    let left = rect.right + 10;
    if (left + panelWidth > window.innerWidth - 10) {
      left = Math.max(10, Math.min(rect.right - panelWidth, window.innerWidth - panelWidth - 10));
    }
    panel.style.left = `${left}px`;

    const expectedHeight = isIconOpen ? 330 : 210;
    let top = rect.top - 5;
    if (top + expectedHeight > window.innerHeight - 12) {
      top = window.innerHeight - expectedHeight - 12;
    }
    if (top < 10) top = 10;
    panel.style.top = `${top}px`;
    panel.style.maxHeight = `${Math.max(140, window.innerHeight - top - 12)}px`;
    panel.style.overflowY = 'auto';
  }

  // --- INLINE CREATE CATEGORY FLYOUT PANEL FUNCTIONS ---
  function openInlineCreateCategoryPanel() {
    const panel = document.getElementById('inline-create-category-panel');
    const btnAddCat = document.getElementById('btn-add-category');
    const nameInput = document.getElementById('inline-create-cat-name');
    const popover = document.getElementById('inline-create-icon-popover');

    if (!panel || !btnAddCat) return;

    if (popover) popover.classList.add('hidden');
    if (nameInput) nameInput.value = '';

    markSidebarMenuOpened();
    adjustInlineCreatePanelPosition(false);

    panel.classList.remove('hidden');
    if (nameInput) setTimeout(() => nameInput.focus({ preventScroll: true }), 50);
  }

  function closeInlineCreateCategoryPanel() {
    const panel = document.getElementById('inline-create-category-panel');
    const popover = document.getElementById('inline-create-icon-popover');
    if (popover) popover.classList.add('hidden');
    if (panel) panel.classList.add('hidden');
  }

  async function handleInlineCreateCategory(e) {
    e.preventDefault();
    const nameInput = document.getElementById('inline-create-cat-name');
    const iconInput = document.getElementById('inline-create-cat-icon');
    const colorInput = document.getElementById('inline-create-cat-color');

    const name = nameInput ? nameInput.value.trim() : '';
    const icon = iconInput ? iconInput.value : 'fa-folder';
    const color = colorInput ? colorInput.value : '#8b5cf6';

    if (!name) {
      showToast('Please enter a category name', 'error');
      return;
    }

    if (!state.customCategories) state.customCategories = [];

    const nowCatTs = Date.now();
    const newCat = {
      id: 'cat_' + nowCatTs,
      name,
      icon,
      color,
      createdAt: nowCatTs,
      updatedAt: nowCatTs
    };

    state.customCategories.push(newCat);
    closeInlineCreateCategoryPanel();

    showToast(`Category "${name}" created!`, 'success');
    renderVault();
    populateItemTypeDropdown();
    await saveVaultToGitHub();
  }

  // --- INLINE NOTION MOVE TO SUBMENU FUNCTION ---
  function renderInlineCardMoveOptions(item, movePanel, filterQuery = '') {
    const optionsContainer = movePanel.querySelector('.card-move-options-list');
    if (!optionsContainer || !item) return;

    const query = filterQuery.trim().toLowerCase();

    // Built-in Work categories
    const builtInWork = [
      { id: 'login', name: 'Logins', icon: 'fa-key', color: '#8b5cf6' },
      { id: 'card', name: 'Debit Cards', icon: 'fa-credit-card', color: '#10b981' },
      { id: 'bank', name: 'Bank Accounts', icon: 'fa-building-columns', color: '#06b6d4' },
      { id: 'note', name: 'Secure Notes', icon: 'fa-note-sticky', color: '#f59e0b' }
    ];

    // Custom categories
    const customCats = state.customCategories || [];

    const filteredWork = builtInWork.filter(c => !query || c.name.toLowerCase().includes(query));
    const filteredPrivate = customCats.filter(c => !query || c.name.toLowerCase().includes(query));

    let html = '';

    if (filteredWork.length > 0) {
      html += `<div style="font-size: 0.62rem; font-weight: 700; color: var(--text-dim); letter-spacing: 0.08em; padding: 0.25rem 0.35rem 0.1rem 0.35rem;">WORK</div>`;
      filteredWork.forEach(cat => {
        const isCurrent = (item.type === cat.id);
        html += `
          <button type="button" class="inline-move-opt-btn ${isCurrent ? 'active' : ''}" data-cat-id="${cat.id}">
            <div style="display:flex; align-items:center; gap:0.5rem; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
              ${renderIconGlyphHtml(cat.icon || 'fa-folder', `color:${cat.color}; font-size:0.82rem; width:14px; text-align:center;`)}
              <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(cat.name)}</span>
            </div>
            ${isCurrent ? '<i class="fa-solid fa-check" style="color:var(--accent-purple); font-size:0.75rem; flex-shrink:0;"></i>' : ''}
          </button>
        `;
      });
    }

    if (filteredPrivate.length > 0) {
      html += `<div style="font-size: 0.62rem; font-weight: 700; color: var(--text-dim); letter-spacing: 0.08em; padding: 0.4rem 0.35rem 0.1rem 0.35rem;">PRIVATE</div>`;
      filteredPrivate.forEach(cat => {
        const isCurrent = (item.type === cat.id);
        html += `
          <button type="button" class="inline-move-opt-btn ${isCurrent ? 'active' : ''}" data-cat-id="${cat.id}">
            <div style="display:flex; align-items:center; gap:0.5rem; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
              ${renderIconGlyphHtml(cat.icon || 'fa-folder', `color:${escapeHtml(cat.color || '#8b5cf6')}; font-size:0.82rem; width:14px; text-align:center;`)}
              <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(cat.name)}</span>
            </div>
            ${isCurrent ? '<i class="fa-solid fa-check" style="color:var(--accent-purple); font-size:0.75rem; flex-shrink:0;"></i>' : ''}
          </button>
        `;
      });
    }

    if (!html) {
      html = `<div style="padding: 0.8rem; text-align: center; color: var(--text-dim); font-size: 0.75rem;">No matching categories</div>`;
    }

    optionsContainer.innerHTML = html;

    optionsContainer.querySelectorAll('.inline-move-opt-btn').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const targetCatId = btn.dataset.catId;
        const menuDropdown = movePanel.closest('.card-dropdown-menu');
        const parentCard = movePanel.closest('.item-card');

        if (!guardItemUnlocked(item, 'move to another category')) {
          if (menuDropdown) menuDropdown.classList.add('hidden');
          if (parentCard) parentCard.classList.remove('dropdown-open');
          return;
        }

        if (targetCatId === item.type) {
          if (menuDropdown) menuDropdown.classList.add('hidden');
          if (parentCard) parentCard.classList.remove('dropdown-open');
          return;
        }

        let targetName = targetCatId;
        const foundBuiltIn = builtInWork.find(c => c.id === targetCatId);
        if (foundBuiltIn) targetName = foundBuiltIn.name;
        const foundCustom = customCats.find(c => c.id === targetCatId);
        if (foundCustom) targetName = foundCustom.name;

        item.type = targetCatId;
        item.updatedAt = Date.now();

        if (menuDropdown) menuDropdown.classList.add('hidden');
        if (parentCard) parentCard.classList.remove('dropdown-open');

        showToast(`Moved "${item.title}" to ${targetName}`, 'success');

        renderVault();
        await saveVaultToGitHub();
      });
    });
  }


  // Note: handleCreateCategory() was removed - replaced by handleInlineCreateCategory() in the inline flyout panel.

  async function deleteCustomCategory(catId) {
    const cat = state.customCategories ? state.customCategories.find(c => c.id === catId) : null;
    if (!cat) return;
    if (!confirm(`Delete category "${cat.name}"?\nItems in this category will be moved to Logins.`)) return;

    state.customCategories = state.customCategories.filter(c => c.id !== catId);
    state.vaultItems.forEach(item => {
      if (item.type === catId) {
        item.type = 'login';
        item.updatedAt = Date.now();
      }
    });
    if (state.customOrders && state.customOrders[catId]) {
      delete state.customOrders[catId];
    }

    if (state.currentCategory === catId) {
      state.currentCategory = 'all';
      sessionStorage.setItem('cipher_active_category', 'all');
      setSidebarActiveForState('view-vault');
    }

    await saveVaultToGitHub();
    renderVault();
    populateItemTypeDropdown();
    showToast(`Category "${cat.name}" deleted`, 'info');
  }

  function renderCustomCategoriesSidebar() {
    const container = DOM.sidebarCustomCategoriesContainer || document.getElementById('sidebar-custom-categories-container');
    if (!container) return;
    container.innerHTML = '';
    if (!state.customCategories || state.customCategories.length === 0) return;

    const notDeleted = state.vaultItems.filter(i => !i.deleted);
    const activeViewEl = document.querySelector('.view-section.active');
    const isVaultSideActive = !activeViewEl || activeViewEl.id === 'view-vault' || (
      (activeViewEl.id === 'view-preview' || activeViewEl.id === 'view-item-edit') &&
      getSidebarViewForTransientState() === 'view-vault'
    );

    state.customCategories.forEach(cat => {
      const count = notDeleted.filter(i => !i.archived && i.type === cat.id).length;
      const btn = document.createElement('div');
      btn.className = `nav-item ${(isVaultSideActive && state.currentCategory === cat.id) ? 'active' : ''}`;
      btn.dataset.category = cat.id;
      btn.innerHTML = `
        ${renderIconGlyphHtml(cat.icon || 'fa-folder', `color:${escapeHtml(cat.color || '#8b5cf6')}; font-size:0.95rem;`)}
        <span style="flex:1; text-align:left; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-size:0.88rem;">${escapeHtml(cat.name)}</span>
        <div class="cat-dropdown-wrapper">
          <button type="button" class="btn-icon btn-cat-menu" title="Category Options">
            <i class="fa-solid fa-ellipsis"></i>
          </button>
          <div class="cat-dropdown-menu card-dropdown-menu hidden">
            <!-- MAIN ACTIONS PANEL -->
            <div class="cat-menu-main-panel">
              <button type="button" class="dropdown-item btn-cat-edit" data-id="${escapeHtml(cat.id)}">
                <i class="fa-solid fa-pen-to-square"></i>
                <span>Edit Category</span>
              </button>
              <button type="button" class="dropdown-item btn-cat-delete text-danger" data-id="${escapeHtml(cat.id)}">
                <i class="fa-solid fa-trash"></i>
                <span>Delete Category</span>
              </button>
            </div>

            <!-- INLINE EDIT CATEGORY SUBMENU PANEL -->
            <div class="cat-menu-edit-panel hidden" style="width: 205px; padding: 0.2rem;">
              <div style="display:flex; align-items:center; justify-content:space-between; padding: 0.15rem 0.2rem 0.35rem 0.2rem; border-bottom: 1px solid rgba(255,255,255,0.08); margin-bottom: 0.4rem;">
                <button type="button" class="btn-cat-edit-back" style="background:transparent; border:none; color:var(--text-muted); cursor:pointer; font-size:0.78rem; font-weight:600; display:flex; align-items:center; gap:0.35rem; font-family:inherit; padding:0;">
                  <i class="fa-solid fa-arrow-left"></i>
                  <span>Edit Category</span>
                </button>
              </div>

              <!-- Name Input -->
              <div style="margin-bottom:0.4rem;">
                <input type="text" class="inline-cat-name-input" value="${escapeHtml(cat.name)}" placeholder="Category Name" style="width:100%; background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.12); border-radius:5px; padding:0.25rem 0.45rem; color:var(--text-main); font-size:0.78rem; outline:none; height:26px; box-sizing:border-box; font-family:inherit;">
              </div>

              <!-- Icon Selector Trigger -->
              <div style="position:relative; margin-bottom:0.4rem;">
                <input type="hidden" class="inline-cat-icon-val" value="${escapeHtml(cat.icon || 'fa-folder')}">
                <button type="button" class="inline-cat-icon-btn" style="width:100%; display:flex; align-items:center; justify-content:space-between; padding:0.2rem 0.45rem; background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.12); border-radius:5px; color:var(--text-main); font-size:0.78rem; cursor:pointer; font-family:inherit; height:26px; box-sizing:border-box;">
                  <div style="display:flex; align-items:center; gap:0.4rem;">
                    <span class="inline-cat-icon-preview">${renderIconGlyphHtml(cat.icon || 'fa-folder', `color:${escapeHtml(cat.color || '#8b5cf6')}; font-size:0.82rem;`)}</span>
                    <span class="inline-cat-icon-label" style="font-size:0.75rem; color:var(--text-muted);">Change Icon</span>
                  </div>
                  <i class="fa-solid fa-chevron-down" style="font-size:0.65rem; color:var(--text-dim);"></i>
                </button>

                <!-- Icon Picker Popover Grid -->
                <div class="inline-cat-icon-popover hidden" style="position:absolute; left:0; top:calc(100% + 4px); width:100%; background:#232323; border:1px solid rgba(255,255,255,0.14); border-radius:8px; padding:0.4rem; z-index:10050; box-shadow:none; display:flex; flex-direction:column; gap:0.3rem;">
                  <input type="text" class="inline-cat-icon-search" placeholder="Search icon..." style="background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.1); border-radius:4px; padding:0.15rem 0.35rem; color:var(--text-main); font-size:0.72rem; outline:none; width:100%; font-family:inherit; height:22px; box-sizing:border-box;">
                  <div class="inline-cat-icon-grid" style="display:grid; grid-template-columns: repeat(5, 1fr); gap:0.25rem; overflow-y:auto; max-height:120px; padding-right:0.1rem;">
                  </div>
                </div>
              </div>

              <!-- Color Selector -->
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.45rem; padding:0 0.1rem;">
                <input type="hidden" class="inline-cat-color-val" value="${escapeHtml(cat.color || '#8b5cf6')}">
                <div class="inline-cat-colors" style="display:flex; gap:0.35rem; align-items:center; width:100%; justify-content:space-between;">
                  <button type="button" class="inline-color-dot ${cat.color === '#8b5cf6' || !cat.color ? 'active' : ''}" data-color="#8b5cf6" style="background:#8b5cf6; width:18px; height:18px; border-radius:50%; border:2px solid ${(cat.color === '#8b5cf6' || !cat.color) ? '#fff' : 'transparent'}; cursor:pointer; padding:0;"></button>
                  <button type="button" class="inline-color-dot ${cat.color === '#10b981' ? 'active' : ''}" data-color="#10b981" style="background:#10b981; width:18px; height:18px; border-radius:50%; border:2px solid ${cat.color === '#10b981' ? '#fff' : 'transparent'}; cursor:pointer; padding:0;"></button>
                  <button type="button" class="inline-color-dot ${cat.color === '#06b6d4' ? 'active' : ''}" data-color="#06b6d4" style="background:#06b6d4; width:18px; height:18px; border-radius:50%; border:2px solid ${cat.color === '#06b6d4' ? '#fff' : 'transparent'}; cursor:pointer; padding:0;"></button>
                  <button type="button" class="inline-color-dot ${cat.color === '#f59e0b' ? 'active' : ''}" data-color="#f59e0b" style="background:#f59e0b; width:18px; height:18px; border-radius:50%; border:2px solid ${cat.color === '#f59e0b' ? '#fff' : 'transparent'}; cursor:pointer; padding:0;"></button>
                  <button type="button" class="inline-color-dot ${cat.color === '#ef4444' ? 'active' : ''}" data-color="#ef4444" style="background:#ef4444; width:18px; height:18px; border-radius:50%; border:2px solid ${cat.color === '#ef4444' ? '#fff' : 'transparent'}; cursor:pointer; padding:0;"></button>
                  <button type="button" class="inline-color-dot ${cat.color === '#ec4899' ? 'active' : ''}" data-color="#ec4899" style="background:#ec4899; width:18px; height:18px; border-radius:50%; border:2px solid ${cat.color === '#ec4899' ? '#fff' : 'transparent'}; cursor:pointer; padding:0;"></button>
                </div>
              </div>

              <!-- Save Button -->
              <button type="button" class="btn-save-cat-inline" data-id="${escapeHtml(cat.id)}">
                Save Changes
              </button>
            </div>
          </div>
        </div>
        <span class="badge">${count}</span>
      `;
      container.appendChild(btn);
    });

    container.querySelectorAll('.nav-item').forEach(btn => {
      const menuBtn = btn.querySelector('.btn-cat-menu');
      const menuDropdown = btn.querySelector('.cat-dropdown-menu');
      const mainPanel = btn.querySelector('.cat-menu-main-panel');
      const editPanel = btn.querySelector('.cat-menu-edit-panel');
      const editBtn = btn.querySelector('.btn-cat-edit');
      const editBackBtn = btn.querySelector('.btn-cat-edit-back');
      const deleteBtn = btn.querySelector('.btn-cat-delete');
      const saveBtn = btn.querySelector('.btn-save-cat-inline');

      const nameInput = btn.querySelector('.inline-cat-name-input');
      const iconValInput = btn.querySelector('.inline-cat-icon-val');
      const iconBtn = btn.querySelector('.inline-cat-icon-btn');
      const iconPopover = btn.querySelector('.inline-cat-icon-popover');
      const iconSearch = btn.querySelector('.inline-cat-icon-search');
      const iconGrid = btn.querySelector('.inline-cat-icon-grid');
      const iconPreview = btn.querySelector('.inline-cat-icon-preview');
      const colorValInput = btn.querySelector('.inline-cat-color-val');
      const colorDots = btn.querySelectorAll('.inline-color-dot');

      const resetCatPanels = () => {
        if (mainPanel) mainPanel.classList.remove('hidden');
        if (editPanel) editPanel.classList.add('hidden');
        if (iconPopover) iconPopover.classList.add('hidden');
      };

      const adjustCatDropdownPosition = (isIconOpen = false) => {
        if (!menuBtn || !menuDropdown) return;
        const rect = menuBtn.getBoundingClientRect();
        menuDropdown.style.position = 'fixed';
        menuDropdown.style.right = 'auto';
        menuDropdown.style.zIndex = '100000';

        const isEditOpen = editPanel && !editPanel.classList.contains('hidden');
        const targetWidth = isEditOpen ? Math.min(215, window.innerWidth - 20) : Math.min(165, window.innerWidth - 20);
        menuDropdown.style.width = isEditOpen ? `${targetWidth}px` : 'max-content';
        menuDropdown.style.maxWidth = `${Math.min(220, window.innerWidth - 20)}px`;

        let left = rect.right + 10;
        if (left + targetWidth > window.innerWidth - 10) {
          left = Math.max(10, Math.min(rect.right - targetWidth, window.innerWidth - targetWidth - 10));
        }
        menuDropdown.style.left = `${left}px`;

        let expectedHeight = 110;
        if (isEditOpen) {
          expectedHeight = isIconOpen ? 320 : 185;
        }

        let top = rect.top - 5;
        if (top + expectedHeight > window.innerHeight - 12) {
          top = window.innerHeight - expectedHeight - 12;
        }
        if (top < 10) top = 10;

        menuDropdown.style.top = `${top}px`;
        menuDropdown.style.maxHeight = `${Math.max(120, window.innerHeight - top - 12)}px`;
        menuDropdown.style.overflowY = 'auto';
      };

      if (menuDropdown) {
        menuDropdown.addEventListener('click', (e) => e.stopPropagation());
      }

      if (nameInput) {
        nameInput.addEventListener('click', (e) => e.stopPropagation());
        nameInput.addEventListener('keydown', (e) => e.stopPropagation());
      }

      if (menuBtn && menuDropdown) {
        menuBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          document.querySelectorAll('.cat-dropdown-menu').forEach(m => {
            if (m !== menuDropdown) m.classList.add('hidden');
          });
          resetCatPanels();
          const isHidden = menuDropdown.classList.toggle('hidden');

          if (!isHidden) {
            markSidebarMenuOpened();
            adjustCatDropdownPosition(false);
          }
        });
      }

      if (editBtn && mainPanel && editPanel) {
        editBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          mainPanel.classList.add('hidden');
          editPanel.classList.remove('hidden');
          markSidebarMenuOpened();
          adjustCatDropdownPosition(false);
          if (nameInput) setTimeout(() => nameInput.focus({ preventScroll: true }), 50);
        });
      }

      if (editBackBtn && mainPanel && editPanel) {
        editBackBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          resetCatPanels();
          adjustCatDropdownPosition(false);
        });
      }

      // Render mini icon grid
      const renderMiniIconGrid = (query = '') => {
        if (!iconGrid) return;
        const q = query.trim().toLowerCase();
        const filtered = CATEGORY_ICONS.filter(i => !q || i.name.toLowerCase().includes(q) || i.tags.toLowerCase().includes(q));
        const currentIcon = iconValInput ? iconValInput.value : 'fa-folder';

        iconGrid.innerHTML = filtered.map(i => {
          const curColor = colorValInput ? colorValInput.value : '#8b5cf6';
          return `
            <button type="button" class="icon-picker-btn ${i.id === currentIcon ? 'active' : ''}" data-icon-id="${i.id}" style="width:24px; height:24px; font-size:0.75rem; border-radius:4px; padding:0; display:inline-flex; align-items:center; justify-content:center;" title="${escapeHtml(i.name)}">
              ${renderIconGlyphHtml(i.id, `color:${curColor};`)}
            </button>
          `;
        }).join('');


        iconGrid.querySelectorAll('.icon-picker-btn').forEach(b => {
          b.addEventListener('click', (e) => {
            e.stopPropagation();
            const chosenId = b.dataset.iconId;
            if (iconValInput) iconValInput.value = chosenId;
            const curColor = colorValInput ? colorValInput.value : '#8b5cf6';
            if (iconPreview) iconPreview.innerHTML = renderIconGlyphHtml(chosenId, `color:${curColor}; font-size:0.82rem;`);
            if (iconPopover) iconPopover.classList.add('hidden');
            adjustCatDropdownPosition(false);
          });
        });
      };

      if (iconBtn && iconPopover) {
        iconBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          const isHidden = iconPopover.classList.contains('hidden');
          if (isHidden) {
            renderMiniIconGrid();
            iconPopover.classList.remove('hidden');
            adjustCatDropdownPosition(true);
            if (iconSearch) {
              iconSearch.value = '';
              setTimeout(() => iconSearch.focus({ preventScroll: true }), 50);
            }
          } else {
            iconPopover.classList.add('hidden');
            adjustCatDropdownPosition(false);
          }
        });
      }

      if (iconSearch) {
        iconSearch.addEventListener('input', (e) => {
          renderMiniIconGrid(e.target.value);
        });
        iconSearch.addEventListener('click', (e) => e.stopPropagation());
      }

      if (iconPopover) {
        iconPopover.addEventListener('click', (e) => e.stopPropagation());
      }

      colorDots.forEach(dot => {
        dot.addEventListener('click', (e) => {
          e.stopPropagation();
          colorDots.forEach(d => d.style.border = '2px solid transparent');
          dot.style.border = '2px solid #ffffff';
          const newColor = dot.dataset.color;
          if (colorValInput) colorValInput.value = newColor;
          const curIcon = iconValInput ? iconValInput.value : 'fa-folder';
          if (iconPreview) iconPreview.innerHTML = renderIconGlyphHtml(curIcon, `color:${newColor}; font-size:0.82rem;`);
        });
      });

      if (saveBtn) {
        saveBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          const catId = saveBtn.dataset.id;
          const newName = nameInput ? nameInput.value.trim() : '';
          const newIcon = iconValInput ? iconValInput.value : 'fa-folder';
          const newColor = colorValInput ? colorValInput.value : '#8b5cf6';

          if (!newName) {
            showToast('Please enter a category name', 'error');
            return;
          }

          const cat = state.customCategories ? state.customCategories.find(c => c.id === catId) : null;
          if (cat) {
            cat.name = newName;
            cat.icon = newIcon;
            cat.color = newColor;
            cat.updatedAt = Date.now();

            showToast('Category updated', 'success');
            if (menuDropdown) menuDropdown.classList.add('hidden');
            renderVault();
            populateItemTypeDropdown();
            await saveVaultToGitHub();
          }
        });
      }

      if (deleteBtn) {
        deleteBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          if (menuDropdown) menuDropdown.classList.add('hidden');
          deleteCustomCategory(deleteBtn.dataset.id);
        });
      }

      btn.addEventListener('click', async (e) => {
        if (e.target.closest('.cat-dropdown-wrapper')) return;
        const catId = btn.dataset.category;
        pushNavSnapshot();
        state.currentCategory = catId;
        state.selectedTag = null;
        sessionStorage.setItem('cipher_active_category', catId);
        sessionStorage.removeItem('cipher_active_tag');
        setSidebarActiveForState('view-vault');
        switchView(DOM.viewVault);
        await renderVault();
        closeMobileMenu();
      });
    });
  }

  function populateItemTypeDropdown() {
    const select = DOM.itemType;
    if (!select) return;
    const currentVal = select.value;
    
    let html = `
      <option value="login">Login / Account</option>
      <option value="card">Debit Card</option>
      <option value="bank">Bank Account</option>
      <option value="note">Secure Note</option>
    `;

    if (state.customCategories && state.customCategories.length > 0) {
      html += `<optgroup label="Custom Categories">`;
      state.customCategories.forEach(cat => {
        html += `<option value="${escapeHtml(cat.id)}">${escapeHtml(cat.name)}</option>`;
      });
      html += `</optgroup>`;
    }
    select.innerHTML = html;
    if (currentVal) select.value = currentVal;
    const wrapper = select.closest('.custom-select-wrapper');
    if (wrapper) {
      const triggerSpan = wrapper.querySelector('.custom-select-trigger span');
      const menu = wrapper.querySelector('.custom-select-menu');
      if (menu) {
        menu.innerHTML = '';
        Array.from(select.options).forEach(opt => {
          const optEl = document.createElement('div');
          optEl.className = 'custom-select-option' + (opt.value === select.value ? ' selected' : '');
          optEl.textContent = opt.text;
          optEl.dataset.value = opt.value;
          optEl.addEventListener('click', (e) => {
            e.stopPropagation();
            select.value = opt.value;
            select.dispatchEvent(new Event('change'));
            wrapper.classList.remove('open');
            menu.style.display = 'none';
          });
          menu.appendChild(optEl);
        });
      }
      if (triggerSpan) {
        triggerSpan.textContent = select.options[select.selectedIndex]?.text || '';
      }
    }
  }

  // --- EXPLICIT LINKED ITEMS PICKER & @MENTION AUTOCOMPLETE ---
  function renderEditingLinkedChips() {
    const container = document.getElementById('linked-items-chips');
    if (!container) return;

    const currentId = DOM.itemId ? DOM.itemId.value : '';
    const validLinked = (state.editingLinkedIds || [])
      .map(lid => state.vaultItems.find(v => String(v.id) === String(lid) && !v.deleted && v.id !== currentId))
      .filter(Boolean);

    state.editingLinkedIds = validLinked.map(v => v.id);
    if (typeof updateNotionPropPills === 'function') updateNotionPropPills();

    if (validLinked.length === 0) {
      container.innerHTML = '<span class="linked-empty-hint">No linked items yet. Link related cards, logins, or notes.</span>';
      return;
    }

    container.innerHTML = validLinked.map(v => `
      <span class="linked-item-chip" data-linked-id="${escapeHtml(v.id)}">
        ${getIconHtml(v)}
        <span>${escapeHtml(v.title)}</span>
        <button type="button" class="linked-chip-remove" data-remove-id="${escapeHtml(v.id)}" title="Unlink ${escapeHtml(v.title)}">
          <i class="fa-solid fa-xmark"></i>
        </button>
      </span>
    `).join('');

    container.querySelectorAll('.linked-chip-remove').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        pushEditorUndoSnapshot();
        const remId = btn.dataset.removeId;
        state.editingLinkedIds = state.editingLinkedIds.filter(id => String(id) !== String(remId));
        renderEditingLinkedChips();
        commitEditorStableSnapshot();
        const pop = document.getElementById('linked-item-popover');
        if (pop && !pop.classList.contains('hidden')) {
          const searchEl = document.getElementById('linked-item-search');
          renderLinkedItemOptions(searchEl ? searchEl.value : '');
        }
      });
    });
  }

  function renderLinkedItemOptions(query = '') {
    const listEl = document.getElementById('linked-item-list');
    if (!listEl) return;
    const currentId = DOM.itemId ? DOM.itemId.value : '';
    const q = query.trim().toLowerCase();

    const candidates = (state.vaultItems || []).filter(v => {
      if (!v || v.deleted || v.id === currentId) return false;
      if (!q) return true;
      const catName = getItemCategoryDisplayName(v.type).toLowerCase();
      return (
        (v.title && v.title.toLowerCase().includes(q)) ||
        (v.username && v.username.toLowerCase().includes(q)) ||
        catName.includes(q)
      );
    });

    if (candidates.length === 0) {
      listEl.innerHTML = '<div class="mention-empty-state">No matching vault items</div>';
      return;
    }

    listEl.innerHTML = candidates.slice(0, 30).map(v => {
      const isLinked = state.editingLinkedIds.some(id => String(id) === String(v.id));
      const sub = v.username || v.email || getItemCategoryDisplayName(v.type);
      return `
        <button type="button" class="mention-suggestion-item ${isLinked ? 'active' : ''}" data-pick-id="${escapeHtml(v.id)}">
          <div class="mention-suggestion-icon">${getIconHtml(v)}</div>
          <div class="mention-suggestion-meta">
            <span class="mention-suggestion-title">${escapeHtml(v.title)}</span>
            <span class="mention-suggestion-sub">${escapeHtml(sub)}</span>
          </div>
          ${isLinked ? '<i class="fa-solid fa-check" style="color:var(--accent-cyan); font-size:0.78rem; flex-shrink:0;"></i>' : `<span class="mention-suggestion-cat">${escapeHtml(getItemCategoryDisplayName(v.type))}</span>`}
        </button>
      `;
    }).join('');

    listEl.querySelectorAll('[data-pick-id]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        pushEditorUndoSnapshot();
        const pid = btn.dataset.pickId;
        if (state.editingLinkedIds.some(id => String(id) === String(pid))) {
          state.editingLinkedIds = state.editingLinkedIds.filter(id => String(id) !== String(pid));
        } else {
          state.editingLinkedIds.push(pid);
        }
        renderEditingLinkedChips();
        const searchEl = document.getElementById('linked-item-search');
        renderLinkedItemOptions(searchEl ? searchEl.value : '');
        commitEditorStableSnapshot();
      });
    });
  }

  function positionLinkedItemPopover() {
    const trigger = document.getElementById('btn-open-linked-item-picker');
    const pop = document.getElementById('linked-item-popover');
    if (!trigger || !pop) return;

    const rect = trigger.getBoundingClientRect();
    const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
    const topBound = (headerRect ? headerRect.bottom : 0) + 8;
    const popW = Math.min(300, window.innerWidth - 24);

    pop.style.position = 'fixed';
    pop.style.width = `${popW}px`;
    pop.style.right = 'auto';

    let left = rect.right - popW;
    if (left < 12) left = Math.max(12, rect.left);
    if (left + popW > window.innerWidth - 12) left = Math.max(12, window.innerWidth - popW - 12);
    pop.style.left = `${Math.round(left)}px`;

    const spaceBelow = Math.max(0, window.innerHeight - rect.bottom - 12);
    const spaceAbove = Math.max(0, rect.top - topBound - 6);
    const listEl = document.getElementById('linked-item-list');

    if (spaceBelow >= 190 || spaceBelow >= spaceAbove) {
      pop.style.top = `${Math.round(rect.bottom + 6)}px`;
      pop.style.bottom = 'auto';
      const avail = Math.max(140, spaceBelow);
      pop.style.maxHeight = `${Math.min(310, avail)}px`;
      if (listEl) listEl.style.maxHeight = `${Math.max(76, Math.min(210, avail - 88))}px`;
    } else {
      pop.style.top = 'auto';
      pop.style.bottom = `${Math.round(window.innerHeight - rect.top + 6)}px`;
      const avail = Math.max(140, spaceAbove);
      pop.style.maxHeight = `${Math.min(310, avail)}px`;
      if (listEl) listEl.style.maxHeight = `${Math.max(76, Math.min(210, avail - 88))}px`;
    }
  }

  function closeLinkedItemPopover() {
    const pop = document.getElementById('linked-item-popover');
    if (pop) pop.classList.add('hidden');
  }

  let lastMentionEnterAt = 0;

  let mentionState = {
    inputEl: null,
    startIdx: -1,
    endIdx: -1,
    results: [],
    activeIdx: 0
  };

  function closeMentionAutocomplete() {
    const pop = document.getElementById('mention-autocomplete-popover');
    if (pop) {
      pop.classList.add('hidden');
      pop.innerHTML = '';
    }
    mentionState.inputEl = null;
    mentionState.startIdx = -1;
    mentionState.endIdx = -1;
    mentionState.results = [];
    mentionState.activeIdx = 0;
  }

  function insertSelectedMention(chosenItem) {
    const el = mentionState.inputEl;
    if (!el || !chosenItem || mentionState.startIdx < 0) return;

    const val = el.value || '';
    const before = val.slice(0, mentionState.startIdx);
    const after = val.slice(mentionState.endIdx);
    const inserted = `@[${chosenItem.title}] `;
    el.value = before + inserted + after;

    const newCaret = before.length + inserted.length;
    el.focus({ preventScroll: true });
    if (typeof el.setSelectionRange === 'function') {
      el.setSelectionRange(newCaret, newCaret);
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    closeMentionAutocomplete();
  }

  function getCaretAnchorRect(el) {
    const rect = el.getBoundingClientRect();
    if (el.tagName.toLowerCase() !== 'textarea') {
      return rect;
    }
    const selPos = el.selectionStart || 0;
    const style = window.getComputedStyle(el);
    const mirror = document.createElement('div');
    mirror.style.cssText = `
      position: fixed; visibility: hidden; white-space: pre-wrap; word-wrap: break-word;
      overflow-wrap: break-word; top: ${rect.top}px; left: ${rect.left}px;
      width: ${rect.width}px; font: ${style.font}; padding: ${style.padding};
      border: ${style.border}; line-height: ${style.lineHeight}; box-sizing: border-box;
    `;
    mirror.textContent = el.value.slice(0, selPos);
    const marker = document.createElement('span');
    marker.textContent = '\u200b';
    mirror.appendChild(marker);
    document.body.appendChild(mirror);
    const mRect = marker.getBoundingClientRect();
    const scrollTop = el.scrollTop || 0;
    document.body.removeChild(mirror);

    const caretTop = Math.max(rect.top, Math.min(rect.bottom - 18, mRect.top - scrollTop));
    const lineH = parseFloat(style.lineHeight) || 20;
    return {
      left: Math.max(rect.left, Math.min(rect.right - 20, mRect.left)),
      top: caretTop,
      bottom: Math.min(rect.bottom, caretTop + lineH)
    };
  }

  function positionMentionPopover(anchorRect) {
    const pop = document.getElementById('mention-autocomplete-popover');
    if (!pop || !anchorRect) return;

    const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
    const topBound = (headerRect ? headerRect.bottom : 0) + 8;
    const popW = Math.min(310, window.innerWidth - 24);
    pop.style.width = `${popW}px`;

    let left = anchorRect.left;
    if (left + popW > window.innerWidth - 12) left = Math.max(12, window.innerWidth - popW - 12);
    if (left < 12) left = 12;
    pop.style.left = `${Math.round(left)}px`;

    const spaceBelow = Math.max(0, window.innerHeight - anchorRect.bottom - 12);
    const spaceAbove = Math.max(0, anchorRect.top - topBound - 6);

    if (spaceBelow >= 150 || spaceBelow >= spaceAbove) {
      pop.style.top = `${Math.round(anchorRect.bottom + 6)}px`;
      pop.style.bottom = 'auto';
      pop.style.maxHeight = `${Math.max(110, Math.min(240, spaceBelow))}px`;
    } else {
      pop.style.top = 'auto';
      pop.style.bottom = `${Math.round(window.innerHeight - anchorRect.top + 6)}px`;
      pop.style.maxHeight = `${Math.max(110, Math.min(240, spaceAbove))}px`;
    }
  }

  function renderMentionAutocomplete() {
    const pop = document.getElementById('mention-autocomplete-popover');
    if (!pop) return;

    if (mentionState.results.length === 0) {
      pop.innerHTML = `
        <div class="mention-popover-title">Link Vault Item</div>
        <div class="mention-empty-state">No matching vault items found</div>
      `;
    } else {
      pop.innerHTML = `
        <div class="mention-popover-title">Link Vault Item (↑↓ Enter)</div>
        ${mentionState.results.map((item, idx) => {
          const sub = item.username || item.email || getItemCategoryDisplayName(item.type);
          return `
            <button type="button" class="mention-suggestion-item ${idx === mentionState.activeIdx ? 'active' : ''}" data-mention-idx="${idx}">
              <div class="mention-suggestion-icon">${getIconHtml(item)}</div>
              <div class="mention-suggestion-meta">
                <span class="mention-suggestion-title">${escapeHtml(item.title)}</span>
                <span class="mention-suggestion-sub">${escapeHtml(sub)}</span>
              </div>
              <span class="mention-suggestion-cat">${escapeHtml(getItemCategoryDisplayName(item.type))}</span>
            </button>
          `;
        }).join('')}
      `;

      pop.querySelectorAll('[data-mention-idx]').forEach(btn => {
        btn.addEventListener('mousedown', (e) => {
          e.preventDefault();
        });
        btn.addEventListener('mouseenter', () => {
          const idx = parseInt(btn.dataset.mentionIdx, 10);
          if (Number.isNaN(idx) || mentionState.activeIdx === idx) return;
          mentionState.activeIdx = idx;
          pop.querySelectorAll('.mention-suggestion-item.active').forEach(el => el.classList.remove('active'));
          btn.classList.add('active');
        });
        btn.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          const idx = parseInt(btn.dataset.mentionIdx, 10);
          const chosen = mentionState.results[idx];
          if (chosen) insertSelectedMention(chosen);
        });
      });
    }

    pop.classList.remove('hidden');
    if (mentionState.inputEl) {
      positionMentionPopover(getCaretAnchorRect(mentionState.inputEl));
    }
  }

  function handleMentionInputCheck(el) {
    if (!el || (el.tagName.toLowerCase() === 'input' && el.type !== 'text')) {
      closeMentionAutocomplete();
      return;
    }
    const selStart = el.selectionStart;
    if (typeof selStart !== 'number') {
      closeMentionAutocomplete();
      return;
    }

    const beforeCursor = (el.value || '').slice(0, selStart);
    const match = beforeCursor.match(/(^|\s)@([^\[\]\n]{0,40})$/);
    if (!match) {
      closeMentionAutocomplete();
      return;
    }

    const query = match[2].trim().toLowerCase();
    const atStart = selStart - match[2].length - 1;
    const currentId = DOM.itemId ? DOM.itemId.value : '';

    const filtered = (state.vaultItems || []).filter(v => {
      if (!v || v.deleted || v.id === currentId) return false;
      if (!query) return true;
      const catName = getItemCategoryDisplayName(v.type).toLowerCase();
      return (
        (v.title && v.title.toLowerCase().includes(query)) ||
        (v.username && v.username.toLowerCase().includes(query)) ||
        catName.includes(query)
      );
    }).slice(0, 8);

    mentionState.inputEl = el;
    mentionState.startIdx = atStart;
    mentionState.endIdx = selStart;
    mentionState.results = filtered;
    mentionState.activeIdx = 0;
    renderMentionAutocomplete();
  }

  // --- NOTION BLANK CANVAS: MODULAR VAULT FIELDS & BLOCKS ENGINE ---
  const NOTION_BLOCK_DEFS = [
    { kind: 'block', id: 'text', title: 'Text', desc: 'Plain paragraph (supports @mention)', icon: 'fa-solid fa-paragraph', category: 'Notion Blocks' },
    { kind: 'block', id: 'heading1', title: 'Heading 1', desc: 'Big section heading', icon: 'fa-solid fa-heading', category: 'Notion Blocks' },
    { kind: 'block', id: 'heading2', title: 'Heading 2', desc: 'Medium section heading', icon: 'fa-solid fa-h', category: 'Notion Blocks' },
    { kind: 'block', id: 'heading3', title: 'Heading 3', desc: 'Small section heading', icon: 'fa-solid fa-font', category: 'Notion Blocks' },
    { kind: 'block', id: 'checklist', title: 'Checklist', desc: 'Interactive To-do checkboxes', icon: 'fa-regular fa-square-check', category: 'Notion Blocks' },
    { kind: 'block', id: 'code', title: 'Code', desc: 'Monospace snippet with 1-click Copy', icon: 'fa-solid fa-code', category: 'Notion Blocks' },
    { kind: 'block', id: 'secret', title: 'Secret Row', desc: 'Masked PIN or key with Eye toggle & Copy', icon: 'fa-solid fa-eye-slash', category: 'Notion Blocks' },
    { kind: 'block', id: 'toggle', title: 'Toggle', desc: 'Collapsible section for recovery details', icon: 'fa-solid fa-caret-right', category: 'Notion Blocks' },
    { kind: 'block', id: 'callout', title: 'Callout', desc: 'Highlighted alert or info banner', icon: 'fa-regular fa-lightbulb', category: 'Notion Blocks' },
    { kind: 'block', id: 'divider', title: 'Divider', desc: 'Clean horizontal separator line', icon: 'fa-solid fa-minus', category: 'Notion Blocks' },
    { kind: 'block', id: 'subpage', title: 'Sub-page', desc: 'Nest a child page inside this page', icon: 'fa-regular fa-file-lines', category: 'Notion Blocks' }
  ];

  const NOTION_PAGE_TEMPLATES = [
    {
      kind: 'template',
      id: 'tpl_login_2fa',
      title: 'Login & 2FA Template',
      desc: 'Username, Email, Password, 2FA TOTP & backup checklist',
      icon: 'fa-solid fa-key',
      group: 'Starter Templates',
      fields: ['username', 'email', 'password', 'totp', 'url'],
      blocks: [
        { type: 'checklist', content: 'Verify 2FA recovery codes stored', checked: false },
        { type: 'callout', icon: '🔐', tone: 'cyan', content: 'Keep password updated regularly for high account security.' }
      ]
    },
    {
      kind: 'template',
      id: 'tpl_api_env',
      title: 'API & Server Secrets Template',
      desc: 'Host URL, Secret Env Key row & CLI code snippet',
      icon: 'fa-solid fa-code',
      group: 'Starter Templates',
      fields: ['url', 'notes'],
      blocks: [
        { type: 'heading2', content: 'Environment Secrets' },
        { type: 'secret', label: 'API_KEY', value: '' },
        { type: 'code', content: 'export API_KEY="<secret>"' },
        { type: 'callout', icon: '⚠️', tone: 'warning', content: 'Never commit production secrets in plain repositories.' }
      ]
    },
    {
      kind: 'template',
      id: 'tpl_ssh_key',
      title: 'SSH / Server Access Template',
      desc: 'User, Host URL, Passphrase secret & Private Key block',
      icon: 'fa-solid fa-terminal',
      group: 'Starter Templates',
      fields: ['username', 'url'],
      blocks: [
        { type: 'secret', label: 'SSH Passphrase', value: '' },
        { type: 'code', content: 'ssh user@server-ip' },
        { type: 'checklist', content: 'Tested key login access', checked: false }
      ]
    },
    {
      kind: 'template',
      id: 'tpl_bank_card',
      title: 'Bank & Card Bundle Template',
      desc: 'Bank account, IFSC, Debit card fields & UPI PIN row',
      icon: 'fa-solid fa-building-columns',
      group: 'Starter Templates',
      fields: ['bankname', 'accountno', 'ifsc', 'pin', 'cardholder', 'cardnumber', 'exp', 'cvv'],
      blocks: [
        { type: 'secret', label: 'UPI / NetBanking PIN', value: '' }
      ]
    },
    {
      kind: 'template',
      id: 'tpl_recovery_note',
      title: 'Recovery Kit & Checklist Template',
      desc: 'Heading, To-do list, Toggle & Security callout',
      icon: 'fa-solid fa-list-check',
      group: 'Starter Templates',
      fields: [],
      blocks: [
        { type: 'heading2', content: 'Recovery Checklist' },
        { type: 'checklist', content: 'Primary recovery email confirmed', checked: false },
        { type: 'checklist', content: 'Offline backup stored safely', checked: false },
        { type: 'toggle', title: 'Recovery Codes & Instructions', content: '', open: true },
        { type: 'callout', icon: '💡', tone: 'default', content: 'Type / to add any block or credential field.' }
      ]
    }
  ];

  const VAULT_FIELD_CATALOG = [
    { kind: 'field', id: 'username', title: 'Username', desc: 'Account handle or login ID', icon: 'fa-regular fa-user', focusId: 'item-username', group: 'Credentials' },
    { kind: 'field', id: 'email', title: 'Email', desc: 'Login or recovery email address', icon: 'fa-regular fa-envelope', focusId: 'item-email', group: 'Credentials' },
    { kind: 'field', id: 'password', title: 'Password', desc: 'Secret with generator & strength bar', icon: 'fa-solid fa-key', focusId: 'item-password', group: 'Credentials' },
    { kind: 'field', id: 'totp', title: '2FA Key (TOTP)', desc: 'Live 6-digit code in Authenticator', icon: 'fa-solid fa-shield-halved', focusId: 'item-totp', group: 'Credentials' },
    { kind: 'field', id: 'url', title: 'Website URL', desc: 'Auto-detects real brand icon', icon: 'fa-solid fa-globe', focusId: 'item-url', group: 'Credentials' },
    { kind: 'field', id: 'mobile', title: 'Mobile Number', desc: 'Linked OTP phone number', icon: 'fa-solid fa-mobile-screen', focusId: 'item-mobile', group: 'Credentials' },
    { kind: 'field', id: 'backupCodes', title: '2FA Backup Codes', desc: 'Multi-line recovery codes', icon: 'fa-solid fa-life-ring', focusId: 'item-backup-codes', group: 'Credentials' },
    { kind: 'bundle', id: 'loginBundle', keys: ['username', 'email', 'password', 'url'], title: 'Login Bundle', desc: 'Add Username, Email, Password & URL together', icon: 'fa-solid fa-user-lock', group: 'Credentials' },

    { kind: 'bundle', id: 'cardBundle', keys: ['cardholder', 'cardnumber', 'exp', 'cvv'], title: 'Debit Card Bundle', desc: 'Add Cardholder, Number, Expiry & CVV', icon: 'fa-solid fa-credit-card', group: 'Card & Bank' },
    { kind: 'field', id: 'cardholder', title: 'Cardholder Name', desc: 'Name printed on card', icon: 'fa-regular fa-credit-card', focusId: 'item-cardholder', group: 'Card & Bank' },
    { kind: 'field', id: 'cardnumber', title: 'Card Number', desc: '16-digit card number', icon: 'fa-solid fa-credit-card', focusId: 'item-cardnumber', group: 'Card & Bank' },
    { kind: 'field', id: 'exp', title: 'Card Expiry (MM/YY)', desc: 'Valid thru month & year', icon: 'fa-regular fa-calendar', focusId: 'item-exp', group: 'Card & Bank' },
    { kind: 'field', id: 'cvv', title: 'CVV / CVC', desc: '3 or 4 digit security code', icon: 'fa-solid fa-lock', focusId: 'item-cvv', group: 'Card & Bank' },

    { kind: 'bundle', id: 'bankBundle', keys: ['bankname', 'accountno', 'ifsc', 'pin'], title: 'Bank Account Bundle', desc: 'Add Bank Name, A/C No, IFSC & PIN', icon: 'fa-solid fa-building-columns', group: 'Card & Bank' },
    { kind: 'field', id: 'bankname', title: 'Bank Name', desc: 'SBI, HDFC, ICICI, etc.', icon: 'fa-solid fa-building-columns', focusId: 'item-bankname', group: 'Card & Bank' },
    { kind: 'field', id: 'accountno', title: 'Account Number', desc: 'Bank account number', icon: 'fa-solid fa-hashtag', focusId: 'item-accountno', group: 'Card & Bank' },
    { kind: 'field', id: 'ifsc', title: 'IFSC Code', desc: 'Branch routing code', icon: 'fa-solid fa-code-branch', focusId: 'item-ifsc', group: 'Card & Bank' },
    { kind: 'field', id: 'pin', title: 'ATM / UPI PIN', desc: 'Masked banking PIN', icon: 'fa-solid fa-asterisk', focusId: 'item-pin', group: 'Card & Bank' },

    { kind: 'field', id: 'customFields', title: 'Custom Field', desc: 'Add any key/value (secret option)', icon: 'fa-solid fa-sliders', group: 'Properties & Vault Extras' },
    { kind: 'field', id: 'tags', title: 'Labels / Tags', desc: 'Color-coded Notion tag pills', icon: 'fa-solid fa-tags', focusId: 'item-tags', group: 'Properties & Vault Extras' },
    { kind: 'field', id: 'linkedItems', title: 'Linked Items (@Mention)', desc: 'Connect related logins, cards or notes', icon: 'fa-solid fa-link', group: 'Properties & Vault Extras' },
    { kind: 'field', id: 'notes', title: 'Simple Note Box', desc: 'Classic multiline note with @mention', icon: 'fa-regular fa-note-sticky', focusId: 'item-notes', group: 'Properties & Vault Extras' },
    { kind: 'action', id: 'iconPicker', title: 'Card Icon / Brand Logo', desc: 'Choose logo or auto-detect from URL', icon: 'fa-solid fa-icons', group: 'Properties & Vault Extras' }
  ];

  const CALLOUT_PRESETS = [
    { icon: '💡', tone: 'default' },
    { icon: '⚠️', tone: 'warning' },
    { icon: '🔐', tone: 'cyan' },
    { icon: '🚨', tone: 'danger' },
    { icon: '✅', tone: 'default' }
  ];

  const TURN_INTO_TYPES = [
    { id: 'text', label: 'Text' },
    { id: 'heading1', label: 'Heading 1' },
    { id: 'heading2', label: 'Heading 2' },
    { id: 'heading3', label: 'Heading 3' },
    { id: 'checklist', label: 'Checklist' },
    { id: 'code', label: 'Code' },
    { id: 'secret', label: 'Secret Row' },
    { id: 'toggle', label: 'Toggle' },
    { id: 'callout', label: 'Callout' }
  ];

  let notionMenuState = {
    isOpen: false,
    anchorEl: null,
    insertAfterIndex: null,
    replaceSlashBlockIndex: null,
    slashStartIdx: -1,
    slashEndIdx: -1,
    filterQuery: '',
    activeIndex: 0,
    visibleItems: []
  };

  let notionContextState = {
    isOpen: false,
    blockIndex: -1
  };

  let draggedNotionBlockIdx = -1;

  function genNotionBlockId() {
    return 'blk_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6);
  }

  function createNotionBlock(type = 'text', overrides = {}) {
    return {
      id: genNotionBlockId(),
      type,
      content: '',
      title: '',
      label: '',
      value: '',
      targetId: null,
      checked: false,
      open: true,
      icon: '💡',
      tone: 'default',
      ...overrides
    };
  }

  function cloneNotionBlock(b) {
    if (!b || typeof b !== 'object') return createNotionBlock('text');
    return {
      id: b.id || genNotionBlockId(),
      type: b.type || 'text',
      content: typeof b.content === 'string' ? b.content : '',
      title: typeof b.title === 'string' ? b.title : '',
      label: typeof b.label === 'string' ? b.label : '',
      value: typeof b.value === 'string' ? b.value : '',
      targetId: b.targetId || null,
      checked: !!b.checked,
      open: b.open !== undefined ? !!b.open : true,
      icon: b.icon || '💡',
      tone: b.tone || 'default'
    };
  }

  function isEmptyNotionBlock(b) {
    if (!b) return true;
    if (b.type === 'divider') return false;
    if (b.type === 'subpage') return !(b.title || '').trim() && !b.targetId;
    if (b.type === 'secret') return !(b.label || '').trim() && !(b.value || '').trim();
    if (b.type === 'toggle') return !(b.title || '').trim() && !(b.content || '').trim();
    return !(b.content || '').trim();
  }

  function normalizeBlocksForSave(blocks) {
    if (!Array.isArray(blocks)) return [];
    return blocks
      .filter(b => !isEmptyNotionBlock(b))
      .map(b => {
        const clean = { id: b.id || genNotionBlockId(), type: b.type || 'text' };
        if (clean.type === 'divider') return clean;
        if (clean.type === 'subpage') {
          clean.title = (b.title || '').trim();
          clean.targetId = b.targetId || null;
          return clean;
        }
        if (clean.type === 'secret') {
          clean.label = (b.label || '').trim();
          clean.value = b.value || '';
          return clean;
        }
        if (clean.type === 'toggle') {
          clean.title = (b.title || '').trim();
          clean.content = (b.content || '').replace(/\s+$/, '');
          clean.open = b.open !== undefined ? !!b.open : true;
          return clean;
        }
        clean.content = (b.content || '').replace(/\s+$/, '');
        if (clean.type === 'checklist') clean.checked = !!b.checked;
        if (clean.type === 'callout') {
          clean.icon = b.icon || '💡';
          clean.tone = b.tone || 'default';
        }
        return clean;
      });
  }

  function autoResizeNotionTextarea(el) {
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.max(el.scrollHeight, 26)}px`;
  }

  function updateNotionPropPills() {
    const lblBtn = document.getElementById('btn-notion-toggle-labels');
    const lblTxt = document.getElementById('notion-prop-labels-text');
    const linkBtn = document.getElementById('btn-notion-toggle-links');
    const linkTxt = document.getElementById('notion-prop-links-text');

    const rawTags = DOM.itemTags
      ? DOM.itemTags.value.split(/[,#\s]+/).map(t => t.trim().toLowerCase()).filter(Boolean)
      : [];
    const tagCount = Array.from(new Set(rawTags)).length;
    if (lblTxt) lblTxt.textContent = tagCount > 0 ? `Labels (${tagCount})` : 'Add Labels';
    if (lblBtn) lblBtn.classList.toggle('is-active', state.activeFieldKeys.has('tags') || tagCount > 0);

    const linkCount = Array.isArray(state.editingLinkedIds) ? state.editingLinkedIds.length : 0;
    if (linkTxt) linkTxt.textContent = linkCount > 0 ? `Linked (${linkCount})` : 'Link Item';
    if (linkBtn) linkBtn.classList.toggle('is-active', state.activeFieldKeys.has('linkedItems') || linkCount > 0);
  }

  function updateBlankCanvasHint() {
    const hint = document.getElementById('notion-empty-hint-sub');
    const tplBar = document.getElementById('notion-template-bar');
    const hasFields = !!(state.activeFieldKeys && state.activeFieldKeys.size > 0);
    const hasNonEmptyBlocks = Array.isArray(state.editingBlocks) && state.editingBlocks.some(b => !isEmptyNotionBlock(b));
    const isDirtyTitle = !!(DOM.itemTitleInput && DOM.itemTitleInput.value.trim());
    const hideBlankGuides = hasFields || hasNonEmptyBlocks;
    if (hint) hint.classList.toggle('hidden', hideBlankGuides);
    if (tplBar) tplBar.classList.toggle('hidden', hideBlankGuides || isDirtyTitle);
  }

  function applyNotionTemplate(templateId, opts = {}) {
    if (state.editingLocked) return;
    const tpl = NOTION_PAGE_TEMPLATES.find(t => t.id === templateId);
    if (!tpl) return;
    if (typeof pushEditorUndoSnapshot === 'function') pushEditorUndoSnapshot();

    (tpl.fields || []).forEach((k) => {
      addModularField(k, { focus: false, openPicker: false, skipUndo: true });
    });

    const newBlocks = (tpl.blocks || []).map(b => createNotionBlock(b.type || 'text', b));
    if (newBlocks.length > 0) {
      const existing = state.editingBlocks || [];
      if (existing.length === 1 && isEmptyNotionBlock(existing[0])) {
        state.editingBlocks = newBlocks;
      } else {
        state.editingBlocks = [...existing, ...newBlocks];
      }
      renderNotionBlocksEditor();
    } else {
      updateBlankCanvasHint();
    }

    commitEditorStableSnapshot();

    if (DOM.itemTitleInput && !DOM.itemTitleInput.value.trim()) {
      DOM.itemTitleInput.focus({ preventScroll: true });
    }
    showToast(`Applied ${tpl.title}`, 'info');
  }

  function applyModularFieldVisibility() {
    const stage = document.getElementById('modular-fields-stage');
    if (!stage) return;
    stage.querySelectorAll('.pn-modular-field[data-field-key]').forEach(el => {
      const key = el.dataset.fieldKey;
      const isVisible = state.activeFieldKeys.has(key);
      el.classList.toggle('hidden', !isVisible);
    });
    updateNotionPropPills();
    updateBlankCanvasHint();
    setTimeout(() => {
      stage.querySelectorAll('textarea.auto-expand').forEach(ta => {
        if (!ta.closest('.pn-modular-field.hidden')) {
          ta.dispatchEvent(new Event('input'));
        }
      });
    }, 10);
  }

  function clearModularFieldValue(key) {
    const clearMap = {
      username: () => { if (DOM.itemUsername) DOM.itemUsername.value = ''; },
      email: () => { if (DOM.itemEmail) DOM.itemEmail.value = ''; },
      mobile: () => { if (DOM.itemMobile) DOM.itemMobile.value = ''; },
      password: () => {
        if (DOM.itemPassword) DOM.itemPassword.value = '';
        if (DOM.itemStrengthBar) DOM.itemStrengthBar.className = 'strength-bar';
      },
      totp: () => { if (DOM.itemTotp) DOM.itemTotp.value = ''; },
      backupCodes: () => { if (DOM.itemBackupCodes) DOM.itemBackupCodes.value = ''; },
      url: () => { if (DOM.itemUrl) DOM.itemUrl.value = ''; },
      cardholder: () => { if (DOM.itemCardholder) DOM.itemCardholder.value = ''; },
      cardnumber: () => { if (DOM.itemCardnumber) DOM.itemCardnumber.value = ''; },
      exp: () => { if (DOM.itemExp) DOM.itemExp.value = ''; },
      cvv: () => { if (DOM.itemCvv) DOM.itemCvv.value = ''; },
      bankname: () => { if (DOM.itemBankname) DOM.itemBankname.value = ''; },
      accountno: () => { if (DOM.itemAccountno) DOM.itemAccountno.value = ''; },
      ifsc: () => { if (DOM.itemIfsc) DOM.itemIfsc.value = ''; },
      pin: () => { if (DOM.itemPin) DOM.itemPin.value = ''; },
      notes: () => { if (DOM.itemNotes) DOM.itemNotes.value = ''; },
      customFields: () => { if (DOM.customFieldsContainer) DOM.customFieldsContainer.innerHTML = ''; },
      linkedItems: () => {
        state.editingLinkedIds = [];
        renderEditingLinkedChips();
        closeLinkedItemPopover();
      },
      tags: () => {
        if (DOM.itemTags) DOM.itemTags.value = '';
        renderInlineFormLabels([]);
      }
    };
    if (clearMap[key]) clearMap[key]();
  }

  function addModularField(key, options = {}) {
    if (state.editingLocked) return;
    const { focus = true, openPicker = true, skipUndo = false } = options;
    if (!skipUndo) pushEditorUndoSnapshot();
    state.activeFieldKeys.add(key);

    if (key === 'customFields' && DOM.customFieldsContainer && DOM.customFieldsContainer.children.length === 0) {
      DOM.customFieldsContainer.appendChild(createCustomFieldRow('', '', false));
    }

    applyModularFieldVisibility();
    if (!skipUndo) commitEditorStableSnapshot();

    if (key === 'linkedItems' && openPicker) {
      const btn = document.getElementById('btn-open-linked-item-picker');
      const pop = document.getElementById('linked-item-popover');
      if (btn && pop && pop.classList.contains('hidden')) {
        setTimeout(() => btn.click(), 30);
      }
      return;
    }

    if (focus) {
      const def = VAULT_FIELD_CATALOG.find(f => f.id === key);
      const focusEl = def && def.focusId
        ? document.getElementById(def.focusId)
        : (key === 'customFields' && DOM.customFieldsContainer ? DOM.customFieldsContainer.querySelector('.cf-label') : null);
      if (focusEl) {
        setTimeout(() => {
          focusEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          focusEl.focus({ preventScroll: true });
        }, 30);
      }
    }
  }

  function removeModularField(key) {
    if (state.editingLocked) return;
    pushEditorUndoSnapshot();
    clearModularFieldValue(key);
    state.activeFieldKeys.delete(key);
    applyModularFieldVisibility();
    commitEditorStableSnapshot();
  }

  function positionNotionPopoverBox(pop, anchorEl, prefWidth = 320) {
    if (!pop) return;
    const popW = Math.min(prefWidth, window.innerWidth - 24);
    pop.style.width = `${popW}px`;

    let rect;
    const fieldWrap = anchorEl && anchorEl.closest ? anchorEl.closest('.pn-modular-field') : null;
    const blockRow = !fieldWrap && anchorEl && anchorEl.closest ? anchorEl.closest('.notion-block-row') : null;

    if (fieldWrap && fieldWrap.isConnected) {
      const innerEl = fieldWrap.querySelector('.pn-modular-field-inner') || fieldWrap;
      const innerRect = innerEl.getBoundingClientRect();
      rect = {
        left: innerRect.left,
        right: innerRect.right,
        top: innerRect.top,
        bottom: innerRect.bottom
      };
    } else if (blockRow && blockRow.isConnected) {
      const bodyEl = blockRow.querySelector('.notion-block-body') || blockRow;
      const bodyRect = bodyEl.getBoundingClientRect();
      const btnRect = anchorEl.getBoundingClientRect();
      const useBodyVertical = bodyRect.height <= 150;
      rect = {
        left: bodyRect.left,
        right: bodyRect.right,
        top: useBodyVertical ? bodyRect.top : btnRect.top,
        bottom: useBodyVertical ? bodyRect.bottom : btnRect.bottom
      };
    } else if (anchorEl && anchorEl.isConnected) {
      rect = anchorEl.getBoundingClientRect();
    } else {
      rect = { left: 24, right: 24, top: 140, bottom: 180 };
    }

    let left = rect.left;
    if (left + popW > window.innerWidth - 12) {
      left = Math.max(12, window.innerWidth - popW - 12);
    }
    left = Math.max(12, left);
    pop.style.left = `${Math.round(left)}px`;

    const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
    const topBound = (headerRect ? headerRect.bottom : 0) + 8;
    const availBelow = Math.max(0, window.innerHeight - rect.bottom - 18);
    const availAbove = Math.max(0, rect.top - topBound - 6);
    const listEl = pop.querySelector('.notion-block-menu-list');

    if (availBelow >= 190 || availBelow >= availAbove) {
      const cap = Math.max(110, availBelow);
      if (listEl) listEl.style.maxHeight = `${Math.min(340, Math.max(66, cap - 52))}px`;
      pop.style.maxHeight = `${cap}px`;
      pop.style.top = `${Math.round(rect.bottom + 6)}px`;
      pop.style.bottom = 'auto';
    } else {
      const cap = Math.max(110, availAbove);
      if (listEl) listEl.style.maxHeight = `${Math.min(340, Math.max(66, cap - 52))}px`;
      pop.style.maxHeight = `${cap}px`;
      pop.style.top = 'auto';
      pop.style.bottom = `${Math.round(window.innerHeight - rect.top + 6)}px`;
    }
  }

  function closeNotionBlockMenu() {
    const pop = document.getElementById('notion-block-menu');
    if (pop) pop.classList.add('hidden');
    notionMenuState.isOpen = false;
    notionMenuState.anchorEl = null;
    notionMenuState.insertAfterIndex = null;
    notionMenuState.replaceSlashBlockIndex = null;
    notionMenuState.slashStartIdx = -1;
    notionMenuState.slashEndIdx = -1;
    notionMenuState.filterQuery = '';
    notionMenuState.activeIndex = 0;
    notionMenuState.visibleItems = [];
    const viewEditEl = document.getElementById('view-item-edit');
    if (viewEditEl) {
      viewEditEl.classList.remove('notion-menu-is-open', 'notion-menu-hide-addbar');
    }
  }

  function closeNotionBlockContextMenu() {
    const pop = document.getElementById('notion-block-context-menu');
    if (pop) pop.classList.add('hidden');
    notionContextState.isOpen = false;
    notionContextState.blockIndex = -1;
  }

  function getOrderedVaultFieldMenuItems() {
    const curType = DOM.itemType ? DOM.itemType.value : 'login';
    let priorityGroup = 'Credentials';
    if (curType === 'card' || curType === 'bank') priorityGroup = 'Card & Bank';
    else if (curType === 'note') priorityGroup = 'Properties & Vault Extras';

    const groupRank = {
      [priorityGroup]: 0,
      'Credentials': 1,
      'Card & Bank': 2,
      'Properties & Vault Extras': 3
    };

    return [...VAULT_FIELD_CATALOG].sort((a, b) => (groupRank[a.group] ?? 9) - (groupRank[b.group] ?? 9));
  }

  function renderNotionBlockMenu(query = '') {
    const listEl = document.getElementById('notion-block-menu-list');
    const pop = document.getElementById('notion-block-menu');
    if (!listEl || !pop) return;

    const q = String(query || '').trim().toLowerCase();
    const matches = (entry) => {
      if (!q) return true;
      return (
        entry.title.toLowerCase().includes(q) ||
        entry.desc.toLowerCase().includes(q) ||
        entry.id.toLowerCase().includes(q)
      );
    };

    const matchingBlocks = NOTION_BLOCK_DEFS.filter(matches);
    const orderedFields = getOrderedVaultFieldMenuItems().filter(matches);
    const matchingTemplates = NOTION_PAGE_TEMPLATES.filter(matches);

    const grouped = [];
    if (matchingBlocks.length > 0) {
      grouped.push({ label: 'Notion Blocks', items: matchingBlocks });
    }
    const seenGroups = new Set();
    orderedFields.forEach(item => {
      if (!seenGroups.has(item.group)) {
        seenGroups.add(item.group);
        grouped.push({
          label: item.group,
          items: orderedFields.filter(x => x.group === item.group)
        });
      }
    });
    if (matchingTemplates.length > 0) {
      grouped.push({ label: 'Starter Templates', items: matchingTemplates });
    }

    const flatItems = [];
    grouped.forEach(g => g.items.forEach(it => flatItems.push(it)));
    notionMenuState.visibleItems = flatItems;

    if (flatItems.length === 0) {
      notionMenuState.activeIndex = 0;
      listEl.innerHTML = '<div class="mention-empty-state" style="padding:1rem;">No matching blocks or fields</div>';
      positionNotionPopoverBox(pop, notionMenuState.anchorEl, 320);
      return;
    }

    if (notionMenuState.activeIndex >= flatItems.length) {
      notionMenuState.activeIndex = 0;
    }

    let runningIdx = 0;
    listEl.innerHTML = grouped.map(section => `
      <div class="notion-menu-section-label">${escapeHtml(section.label)}</div>
      ${section.items.map(entry => {
        const idx = runningIdx++;
        const isActive = idx === notionMenuState.activeIndex;
        const isAdded = entry.kind === 'field' && entry.id !== 'customFields' && state.activeFieldKeys.has(entry.id);
        return `
          <button type="button" class="notion-menu-item-btn ${isActive ? 'active' : ''}" data-menu-idx="${idx}">
            <div class="notion-menu-item-icon"><i class="${escapeHtml(entry.icon)}"></i></div>
            <div class="notion-menu-item-meta">
              <span class="notion-menu-item-title">${escapeHtml(entry.title)}</span>
              <span class="notion-menu-item-desc">${escapeHtml(entry.desc)}</span>
            </div>
            ${isAdded ? '<span class="notion-menu-added-badge">Added</span>' : ''}
          </button>
        `;
      }).join('')}
    `).join('');

    listEl.querySelectorAll('.notion-menu-item-btn').forEach(btn => {
      btn.addEventListener('mousedown', (e) => e.preventDefault());
      btn.addEventListener('mouseenter', () => {
        const idx = parseInt(btn.dataset.menuIdx, 10);
        if (Number.isNaN(idx) || notionMenuState.activeIndex === idx) return;
        notionMenuState.activeIndex = idx;
        listEl.querySelectorAll('.notion-menu-item-btn.active').forEach(el => el.classList.remove('active'));
        btn.classList.add('active');
      });
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        const idx = parseInt(btn.dataset.menuIdx, 10);
        const choice = notionMenuState.visibleItems[idx];
        if (choice) executeNotionMenuChoice(choice);
      });
    });

    positionNotionPopoverBox(pop, notionMenuState.anchorEl, 320);
  }

  function openNotionBlockMenu(opts = {}) {
    if (state.editingLocked) return;
    const pop = document.getElementById('notion-block-menu');
    const searchEl = document.getElementById('notion-menu-search');
    if (!pop) return;

    closeNotionBlockContextMenu();
    closeMentionAutocomplete();

    notionMenuState.isOpen = true;
    notionMenuState.anchorEl = opts.anchorEl || document.getElementById('btn-notion-add-trigger');
    notionMenuState.insertAfterIndex = typeof opts.insertAfterIndex === 'number' ? opts.insertAfterIndex : null;
    notionMenuState.replaceSlashBlockIndex = typeof opts.replaceSlashBlockIndex === 'number' ? opts.replaceSlashBlockIndex : null;
    notionMenuState.slashStartIdx = typeof opts.slashStartIdx === 'number' ? opts.slashStartIdx : -1;
    notionMenuState.slashEndIdx = typeof opts.slashEndIdx === 'number' ? opts.slashEndIdx : -1;
    notionMenuState.filterQuery = opts.query || '';
    notionMenuState.activeIndex = 0;

    const viewEditEl = document.getElementById('view-item-edit');
    if (viewEditEl) {
      viewEditEl.classList.add('notion-menu-is-open');
      const anchoredInsideBlock = !!(notionMenuState.anchorEl && notionMenuState.anchorEl.closest && notionMenuState.anchorEl.closest('.notion-block-row'));
      viewEditEl.classList.toggle('notion-menu-hide-addbar', anchoredInsideBlock);
    }

    if (searchEl) {
      searchEl.value = notionMenuState.filterQuery;
    }

    pop.classList.remove('hidden');
    renderNotionBlockMenu(notionMenuState.filterQuery);
    requestAnimationFrame(() => positionNotionPopoverBox(pop, notionMenuState.anchorEl, 320));

    if (!opts.keepEditorFocus && searchEl && window.innerWidth > 992) {
      setTimeout(() => searchEl.focus({ preventScroll: true }), 25);
    }
  }

  function focusNotionBlock(index) {
    const editor = document.getElementById('notion-blocks-editor');
    if (!editor) return;
    setTimeout(() => {
      const row = editor.querySelector(`.notion-block-row[data-block-index="${index}"]`);
      if (!row) return;
      const targetInput = row.querySelector('textarea, input');
      if (targetInput) {
        targetInput.focus({ preventScroll: true });
        if (typeof targetInput.setSelectionRange === 'function') {
          const len = targetInput.value.length;
          targetInput.setSelectionRange(len, len);
        }
      }
    }, 20);
  }

  function executeNotionMenuChoice(choice) {
    if (!choice) return;

    const slashIdx = notionMenuState.replaceSlashBlockIndex;
    const insertAfter = notionMenuState.insertAfterIndex;
    const slashStart = notionMenuState.slashStartIdx;
    const slashEnd = notionMenuState.slashEndIdx;

    if (typeof slashIdx === 'number' && state.editingBlocks[slashIdx]) {
      const curBlk = state.editingBlocks[slashIdx];
      if (typeof curBlk.content === 'string' && slashStart >= 0) {
        curBlk.content = curBlk.content.slice(0, slashStart) + curBlk.content.slice(Math.max(slashStart, slashEnd));
      }
    }

    closeNotionBlockMenu();

    if (choice.kind === 'template') {
      if (typeof slashIdx === 'number' && state.editingBlocks[slashIdx] && isEmptyNotionBlock(state.editingBlocks[slashIdx])) {
        state.editingBlocks.splice(slashIdx, 1);
      }
      applyNotionTemplate(choice.id);
      return;
    }

    if (choice.kind === 'block') {
      pushEditorUndoSnapshot();
      const newBlock = createNotionBlock(choice.id);
      if (typeof slashIdx === 'number' && state.editingBlocks[slashIdx] && isEmptyNotionBlock(state.editingBlocks[slashIdx]) && state.editingBlocks[slashIdx].type === 'text') {
        state.editingBlocks[slashIdx] = newBlock;
        renderNotionBlocksEditor();
        commitEditorStableSnapshot();
        focusNotionBlock(slashIdx);
      } else {
        const targetPos = typeof insertAfter === 'number'
          ? Math.min(state.editingBlocks.length, insertAfter + 1)
          : (typeof slashIdx === 'number' ? Math.min(state.editingBlocks.length, slashIdx + 1) : state.editingBlocks.length);
        state.editingBlocks.splice(targetPos, 0, newBlock);
        renderNotionBlocksEditor();
        commitEditorStableSnapshot();
        focusNotionBlock(targetPos);
      }
      return;
    }

    if (typeof slashIdx === 'number' && state.editingBlocks[slashIdx] && isEmptyNotionBlock(state.editingBlocks[slashIdx]) && state.editingBlocks.length > 1) {
      state.editingBlocks.splice(slashIdx, 1);
      renderNotionBlocksEditor();
    } else if (typeof slashIdx === 'number' && state.editingBlocks[slashIdx] && isEmptyNotionBlock(state.editingBlocks[slashIdx]) && state.editingBlocks.length === 1) {
      state.editingBlocks = [];
      renderNotionBlocksEditor();
    }

    if (choice.kind === 'action' && choice.id === 'iconPicker') {
      const btnIcon = document.getElementById('btn-choose-item-icon');
      if (btnIcon) setTimeout(() => btnIcon.click(), 30);
      return;
    }

    if (choice.kind === 'bundle' && Array.isArray(choice.keys)) {
      pushEditorUndoSnapshot();
      choice.keys.forEach((k, idx) => addModularField(k, { focus: idx === 0, openPicker: false, skipUndo: true }));
      commitEditorStableSnapshot();
      return;
    }

    if (choice.kind === 'field') {
      if (choice.id === 'customFields' && state.activeFieldKeys.has('customFields') && DOM.customFieldsContainer) {
        const newRow = createCustomFieldRow('', '', false);
        DOM.customFieldsContainer.appendChild(newRow);
        const inp = newRow.querySelector('.cf-label');
        if (inp) setTimeout(() => inp.focus({ preventScroll: true }), 25);
        return;
      }
      addModularField(choice.id, { focus: true, openPicker: true });
    }
  }

  function openNotionBlockContextMenu(blockIndex, anchorEl) {
    if (state.editingLocked) return;
    const pop = document.getElementById('notion-block-context-menu');
    const contentEl = document.getElementById('notion-block-context-content');
    const block = state.editingBlocks[blockIndex];
    if (!pop || !contentEl || !block) return;

    closeNotionBlockMenu();
    notionContextState.isOpen = true;
    notionContextState.blockIndex = blockIndex;

    const canMoveUp = blockIndex > 0;
    const canMoveDown = blockIndex < state.editingBlocks.length - 1;

    const isSubpage = block.type === 'subpage';
    contentEl.innerHTML = `
      ${!isSubpage ? `
        <div class="notion-menu-section-label" style="padding-top:0.2rem;">Turn Into</div>
        <div class="notion-ctx-turninto-grid">
          ${TURN_INTO_TYPES.map(t => `
            <button type="button" class="notion-turninto-chip ${block.type === t.id ? 'active' : ''}" data-turn-type="${t.id}">
              ${escapeHtml(t.label)}
            </button>
          `).join('')}
        </div>
      ` : ''}
      <div class="notion-ctx-actions">
        ${canMoveUp ? `<button type="button" class="notion-ctx-btn" data-ctx-action="up"><i class="fa-solid fa-arrow-up"></i><span>Move Up</span></button>` : ''}
        ${canMoveDown ? `<button type="button" class="notion-ctx-btn" data-ctx-action="down"><i class="fa-solid fa-arrow-down"></i><span>Move Down</span></button>` : ''}
        <button type="button" class="notion-ctx-btn" data-ctx-action="duplicate"><i class="fa-regular fa-clone"></i><span>Duplicate</span></button>
        <button type="button" class="notion-ctx-btn danger" data-ctx-action="delete"><i class="fa-regular fa-trash-can"></i><span>Delete Block</span></button>
      </div>
    `;

    contentEl.querySelectorAll('[data-turn-type]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const nextType = btn.dataset.turnType;
        const cur = state.editingBlocks[blockIndex];
        if (!cur) return;
        pushEditorUndoSnapshot();
        const prevText = cur.content || cur.title || cur.value || '';
        const prevLabel = cur.label || '';
        cur.type = nextType;
        if (nextType === 'toggle' && !cur.title) {
          cur.title = prevText;
          cur.content = '';
        } else if (nextType === 'secret') {
          if (!cur.value) cur.value = prevText;
          if (!cur.label) cur.label = prevLabel;
        } else if (!cur.content && prevText) {
          cur.content = prevText;
        }
        closeNotionBlockContextMenu();
        renderNotionBlocksEditor();
        commitEditorStableSnapshot();
        focusNotionBlock(blockIndex);
      });
    });

    contentEl.querySelectorAll('[data-ctx-action]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const act = btn.dataset.ctxAction;
        if (act === 'up' && blockIndex > 0) {
          pushEditorUndoSnapshot();
          const [moved] = state.editingBlocks.splice(blockIndex, 1);
          state.editingBlocks.splice(blockIndex - 1, 0, moved);
          closeNotionBlockContextMenu();
          renderNotionBlocksEditor();
          commitEditorStableSnapshot();
          focusNotionBlock(blockIndex - 1);
        } else if (act === 'down' && blockIndex < state.editingBlocks.length - 1) {
          pushEditorUndoSnapshot();
          const [moved] = state.editingBlocks.splice(blockIndex, 1);
          state.editingBlocks.splice(blockIndex + 1, 0, moved);
          closeNotionBlockContextMenu();
          renderNotionBlocksEditor();
          commitEditorStableSnapshot();
          focusNotionBlock(blockIndex + 1);
        } else if (act === 'duplicate') {
          pushEditorUndoSnapshot();
          const dup = cloneNotionBlock({ ...state.editingBlocks[blockIndex], id: genNotionBlockId() });
          state.editingBlocks.splice(blockIndex + 1, 0, dup);
          closeNotionBlockContextMenu();
          renderNotionBlocksEditor();
          commitEditorStableSnapshot();
          focusNotionBlock(blockIndex + 1);
        } else if (act === 'delete') {
          pushEditorUndoSnapshot();
          state.editingBlocks.splice(blockIndex, 1);
          if (state.editingBlocks.length === 0 && state.activeFieldKeys.size === 0) {
            state.editingBlocks.push(createNotionBlock('text'));
          }
          closeNotionBlockContextMenu();
          renderNotionBlocksEditor();
          commitEditorStableSnapshot();
        }
      });
    });

    pop.classList.remove('hidden');
    positionNotionPopoverBox(pop, anchorEl, 245);
  }

  function checkSlashTriggerOnBlock(el, blockIndex) {
    if (!el || typeof el.selectionStart !== 'number') return false;
    const sel = el.selectionStart;
    const before = (el.value || '').slice(0, sel);
    const match = before.match(/(^|\n)\/([a-z0-9 ]{0,20})$/i);
    if (!match) {
      if (notionMenuState.isOpen && notionMenuState.replaceSlashBlockIndex === blockIndex) {
        closeNotionBlockMenu();
      }
      return false;
    }

    const prefixLen = match[1].length;
    const startIdx = sel - match[0].length + prefixLen;
    const query = match[2] || '';
    const rowEl = el.closest('.notion-block-row') || el;

    if (notionMenuState.isOpen && notionMenuState.replaceSlashBlockIndex === blockIndex) {
      notionMenuState.slashStartIdx = startIdx;
      notionMenuState.slashEndIdx = sel;
      notionMenuState.filterQuery = query;
      const searchEl = document.getElementById('notion-menu-search');
      if (searchEl) searchEl.value = query;
      renderNotionBlockMenu(query);
    } else {
      openNotionBlockMenu({
        anchorEl: rowEl,
        insertAfterIndex: blockIndex,
        replaceSlashBlockIndex: blockIndex,
        slashStartIdx: startIdx,
        slashEndIdx: sel,
        query,
        keepEditorFocus: true
      });
    }
    return true;
  }

  function buildBlockBodyHtml(b, idx) {
    if (b.type === 'divider') {
      return '<div class="notion-divider-line" aria-label="Divider"></div>';
    }
    if (b.type === 'subpage') {
      const linked = b.targetId
        ? (state.vaultItems || []).find(v => String(v.id) === String(b.targetId) && !v.deleted)
        : null;
      const subTitle = b.title || (linked ? linked.title : '');
      const iconHtml = linked ? getIconHtml(linked) : '<i class="fa-regular fa-file-lines"></i>';
      return `
        <div class="notion-subpage-row">
          <span class="notion-subpage-icon">${iconHtml}</span>
          <input type="text" class="notion-subpage-title-input" data-block-field="title" placeholder="Sub-page title..." value="${escapeHtml(subTitle)}">
          ${linked
            ? `<button type="button" class="btn-open-subpage-inline" data-action="open-subpage" data-target-id="${escapeHtml(linked.id)}">Open <i class="fa-solid fa-arrow-right"></i></button>`
            : '<span class="notion-subpage-hint">Created on Save</span>'}
        </div>
      `;
    }
    if (b.type === 'heading1' || b.type === 'heading2' || b.type === 'heading3') {
      const cls = b.type === 'heading1' ? 'notion-block-h1' : (b.type === 'heading2' ? 'notion-block-h2' : 'notion-block-h3');
      const ph = b.type === 'heading1' ? 'Heading 1' : (b.type === 'heading2' ? 'Heading 2' : 'Heading 3');
      return `<textarea rows="1" class="notion-block-text-input notion-mention-input ${cls}" data-block-field="content" placeholder="${ph}">${escapeHtml(b.content || '')}</textarea>`;
    }
    if (b.type === 'checklist') {
      return `
        <div class="notion-checklist-row ${b.checked ? 'is-checked' : ''}">
          <button type="button" class="notion-check-btn ${b.checked ? 'checked' : ''}" data-action="toggle-check" aria-label="Toggle check">
            ${b.checked ? '<i class="fa-solid fa-check"></i>' : ''}
          </button>
          <textarea rows="1" class="notion-block-text-input notion-mention-input" data-block-field="content" placeholder="To-do">${escapeHtml(b.content || '')}</textarea>
        </div>
      `;
    }
    if (b.type === 'code') {
      return `
        <div class="notion-code-box">
          <div class="notion-code-head">
            <span><i class="fa-solid fa-code" style="margin-right:0.35rem; color:var(--accent-cyan);"></i>Code / Recovery Keys</span>
          </div>
          <textarea rows="2" class="notion-code-textarea" data-block-field="content" placeholder="Paste code, SSH key, API token or recovery codes...">${escapeHtml(b.content || '')}</textarea>
        </div>
      `;
    }
    if (b.type === 'secret') {
      return `
        <div class="notion-secret-box">
          <input type="text" data-block-field="label" placeholder="Secret Label (e.g. PIN, Recovery Key)" value="${escapeHtml(b.label || '')}">
          <div class="notion-secret-val-wrap">
            <input type="password" data-block-field="value" placeholder="Secret value..." value="${escapeHtml(b.value || '')}">
            <button type="button" class="btn-icon" data-action="toggle-secret-eye" title="Show/Hide" style="background:transparent; border:none; color:var(--text-muted); width:32px; height:32px; flex-shrink:0;">
              <i class="fa-regular fa-eye"></i>
            </button>
          </div>
        </div>
      `;
    }
    if (b.type === 'toggle') {
      return `
        <div class="notion-toggle-box">
          <div class="notion-toggle-head">
            <button type="button" class="notion-toggle-caret ${b.open ? 'is-open' : ''}" data-action="toggle-collapse" title="Expand/Collapse">
              <i class="fa-solid fa-caret-right"></i>
            </button>
            <textarea rows="1" class="notion-block-text-input notion-mention-input notion-toggle-title-input" data-block-field="title" placeholder="Toggle heading">${escapeHtml(b.title || '')}</textarea>
          </div>
          <div class="notion-toggle-inner ${b.open ? '' : 'hidden'}">
            <textarea rows="2" class="notion-block-text-input notion-mention-input" data-block-field="content" placeholder="Hidden content inside toggle...">${escapeHtml(b.content || '')}</textarea>
          </div>
        </div>
      `;
    }
    if (b.type === 'callout') {
      const toneCls = b.tone && b.tone !== 'default' ? `tone-${escapeHtml(b.tone)}` : '';
      return `
        <div class="notion-callout-box ${toneCls}">
          <button type="button" class="notion-callout-icon-btn" data-action="cycle-callout-icon" title="Change Callout Icon & Color">${escapeHtml(b.icon || '💡')}</button>
          <textarea rows="1" class="notion-block-text-input notion-mention-input" data-block-field="content" placeholder="Callout note...">${escapeHtml(b.content || '')}</textarea>
        </div>
      `;
    }
    const starterPh = idx === 0 && state.editingBlocks.length === 1 && state.activeFieldKeys.size === 0
      ? "Type '/' for blocks & fields, '@' to mention an item..."
      : "Write text, type '/' for blocks...";
    return `<textarea rows="1" class="notion-block-text-input notion-mention-input" data-block-field="content" placeholder="${starterPh}">${escapeHtml(b.content || '')}</textarea>`;
  }

  // --- INLINE FLOATING TEXT FORMAT TOOLBAR (#4) ---
  const INLINE_FORMAT_MARKERS = {
    bold: '**',
    italic: '*',
    strike: '~~',
    code: '`',
    highlight: '=='
  };

  const formatToolbarState = {
    inputEl: null,
    start: 0,
    end: 0
  };

  function isSelectionFormatted(val, start, end, fmtKey) {
    const marker = INLINE_FORMAT_MARKERS[fmtKey];
    if (!marker || end <= start) return false;
    const sel = val.slice(start, end);
    const before = val.slice(0, start);
    const after = val.slice(end);
    const mLen = marker.length;

    if (fmtKey === 'italic') {
      const innerMatch = sel.startsWith('*') && sel.endsWith('*') && !sel.startsWith('**') && !sel.endsWith('**') && sel.length >= 2;
      const outerMatch = before.endsWith('*') && !before.endsWith('**') && after.startsWith('*') && !after.endsWith('**');
      return innerMatch || outerMatch;
    }

    const inner = sel.length >= mLen * 2 && sel.startsWith(marker) && sel.endsWith(marker);
    const outer = before.endsWith(marker) && after.startsWith(marker);
    return inner || outer;
  }

  function updateFormatToolbarButtons(val, start, end) {
    const bar = document.getElementById('notion-format-toolbar');
    if (!bar) return;
    bar.querySelectorAll('.notion-fmt-btn[data-fmt]').forEach(btn => {
      const active = isSelectionFormatted(val, start, end, btn.dataset.fmt);
      btn.classList.toggle('is-active', active);
    });
  }

  function closeFormatToolbar() {
    const bar = document.getElementById('notion-format-toolbar');
    if (bar) bar.classList.add('hidden');
    formatToolbarState.inputEl = null;
    formatToolbarState.start = 0;
    formatToolbarState.end = 0;
  }

  function checkSelectionFormatToolbar(el) {
    const bar = document.getElementById('notion-format-toolbar');
    if (!bar || !el || typeof el.selectionStart !== 'number') {
      closeFormatToolbar();
      return;
    }
    const start = el.selectionStart;
    const end = el.selectionEnd;
    if (end <= start || !(el.value || '').slice(start, end).trim()) {
      closeFormatToolbar();
      return;
    }

    formatToolbarState.inputEl = el;
    formatToolbarState.start = start;
    formatToolbarState.end = end;
    updateFormatToolbarButtons(el.value || '', start, end);

    bar.classList.remove('hidden');
    const caretRect = getCaretAnchorRect(el);
    const elRect = el.getBoundingClientRect();
    const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
    const topBound = (headerRect ? headerRect.bottom : 0) + 8;

    const barW = bar.offsetWidth || 184;
    const barH = bar.offsetHeight || 38;
    let left = Math.min(elRect.left + 12, caretRect.left);
    if (left + barW > window.innerWidth - 12) {
      left = Math.max(12, window.innerWidth - barW - 12);
    }
    left = Math.max(12, left);

    let top = caretRect.top - barH - 8;
    if (top < topBound) {
      top = Math.min(window.innerHeight - barH - 12, caretRect.bottom + 8);
    }
    bar.style.left = `${Math.round(left)}px`;
    bar.style.top = `${Math.round(top)}px`;
  }

  function applyInlineFormatToInput(el, start, end, fmtKey) {
    const marker = INLINE_FORMAT_MARKERS[fmtKey];
    if (!el || !marker) return;

    const val = el.value || '';
    const before = val.slice(0, start);
    const sel = val.slice(start, end);
    const after = val.slice(end);
    const mLen = marker.length;

    let nextVal = val;
    let nextStart = start;
    let nextEnd = end;

    const innerWrapped = fmtKey === 'italic'
      ? (sel.startsWith('*') && sel.endsWith('*') && !sel.startsWith('**') && !sel.endsWith('**') && sel.length >= 2)
      : (sel.length >= mLen * 2 && sel.startsWith(marker) && sel.endsWith(marker));
    const outerWrapped = fmtKey === 'italic'
      ? (before.endsWith('*') && !before.endsWith('**') && after.startsWith('*') && !after.endsWith('**'))
      : (before.endsWith(marker) && after.startsWith(marker));

    if (innerWrapped) {
      const stripped = sel.slice(mLen, sel.length - mLen);
      nextVal = before + stripped + after;
      nextStart = start;
      nextEnd = start + stripped.length;
    } else if (outerWrapped) {
      nextVal = before.slice(0, before.length - mLen) + sel + after.slice(mLen);
      nextStart = start - mLen;
      nextEnd = end - mLen;
    } else {
      const placeholder = sel.length > 0 ? sel : fmtKey;
      nextVal = before + marker + placeholder + marker + after;
      nextStart = start + mLen;
      nextEnd = start + mLen + placeholder.length;
    }

    el.value = nextVal;
    el.focus({ preventScroll: true });
    if (typeof el.setSelectionRange === 'function') {
      el.setSelectionRange(nextStart, nextEnd);
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    formatToolbarState.start = nextStart;
    formatToolbarState.end = nextEnd;
    if (nextEnd > nextStart) {
      checkSelectionFormatToolbar(el);
    } else {
      closeFormatToolbar();
    }
  }

  function renderNotionBlocksEditor() {
    const container = document.getElementById('notion-blocks-editor');
    if (!container) return;

    container.innerHTML = '';
    (state.editingBlocks || []).forEach((b, idx) => {
      const row = document.createElement('div');
      const isEmptyStarter = idx === 0 && state.editingBlocks.length === 1 && isEmptyNotionBlock(b);
      row.className = `notion-block-row${isEmptyStarter ? ' is-empty-starter' : ''}`;
      row.dataset.blockIndex = String(idx);
      row.dataset.blockId = b.id;
      row.dataset.blockType = b.type || 'text';

      row.innerHTML = `
        <div class="notion-row-gutter">
          <button type="button" class="notion-gutter-btn btn-gutter-add-block" title="Add block below"><i class="fa-solid fa-plus"></i></button>
          <button type="button" class="notion-gutter-btn notion-gutter-drag btn-gutter-block-menu" draggable="true" title="Drag to move or click for options"><i class="fa-solid fa-grip-vertical"></i></button>
        </div>
        <div class="notion-block-body">${buildBlockBodyHtml(b, idx)}</div>
        <div class="notion-block-mobile-actions">
          <button type="button" class="notion-gutter-btn btn-mobile-add-block" title="Add below"><i class="fa-solid fa-plus"></i></button>
          <button type="button" class="notion-gutter-btn btn-mobile-block-menu" title="Block options"><i class="fa-solid fa-ellipsis-vertical"></i></button>
        </div>
      `;

      const openAddBelow = (e) => {
        e.stopPropagation();
        openNotionBlockMenu({ anchorEl: e.currentTarget, insertAfterIndex: idx });
      };
      row.querySelector('.btn-gutter-add-block')?.addEventListener('click', openAddBelow);
      row.querySelector('.btn-mobile-add-block')?.addEventListener('click', openAddBelow);

      const dragBtn = row.querySelector('.btn-gutter-block-menu');
      let didDrag = false;
      const clearBlockDropIndicators = () => {
        container.querySelectorAll('.notion-block-row.is-drag-over-before, .notion-block-row.is-drag-over-after')
          .forEach(el => el.classList.remove('is-drag-over-before', 'is-drag-over-after'));
      };
      if (dragBtn) {
        dragBtn.addEventListener('dragstart', (e) => {
          if (state.editingLocked) {
            e.preventDefault();
            return;
          }
          didDrag = true;
          draggedNotionBlockIdx = idx;
          row.classList.add('is-dragging');
          if (e.dataTransfer) {
            e.dataTransfer.effectAllowed = 'move';
            e.dataTransfer.setData('text/plain', String(idx));
          }
        });
        dragBtn.addEventListener('dragend', () => {
          draggedNotionBlockIdx = -1;
          row.classList.remove('is-dragging');
          clearBlockDropIndicators();
          setTimeout(() => { didDrag = false; }, 50);
        });
        dragBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          if (didDrag) return;
          openNotionBlockContextMenu(idx, dragBtn);
        });
      }
      row.querySelector('.btn-mobile-block-menu')?.addEventListener('click', (e) => {
        e.stopPropagation();
        openNotionBlockContextMenu(idx, e.currentTarget);
      });

      row.addEventListener('dragover', (e) => {
        if (draggedNotionBlockIdx === -1 || draggedNotionBlockIdx === idx) return;
        e.preventDefault();
        const rect = row.getBoundingClientRect();
        const dropPos = e.clientY < (rect.top + rect.height / 2) ? 'before' : 'after';
        clearBlockDropIndicators();
        row.dataset.dropPos = dropPos;
        row.classList.add(dropPos === 'before' ? 'is-drag-over-before' : 'is-drag-over-after');
      });
      row.addEventListener('dragleave', (e) => {
        if (!row.contains(e.relatedTarget)) {
          row.classList.remove('is-drag-over-before', 'is-drag-over-after');
          delete row.dataset.dropPos;
        }
      });
      row.addEventListener('drop', (e) => {
        if (state.editingLocked || draggedNotionBlockIdx === -1 || draggedNotionBlockIdx === idx) return;
        e.preventDefault();
        const rect = row.getBoundingClientRect();
        const dropPos = row.dataset.dropPos || (e.clientY < (rect.top + rect.height / 2) ? 'before' : 'after');
        clearBlockDropIndicators();
        const fromIdx = draggedNotionBlockIdx;
        draggedNotionBlockIdx = -1;
        let toIdx = dropPos === 'after' ? idx + 1 : idx;
        if (fromIdx < toIdx) toIdx -= 1;
        if (toIdx !== fromIdx && toIdx >= 0 && toIdx < state.editingBlocks.length) {
          if (typeof pushEditorUndoSnapshot === 'function') pushEditorUndoSnapshot();
          const [moved] = state.editingBlocks.splice(fromIdx, 1);
          state.editingBlocks.splice(toIdx, 0, moved);
          renderNotionBlocksEditor();
          commitEditorStableSnapshot();
          focusNotionBlock(toIdx);
        }
      });

      row.querySelector('[data-action="open-subpage"]')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const tid = e.currentTarget.dataset.targetId;
        if (tid) {
          flushEditorDraftNow();
          openPreviewModal(tid, { pushHistory: true });
        }
      });

      row.querySelector('[data-action="toggle-check"]')?.addEventListener('click', () => {
        if (state.editingLocked) return;
        pushEditorUndoSnapshot();
        b.checked = !b.checked;
        renderNotionBlocksEditor();
        commitEditorStableSnapshot();
      });

      row.querySelector('[data-action="toggle-collapse"]')?.addEventListener('click', () => {
        if (state.editingLocked) {
          b.open = !b.open;
          renderNotionBlocksEditor();
          return;
        }
        pushEditorUndoSnapshot();
        b.open = !b.open;
        renderNotionBlocksEditor();
        commitEditorStableSnapshot();
      });

      row.querySelector('[data-action="cycle-callout-icon"]')?.addEventListener('click', () => {
        if (state.editingLocked) return;
        pushEditorUndoSnapshot();
        const curPos = CALLOUT_PRESETS.findIndex(p => p.icon === b.icon);
        const nextPreset = CALLOUT_PRESETS[(curPos + 1) % CALLOUT_PRESETS.length];
        b.icon = nextPreset.icon;
        b.tone = nextPreset.tone;
        renderNotionBlocksEditor();
        commitEditorStableSnapshot();
      });

      row.querySelector('[data-action="toggle-secret-eye"]')?.addEventListener('click', (e) => {
        const btn = e.currentTarget;
        const valInput = row.querySelector('input[data-block-field="value"]');
        if (!valInput) return;
        const show = valInput.type === 'password';
        valInput.type = show ? 'text' : 'password';
        const ic = btn.querySelector('i');
        if (ic) ic.className = show ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
      });

      row.querySelectorAll('[data-block-field]').forEach(fieldEl => {
        const fieldName = fieldEl.dataset.blockField;
        if (fieldEl.tagName === 'TEXTAREA') {
          autoResizeNotionTextarea(fieldEl);
        }

        fieldEl.addEventListener('input', () => {
          if (state.editingLocked) return;
          b[fieldName] = fieldEl.value;
          if (fieldEl.tagName === 'TEXTAREA') {
            autoResizeNotionTextarea(fieldEl);
          }
          updateBlankCanvasHint();
          if (fieldEl.classList.contains('notion-mention-input')) {
            const slashActive = checkSlashTriggerOnBlock(fieldEl, idx);
            if (!slashActive) {
              handleMentionInputCheck(fieldEl);
            } else {
              closeMentionAutocomplete();
            }
          }
        });

        fieldEl.addEventListener('click', () => {
          if (state.editingLocked) return;
          if (fieldEl.classList.contains('notion-mention-input')) {
            checkSlashTriggerOnBlock(fieldEl, idx) || handleMentionInputCheck(fieldEl);
            checkSelectionFormatToolbar(fieldEl);
          }
        });

        fieldEl.addEventListener('keyup', (e) => {
          if (state.editingLocked) return;
          if (fieldEl.classList.contains('notion-mention-input')) {
            checkSelectionFormatToolbar(fieldEl);
          }
        });

        fieldEl.addEventListener('select', () => {
          if (state.editingLocked) return;
          if (fieldEl.classList.contains('notion-mention-input')) {
            checkSelectionFormatToolbar(fieldEl);
          }
        });

        fieldEl.addEventListener('touchend', () => {
          if (state.editingLocked) return;
          if (fieldEl.classList.contains('notion-mention-input')) {
            setTimeout(() => checkSelectionFormatToolbar(fieldEl), 60);
          }
        }, { passive: true });

        fieldEl.addEventListener('blur', () => {
          setTimeout(() => {
            if (document.activeElement !== fieldEl) closeFormatToolbar();
          }, 160);
        });

        fieldEl.addEventListener('keydown', (e) => {
          if (state.editingLocked) return;
          if ((e.ctrlKey || e.metaKey) && fieldEl.classList.contains('notion-mention-input')) {
            const lk = e.key.toLowerCase();
            if (lk === 'b' || lk === 'i' || lk === 'e') {
              e.preventDefault();
              const fmtMap = { b: 'bold', i: 'italic', e: 'code' };
              applyInlineFormatToInput(fieldEl, fieldEl.selectionStart || 0, fieldEl.selectionEnd || 0, fmtMap[lk]);
              return;
            }
          }

          const mentionPop = document.getElementById('mention-autocomplete-popover');
          if (mentionPop && !mentionPop.classList.contains('hidden')) {
            return;
          }

          if (notionMenuState.isOpen && notionMenuState.replaceSlashBlockIndex === idx) {
            if (e.key === 'ArrowDown') {
              e.preventDefault();
              if (notionMenuState.visibleItems.length > 0) {
                notionMenuState.activeIndex = (notionMenuState.activeIndex + 1) % notionMenuState.visibleItems.length;
                renderNotionBlockMenu(notionMenuState.filterQuery);
              }
              return;
            }
            if (e.key === 'ArrowUp') {
              e.preventDefault();
              if (notionMenuState.visibleItems.length > 0) {
                notionMenuState.activeIndex = (notionMenuState.activeIndex - 1 + notionMenuState.visibleItems.length) % notionMenuState.visibleItems.length;
                renderNotionBlockMenu(notionMenuState.filterQuery);
              }
              return;
            }
            if (e.key === 'Enter') {
              e.preventDefault();
              const chosen = notionMenuState.visibleItems[notionMenuState.activeIndex] || notionMenuState.visibleItems[0];
              if (chosen) executeNotionMenuChoice(chosen);
              return;
            }
            if (e.key === 'Escape') {
              e.preventDefault();
              closeNotionBlockMenu();
              return;
            }
          }

          if (e.key === 'Enter' && !e.shiftKey && fieldName !== 'content' && b.type !== 'code') {
            e.preventDefault();
          }

          if (e.key === 'Enter' && !e.shiftKey && (b.type === 'text' || b.type === 'heading1' || b.type === 'heading2' || b.type === 'heading3' || b.type === 'checklist')) {
            e.preventDefault();
            pushEditorUndoSnapshot();
            if (b.type === 'checklist' && !(b.content || '').trim()) {
              b.type = 'text';
              renderNotionBlocksEditor();
              commitEditorStableSnapshot();
              focusNotionBlock(idx);
              return;
            }
            const nextType = b.type === 'checklist' ? 'checklist' : 'text';
            const nextBlk = createNotionBlock(nextType);
            state.editingBlocks.splice(idx + 1, 0, nextBlk);
            renderNotionBlocksEditor();
            commitEditorStableSnapshot();
            focusNotionBlock(idx + 1);
            return;
          }

          if (e.key === 'Backspace' && fieldEl.value === '' && fieldName === 'content') {
            if (b.type !== 'text') {
              e.preventDefault();
              pushEditorUndoSnapshot();
              b.type = 'text';
              renderNotionBlocksEditor();
              commitEditorStableSnapshot();
              focusNotionBlock(idx);
              return;
            }
            if (state.editingBlocks.length > 1) {
              e.preventDefault();
              pushEditorUndoSnapshot();
              state.editingBlocks.splice(idx, 1);
              renderNotionBlocksEditor();
              commitEditorStableSnapshot();
              focusNotionBlock(Math.max(0, idx - 1));
            }
          }
        });
      });

      container.appendChild(row);
      row.querySelectorAll('textarea').forEach(ta => autoResizeNotionTextarea(ta));
    });

    requestAnimationFrame(() => {
      container.querySelectorAll('textarea').forEach(ta => autoResizeNotionTextarea(ta));
    });

    updateBlankCanvasHint();
    syncEditorLockedInputs();
  }

  // --- EDITOR UNDO/REDO & SAFE LOCAL DRAFT ENGINE ---
  const EDITOR_DRAFT_STORAGE_KEY = 'cipher_editor_drafts_v1';
  const editorHistoryState = {
    draftKey: 'new',
    undo: [],
    redo: [],
    max: 40,
    lastCommittedStr: '',
    typingTimer: null,
    draftTimer: null,
    isApplying: false,
    pendingDraft: null
  };

  function captureEditorSnapshot() {
    const customFields = [];
    if (DOM.customFieldsContainer) {
      DOM.customFieldsContainer.querySelectorAll('.custom-field-row').forEach(row => {
        customFields.push({
          label: row.querySelector('.cf-label')?.value || '',
          value: row.querySelector('.cf-value')?.value || '',
          isSecret: !!row.querySelector('.cf-secret')?.checked
        });
      });
    }
    return {
      title: DOM.itemTitleInput ? DOM.itemTitleInput.value : '',
      type: DOM.itemType ? DOM.itemType.value : 'login',
      parentId: state.editingParentId || null,
      locked: !!state.editingLocked,
      tags: DOM.itemTags ? DOM.itemTags.value : '',
      icon: DOM.itemIcon ? DOM.itemIcon.value : '',
      activeFieldKeys: Array.from(state.activeFieldKeys || []),
      linkedIds: Array.isArray(state.editingLinkedIds) ? [...state.editingLinkedIds] : [],
      blocks: Array.isArray(state.editingBlocks) ? state.editingBlocks.map(cloneNotionBlock) : [],
      fields: {
        username: DOM.itemUsername ? DOM.itemUsername.value : '',
        email: DOM.itemEmail ? DOM.itemEmail.value : '',
        mobile: DOM.itemMobile ? DOM.itemMobile.value : '',
        password: DOM.itemPassword ? DOM.itemPassword.value : '',
        totp: DOM.itemTotp ? DOM.itemTotp.value : '',
        url: DOM.itemUrl ? DOM.itemUrl.value : '',
        backupCodes: DOM.itemBackupCodes ? DOM.itemBackupCodes.value : '',
        cardholder: DOM.itemCardholder ? DOM.itemCardholder.value : '',
        cardnumber: DOM.itemCardnumber ? DOM.itemCardnumber.value : '',
        exp: DOM.itemExp ? DOM.itemExp.value : '',
        cvv: DOM.itemCvv ? DOM.itemCvv.value : '',
        bankname: DOM.itemBankname ? DOM.itemBankname.value : '',
        accountno: DOM.itemAccountno ? DOM.itemAccountno.value : '',
        ifsc: DOM.itemIfsc ? DOM.itemIfsc.value : '',
        pin: DOM.itemPin ? DOM.itemPin.value : '',
        notes: DOM.itemNotes ? DOM.itemNotes.value : ''
      },
      customFields
    };
  }

  function applyEditorSnapshot(snap) {
    if (!snap || typeof snap !== 'object') return;
    editorHistoryState.isApplying = true;
    try {
      state.editingParentId = snap.parentId || null;
      if (DOM.itemType && snap.type) DOM.itemType.value = snap.type;
      if (DOM.itemTitleInput) DOM.itemTitleInput.value = snap.title || '';
      if (DOM.itemTags) DOM.itemTags.value = snap.tags || '';
      if (DOM.itemIcon) DOM.itemIcon.value = snap.icon || '';
      setItemIconValue(snap.icon || '', snap.icon ? '' : 'Auto Icon');

      const f = snap.fields || {};
      if (DOM.itemUsername) DOM.itemUsername.value = f.username || '';
      if (DOM.itemEmail) DOM.itemEmail.value = f.email || '';
      if (DOM.itemMobile) DOM.itemMobile.value = f.mobile || '';
      if (DOM.itemPassword) DOM.itemPassword.value = f.password || '';
      if (DOM.itemTotp) DOM.itemTotp.value = f.totp || '';
      if (DOM.itemUrl) DOM.itemUrl.value = f.url || '';
      if (DOM.itemBackupCodes) DOM.itemBackupCodes.value = f.backupCodes || '';
      if (DOM.itemCardholder) DOM.itemCardholder.value = f.cardholder || '';
      if (DOM.itemCardnumber) DOM.itemCardnumber.value = f.cardnumber || '';
      if (DOM.itemExp) DOM.itemExp.value = f.exp || '';
      if (DOM.itemCvv) DOM.itemCvv.value = f.cvv || '';
      if (DOM.itemBankname) DOM.itemBankname.value = f.bankname || '';
      if (DOM.itemAccountno) DOM.itemAccountno.value = f.accountno || '';
      if (DOM.itemIfsc) DOM.itemIfsc.value = f.ifsc || '';
      if (DOM.itemPin) DOM.itemPin.value = f.pin || '';
      if (DOM.itemNotes) DOM.itemNotes.value = f.notes || '';

      if (f.password) updateItemPasswordStrength(f.password);
      else if (DOM.itemStrengthBar) DOM.itemStrengthBar.className = 'strength-bar';

      if (DOM.customFieldsContainer) {
        DOM.customFieldsContainer.innerHTML = '';
        (snap.customFields || []).forEach(cf => {
          DOM.customFieldsContainer.appendChild(createCustomFieldRow(cf.label || '', cf.value || '', !!cf.isSecret));
        });
      }

      state.editingLinkedIds = Array.isArray(snap.linkedIds) ? [...snap.linkedIds] : [];
      renderEditingLinkedChips();
      renderInlineFormLabels(snap.tags || '');
      state.activeFieldKeys = new Set(Array.isArray(snap.activeFieldKeys) ? snap.activeFieldKeys : []);
      state.editingBlocks = Array.isArray(snap.blocks) && snap.blocks.length > 0
        ? snap.blocks.map(cloneNotionBlock)
        : (state.activeFieldKeys.size === 0 ? [createNotionBlock('text')] : []);

      applyModularFieldVisibility();
      renderNotionBlocksEditor();
      renderEditorBreadcrumbs();
      renderEditorBacklinksSection();
      setEditorLockedMode(!!snap.locked, { persist: false });
      editorHistoryState.lastCommittedStr = JSON.stringify(captureEditorSnapshot());
    } finally {
      editorHistoryState.isApplying = false;
    }
  }

  function updateEditorUndoButtons() {
    const undoBtn = document.getElementById('btn-editor-undo');
    const redoBtn = document.getElementById('btn-editor-redo');
    const locked = !!state.editingLocked;
    if (undoBtn) undoBtn.disabled = locked || editorHistoryState.undo.length === 0;
    if (redoBtn) redoBtn.disabled = locked || editorHistoryState.redo.length === 0;
  }

  function updateEditorDraftStatusUI(mode) {
    const badge = document.getElementById('editor-draft-status');
    if (!badge) return;
    badge.classList.remove('is-dirty', 'is-saved');
    if (mode === 'hidden') {
      badge.classList.add('hidden');
      badge.textContent = '';
    } else if (mode === 'dirty') {
      badge.classList.remove('hidden');
      badge.classList.add('is-dirty');
      badge.textContent = 'Unsaved';
    } else if (mode === 'saved') {
      badge.classList.remove('hidden');
      badge.classList.add('is-saved');
      badge.textContent = 'Draft saved';
    }
  }

  function loadAllEditorDrafts() {
    try {
      const raw = localStorage.getItem(EDITOR_DRAFT_STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return (parsed && typeof parsed === 'object') ? parsed : {};
    } catch (_) {
      return {};
    }
  }

  async function saveEditorDraftForKey(key, snap) {
    if (!key || !snap) return;
    try {
      const drafts = loadAllEditorDrafts();
      if (state.masterKey) {
        const enc = await CryptoEngine.encryptData(snap, state.masterKey);
        drafts[key] = { savedAt: Date.now(), encSnapshot: enc };
      } else {
        drafts[key] = { savedAt: Date.now(), snapshot: snap };
      }
      const keys = Object.keys(drafts);
      if (keys.length > 15) {
        keys.sort((a, b) => (drafts[a]?.savedAt || 0) - (drafts[b]?.savedAt || 0));
        keys.slice(0, keys.length - 15).forEach(k => delete drafts[k]);
      }
      localStorage.setItem(EDITOR_DRAFT_STORAGE_KEY, JSON.stringify(drafts));
      updateEditorDraftStatusUI('saved');
    } catch (_) {}
  }

  function flushEditorDraftNow() {
    if (editorHistoryState.draftTimer) {
      clearTimeout(editorHistoryState.draftTimer);
      editorHistoryState.draftTimer = null;
    }
    if (!DOM.viewItemEdit || !DOM.viewItemEdit.classList.contains('active')) return;
    const snap = captureEditorSnapshot();
    const hasAnyContent = !!(
      (snap.title || '').trim() ||
      (snap.activeFieldKeys && snap.activeFieldKeys.length > 0) ||
      (snap.blocks || []).some(b => !isEmptyNotionBlock(b))
    );
    if (hasAnyContent) {
      saveEditorDraftForKey(editorHistoryState.draftKey, snap);
    }
  }

  function clearEditorDraftForKey(key) {
    if (!key) return;
    try {
      const drafts = loadAllEditorDrafts();
      if (drafts[key]) {
        delete drafts[key];
        localStorage.setItem(EDITOR_DRAFT_STORAGE_KEY, JSON.stringify(drafts));
      }
    } catch (_) {}
    editorHistoryState.pendingDraft = null;
    const banner = document.getElementById('editor-draft-banner');
    if (banner) banner.classList.add('hidden');
  }

  function hideEditorDraftBanner() {
    const banner = document.getElementById('editor-draft-banner');
    if (banner) banner.classList.add('hidden');
  }

  function scheduleSaveEditorDraftLocal() {
    if (editorHistoryState.draftTimer) clearTimeout(editorHistoryState.draftTimer);
    updateEditorDraftStatusUI('dirty');
    editorHistoryState.draftTimer = setTimeout(() => {
      editorHistoryState.draftTimer = null;
      if (!DOM.viewItemEdit || !DOM.viewItemEdit.classList.contains('active')) return;
      const snap = captureEditorSnapshot();
      const hasAnyContent = !!(
        (snap.title || '').trim() ||
        (snap.activeFieldKeys && snap.activeFieldKeys.length > 0) ||
        (snap.blocks || []).some(b => !isEmptyNotionBlock(b))
      );
      if (hasAnyContent) {
        saveEditorDraftForKey(editorHistoryState.draftKey, snap);
      }
    }, 550);
  }

  function commitEditorStableSnapshot() {
    if (editorHistoryState.isApplying) return;
    editorHistoryState.lastCommittedStr = JSON.stringify(captureEditorSnapshot());
    updateEditorUndoButtons();
    scheduleSaveEditorDraftLocal();
  }

  function pushEditorUndoSnapshot() {
    if (editorHistoryState.isApplying) return;
    const str = JSON.stringify(captureEditorSnapshot());
    if (editorHistoryState.undo[editorHistoryState.undo.length - 1] !== str) {
      editorHistoryState.undo.push(str);
      if (editorHistoryState.undo.length > editorHistoryState.max) {
        editorHistoryState.undo.shift();
      }
      editorHistoryState.redo = [];
    }
    updateEditorUndoButtons();
  }
  window.pushEditorUndoSnapshot = pushEditorUndoSnapshot;

  function scheduleEditorTypingSnapshot() {
    if (editorHistoryState.isApplying || state.editingLocked) return;
    if (editorHistoryState.typingTimer) clearTimeout(editorHistoryState.typingTimer);
    editorHistoryState.typingTimer = setTimeout(() => {
      editorHistoryState.typingTimer = null;
      const currentStr = JSON.stringify(captureEditorSnapshot());
      if (editorHistoryState.lastCommittedStr && currentStr !== editorHistoryState.lastCommittedStr) {
        if (editorHistoryState.undo[editorHistoryState.undo.length - 1] !== editorHistoryState.lastCommittedStr) {
          editorHistoryState.undo.push(editorHistoryState.lastCommittedStr);
          if (editorHistoryState.undo.length > editorHistoryState.max) {
            editorHistoryState.undo.shift();
          }
          editorHistoryState.redo = [];
        }
        editorHistoryState.lastCommittedStr = currentStr;
        updateEditorUndoButtons();
      }
    }, 500);
    scheduleSaveEditorDraftLocal();
  }

  function undoEditorChange() {
    if (state.editingLocked) return false;
    if (editorHistoryState.typingTimer) {
      clearTimeout(editorHistoryState.typingTimer);
      editorHistoryState.typingTimer = null;
    }
    if (editorHistoryState.undo.length === 0) return false;
    const currentStr = JSON.stringify(captureEditorSnapshot());
    const prevStr = editorHistoryState.undo.pop();
    editorHistoryState.redo.push(currentStr);
    try {
      applyEditorSnapshot(JSON.parse(prevStr));
      updateEditorUndoButtons();
      scheduleSaveEditorDraftLocal();
      return true;
    } catch (_) {
      return false;
    }
  }

  function redoEditorChange() {
    if (state.editingLocked) return false;
    if (editorHistoryState.redo.length === 0) return false;
    const currentStr = JSON.stringify(captureEditorSnapshot());
    const nextStr = editorHistoryState.redo.pop();
    editorHistoryState.undo.push(currentStr);
    try {
      applyEditorSnapshot(JSON.parse(nextStr));
      updateEditorUndoButtons();
      scheduleSaveEditorDraftLocal();
      return true;
    } catch (_) {
      return false;
    }
  }

  async function resetEditorHistory(draftKey, baselineUpdatedAt = 0) {
    if (editorHistoryState.typingTimer) clearTimeout(editorHistoryState.typingTimer);
    if (editorHistoryState.draftTimer) clearTimeout(editorHistoryState.draftTimer);
    const activeKey = draftKey || 'new';
    editorHistoryState.draftKey = activeKey;
    editorHistoryState.undo = [];
    editorHistoryState.redo = [];
    editorHistoryState.typingTimer = null;
    editorHistoryState.draftTimer = null;
    editorHistoryState.pendingDraft = null;
    editorHistoryState.lastCommittedStr = JSON.stringify(captureEditorSnapshot());
    updateEditorUndoButtons();
    updateEditorDraftStatusUI('hidden');
    hideEditorDraftBanner();

    const drafts = loadAllEditorDrafts();
    const candidate = drafts[activeKey];
    if (candidate && candidate.savedAt > baselineUpdatedAt) {
      let decodedSnap = null;
      try {
        if (candidate.encSnapshot && state.masterKey) {
          decodedSnap = await CryptoEngine.decryptData(candidate.encSnapshot, state.masterKey);
        } else if (candidate.snapshot && !candidate.encSnapshot) {
          decodedSnap = candidate.snapshot;
        }
      } catch (_) {
        decodedSnap = null;
      }
      if (!decodedSnap || editorHistoryState.draftKey !== activeKey) return;
      const baselineStr = editorHistoryState.lastCommittedStr;
      if (JSON.stringify(decodedSnap) !== baselineStr) {
        editorHistoryState.pendingDraft = { savedAt: candidate.savedAt, snapshot: decodedSnap };
        const banner = document.getElementById('editor-draft-banner');
        const timeEl = document.getElementById('editor-draft-banner-time');
        if (timeEl) timeEl.textContent = `(${formatRelativeAgeLabel(candidate.savedAt)})`;
        if (banner) banner.classList.remove('hidden');
      }
    }
  }

  // --- ITEM CRUD & MODAL ---
  function openAddModal(rawOpts = {}) {
    if (!DOM.viewItemEdit) return;
    const opts = (rawOpts && typeof rawOpts === 'object' && !(rawOpts instanceof Event)) ? rawOpts : {};
    if (!opts.skipHistoryPush) {
      pushNavSnapshot();
    }
    populateItemTypeDropdown();
    state.editingParentId = opts.parentId || null;
    if (DOM.modalItemTitle) DOM.modalItemTitle.textContent = opts.parentId ? 'New Sub-page' : 'New Page';
    if (DOM.itemId) DOM.itemId.value = '';
    if (DOM.itemForm) DOM.itemForm.reset();

    let defaultType = opts.defaultType || 'login';
    if (!opts.defaultType && state.currentCategory && !['all', 'favorite', 'archive', 'trash'].includes(state.currentCategory)) {
      defaultType = state.currentCategory;
    }

    if (DOM.itemType) DOM.itemType.value = defaultType;
    if (DOM.itemTags) DOM.itemTags.value = '';
    if (DOM.itemIcon) DOM.itemIcon.value = '';
    setItemIconValue('', 'Auto Icon');
    if (DOM.customFieldsContainer) DOM.customFieldsContainer.innerHTML = '';
    state.editingLinkedIds = [];
    renderEditingLinkedChips();
    closeLinkedItemPopover();
    closeMentionAutocomplete();
    closeNotionBlockMenu();
    closeNotionBlockContextMenu();
    if (DOM.itemStrengthBar) DOM.itemStrengthBar.className = 'strength-bar';
    renderInlineFormLabels([]);

    const initialFields = Array.isArray(opts.initialFields) ? opts.initialFields.filter(Boolean) : [];
    state.activeFieldKeys = new Set(initialFields);
    state.editingBlocks = initialFields.length > 0 ? [] : [createNotionBlock('text')];
    applyModularFieldVisibility();
    renderNotionBlocksEditor();
    renderEditorBreadcrumbs();
    renderEditorBacklinksSection(null);
    setEditorLockedMode(false, { persist: false });
    resetEditorHistory(opts.parentId ? ('new:' + opts.parentId) : 'new', 0);

    switchView(DOM.viewItemEdit, { preserveScroll: !!opts.preserveScroll });
    if (window.innerWidth > 992) {
      if (initialFields.includes('totp') && DOM.itemTotp) {
        setTimeout(() => DOM.itemTotp.focus({ preventScroll: true }), 40);
      } else if (DOM.itemTitleInput) {
        setTimeout(() => DOM.itemTitleInput.focus({ preventScroll: true }), 40);
      }
    }
  }

  function openEditModal(id, opts = {}) {
    const item = state.vaultItems.find(i => String(i.id) === String(id));
    if (!item || !DOM.viewItemEdit) return;
    if (!opts.skipHistoryPush) {
      pushNavSnapshot();
    }
    populateItemTypeDropdown();
    state.editingParentId = item.parentId || null;
    if (DOM.modalItemTitle) DOM.modalItemTitle.textContent = item.locked ? 'Locked Page' : 'Edit Page';
    if (DOM.itemId) DOM.itemId.value = item.id;
    if (DOM.itemType) DOM.itemType.value = item.type || 'login';
    if (DOM.itemTitleInput) DOM.itemTitleInput.value = item.title || '';
    if (DOM.itemUsername) DOM.itemUsername.value = item.username || '';
    if (DOM.itemEmail) DOM.itemEmail.value = item.email || '';
    if (DOM.itemMobile) DOM.itemMobile.value = item.mobile || '';
    if (DOM.itemPassword) DOM.itemPassword.value = item.password || '';
    if (DOM.itemTotp) DOM.itemTotp.value = item.totp || '';
    if (DOM.itemUrl) DOM.itemUrl.value = item.url || '';
    if (DOM.itemBackupCodes) DOM.itemBackupCodes.value = item.backupCodes || '';
    if (DOM.itemCardholder) DOM.itemCardholder.value = item.cardholder || '';
    if (DOM.itemCardnumber) DOM.itemCardnumber.value = item.cardnumber || '';
    if (DOM.itemExp) DOM.itemExp.value = item.exp || '';
    if (DOM.itemCvv) DOM.itemCvv.value = item.cvv || '';
    if (DOM.itemBankname) DOM.itemBankname.value = item.bankname || '';
    if (DOM.itemAccountno) DOM.itemAccountno.value = item.accountno || '';
    if (DOM.itemIfsc) DOM.itemIfsc.value = item.ifsc || '';
    if (DOM.itemPin) DOM.itemPin.value = item.pin || '';
    if (DOM.itemNotes) DOM.itemNotes.value = item.notes || '';
    if (DOM.itemTags) DOM.itemTags.value = item.tags ? (Array.isArray(item.tags) ? item.tags.map(t => `#${t}`).join(', ') : item.tags) : '';
    if (DOM.itemIcon) DOM.itemIcon.value = item.icon || '';
    setItemIconValue(item.icon || '', item.icon ? '' : 'Auto Icon');

    if (DOM.customFieldsContainer) {
      DOM.customFieldsContainer.innerHTML = '';
      if (item.customFields && Array.isArray(item.customFields)) {
        item.customFields.forEach(cf => {
          DOM.customFieldsContainer.appendChild(createCustomFieldRow(cf.label, cf.value, cf.isSecret));
        });
      }
    }

    state.editingLinkedIds = Array.isArray(item.linkedIds) ? [...item.linkedIds] : [];
    renderEditingLinkedChips();
    closeLinkedItemPopover();
    closeMentionAutocomplete();
    closeNotionBlockMenu();
    closeNotionBlockContextMenu();

    if (item.password) updateItemPasswordStrength(item.password);
    else if (DOM.itemStrengthBar) DOM.itemStrengthBar.className = 'strength-bar';
    renderInlineFormLabels(item.tags || []);

    const active = new Set();
    if (item.username) active.add('username');
    if (item.email) active.add('email');
    if (item.mobile) active.add('mobile');
    if (item.password) active.add('password');
    if (item.totp) active.add('totp');
    if (item.backupCodes) active.add('backupCodes');
    if (item.url) active.add('url');
    if (item.cardholder) active.add('cardholder');
    if (item.cardnumber) active.add('cardnumber');
    if (item.exp) active.add('exp');
    if (item.cvv) active.add('cvv');
    if (item.bankname) active.add('bankname');
    if (item.accountno) active.add('accountno');
    if (item.ifsc) active.add('ifsc');
    if (item.pin) active.add('pin');
    if (item.notes) active.add('notes');
    if (Array.isArray(item.customFields) && item.customFields.length > 0) active.add('customFields');
    if (Array.isArray(item.linkedIds) && item.linkedIds.length > 0) active.add('linkedItems');
    if (Array.isArray(item.tags) && item.tags.length > 0) active.add('tags');
    state.activeFieldKeys = active;

    state.editingBlocks = Array.isArray(item.blocks) && item.blocks.length > 0
      ? item.blocks.map(cloneNotionBlock)
      : (active.size === 0 ? [createNotionBlock('text')] : []);

    applyModularFieldVisibility();
    renderNotionBlocksEditor();
    renderEditorBreadcrumbs();
    renderEditorBacklinksSection(item);
    setEditorLockedMode(!!item.locked, { persist: false });
    resetEditorHistory(String(item.id), getTimeVal(item.updatedAt || item.createdAt));

    switchView(DOM.viewItemEdit, { preserveScroll: !!opts.preserveScroll });
  }

  function closeModal() {
    const filePrevModal = document.getElementById('modal-file-preview');
    if (filePrevModal) filePrevModal.classList.remove('active');
    const labelsModal = document.getElementById('modal-manage-labels');
    if (labelsModal) labelsModal.classList.remove('active');
  }

  function switchCategoryFields() {
    if (notionMenuState.isOpen) {
      renderNotionBlockMenu(notionMenuState.filterQuery);
    }
  }

  async function handleSaveItem(e) {
    if (e) e.preventDefault();
    if (Date.now() - lastMentionEnterAt < 300) return;
    if (state.editingLocked) {
      showToast('Page is locked — unlock first to save edits.', 'warning');
      return;
    }
    const id = DOM.itemId ? DOM.itemId.value : '';
    const type = DOM.itemType ? DOM.itemType.value : 'login';
    const title = DOM.itemTitleInput ? DOM.itemTitleInput.value.trim() : '';

    if (!title) {
      showToast('Please enter a title for this item!', 'error');
      if (DOM.itemTitleInput) DOM.itemTitleInput.focus();
      return;
    }

    const rawTags = DOM.itemTags 
      ? DOM.itemTags.value.split(/[,#\s]+/).map(t => t.trim().toLowerCase()).filter(t => t.length > 0) 
      : [];
    
    // Deduplicate and sanitize tags
    const cleanTags = Array.from(new Set(rawTags)).filter(t => /^[a-z0-9_-]+$/i.test(t));
    
    const customFields = [];
    if (DOM.customFieldsContainer) {
      const rows = DOM.customFieldsContainer.querySelectorAll('.custom-field-row');
      rows.forEach(row => {
        const label = row.querySelector('.cf-label').value.trim();
        const value = row.querySelector('.cf-value').value;
        const isSecret = row.querySelector('.cf-secret').checked;
        if (label || value) {
          customFields.push({ label, value, isSecret });
        }
      });
    }

    const existingEditItem = id ? state.vaultItems.find(i => String(i.id) === String(id)) : null;
    const itemIdToSave = existingEditItem ? existingEditItem.id : (id || ('item_' + Date.now() + '_' + Math.random().toString(36).substr(2, 6)));
    const safeParentId = (state.editingParentId && String(state.editingParentId) !== String(itemIdToSave))
      ? state.editingParentId
      : null;

    const itemData = {
      id: itemIdToSave,
      type: type,
      title: title,
      parentId: safeParentId,
      username: DOM.itemUsername ? DOM.itemUsername.value.trim() : '',
      email: DOM.itemEmail ? DOM.itemEmail.value.trim() : '',
      mobile: DOM.itemMobile ? DOM.itemMobile.value.trim() : '',
      password: DOM.itemPassword ? DOM.itemPassword.value : '',
      totp: DOM.itemTotp ? DOM.itemTotp.value.trim().toUpperCase() : '',
      url: DOM.itemUrl ? DOM.itemUrl.value.trim() : '',
      backupCodes: DOM.itemBackupCodes ? DOM.itemBackupCodes.value.trim() : '',
      cardholder: DOM.itemCardholder ? DOM.itemCardholder.value.trim() : '',
      cardnumber: DOM.itemCardnumber ? DOM.itemCardnumber.value.trim() : '',
      exp: DOM.itemExp ? DOM.itemExp.value.trim() : '',
      cvv: DOM.itemCvv ? DOM.itemCvv.value.trim() : '',
      bankname: DOM.itemBankname ? DOM.itemBankname.value.trim() : '',
      accountno: DOM.itemAccountno ? DOM.itemAccountno.value.trim() : '',
      ifsc: DOM.itemIfsc ? DOM.itemIfsc.value.trim() : '',
      pin: DOM.itemPin ? DOM.itemPin.value.trim() : '',
      notes: DOM.itemNotes ? DOM.itemNotes.value.trim() : '',
      tags: cleanTags,
      icon: DOM.itemIcon ? DOM.itemIcon.value.trim() : (existingEditItem?.icon || ''),
      customFields: customFields,
      blocks: normalizeBlocksForSave(state.editingBlocks),
      linkedIds: Array.isArray(state.editingLinkedIds) ? Array.from(new Set(state.editingLinkedIds)) : [],
      locked: !!state.editingLocked,
      favorite: existingEditItem?.favorite || false,
      archived: existingEditItem?.archived || false,
      deleted: existingEditItem?.deleted || false,
      orderIndex: existingEditItem ? (existingEditItem.orderIndex || 0) : -Date.now(),
      updatedAt: Date.now(),
      createdAt: existingEditItem?.createdAt || Date.now(),
      passwordUpdatedAt: existingEditItem?.passwordUpdatedAt || Date.now(),
      passwordHistory: existingEditItem ? [...(existingEditItem.passwordHistory || [])] : [],
      editHistory: existingEditItem ? [...(existingEditItem.editHistory || [])] : [{ date: Date.now(), action: 'Created', fields: [] }]
    };

    if (id) {
      const idx = state.vaultItems.findIndex(i => String(i.id) === String(id));
      if (idx !== -1) {
        const oldItem = state.vaultItems[idx];
        const changedFields = detectChangedFields(oldItem, itemData);
        if (oldItem.title && oldItem.title.trim() !== itemData.title) {
          syncRenamedItemMentions(oldItem.title, itemData.title);
        }
        if (oldItem.password !== itemData.password) {
          itemData.passwordUpdatedAt = Date.now();
          if (oldItem.password) {
            itemData.passwordHistory.push({
              password: oldItem.password,
              date: Date.now()
            });
          }
          // Keep last 8 passwords
          if (itemData.passwordHistory.length > 8) {
            itemData.passwordHistory = itemData.passwordHistory.slice(-8);
          }
        }
        if (changedFields.length > 0) {
          const actionLabel = oldItem.password !== itemData.password
            ? 'Password Rotated'
            : (changedFields.length === 1 && changedFields[0] === 'Labels' ? 'Labels Updated' : 'Details Updated');
          itemData.editHistory.push({
            date: Date.now(),
            action: actionLabel,
            fields: changedFields
          });
          if (itemData.editHistory.length > 15) {
            itemData.editHistory = itemData.editHistory.slice(-15);
          }
        }
        state.vaultItems[idx] = itemData;
      }
    } else {
      state.vaultItems.unshift(itemData);
    }

    // Materialize or sync any subpage blocks attached to this item
    const nowSubTs = Date.now();
    (itemData.blocks || []).forEach(blk => {
      if (blk && blk.type === 'subpage') {
        const subTitle = (blk.title || '').trim();
        let child = blk.targetId
          ? state.vaultItems.find(v => String(v.id) === String(blk.targetId) && !v.deleted)
          : null;
        if (!child && subTitle) {
          const childId = 'item_' + nowSubTs + '_' + Math.random().toString(36).substr(2, 6);
          child = {
            id: childId,
            type: itemData.type || 'login',
            title: subTitle,
            parentId: itemData.id,
            username: '', email: '', mobile: '', password: '', totp: '', url: '', backupCodes: '',
            cardholder: '', cardnumber: '', exp: '', cvv: '', bankname: '', accountno: '', ifsc: '', pin: '', notes: '',
            tags: [],
            icon: '',
            customFields: [],
            blocks: [createNotionBlock('text')],
            linkedIds: [],
            favorite: false,
            archived: false,
            deleted: false,
            orderIndex: -nowSubTs,
            createdAt: nowSubTs,
            updatedAt: nowSubTs,
            passwordUpdatedAt: nowSubTs,
            passwordHistory: [],
            editHistory: [{ date: nowSubTs, action: 'Created as Sub-page', fields: [] }]
          };
          blk.targetId = childId;
          state.vaultItems.unshift(child);
        } else if (child) {
          child.parentId = itemData.id;
          if (subTitle && subTitle !== child.title) {
            child.title = subTitle;
            child.updatedAt = nowSubTs;
          }
        }
      }
    });

    await renderVault();
    if (DOM.viewAuth && DOM.viewAuth.classList.contains('active')) render2FAAuthenticatorView();

    const originSnap = state.navHistory && state.navHistory.length > 0
      ? state.navHistory[state.navHistory.length - 1]
      : null;

    if (originSnap && ['view-preview', 'view-security', 'view-authenticator'].includes(originSnap.viewId)) {
      if (originSnap.viewId === 'view-preview') {
        originSnap.previewId = itemData.id;
      }
      await navigateBack();
    } else {
      if (originSnap && originSnap.viewId === 'view-vault') {
        await navigateBack();
      } else {
        switchView(DOM.viewVault);
      }
    }
    if (editorHistoryState.typingTimer) clearTimeout(editorHistoryState.typingTimer);
    if (editorHistoryState.draftTimer) clearTimeout(editorHistoryState.draftTimer);
    clearEditorDraftForKey(editorHistoryState.draftKey);
    clearEditorDraftForKey(String(itemData.id));
    updateEditorDraftStatusUI('hidden');

    closeModal();
    await saveVaultToGitHub();
  }

  function getUniqueDuplicateTitle(origTitle) {
    const raw = (origTitle || 'Untitled').trim();
    const base = raw.replace(/\s*\(Copy(?:\s+\d+)?\)$/i, '').trim() || 'Untitled';
    const existing = new Set(
      (state.vaultItems || [])
        .filter(i => !i.deleted && i.title)
        .map(i => i.title.trim().toLowerCase())
    );
    let n = 1;
    let candidate = `${base} (Copy)`;
    while (existing.has(candidate.toLowerCase()) && n < 1000) {
      n += 1;
      candidate = `${base} (Copy ${n})`;
    }
    return candidate;
  }

  async function duplicateItem(id, opts = {}) {
    const origIdx = state.vaultItems.findIndex(i => String(i.id) === String(id));
    if (origIdx === -1) return null;
    const orig = state.vaultItems[origIdx];
    const now = Date.now();
    const newId = 'item_' + now + '_' + Math.random().toString(36).substr(2, 6);

    const cloned = {
      ...orig,
      id: newId,
      title: getUniqueDuplicateTitle(orig.title),
      tags: Array.isArray(orig.tags) ? [...orig.tags] : [],
      customFields: Array.isArray(orig.customFields)
        ? orig.customFields.map(cf => ({ label: cf.label || '', value: cf.value || '', isSecret: !!cf.isSecret }))
        : [],
      blocks: Array.isArray(orig.blocks)
        ? orig.blocks.map(b => {
            const c = cloneNotionBlock(b);
            if (c.type === 'subpage') c.targetId = null;
            return c;
          })
        : [],
      linkedIds: Array.isArray(orig.linkedIds) ? [...orig.linkedIds] : [],
      locked: false,
      favorite: false,
      archived: false,
      deleted: false,
      passwordHistory: [],
      editHistory: [{ date: now, action: 'Duplicated', fields: [] }],
      createdAt: now,
      updatedAt: now,
      passwordUpdatedAt: now
    };
    delete cloned.deletedAt;

    // Insert right after original item in vaultItems and any custom order lists
    state.vaultItems.splice(origIdx + 1, 0, cloned);
    if (state.customOrders && typeof state.customOrders === 'object') {
      Object.keys(state.customOrders).forEach(key => {
        const list = state.customOrders[key];
        if (Array.isArray(list)) {
          const pos = list.indexOf(String(orig.id));
          if (pos !== -1) {
            list.splice(pos + 1, 0, String(cloned.id));
          }
        }
      });
    }

    await renderVault();
    if (DOM.viewAuth && DOM.viewAuth.classList.contains('active')) render2FAAuthenticatorView();

    showToast('Item duplicated!', 'success', cloned.title);

    if (opts.openAfter) {
      await openPreviewModal(cloned.id, { pushHistory: true });
    } else {
      const newCard = DOM.itemsContainer?.querySelector(`.item-card[data-id="${cloned.id}"]`);
      if (newCard) {
        newCard.classList.add('item-card-just-duplicated');
        newCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    }

    await saveVaultToGitHub();
    return cloned;
  }

  async function toggleFavorite(id) {
    const item = state.vaultItems.find(i => String(i.id) === String(id));
    if (item) {
      item.favorite = !item.favorite;
      item.updatedAt = Date.now();
      await renderVault();
      await saveVaultToGitHub();
      showToast(item.favorite ? 'Added to Favorites' : 'Removed from Favorites', 'info');
    }
  }

  
  async function moveToTrash(id) {
    const idx = state.vaultItems.findIndex(i => String(i.id) === String(id));
    if (idx === -1) return;
    if (!guardItemUnlocked(state.vaultItems[idx], 'move to Trash')) return;
    state.vaultItems[idx].deleted = true;
    state.vaultItems[idx].deletedAt = Date.now(); // timestamp for 30-day auto-delete
    state.vaultItems[idx].updatedAt = Date.now();
    await saveVaultToGitHub();
    renderVault();
    showToast('Item moved to Trash', 'info', 'Auto-deleted after 30 days');
  }

  async function restoreFromTrash(id) {
    const idx = state.vaultItems.findIndex(i => String(i.id) === String(id));
    if (idx === -1) return;
    state.vaultItems[idx].deleted = false;
    state.vaultItems[idx].updatedAt = Date.now();
    delete state.vaultItems[idx].deletedAt;
    await saveVaultToGitHub();
    renderVault();
    showToast('Item restored', 'success');
  }

  function getTimeVal(val) {
    if (!val) return 0;
    if (typeof val === 'number') return val;
    const t = new Date(val).getTime();
    return isNaN(t) ? 0 : t;
  }

  async function purgeExpiredTrashItems() {
    const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
    const now = Date.now();
    const before = state.vaultItems.length;
    state.vaultItems = state.vaultItems.filter(item => {
      if (!item.deleted) return true;
      if (!item.deletedAt) {
        item.deletedAt = now;
        return true;
      }
      const deletedTime = getTimeVal(item.deletedAt);
      if (deletedTime === 0) {
        item.deletedAt = now;
        return true;
      }
      return (now - deletedTime) < THIRTY_DAYS_MS;
    });
    const purged = before - state.vaultItems.length;
    if (purged > 0) {
      await saveVaultToGitHub();
      console.info(`Auto-purged ${purged} trash item(s) older than 30 days.`);
    }
  }

  async function toggleArchive(id) {
    const idx = state.vaultItems.findIndex(i => String(i.id) === String(id));
    if (idx === -1) return;
    if (!guardItemUnlocked(state.vaultItems[idx], 'archive or unarchive')) return;
    state.vaultItems[idx].archived = !state.vaultItems[idx].archived;
    state.vaultItems[idx].updatedAt = Date.now();
    await saveVaultToGitHub();
    renderVault();
    showToast(state.vaultItems[idx].archived ? 'Item archived' : 'Item unarchived', 'info');
  }

  async function deleteItem(id) {
    const targetItem = state.vaultItems.find(i => String(i.id) === String(id));
    if (!guardItemUnlocked(targetItem, 'delete permanently')) return;
    if (confirm('Are you sure you want to delete this vault item?')) {
      state.vaultItems.forEach(i => {
        if (i.parentId && String(i.parentId) === String(id)) {
          i.parentId = null;
        }
      });
      state.vaultItems = state.vaultItems.filter(i => String(i.id) !== String(id));
      await renderVault();
      if (DOM.viewAuth && DOM.viewAuth.classList.contains('active')) render2FAAuthenticatorView();

      await saveVaultToGitHub();
      showToast('Item deleted from vault.', 'info');
    }
  }

  function detectChangedFields(oldItem, newItem) {
    if (!oldItem || !newItem) return [];
    const changed = [];
    if ((oldItem.title || '') !== (newItem.title || '')) changed.push('Title');
    if ((oldItem.type || 'login') !== (newItem.type || 'login')) changed.push('Category');
    if ((oldItem.username || '') !== (newItem.username || '')) changed.push('Username');
    if ((oldItem.email || '') !== (newItem.email || '')) changed.push('Email');
    if ((oldItem.mobile || '') !== (newItem.mobile || '')) changed.push('Mobile');
    if ((oldItem.password || '') !== (newItem.password || '')) changed.push('Password');
    if ((oldItem.url || '') !== (newItem.url || '')) changed.push('URL');
    if ((oldItem.totp || '') !== (newItem.totp || '')) changed.push('2FA Key');
    if ((oldItem.backupCodes || '') !== (newItem.backupCodes || '')) changed.push('Backup Codes');
    if ((oldItem.notes || '') !== (newItem.notes || '')) changed.push('Notes');
    if ((oldItem.icon || '') !== (newItem.icon || '')) changed.push('Icon');
    const oldTags = (Array.isArray(oldItem.tags) ? oldItem.tags : []).join(',');
    const newTags = (Array.isArray(newItem.tags) ? newItem.tags : []).join(',');
    if (oldTags !== newTags) changed.push('Labels');
    if (JSON.stringify(oldItem.customFields || []) !== JSON.stringify(newItem.customFields || [])) changed.push('Custom Fields');
    if (JSON.stringify(oldItem.blocks || []) !== JSON.stringify(newItem.blocks || [])) changed.push('Blocks');
    if (JSON.stringify(oldItem.linkedIds || []) !== JSON.stringify(newItem.linkedIds || [])) changed.push('Linked Items');
    if (!!oldItem.locked !== !!newItem.locked) changed.push('Page Lock');
    if ((oldItem.cardnumber || '') !== (newItem.cardnumber || '') || (oldItem.accountno || '') !== (newItem.accountno || '') || (oldItem.pin || '') !== (newItem.pin || '')) {
      changed.push('Card / Bank');
    }
    return changed;
  }

  async function restorePasswordFromHistory(itemId, histIndex) {
    const idx = state.vaultItems.findIndex(i => String(i.id) === String(itemId));
    if (idx === -1) return;
    const item = state.vaultItems[idx];
    if (!guardItemUnlocked(item, 'restore password history')) return;
    if (!Array.isArray(item.passwordHistory) || !item.passwordHistory[histIndex]) return;
    const histEntry = item.passwordHistory[histIndex];
    const targetPass = histEntry.password || '';
    if (!targetPass) return;

    if (!confirm(`Restore previous password from ${formatDate(histEntry.date)} as active password?`)) return;

    const prevCurrent = item.password || '';
    if (prevCurrent && prevCurrent !== targetPass) {
      item.passwordHistory.push({ password: prevCurrent, date: Date.now() });
      if (item.passwordHistory.length > 8) {
        item.passwordHistory = item.passwordHistory.slice(-8);
      }
    }

    item.password = targetPass;
    item.passwordUpdatedAt = Date.now();
    item.updatedAt = Date.now();
    if (!Array.isArray(item.editHistory)) item.editHistory = [];
    item.editHistory.push({
      date: Date.now(),
      action: 'Password Restored',
      fields: ['Password']
    });
    if (item.editHistory.length > 15) item.editHistory = item.editHistory.slice(-15);

    saveLocalData();
    await renderVault();
    await openPreviewModal(item.id, { skipHistoryPush: true, restorePreviewHistory: state.previewHistory });
    const histPanel = document.getElementById('preview-history-timeline-panel');
    const histToggle = document.getElementById('btn-toggle-history-timeline');
    if (histPanel && histToggle) {
      histPanel.classList.remove('hidden');
      histToggle.classList.add('open');
      histToggle.setAttribute('aria-expanded', 'true');
    }
    showToast('Previous password restored as active!', 'success');
    syncVaultToGitHub(true);
  }

  let quickLabelState = { itemId: null, openColorTag: null, anchorEl: null };

  function closeQuickLabelPopover() {
    const pop = document.getElementById('quick-label-popover');
    if (pop) pop.classList.add('hidden');
    quickLabelState.itemId = null;
    quickLabelState.openColorTag = null;
    quickLabelState.anchorEl = null;
  }

  function positionQuickLabelPopover(anchorEl) {
    const pop = document.getElementById('quick-label-popover');
    if (!pop || !anchorEl || !anchorEl.isConnected) return;
    const rect = anchorEl.getBoundingClientRect();
    const popW = Math.min(280, window.innerWidth - 24);
    pop.style.width = `${popW}px`;

    let left = rect.left;
    if (left + popW > window.innerWidth - 12) {
      left = Math.max(12, window.innerWidth - popW - 12);
    }
    left = Math.max(12, left);
    pop.style.left = `${Math.round(left)}px`;

    const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
    const topBound = (headerRect ? headerRect.bottom : 0) + 8;
    const availBelow = Math.max(0, window.innerHeight - rect.bottom - 18);
    const availAbove = Math.max(0, rect.top - topBound - 6);
    const listEl = document.getElementById('quick-label-list');

    if (availBelow >= 210 || availBelow >= availAbove) {
      const cap = Math.max(140, availBelow);
      if (listEl) listEl.style.maxHeight = `${Math.min(245, Math.max(76, cap - 130))}px`;
      pop.style.maxHeight = `${cap}px`;
      pop.style.top = `${Math.round(rect.bottom + 6)}px`;
      pop.style.bottom = 'auto';
    } else {
      const cap = Math.max(140, availAbove);
      if (listEl) listEl.style.maxHeight = `${Math.min(245, Math.max(76, cap - 130))}px`;
      pop.style.maxHeight = `${cap}px`;
      pop.style.top = 'auto';
      pop.style.bottom = `${Math.round(window.innerHeight - rect.top + 6)}px`;
    }
  }

  function renderQuickLabelList(query = '') {
    const listEl = document.getElementById('quick-label-list');
    if (!listEl || !quickLabelState.itemId) return;
    const item = state.vaultItems.find(i => String(i.id) === String(quickLabelState.itemId));
    if (!item) return;

    const assigned = new Set((Array.isArray(item.tags) ? item.tags : []).map(t => String(t).replace(/^#/, '').trim().toLowerCase()).filter(Boolean));
    const q = String(query || '').replace(/^#/, '').trim().toLowerCase();
    const allTags = getAllVaultTagsSorted();
    const filtered = allTags.filter(t => !q || t.includes(q));

    let html = '';
    if (q && !allTags.includes(q)) {
      html += `
        <button type="button" class="quick-label-create-btn" data-create-tag="${escapeHtml(q)}">
          <i class="fa-solid fa-plus"></i>
          <span>Create "#${escapeHtml(q)}"</span>
        </button>
      `;
    }

    if (filtered.length === 0 && !q) {
      html += `<div style="padding:0.75rem; text-align:center; font-size:0.78rem; color:var(--text-dim);">No labels yet. Type above to create one!</div>`;
    } else {
      html += filtered.map(tag => {
        const isOn = assigned.has(tag);
        const isPaletteOpen = (quickLabelState.openColorTag === tag);
        const hex = getTagColorHex(tag);
        const activeColorKey = getTagColorKey(tag);
        return `
          <div class="quick-label-row" data-row-tag="${escapeHtml(tag)}">
            <div class="quick-label-row-main">
              <button type="button" class="quick-label-toggle-btn" data-toggle-tag="${escapeHtml(tag)}">
                <span class="quick-label-check ${isOn ? 'checked' : ''}"><i class="fa-solid fa-check"></i></span>
                <span class="${getTagBadgeClass(tag)}">#${escapeHtml(tag)}</span>
              </button>
              <button type="button" class="quick-label-color-trigger" data-color-tag="${escapeHtml(tag)}" title="Change Notion label color">
                <span class="quick-label-color-dot" style="background:${hex};"></span>
              </button>
            </div>
            ${isPaletteOpen ? `
              <div class="quick-label-palette">
                ${NOTION_TAG_COLORS.map(c => `
                  <button type="button" class="quick-label-swatch ${c.key === activeColorKey ? 'active' : ''}" data-pick-tag="${escapeHtml(tag)}" data-pick-color="${c.key}" title="${c.label}" style="background:${c.hex};"></button>
                `).join('')}
              </div>
            ` : ''}
          </div>
        `;
      }).join('');
    }

    listEl.innerHTML = html;

    const createBtn = listEl.querySelector('[data-create-tag]');
    if (createBtn) {
      createBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        toggleItemQuickTag(createBtn.dataset.createTag, true);
        const searchEl = document.getElementById('quick-label-search');
        if (searchEl) searchEl.value = '';
      });
    }

    listEl.querySelectorAll('[data-toggle-tag]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        toggleItemQuickTag(btn.dataset.toggleTag);
      });
    });

    listEl.querySelectorAll('[data-color-tag]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const t = btn.dataset.colorTag;
        quickLabelState.openColorTag = (quickLabelState.openColorTag === t) ? null : t;
        const searchEl = document.getElementById('quick-label-search');
        renderQuickLabelList(searchEl ? searchEl.value : '');
        if (quickLabelState.anchorEl) positionQuickLabelPopover(quickLabelState.anchorEl);
      });
    });

    listEl.querySelectorAll('[data-pick-color]').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const t = btn.dataset.pickTag;
        const col = btn.dataset.pickColor;
        setTagColor(t, col);
        quickLabelState.openColorTag = null;
        const searchEl = document.getElementById('quick-label-search');
        renderQuickLabelList(searchEl ? searchEl.value : '');
        await renderVault();
        if (DOM.viewPreview && DOM.viewPreview.classList.contains('active') && state.currentPreviewId) {
          await openPreviewModal(state.currentPreviewId, { skipHistoryPush: true, restorePreviewHistory: state.previewHistory });
        }
        syncVaultToGitHub(true);
      });
    });
  }

  async function toggleItemQuickTag(rawTag, forceAdd = false) {
    const cleanTag = String(rawTag || '').replace(/^#/, '').trim().toLowerCase();
    if (!cleanTag || !quickLabelState.itemId) return;
    const item = state.vaultItems.find(i => String(i.id) === String(quickLabelState.itemId));
    if (!item || !guardItemUnlocked(item, 'edit labels')) return;

    const current = Array.isArray(item.tags) ? item.tags.map(t => String(t).replace(/^#/, '').trim().toLowerCase()).filter(Boolean) : [];
    const exists = current.includes(cleanTag);
    if (exists && forceAdd) return;

    item.tags = exists ? current.filter(t => t !== cleanTag) : [...current, cleanTag];
    item.updatedAt = Date.now();
    if (!Array.isArray(item.editHistory)) item.editHistory = [];
    const lastEv = item.editHistory[item.editHistory.length - 1];
    if (!lastEv || lastEv.action !== 'Labels Updated' || (Date.now() - (lastEv.date || 0)) > 15000) {
      item.editHistory.push({ date: Date.now(), action: 'Labels Updated', fields: ['Labels'] });
      if (item.editHistory.length > 15) item.editHistory = item.editHistory.slice(-15);
    } else {
      lastEv.date = Date.now();
    }

    saveLocalData();
    const searchEl = document.getElementById('quick-label-search');
    renderQuickLabelList(searchEl ? searchEl.value : '');
    if (quickLabelState.anchorEl) positionQuickLabelPopover(quickLabelState.anchorEl);
    await renderVault();
    if (DOM.viewPreview && DOM.viewPreview.classList.contains('active') && state.currentPreviewId === item.id) {
      await openPreviewModal(item.id, { skipHistoryPush: true, restorePreviewHistory: state.previewHistory });
    }
    syncVaultToGitHub(true);
  }

  function openQuickLabelPopover(itemId, anchorEl) {
    const pop = document.getElementById('quick-label-popover');
    if (!pop) return openManageLabelsModal(itemId);
    const item = state.vaultItems.find(i => String(i.id) === String(itemId));
    if (!item || !guardItemUnlocked(item, 'edit labels')) return;

    quickLabelState.itemId = item.id;
    quickLabelState.openColorTag = null;
    quickLabelState.anchorEl = anchorEl;

    const titleEl = document.getElementById('quick-label-item-title');
    if (titleEl) titleEl.textContent = `Labels · ${item.title}`;

    const searchEl = document.getElementById('quick-label-search');
    if (searchEl) searchEl.value = '';

    renderQuickLabelList('');
    pop.classList.remove('hidden');
    if (anchorEl) {
      positionQuickLabelPopover(anchorEl);
      requestAnimationFrame(() => positionQuickLabelPopover(anchorEl));
    }
    if (searchEl && window.innerWidth > 992) {
      setTimeout(() => searchEl.focus({ preventScroll: true }), 40);
    }
  }

  // --- INLINE ITEM LABEL & TAG MANAGEMENT ---
  function openManageLabelsModal(itemId) {
    openEditModal(itemId);
    setTimeout(() => {
      const tagsInput = document.getElementById('item-tags');
      if (tagsInput) {
        tagsInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
        tagsInput.focus();
      }
    }, 150);
  }

  function renderInlineFormLabels(activeTagsInput = []) {
    const container = document.getElementById('inline-form-labels-container');
    if (!container) return;

    let activeTags = [];
    if (Array.isArray(activeTagsInput)) {
      activeTags = activeTagsInput.map(t => String(t).replace(/^#/, '').trim().toLowerCase()).filter(Boolean);
    } else if (typeof activeTagsInput === 'string') {
      activeTags = activeTagsInput.split(/[,#\s]+/).map(t => t.replace(/^#/, '').trim().toLowerCase()).filter(Boolean);
    }

    const allGlobalTags = new Set();
    state.vaultItems.forEach(i => {
      if (i && i.tags) {
        if (Array.isArray(i.tags)) {
          i.tags.forEach(t => { if (t) allGlobalTags.add(String(t).replace(/^#/, '').trim().toLowerCase()); });
        } else if (typeof i.tags === 'string') {
          i.tags.split(/[,#\s]+/).forEach(t => { if (t) allGlobalTags.add(String(t).replace(/^#/, '').trim().toLowerCase()); });
        }
      }
    });
    activeTags.forEach(t => allGlobalTags.add(t));

    const tagsList = Array.from(allGlobalTags).filter(Boolean);
    container.innerHTML = '';

    if (tagsList.length === 0) {
      container.innerHTML = `
        <span style="font-size:0.78rem; color:var(--text-dim); font-style:italic;">
          No existing labels. Type a label name above and click "+ Add Label".
        </span>
      `;
      if (typeof updateNotionPropPills === 'function') updateNotionPropPills();
      return;
    }

    tagsList.forEach(tag => {
      const isAssigned = activeTags.includes(tag);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = getTagBadgeClass(tag, isAssigned ? 'active' : '');
      btn.style.cssText = `
        display: inline-flex; align-items: center; gap: 0.35rem;
        padding: 0.3rem 0.65rem; border-radius: 99px;
        font-size: 0.78rem; font-weight: 600; cursor: pointer;
        transition: all 0.15s ease;
      `;

      btn.innerHTML = `
        ${isAssigned ? '<i class="fa-solid fa-check" style="font-size:0.7rem;"></i>' : ''}
        <span>#${escapeHtml(tag)}</span>
        <i class="fa-solid fa-xmark btn-del-tag-global" data-tag="${escapeHtml(tag)}" title="Delete label globally" style="font-size:0.7rem; margin-left:0.2rem; opacity:0.65;"></i>
      `;

      btn.addEventListener('click', (e) => {
        if (e.target.classList.contains('btn-del-tag-global')) {
          e.stopPropagation();
          deleteGlobalTag(tag);
          return;
        }

        const tagsInput = document.getElementById('item-tags');
        if (!tagsInput) return;

        pushEditorUndoSnapshot();
        let currentInputTags = tagsInput.value.split(/[,#\s]+/).map(t => t.trim().toLowerCase().replace(/^#/, '')).filter(Boolean);
        if (isAssigned) {
          currentInputTags = currentInputTags.filter(t => t !== tag);
        } else {
          if (!currentInputTags.includes(tag)) currentInputTags.push(tag);
        }

        tagsInput.value = currentInputTags.map(t => `#${t}`).join(', ');
        renderInlineFormLabels(currentInputTags);
        commitEditorStableSnapshot();
      });

      container.appendChild(btn);
    });
    if (typeof updateNotionPropPills === 'function') updateNotionPropPills();
  }

  function deleteGlobalTag(tag) {
    if (confirm(`Are you sure you want to permanently delete the label "#${tag}" from ALL vault items?`)) {
      state.vaultItems.forEach(item => {
        if (Array.isArray(item.tags)) {
          item.tags = item.tags.filter(t => String(t).replace(/^#/, '').trim().toLowerCase() !== tag);
        } else if (typeof item.tags === 'string') {
          item.tags = item.tags.split(/[,#\s]+/).map(t => t.replace(/^#/, '').trim()).filter(t => t && t.toLowerCase() !== tag).join(',');
        }
      });
      renderVault();
      saveVaultToGitHub();
      showToast(`Label #${tag} deleted globally`, 'success');

      const tagsInput = document.getElementById('item-tags');
      const currentVal = tagsInput ? tagsInput.value : '';
      renderInlineFormLabels(currentVal);
    }
  }

  // --- SECURITY AUDIT VIEW GENERATION ---
  function renderSecurityAudit() {
    if (!DOM.viewSec) return;
    const container = DOM.viewSec.querySelector('#security-audit-container');
    if (!container) return;
    const all = state.vaultItems ? state.vaultItems.filter(i => !i.deleted && !i.archived) : [];

    let weakItems = [];
    let reusedMap = {};
    const auditMap = new Map();

    all.forEach(item => {
      if (item.password && item.password.trim() !== '') {
        const st = Generator.calculateStrength(item.password);
        const isStale = isItemPasswordOutdated(item);
        const isWeak = (st.score === 'weak' || st.score === 'fair');

        if (isWeak || isStale) {
          weakItems.push({ ...item, _isStale: isStale, _stScore: st.score });
          auditMap.set(item.id, { item, isStale, isWeak, reuseCount: 0 });
        }

        reusedMap[item.password] = reusedMap[item.password] || [];
        reusedMap[item.password].push(item);
      }
    });

    let reusedItems = [];
    Object.values(reusedMap).forEach(list => {
      if (list.length > 1) {
        reusedItems.push(...list);
        list.forEach(item => {
          const existing = auditMap.get(item.id);
          if (existing) {
            existing.reuseCount = list.length;
          } else {
            auditMap.set(item.id, { item, isStale: false, isWeak: false, reuseCount: list.length });
          }
        });
      }
    });

    const vulnerableEntries = Array.from(auditMap.values()).sort((a, b) => {
      const scoreA = (a.isWeak ? 4 : 0) + (a.reuseCount > 1 ? 2 : 0) + (a.isStale ? 1 : 0);
      const scoreB = (b.isWeak ? 4 : 0) + (b.reuseCount > 1 ? 2 : 0) + (b.isStale ? 1 : 0);
      return scoreB - scoreA;
    });

    container.innerHTML = `
      <div class="stats-grid mt-4">
        <div class="stat-card glass-panel">
          <div class="stat-icon red"><i class="fa-solid fa-triangle-exclamation"></i></div>
          <div class="stat-details">
            <span class="stat-value">${weakItems.length}</span>
            <span class="stat-label">Weak / Vulnerable Passwords</span>
          </div>
        </div>

        <div class="stat-card glass-panel">
          <div class="stat-icon yellow"><i class="fa-solid fa-copy"></i></div>
          <div class="stat-details">
            <span class="stat-value">${reusedItems.length}</span>
            <span class="stat-label">Reused Across Accounts</span>
          </div>
        </div>
      </div>

      <div class="setting-card glass-panel mt-4">
        <div class="audit-card-header-row">
          <div>
            <h3><i class="fa-solid fa-list-check text-danger"></i> Action Required: Vulnerable Credentials</h3>
            <p>${getOutdatedPasswordDays() > 0 ? `The following items use weak, reused, or outdated passwords (${getOutdatedPasswordDays()}+ days) and should be rotated immediately.` : 'The following items use weak or reused passwords (Outdated password alerts are disabled in Settings).'}</p>
          </div>
          <button type="button" id="btn-audit-config-outdated" class="btn btn-outline btn-sm btn-audit-threshold" title="Change Outdated Days Threshold in Settings">
            <i class="fa-solid fa-sliders"></i>
            <span>${getOutdatedPasswordDays() > 0 ? `Rule: ${getOutdatedPasswordDays()}d` : 'Outdated: Off'}</span>
          </button>
        </div>
        
        <div class="mt-4">
          ${vulnerableEntries.length === 0 ? `
            <div class="info-banner">
              <i class="fa-solid fa-circle-check text-green"></i>
              <span>Great job! All your stored passwords pass strength & uniqueness security checks.</span>
            </div>
          ` : ''}

          ${vulnerableEntries.map(({ item, isStale, isWeak, reuseCount }) => {
            const accountLabel = item.username || item.email || item.mobile || 'No user';
            return `
            <div class="item-body audit-item-row mt-2">
              <div class="audit-item-info">
                <strong>${escapeHtml(item.title)}</strong>
                <span class="audit-account-sub">(${escapeHtml(accountLabel)})</span>
                <span class="audit-badges-wrap">
                  ${isWeak ? '<span class="badge-pill audit-pill-weak"><i class="fa-solid fa-circle-exclamation"></i> Weak</span>' : ''}
                  ${reuseCount > 1 ? `<span class="badge-pill audit-pill-reused"><i class="fa-solid fa-copy"></i> Reused ×${reuseCount}</span>` : ''}
                  ${isStale ? '<span class="badge-pill audit-pill-outdated"><i class="fa-solid fa-triangle-exclamation"></i> Outdated</span>' : ''}
                </span>
              </div>
              <button type="button" class="btn btn-outline btn-sm btn-edit" data-id="${item.id}" style="flex-shrink:0;">Fix Password</button>
            </div>
          `;
          }).join('')}
        </div>
      </div>
    `;

    container.querySelectorAll('.btn-edit').forEach(btn => {
      btn.addEventListener('click', () => openEditModal(btn.dataset.id));
    });

    const btnConfigOutdated = container.querySelector('#btn-audit-config-outdated');
    if (btnConfigOutdated) {
      btnConfigOutdated.addEventListener('click', () => {
        pushNavSnapshot();
        setSettingsSubcategory('security', { pushHistory: false, scrollTop: true });
        setSidebarActiveForState('view-settings');
        switchView(DOM.viewSet);
      });
    }
  }

  // --- SECURE SHARING ---
  async function generateShareLink(id) {
    const item = state.vaultItems.find(i => String(i.id) === String(id));
    if (!item) return;

    const rawKey = window.crypto.getRandomValues(new Uint8Array(32));
    const shareKeyHex = Array.from(rawKey).map(b => b.toString(16).padStart(2, '0')).join('');
    
    // Create a compact payload excluding empty fields and internal metadata
    const sharePayload = {};
    for (const key in item) {
      const val = item[key];
      if (val !== '' && val !== null && val !== undefined &&
          key !== 'id' && key !== 'passwordHistory' && key !== 'editHistory' &&
          key !== 'parentId' && key !== 'linkedIds' && key !== 'locked' &&
          key !== 'tags' && key !== 'favorite' && key !== 'deleted' && key !== 'archived' && 
          key !== 'orderIndex' && key !== 'createdAt' && key !== 'passwordUpdatedAt') {
        if (Array.isArray(val) && val.length === 0) continue;
        sharePayload[key] = val;
      }
    }
    sharePayload.expiresAt = Date.now() + 86400000; // 24 hours

    try {
      const cryptoKey = await window.crypto.subtle.importKey(
        'raw',
        rawKey,
        { name: 'AES-GCM' },
        false,
        ['encrypt', 'decrypt']
      );

      const encryptedData = await CryptoEngine.encryptData(sharePayload, cryptoKey);
      
      const baseUrl = window.location.href.split('?')[0].split('#')[0];
      const compactData = `${encryptedData.iv}.${encryptedData.ciphertext}`;
      const shareUrl = `${baseUrl}?share=${encodeURIComponent(compactData)}#${shareKeyHex}`;

      await navigator.clipboard.writeText(shareUrl);
      showToast('Secure Share Link Copied! (Valid for 24hrs)', 'success');
    } catch (e) {
      console.error(e);
      showToast('Failed to generate share link', 'error');
    }
  };

  // --- EXPORT & RESTORE ---
  function exportEncryptedBackup() {
    try {
      const backupObj = {
        version: '1.0.0',
        exportedAt: new Date().toISOString(),
        items: state.vaultItems || [],
        categories: state.customCategories || [],
        customOrders: state.customOrders || {},
        settings: {
          outdatedPasswordDays: getOutdatedPasswordDays(),
          updatedAt: state.outdatedDaysUpdatedAt || 0
        }
      };

      downloadFile(JSON.stringify(backupObj, null, 2), 'PantherNote_Backup_' + Date.now() + '.json', 'application/json');
      showToast('Vault backup (.json) exported successfully!', 'success');
    } catch (e) {
      showToast('Export failed: ' + e.message, 'error');
    }
  }

  function exportCSV() {
    const exportItems = state.vaultItems.filter(i => !i.deleted);
    if (exportItems.length === 0) {
      showToast('No items to export!', 'error');
      return;
    }

    let csv = 'Title,Type,Username,Password,URL,Notes\n';
    exportItems.forEach(item => {
      csv += `"${csvEscape(item.title)}","${csvEscape(item.type)}","${csvEscape(item.username)}","${csvEscape(item.password)}","${csvEscape(item.url)}","${csvEscape(item.notes)}"\n`;
    });

    downloadFile(csv, 'PantherNote_Export_' + Date.now() + '.csv', 'text/csv');
    showToast('Unencrypted CSV exported!', 'success');
  }

    function handleImportFile(file) {
    const reader = new FileReader();
    reader.onload = async function (e) {
      const content = e.target.result;
      try {
        const lowerName = (file.name || '').toLowerCase();
        if (lowerName.endsWith('.json')) {
          const imported = JSON.parse(content);
          let decItems = [];
          let decCategories = [];
          let decOrders = {};

          // CASE 1: Encrypted database vault.json (contains salt and vault ciphertext)
          if (imported.vault && imported.salt) {
            let key = state.masterKey;
            if (!key) {
              const pass = prompt('🔐 This database is encrypted with a Master Password.\n\nPlease enter the Master Password used for this database:');
              if (!pass) {
                showToast('Import cancelled: Master Password required for encrypted vault', 'warning');
                return;
              }
              try {
                key = await CryptoEngine.deriveKey(pass, imported.salt);
                if (imported.verifier) {
                  const isValid = await CryptoEngine.verifyKey(imported.verifier, key);
                  if (!isValid) {
                    showToast('Incorrect Master Password! Cannot decrypt database.', 'error');
                    return;
                  }
                }
              } catch (deriveErr) {
                showToast('Failed to derive encryption key: ' + deriveErr.message, 'error');
                return;
              }
            }

            const decData = await CryptoEngine.decryptData(imported.vault, key);
            if (decData && !Array.isArray(decData) && decData.items) {
              decItems = decData.items || [];
              decCategories = decData.customCategories || decData.categories || [];
              decOrders = decData.customOrders || {};
            } else if (Array.isArray(decData)) {
              decItems = decData;
            }
          }
          // CASE 2: Unencrypted JSON / Direct export (contains items array)
          else if (imported.items && Array.isArray(imported.items)) {
            decItems = imported.items;
            decCategories = imported.categories || imported.customCategories || [];
            decOrders = imported.customOrders || {};
          }
          // CASE 3: Array of items directly
          else if (Array.isArray(imported)) {
            decItems = imported;
          }

          if (!decItems || decItems.length === 0) {
            showToast('No items found in import file', 'warning');
            return;
          }

          // Merge items (preventing duplicate IDs)
          const existingIds = new Set((state.vaultItems || []).map(i => String(i.id)));
          const newItemsToAdd = [];
          const nowTs = Date.now();

          for (const rawItem of decItems) {
            if (rawItem && rawItem.title) {
              const item = normalizeSyncItem(rawItem);
              if (item.id === undefined || item.id === null || existingIds.has(String(item.id))) {
                item.id = 'item_' + nowTs + '_' + Math.random().toString(36).substr(2, 6);
              }
              existingIds.add(String(item.id));
              if (!item.createdAt) item.createdAt = nowTs;
              if (!item.updatedAt) item.updatedAt = nowTs;
              if (item.password && !item.passwordUpdatedAt) item.passwordUpdatedAt = nowTs;
              newItemsToAdd.push(item);
            }
          }

          state.vaultItems = [...(state.vaultItems || []), ...newItemsToAdd];

          // Merge custom categories
          if (Array.isArray(decCategories) && decCategories.length > 0) {
            const catMap = new Map((state.customCategories || []).map(c => [c.id, c]));
            for (const cat of decCategories) {
              if (cat && cat.id) catMap.set(cat.id, cat);
            }
            state.customCategories = Array.from(catMap.values());
          }

          // Merge custom orders
          if (decOrders && typeof decOrders === 'object') {
            if (!state.customOrders) state.customOrders = {};
            for (let catKey in decOrders) {
              if (!state.customOrders[catKey]) state.customOrders[catKey] = [];
              state.customOrders[catKey] = [...new Set([...state.customOrders[catKey], ...decOrders[catKey]])];
            }
          }

          saveLocalData();
          await renderVault();
          populateItemTypeDropdown();
          await syncVaultToGitHub(true);
          showToast(`🎉 Successfully imported ${newItemsToAdd.length} items from database!`, 'success');
        } else if (lowerName.endsWith('.csv')) {
          if (!Array.isArray(state.vaultItems)) state.vaultItems = [];
          const rows = parseCsvRows(content);
          let count = 0;
          const nowTs = Date.now();
          for (let i = 1; i < rows.length; i++) {
            const cols = rows[i];
            const title = (cols[0] || '').trim();
            if (title) {
              const pwd = cols[3] || '';
              state.vaultItems.push(normalizeSyncItem({
                id: 'imp_' + nowTs + '_' + i,
                type: (cols[1] || '').trim() || 'login',
                title,
                username: (cols[2] || '').trim(),
                password: pwd,
                url: (cols[4] || '').trim(),
                notes: (cols[5] || '').trim(),
                createdAt: nowTs,
                updatedAt: nowTs,
                passwordUpdatedAt: pwd ? nowTs : undefined
              }));
              count++;
            }
          }
          saveLocalData();
          await renderVault();
          await syncVaultToGitHub(true);
          showToast(`Imported ${count} items from CSV!`, 'success');
        }
      } catch (err) {
        console.error('Import error:', err);
        showToast('Failed to parse or decrypt import file: ' + err.message, 'error');
      }
    };
    reader.readAsText(file);
  }

    async function wipeVaultData() {
    const selectedRadio = document.querySelector('input[name="danger-purge-target"]:checked');
    const target = selectedRadio ? selectedRadio.value : 'local';

    if (target === 'local') {
      if (!confirm('Are you sure you want to delete all LOCAL vault data from this device?')) return;
      localStorage.removeItem('cipher_local_vault_items');
      localStorage.removeItem('cipher_custom_categories');
      localStorage.removeItem('cipher_custom_orders');
      localStorage.removeItem('cipher_outdated_days');
      localStorage.removeItem('cipher_outdated_days_updated_at');
      localStorage.removeItem('cipher_vault_epoch');
      localStorage.removeItem(EDITOR_DRAFT_STORAGE_KEY);
      state.vaultItems = [];
      state.customCategories = [];
      state.customOrders = {};
      await applyOutdatedPasswordSetting(DEFAULT_OUTDATED_PASSWORD_DAYS, { persist: false, notify: false, sync: false, refreshUI: false, updatedAt: 0 });
      await renderVault();
      showToast('Local vault data permanently deleted', 'info');
    } else if (target === 'github') {
      const token = localStorage.getItem('cipher_gh_token');
      const username = localStorage.getItem('cipher_gh_username') || 'sachinmandawi';
      if (!token) {
        showToast('GitHub is not connected. Nothing to delete on GitHub.', 'warning');
        return;
      }
      if (!confirm('Are you sure you want to delete vault.json in your GitHub private repo (panthernote-db)?')) return;

      try {
        const remote = await fetchPlainRemoteVault(token, username);
        const wipeEpoch = Date.now();
        const vaultPayload = { version: '1.0.0', updatedAt: wipeEpoch, vaultEpoch: wipeEpoch, items: [], categories: [], customOrders: {} };
        const contentStr = JSON.stringify(vaultPayload, null, 2);
        const contentBase64 = encodeUtf8Base64(contentStr);

        const putRes = await fetch(`https://api.github.com/repos/${username}/panthernote-db/contents/vault.json`, {
          method: 'PUT',
          headers: {
            'Authorization': `Bearer ${token}`,
            'Accept': 'application/vnd.github.v3+json',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            message: `wipe vault: ${new Date().toISOString()}`,
            content: contentBase64,
            sha: remote.sha || state.fileSha || undefined
          })
        });
        if (putRes.ok) {
          const putData = await putRes.json();
          if (putData?.content?.sha) state.fileSha = putData.content.sha;
        }

        showToast('GitHub cloud backup wiped successfully', 'info');
      } catch (e) {
        showToast('Failed to wipe GitHub backup: ' + e.message, 'error');
      }
    } else if (target === 'both') {
      if (!confirm('⚠️ WARNING: Are you sure you want to FULLY PURGE everything from BOTH Local Storage AND GitHub?')) return;
      
      const token = localStorage.getItem('cipher_gh_token');
      const username = localStorage.getItem('cipher_gh_username') || 'sachinmandawi';
      const purgeEpoch = Date.now();
      if (token) {
        try {
          const remote = await fetchPlainRemoteVault(token, username);
          const vaultPayload = { version: '1.0.0', updatedAt: purgeEpoch, vaultEpoch: purgeEpoch, items: [], categories: [], customOrders: {} };
          const contentStr = JSON.stringify(vaultPayload, null, 2);
          const contentBase64 = encodeUtf8Base64(contentStr);
          const putRes = await fetch(`https://api.github.com/repos/${username}/panthernote-db/contents/vault.json`, {
            method: 'PUT',
            headers: {
              'Authorization': `Bearer ${token}`,
              'Accept': 'application/vnd.github.v3+json',
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({
              message: `full purge: ${new Date().toISOString()}`,
              content: contentBase64,
              sha: remote.sha || state.fileSha || undefined
            })
          });
          if (putRes.ok) {
            const putData = await putRes.json();
            if (putData?.content?.sha) state.fileSha = putData.content.sha;
          }
        } catch (e) {}
      }

      localStorage.removeItem('cipher_local_vault_items');
      localStorage.removeItem('cipher_custom_categories');
      localStorage.removeItem('cipher_custom_orders');
      localStorage.removeItem('cipher_outdated_days');
      localStorage.removeItem('cipher_outdated_days_updated_at');
      localStorage.setItem('cipher_vault_epoch', String(purgeEpoch));
      localStorage.removeItem(EDITOR_DRAFT_STORAGE_KEY);
      state.vaultItems = [];
      state.customCategories = [];
      state.customOrders = {};
      await applyOutdatedPasswordSetting(DEFAULT_OUTDATED_PASSWORD_DAYS, { persist: false, notify: false, sync: false, refreshUI: false, updatedAt: 0 });
      await renderVault();
      showToast('Full vault purge completed (Local + GitHub wiped)', 'info');
    }

    const confirmInput = document.getElementById('danger-wipe-confirm-input');
    const wipeBtn = document.getElementById('btn-danger-wipe');
    if (confirmInput) confirmInput.value = '';
    if (wipeBtn) wipeBtn.disabled = true;
  }

  function setupCollapsibleHeaders() {
    const headerWork = document.getElementById('header-work');
    const navWork = document.getElementById('nav-work');
    const headerPrivate = document.getElementById('header-private');
    const navPrivate = document.getElementById('sidebar-custom-categories-container');
    const headerCollections = document.getElementById('header-collections');
    const navCollections = document.getElementById('nav-collections');

    if (localStorage.getItem('cipher_work_collapsed') === 'true') {
      if (headerWork) headerWork.classList.add('collapsed');
      if (navWork) navWork.classList.add('collapsed');
    }
    if (localStorage.getItem('cipher_private_collapsed') === 'true') {
      if (headerPrivate) headerPrivate.classList.add('collapsed');
      if (navPrivate) navPrivate.classList.add('collapsed');
    }
    if (localStorage.getItem('cipher_collections_collapsed') === 'true') {
      if (headerCollections) headerCollections.classList.add('collapsed');
      if (navCollections) navCollections.classList.add('collapsed');
    }

    if (headerWork && navWork) {
      headerWork.addEventListener('click', () => {
        const isCollapsed = navWork.classList.toggle('collapsed');
        headerWork.classList.toggle('collapsed', isCollapsed);
        localStorage.setItem('cipher_work_collapsed', isCollapsed);
      });
    }

    if (headerPrivate && navPrivate) {
      headerPrivate.addEventListener('click', (e) => {
        if (e.target.closest('#btn-add-category')) return;
        const isCollapsed = navPrivate.classList.toggle('collapsed');
        headerPrivate.classList.toggle('collapsed', isCollapsed);
        localStorage.setItem('cipher_private_collapsed', isCollapsed);
      });
    }

    if (headerCollections && navCollections) {
      headerCollections.addEventListener('click', () => {
        const isCollapsed = navCollections.classList.toggle('collapsed');
        headerCollections.classList.toggle('collapsed', isCollapsed);
        localStorage.setItem('cipher_collections_collapsed', isCollapsed);
      });
    }
  }

  // --- SAFE EVENT LISTENERS SETUP ---
  function setupEventListeners() {
    const btnItemEditBack = document.getElementById('btn-item-edit-back');
    if (btnItemEditBack) {
      btnItemEditBack.addEventListener('click', () => {
        navigateBack();
      });
    }
    
    const btnItemEditCancel = document.getElementById('btn-item-edit-cancel');
    if (btnItemEditCancel) {
      btnItemEditCancel.addEventListener('click', () => {
        if (editorHistoryState.typingTimer) clearTimeout(editorHistoryState.typingTimer);
        if (editorHistoryState.draftTimer) clearTimeout(editorHistoryState.draftTimer);
        clearEditorDraftForKey(editorHistoryState.draftKey);
        updateEditorDraftStatusUI('hidden');
        navigateBack();
      });
    }

    document.querySelectorAll('.view-back-btn').forEach(btn => {
      if (btn.id === 'btn-item-edit-back' || btn.id === 'btn-preview-back') return;
      btn.addEventListener('click', () => {
        navigateBack();
      });
    });

    document.querySelectorAll('#settings-category-menu .settings-menu-item').forEach(btn => {
      btn.addEventListener('click', () => {
        const sub = btn.dataset.subcat || 'cloud';
        setSettingsSubcategory(sub, { pushHistory: true, scrollTop: true });
      });
    });

    const btnSettingsOpenAudit = document.getElementById('btn-settings-open-audit');
    if (btnSettingsOpenAudit) {
      btnSettingsOpenAudit.addEventListener('click', () => {
        pushNavSnapshot();
        setSidebarActiveForState('view-security');
        renderSecurityAudit();
        switchView(DOM.viewSec);
      });
    }

    if (DOM.setupForm) DOM.setupForm.addEventListener('submit', handleSetup);
    if (DOM.unlockForm) DOM.unlockForm.addEventListener('submit', handleUnlock);
    if (DOM.btnLockNow) DOM.btnLockNow.addEventListener('click', lockVault);
    
    // --- OPTION B: SWITCH GITHUB ACCOUNT MODAL HANDLERS ---
    const switchModal = document.getElementById('modal-switch-github');
    const btnLogoutStep = document.getElementById('btn-gh-logout-step');
    const btnAuthStep = document.getElementById('btn-gh-auth-step');
    const btnCancelSwitch = document.getElementById('btn-cancel-gh-switch');
    const btnCloseSwitchX = document.getElementById('btn-close-gh-switch-x');

    function openSwitchGithubModal() {
      if (switchModal) {
        switchModal.classList.remove('hidden');
        switchModal.style.display = 'flex';
      }
    }

    function closeSwitchGithubModal() {
      if (switchModal) {
        switchModal.classList.add('hidden');
        switchModal.style.display = 'none';
      }
    }

    document.querySelectorAll('.btn-switch-github').forEach(btn => {
      btn.addEventListener('click', openSwitchGithubModal);
    });

    if (btnCancelSwitch) btnCancelSwitch.addEventListener('click', closeSwitchGithubModal);
    if (btnCloseSwitchX) btnCloseSwitchX.addEventListener('click', closeSwitchGithubModal);

    if (btnLogoutStep) {
      btnLogoutStep.addEventListener('click', () => {
        window.open('https://github.com/logout', '_blank', 'noopener,noreferrer');
        btnLogoutStep.innerHTML = '<i class="fa-solid fa-circle-check" style="color:#10b981;"></i> Step 1 Opened (Sign out done? Proceed to Step 2)';
        if (btnAuthStep) {
          btnAuthStep.style.borderColor = 'var(--accent-purple)';
          btnAuthStep.style.boxShadow = 'none';
        }
      });
    }

    if (btnAuthStep) {
      btnAuthStep.addEventListener('click', () => {
        // Clear previous token & caches
        localStorage.removeItem('cipher_gh_token');
        localStorage.removeItem('cipher_offline_vault');
        localStorage.removeItem('cipher_offline_sha');
        localStorage.removeItem('cipher_active_pass');
        localStorage.removeItem(EDITOR_DRAFT_STORAGE_KEY);
        sessionStorage.removeItem('cipher_active_pass');
        sessionStorage.setItem('cipher_ui_state', 'login');

        // Redirect to OAuth with consent prompt
        window.location.href = 'https://github.com/login/oauth/authorize?client_id=Ov23liz8eHtIME9yWMyj&scope=repo&prompt=consent&redirect_uri=https://panthernote-gatekeeper.smandavi2003.workers.dev/';
      });
    }

    // Dashboard Stat Cards Click Handlers
    const cardStatTotal = document.getElementById('card-stat-total');
    if (cardStatTotal) cardStatTotal.addEventListener('click', () => { 
      const navAll = document.querySelector('.nav-item[data-category="all"]');
      if (navAll) navAll.click(); 
    });
    
    const cardStatScore = document.getElementById('card-stat-score');
    if (cardStatScore) cardStatScore.addEventListener('click', () => { if (DOM.navSec) DOM.navSec.click(); });
    
    const cardStatReused = document.getElementById('card-stat-reused');
    if (cardStatReused) cardStatReused.addEventListener('click', () => { if (DOM.navSec) DOM.navSec.click(); });
    
    const cardStatWeak = document.getElementById('card-stat-weak');
    if (cardStatWeak) cardStatWeak.addEventListener('click', () => { if (DOM.navSec) DOM.navSec.click(); });


    const btnOpenIconPicker = document.getElementById('btn-open-icon-picker');
    const iconPickerPopover = document.getElementById('icon-picker-popover');
    const iconSearchInput = document.getElementById('icon-search-input');

    if (btnOpenIconPicker && iconPickerPopover) {
      btnOpenIconPicker.addEventListener('click', (e) => {
        e.stopPropagation();
        const isHidden = iconPickerPopover.classList.contains('hidden');
        if (isHidden) {
          renderIconPickerGrid();
          iconPickerPopover.classList.remove('hidden');
          if (iconSearchInput) {
            iconSearchInput.value = '';
            setTimeout(() => iconSearchInput.focus(), 50);
          }
        } else {
          iconPickerPopover.classList.add('hidden');
        }
      });
    }

    if (iconSearchInput) {
      iconSearchInput.addEventListener('input', (e) => {
        renderIconPickerGrid(e.target.value);
      });
      iconSearchInput.addEventListener('click', (e) => e.stopPropagation());
    }

    if (iconPickerPopover) {
      iconPickerPopover.addEventListener('click', (e) => e.stopPropagation());
    }

    document.addEventListener('click', (e) => {
      // Close item card dropdown menus (exclude category flyout panels which also use card-dropdown-menu class)
      if (!e.target.closest('.card-dropdown-wrapper') && 
          !e.target.closest('#inline-create-category-panel') &&
          !e.target.closest('.cat-dropdown-menu')) {
        document.querySelectorAll('.card-dropdown-menu').forEach(m => {
          // Only hide if it belongs to an item card (inside .item-card or .card-dropdown-wrapper)
          const isItemMenu = m.closest('.item-card') || m.closest('.card-dropdown-wrapper');
          if (isItemMenu) {
            m.classList.add('hidden');
            const card = m.closest('.item-card');
            if (card) card.classList.remove('dropdown-open');
          }
        });
      }
      if (!e.target.closest('.cat-dropdown-wrapper')) {
        document.querySelectorAll('.cat-dropdown-menu').forEach(m => {
          m.classList.add('hidden');
        });
      }
      if (!e.target.closest('#btn-add-category') && !e.target.closest('#inline-create-category-panel')) {
        closeInlineCreateCategoryPanel();
      }
      if (!e.target.closest('#btn-open-icon-picker') && !e.target.closest('#icon-picker-popover')) {
        const popover = document.getElementById('icon-picker-popover');
        if (popover) popover.classList.add('hidden');
      }
      if (!e.target.closest('#btn-choose-item-icon') && !e.target.closest('#item-icon-popover')) {
        const itemPopover = document.getElementById('item-icon-popover');
        if (itemPopover) itemPopover.classList.add('hidden');
      }
      if (!e.target.closest('#btn-open-linked-item-picker') && !e.target.closest('#linked-item-popover')) {
        closeLinkedItemPopover();
      }
      if (!e.target.closest('#mention-autocomplete-popover') &&
          e.target !== DOM.itemNotes &&
          !e.target.classList?.contains('cf-value') &&
          !e.target.classList?.contains('notion-mention-input')) {
        closeMentionAutocomplete();
      }
      if (!e.target.closest('#quick-label-popover') &&
          !e.target.closest('.btn-card-add-label') &&
          !e.target.closest('#btn-preview-quick-label') &&
          !e.target.closest('.btn-manage-labels')) {
        closeQuickLabelPopover();
      }
      if (!e.target.closest('#notion-block-menu') &&
          !e.target.closest('#btn-notion-add-trigger') &&
          !e.target.closest('.btn-gutter-add-block') &&
          !e.target.closest('.btn-gutter-add-field') &&
          !e.target.closest('.btn-mobile-add-block')) {
        closeNotionBlockMenu();
      }
      if (!e.target.closest('#notion-block-context-menu') &&
          !e.target.closest('.btn-gutter-block-menu') &&
          !e.target.closest('.btn-mobile-block-menu')) {
        closeNotionBlockContextMenu();
      }
      if (!e.target.closest('#notion-format-toolbar') &&
          e.target !== DOM.itemNotes &&
          !e.target.classList?.contains('notion-mention-input')) {
        closeFormatToolbar();
      }
    });

    const formatToolbarEl = document.getElementById('notion-format-toolbar');
    if (formatToolbarEl) {
      formatToolbarEl.querySelectorAll('.notion-fmt-btn[data-fmt]').forEach(btn => {
        btn.addEventListener('mousedown', (e) => {
          e.preventDefault();
          e.stopPropagation();
        });
        btn.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          const targetEl = formatToolbarState.inputEl;
          if (!targetEl) return;
          applyInlineFormatToInput(targetEl, formatToolbarState.start, formatToolbarState.end, btn.dataset.fmt);
        });
      });
    }

    // --- COMMAND PALETTE / QUICK SWITCHER (CTRL + K) (#2) ---
    const cmdOverlay = document.getElementById('command-palette-overlay');
    const cmdInput = document.getElementById('cmd-palette-input');
    const cmdResultsEl = document.getElementById('cmd-palette-results');
    const btnOpenCmdPalette = document.getElementById('btn-open-command-palette');

    const cmdPaletteState = {
      isOpen: false,
      activeIdx: 0,
      entries: []
    };

    const CMD_NAV_SHORTCUTS = [
      { kind: 'action', id: 'new-page', title: 'New Blank Page', sub: 'Create a blank Notion page / vault item', icon: 'fa-solid fa-plus', run: () => openAddModal() },
      { kind: 'action', id: 'cat-all', title: 'All Items (Home)', sub: 'View all vault items', icon: 'fa-solid fa-vault', run: () => goHomeVault() },
      { kind: 'action', id: 'cat-login', title: 'Logins & Passwords', sub: 'Switch to Login accounts', icon: 'fa-solid fa-globe', run: () => document.querySelector('.nav-item[data-category="login"]')?.click() },
      { kind: 'action', id: 'cat-card', title: 'Debit Cards', sub: 'Switch to stored cards', icon: 'fa-regular fa-credit-card', run: () => document.querySelector('.nav-item[data-category="card"]')?.click() },
      { kind: 'action', id: 'cat-bank', title: 'Bank Accounts', sub: 'Switch to bank details', icon: 'fa-solid fa-building-columns', run: () => document.querySelector('.nav-item[data-category="bank"]')?.click() },
      { kind: 'action', id: 'cat-note', title: 'Secure Notes', sub: 'Switch to encrypted notes & block pages', icon: 'fa-regular fa-note-sticky', run: () => document.querySelector('.nav-item[data-category="note"]')?.click() },
      { kind: 'action', id: 'view-auth', title: '2FA Authenticator', sub: 'Live 30-second TOTP codes', icon: 'fa-solid fa-shield-halved', run: () => DOM.navAuth?.click() },
      { kind: 'action', id: 'view-gen', title: 'Password Generator', sub: 'Generate strong random password', icon: 'fa-solid fa-wand-magic-sparkles', run: () => DOM.navGen?.click() },
      { kind: 'action', id: 'view-sec', title: 'Health Audit', sub: 'Check weak, reused & outdated passwords', icon: 'fa-solid fa-heart-pulse', run: () => DOM.navSec?.click() },
      {
        kind: 'action',
        id: 'view-set-security',
        title: 'Settings: Security & Audit Rules',
        sub: 'Configure Outdated Password threshold days',
        icon: 'fa-solid fa-sliders',
        run: () => {
          pushNavSnapshot();
          setSidebarActiveForState('view-settings');
          setSettingsSubcategory('security', { pushHistory: false, scrollTop: true });
          switchView(DOM.viewSet);
        }
      },
      {
        kind: 'action',
        id: 'view-set-cloud',
        title: 'Settings: Cloud Sync (GitHub)',
        sub: 'Manage GitHub vault sync status',
        icon: 'fa-brands fa-github',
        run: () => {
          pushNavSnapshot();
          setSidebarActiveForState('view-settings');
          setSettingsSubcategory('cloud', { pushHistory: false, scrollTop: true });
          switchView(DOM.viewSet);
        }
      },
      { kind: 'action', id: 'view-dev', title: 'Developer Contact', sub: 'About & support links', icon: 'fa-solid fa-code', run: () => DOM.navDev?.click() }
    ];

    function closeCommandPalette() {
      if (cmdOverlay) cmdOverlay.classList.add('hidden');
      cmdPaletteState.isOpen = false;
      cmdPaletteState.activeIdx = 0;
      cmdPaletteState.entries = [];
    }

    function openCommandPalette() {
      if (!cmdOverlay) return;
      closeNotionBlockMenu();
      closeNotionBlockContextMenu();
      closeFormatToolbar();
      closeQuickLabelPopover();
      cmdPaletteState.isOpen = true;
      cmdPaletteState.activeIdx = 0;
      cmdOverlay.classList.remove('hidden');
      if (cmdInput) {
        cmdInput.value = '';
        setTimeout(() => cmdInput.focus({ preventScroll: true }), 20);
      }
      renderCommandPaletteResults('');
    }

    function executeCommandPaletteEntry(entry) {
      if (!entry) return;
      closeCommandPalette();
      closeMobileMenu();
      if (entry.kind === 'item' && entry.item) {
        openPreviewModal(entry.item.id);
      } else if (entry.kind === 'action' && typeof entry.run === 'function') {
        entry.run();
      }
    }

    function renderCommandPaletteResults(query = '') {
      if (!cmdResultsEl) return;
      const q = String(query || '').trim().toLowerCase();

      const activeVault = (state.vaultItems || []).filter(i => i && !i.deleted);
      let matchedItems;
      if (!q) {
        matchedItems = [...activeVault]
          .sort((a, b) => (b.updatedAt || b.createdAt || 0) - (a.updatedAt || a.createdAt || 0))
          .slice(0, 6);
      } else {
        matchedItems = activeVault
          .filter(i =>
            (i.title && i.title.toLowerCase().includes(q)) ||
            (i.username && i.username.toLowerCase().includes(q)) ||
            (i.email && i.email.toLowerCase().includes(q)) ||
            (i.mobile && i.mobile.toLowerCase().includes(q)) ||
            (i.bankname && i.bankname.toLowerCase().includes(q)) ||
            (i.url && i.url.toLowerCase().includes(q)) ||
            (Array.isArray(i.tags) && i.tags.some(t => t.toLowerCase().includes(q))) ||
            (i.notes && i.notes.toLowerCase().includes(q)) ||
            (Array.isArray(i.blocks) && i.blocks.some(b => b && b.type !== 'secret' && ((b.content && b.content.toLowerCase().includes(q)) || (b.title && b.title.toLowerCase().includes(q)))))
          )
          .sort((a, b) => {
            const aTitle = (a.title || '').toLowerCase();
            const bTitle = (b.title || '').toLowerCase();
            const aStarts = aTitle.startsWith(q) ? 0 : (aTitle.includes(q) ? 1 : 2);
            const bStarts = bTitle.startsWith(q) ? 0 : (bTitle.includes(q) ? 1 : 2);
            if (aStarts !== bStarts) return aStarts - bStarts;
            return (b.updatedAt || 0) - (a.updatedAt || 0);
          })
          .slice(0, 8);
      }

      const matchedActions = CMD_NAV_SHORTCUTS.filter(act =>
        !q || act.title.toLowerCase().includes(q) || act.sub.toLowerCase().includes(q)
      );

      const entries = [
        ...matchedItems.map(item => ({ kind: 'item', item })),
        ...matchedActions
      ];
      cmdPaletteState.entries = entries;

      if (entries.length === 0) {
        cmdPaletteState.activeIdx = 0;
        cmdResultsEl.innerHTML = '<div class="mention-empty-state" style="padding:1.25rem;">No matching items or commands</div>';
        return;
      }

      if (cmdPaletteState.activeIdx >= entries.length) {
        cmdPaletteState.activeIdx = 0;
      }

      let html = '';
      let idx = 0;

      if (matchedItems.length > 0) {
        html += `<div class="cmd-group-label">${q ? 'Matching Vault Items' : 'Recent Vault Items'}</div>`;
        html += matchedItems.map(item => {
          const curIdx = idx++;
          const isActive = curIdx === cmdPaletteState.activeIdx;
          const catName = getItemCategoryDisplayName(item.type);
          const sub = item.email || item.username || item.bankname || item.url || '';
          const metaLine = sub && sub !== catName ? `${sub} · ${catName}` : catName;
          const userVal = item.username || item.email || '';
          const secretVal = item.password || item.pin || '';
          const secretLabel = item.password ? 'Pass' : (item.pin ? 'PIN' : '');
          return `
            <div class="cmd-result-row ${isActive ? 'active' : ''}" data-cmd-idx="${curIdx}" role="option">
              <div class="cmd-result-main">
                <div class="cmd-result-icon">${getIconHtml(item)}</div>
                <div class="cmd-result-meta">
                  <span class="cmd-result-title">${escapeHtml(item.title || 'Untitled')}</span>
                  <span class="cmd-result-sub">${escapeHtml(metaLine)}</span>
                </div>
              </div>
              <div class="cmd-quick-actions">
                ${userVal ? `<button type="button" class="cmd-quick-copy-btn" data-copy-kind="user" data-item-id="${escapeHtml(item.id)}" title="Copy Username / Email"><i class="fa-regular fa-user"></i><span>User</span></button>` : ''}
                ${secretVal ? `<button type="button" class="cmd-quick-copy-btn" data-copy-kind="pass" data-item-id="${escapeHtml(item.id)}" title="Copy ${secretLabel}"><i class="fa-solid fa-key"></i><span>${secretLabel}</span></button>` : ''}
                ${item.totp ? `<button type="button" class="cmd-quick-copy-btn" data-copy-kind="totp" data-item-id="${escapeHtml(item.id)}" title="Copy Live 2FA Code"><i class="fa-solid fa-shield-halved"></i><span>2FA</span></button>` : ''}
              </div>
            </div>
          `;
        }).join('');
      }

      if (matchedActions.length > 0) {
        html += `<div class="cmd-group-label">Quick Actions & Navigation</div>`;
        html += matchedActions.map(act => {
          const curIdx = idx++;
          const isActive = curIdx === cmdPaletteState.activeIdx;
          return `
            <div class="cmd-result-row ${isActive ? 'active' : ''}" data-cmd-idx="${curIdx}" role="option">
              <div class="cmd-result-main">
                <div class="cmd-result-icon"><i class="${escapeHtml(act.icon)}"></i></div>
                <div class="cmd-result-meta">
                  <span class="cmd-result-title">${escapeHtml(act.title)}</span>
                  <span class="cmd-result-sub">${escapeHtml(act.sub)}</span>
                </div>
              </div>
            </div>
          `;
        }).join('');
      }

      cmdResultsEl.innerHTML = html;

      cmdResultsEl.querySelectorAll('.cmd-quick-copy-btn').forEach(btn => {
        btn.addEventListener('click', async (e) => {
          e.stopPropagation();
          const kind = btn.dataset.copyKind;
          const target = state.vaultItems.find(v => String(v.id) === String(btn.dataset.itemId));
          if (!target) return;
          if (kind === 'user') {
            await copyToClipboard(target.username || target.email || '', 'Copied username/email!', btn);
          } else if (kind === 'pass') {
            await copyToClipboard(target.password || target.pin || '', target.password ? 'Password copied!' : 'PIN copied!', btn);
          } else if (kind === 'totp' && target.totp) {
            const res = await TOTPEngine.generateTOTP(target.totp);
            if (res && res.rawCode) {
              await copyToClipboard(res.rawCode, '2FA Code copied!', btn);
            } else {
              showToast('Invalid 2FA secret key', 'error');
            }
          }
          if (cmdInput) cmdInput.focus({ preventScroll: true });
        });
      });

      cmdResultsEl.querySelectorAll('.cmd-result-row').forEach(row => {
        row.addEventListener('mouseenter', () => {
          const rIdx = parseInt(row.dataset.cmdIdx, 10);
          if (Number.isNaN(rIdx) || cmdPaletteState.activeIdx === rIdx) return;
          cmdPaletteState.activeIdx = rIdx;
          cmdResultsEl.querySelectorAll('.cmd-result-row.active').forEach(el => el.classList.remove('active'));
          row.classList.add('active');
        });
        row.addEventListener('click', () => {
          const rIdx = parseInt(row.dataset.cmdIdx, 10);
          executeCommandPaletteEntry(cmdPaletteState.entries[rIdx]);
        });
      });

      const activeRow = cmdResultsEl.querySelector('.cmd-result-row.active');
      if (activeRow) activeRow.scrollIntoView({ block: 'nearest' });
    }

    if (btnOpenCmdPalette) {
      btnOpenCmdPalette.addEventListener('click', openCommandPalette);
    }
    if (cmdOverlay) {
      cmdOverlay.addEventListener('click', (e) => {
        if (e.target === cmdOverlay) closeCommandPalette();
      });
    }
    if (cmdInput) {
      cmdInput.addEventListener('input', (e) => {
        cmdPaletteState.activeIdx = 0;
        renderCommandPaletteResults(e.target.value);
      });
      cmdInput.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          if (cmdPaletteState.entries.length > 0) {
            cmdPaletteState.activeIdx = (cmdPaletteState.activeIdx + 1) % cmdPaletteState.entries.length;
            renderCommandPaletteResults(cmdInput.value);
          }
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          if (cmdPaletteState.entries.length > 0) {
            cmdPaletteState.activeIdx = (cmdPaletteState.activeIdx - 1 + cmdPaletteState.entries.length) % cmdPaletteState.entries.length;
            renderCommandPaletteResults(cmdInput.value);
          }
        } else if (e.key === 'Enter') {
          e.preventDefault();
          const chosen = cmdPaletteState.entries[cmdPaletteState.activeIdx] || cmdPaletteState.entries[0];
          if (chosen) executeCommandPaletteEntry(chosen);
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeCommandPalette();
        }
      });
    }

    // Fallback gracefully if an external domain favicon fails to load (CSP-safe without inline onerror)
    document.addEventListener('error', (e) => {
      const img = e.target;
      if (img && img.tagName === 'IMG' && img.classList && img.classList.contains('brand-domain-favicon')) {
        const icon = document.createElement('i');
        icon.className = 'fa-solid fa-globe';
        icon.style.color = 'var(--text-muted)';
        img.replaceWith(icon);
      }
    }, true);

    // Quick Label Popover bindings
    const btnCloseQuickLabel = document.getElementById('btn-close-quick-label');
    const quickLabelSearch = document.getElementById('quick-label-search');
    if (btnCloseQuickLabel) {
      btnCloseQuickLabel.addEventListener('click', (e) => {
        e.stopPropagation();
        closeQuickLabelPopover();
      });
    }
    if (quickLabelSearch) {
      quickLabelSearch.addEventListener('input', (e) => {
        renderQuickLabelList(e.target.value);
      });
      quickLabelSearch.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          const val = quickLabelSearch.value.replace(/^#/, '').trim().toLowerCase();
          if (val) {
            toggleItemQuickTag(val, true);
            quickLabelSearch.value = '';
          }
        }
      });
    }

    // Linked Items (@Mention picker) bindings
    const btnOpenLinkedPicker = document.getElementById('btn-open-linked-item-picker');
    const linkedPopover = document.getElementById('linked-item-popover');
    const linkedSearch = document.getElementById('linked-item-search');
    const btnCloseLinkedPop = document.getElementById('btn-close-linked-popover');

    if (btnOpenLinkedPicker && linkedPopover) {
      btnOpenLinkedPicker.addEventListener('click', (e) => {
        e.stopPropagation();
        const isHidden = linkedPopover.classList.toggle('hidden');
        if (!isHidden) {
          renderLinkedItemOptions('');
          positionLinkedItemPopover();
          if (linkedSearch) {
            linkedSearch.value = '';
            setTimeout(() => linkedSearch.focus({ preventScroll: true }), 50);
          }
        }
      });
    }
    if (linkedPopover) linkedPopover.addEventListener('click', (e) => e.stopPropagation());
    if (btnCloseLinkedPop) btnCloseLinkedPop.addEventListener('click', closeLinkedItemPopover);
    if (linkedSearch) {
      linkedSearch.addEventListener('input', (e) => renderLinkedItemOptions(e.target.value));
    }

    // Floating @Mention Autocomplete bindings (Notes & non-secret Custom Fields)
    const handleMentionKeydown = (e) => {
      const pop = document.getElementById('mention-autocomplete-popover');
      if (!pop || pop.classList.contains('hidden')) return;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        e.stopPropagation();
        if (mentionState.results.length > 0) {
          mentionState.activeIdx = (mentionState.activeIdx + 1) % mentionState.results.length;
          renderMentionAutocomplete();
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        e.stopPropagation();
        if (mentionState.results.length > 0) {
          mentionState.activeIdx = (mentionState.activeIdx - 1 + mentionState.results.length) % mentionState.results.length;
          renderMentionAutocomplete();
        }
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        if (mentionState.results.length > 0) {
          e.preventDefault();
          e.stopPropagation();
          lastMentionEnterAt = Date.now();
          const chosen = mentionState.results[mentionState.activeIdx] || mentionState.results[0];
          if (chosen) insertSelectedMention(chosen);
        }
      } else if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeMentionAutocomplete();
      }
    };

    if (DOM.itemNotes) {
      DOM.itemNotes.addEventListener('input', () => handleMentionInputCheck(DOM.itemNotes));
      DOM.itemNotes.addEventListener('click', () => {
        handleMentionInputCheck(DOM.itemNotes);
        checkSelectionFormatToolbar(DOM.itemNotes);
      });
      DOM.itemNotes.addEventListener('keyup', () => checkSelectionFormatToolbar(DOM.itemNotes));
      DOM.itemNotes.addEventListener('select', () => checkSelectionFormatToolbar(DOM.itemNotes));
      DOM.itemNotes.addEventListener('blur', () => {
        setTimeout(() => {
          if (document.activeElement !== DOM.itemNotes) {
            closeMentionAutocomplete();
            closeFormatToolbar();
          }
        }, 160);
      });
      DOM.itemNotes.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey)) {
          const lk = e.key.toLowerCase();
          if (lk === 'b' || lk === 'i' || lk === 'e') {
            e.preventDefault();
            const fmtMap = { b: 'bold', i: 'italic', e: 'code' };
            applyInlineFormatToInput(DOM.itemNotes, DOM.itemNotes.selectionStart || 0, DOM.itemNotes.selectionEnd || 0, fmtMap[lk]);
            return;
          }
        }
        handleMentionKeydown(e);
      }, true);
    }

    if (DOM.customFieldsContainer) {
      DOM.customFieldsContainer.addEventListener('input', (e) => {
        if (e.target.classList?.contains('cf-value')) handleMentionInputCheck(e.target);
      });
      DOM.customFieldsContainer.addEventListener('click', (e) => {
        if (e.target.classList?.contains('cf-value')) handleMentionInputCheck(e.target);
      });
      DOM.customFieldsContainer.addEventListener('keydown', (e) => {
        if (e.target.classList?.contains('cf-value')) handleMentionKeydown(e);
      }, true);
      DOM.customFieldsContainer.addEventListener('focusout', (e) => {
        if (!e.target.classList?.contains('cf-value')) return;
        const targetEl = e.target;
        setTimeout(() => {
          if (document.activeElement !== targetEl) closeMentionAutocomplete();
        }, 160);
      });
    }

    const itemEditBody = document.querySelector('#view-item-edit .item-edit-body');
    if (itemEditBody) {
      itemEditBody.addEventListener('scroll', () => {
        closeMentionAutocomplete();
        closeLinkedItemPopover();
        closeNotionBlockMenu();
        closeNotionBlockContextMenu();
        closeFormatToolbar();
      }, { passive: true });
    }

    // Notion Blank Page Canvas & Unified + Menu Event Bindings
    const btnNotionAddTrigger = document.getElementById('btn-notion-add-trigger');
    if (btnNotionAddTrigger) {
      btnNotionAddTrigger.addEventListener('click', (e) => {
        e.stopPropagation();
        if (notionMenuState.isOpen && notionMenuState.anchorEl === btnNotionAddTrigger) {
          closeNotionBlockMenu();
        } else {
          openNotionBlockMenu({ anchorEl: btnNotionAddTrigger });
        }
      });
    }

    const btnNotionToggleLabels = document.getElementById('btn-notion-toggle-labels');
    if (btnNotionToggleLabels) {
      btnNotionToggleLabels.addEventListener('click', (e) => {
        e.stopPropagation();
        if (!state.activeFieldKeys.has('tags')) {
          addModularField('tags', { focus: true });
        } else if (DOM.itemTags) {
          DOM.itemTags.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          DOM.itemTags.focus({ preventScroll: true });
        }
      });
    }

    const btnNotionToggleLinks = document.getElementById('btn-notion-toggle-links');
    if (btnNotionToggleLinks) {
      btnNotionToggleLinks.addEventListener('click', (e) => {
        e.stopPropagation();
        addModularField('linkedItems', { focus: false, openPicker: true });
      });
    }

    document.getElementById('modular-fields-stage')?.addEventListener('click', (e) => {
      const addBtn = e.target.closest('.btn-gutter-add-field');
      if (addBtn) {
        e.stopPropagation();
        openNotionBlockMenu({ anchorEl: addBtn });
        return;
      }
      const remBtn = e.target.closest('.btn-remove-modular-field');
      if (remBtn && remBtn.dataset.removeField) {
        e.stopPropagation();
        removeModularField(remBtn.dataset.removeField);
      }
    });

    const notionBlockMenuEl = document.getElementById('notion-block-menu');
    const notionMenuSearchEl = document.getElementById('notion-menu-search');
    if (notionBlockMenuEl) {
      notionBlockMenuEl.addEventListener('click', (e) => e.stopPropagation());
    }
    if (notionMenuSearchEl) {
      notionMenuSearchEl.addEventListener('input', (e) => {
        notionMenuState.filterQuery = e.target.value;
        notionMenuState.activeIndex = 0;
        renderNotionBlockMenu(notionMenuState.filterQuery);
      });
      notionMenuSearchEl.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          if (notionMenuState.visibleItems.length > 0) {
            notionMenuState.activeIndex = (notionMenuState.activeIndex + 1) % notionMenuState.visibleItems.length;
            renderNotionBlockMenu(notionMenuState.filterQuery);
          }
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          if (notionMenuState.visibleItems.length > 0) {
            notionMenuState.activeIndex = (notionMenuState.activeIndex - 1 + notionMenuState.visibleItems.length) % notionMenuState.visibleItems.length;
            renderNotionBlockMenu(notionMenuState.filterQuery);
          }
        } else if (e.key === 'Enter') {
          e.preventDefault();
          const chosen = notionMenuState.visibleItems[notionMenuState.activeIndex] || notionMenuState.visibleItems[0];
          if (chosen) executeNotionMenuChoice(chosen);
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeNotionBlockMenu();
        }
      });
    }

    const notionCtxEl = document.getElementById('notion-block-context-menu');
    if (notionCtxEl) {
      notionCtxEl.addEventListener('click', (e) => e.stopPropagation());
    }

    if (DOM.itemTitleInput) {
      DOM.itemTitleInput.addEventListener('input', () => {
        updateBlankCanvasHint();
        renderEditorBreadcrumbs();
        scheduleEditorTypingSnapshot();
      });
      DOM.itemTitleInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          if (!state.editingBlocks || state.editingBlocks.length === 0) {
            state.editingBlocks = [createNotionBlock('text')];
            renderNotionBlocksEditor();
          }
          focusNotionBlock(0);
        }
      });
    }

    if (DOM.itemType) {
      DOM.itemType.addEventListener('change', () => {
        renderEditorBreadcrumbs();
        scheduleEditorTypingSnapshot();
      });
    }

    document.querySelectorAll('#notion-template-bar .notion-template-chip').forEach(btn => {
      btn.addEventListener('click', () => {
        const tplId = btn.dataset.templateId;
        if (tplId) applyNotionTemplate(tplId);
      });
    });

    document.getElementById('btn-editor-lock')?.addEventListener('click', () => {
      const next = !state.editingLocked;
      setEditorLockedMode(next, { persist: true });
      if (DOM.modalItemTitle && DOM.itemId && DOM.itemId.value) {
        DOM.modalItemTitle.textContent = next ? 'Locked Page' : 'Edit Page';
      }
      showToast(next ? 'Page locked against accidental edits' : 'Page unlocked — you can edit now', next ? 'info' : 'success');
    });
    document.getElementById('btn-editor-unlock-banner')?.addEventListener('click', () => {
      setEditorLockedMode(false, { persist: true });
      if (DOM.modalItemTitle && DOM.itemId && DOM.itemId.value) {
        DOM.modalItemTitle.textContent = 'Edit Page';
      }
      showToast('Page unlocked — you can edit now', 'success');
    });
    document.getElementById('btn-editor-undo')?.addEventListener('click', () => undoEditorChange());
    document.getElementById('btn-editor-redo')?.addEventListener('click', () => redoEditorChange());
    document.getElementById('btn-restore-editor-draft')?.addEventListener('click', () => {
      if (!editorHistoryState.pendingDraft || !editorHistoryState.pendingDraft.snapshot) return;
      pushEditorUndoSnapshot();
      applyEditorSnapshot(editorHistoryState.pendingDraft.snapshot);
      hideEditorDraftBanner();
      updateEditorDraftStatusUI('saved');
      showToast('Unsaved local draft restored', 'info');
    });
    document.getElementById('btn-discard-editor-draft')?.addEventListener('click', () => {
      clearEditorDraftForKey(editorHistoryState.draftKey);
      updateEditorDraftStatusUI('hidden');
      showToast('Local draft discarded', 'info');
    });

    if (DOM.itemForm) {
      DOM.itemForm.addEventListener('input', () => {
        scheduleEditorTypingSnapshot();
      });
      DOM.itemForm.addEventListener('keydown', (e) => {
        if (e.key !== 'Enter') return;
        const target = e.target;
        if (!target || target.tagName !== 'INPUT') return;
        if ((e.ctrlKey || e.metaKey)) return;
        e.preventDefault();
        if (target === DOM.itemTags) {
          document.getElementById('btn-add-inline-form-tag')?.click();
        }
      });
    }

    const btnCloseMoveModal = document.getElementById('btn-close-move-modal');
    if (btnCloseMoveModal) btnCloseMoveModal.addEventListener('click', closeMoveModal);

    const moveSearchInput = document.getElementById('move-search-input');
    if (moveSearchInput) {
      moveSearchInput.addEventListener('input', (e) => {
        const itemId = document.getElementById('move-item-id-input')?.value;
        const item = state.vaultItems.find(i => String(i.id) === String(itemId));
        if (item) renderMoveCategoriesList(item, e.target.value);
      });
    }

    const modalMoveOverlay = document.getElementById('modal-move-overlay');
    if (modalMoveOverlay) {
      modalMoveOverlay.addEventListener('click', (e) => {
        if (e.target === modalMoveOverlay) closeMoveModal();
      });
    }

    setupCollapsibleHeaders();
    setupBulkActionToolbarEvents();

    if (DOM.dangerWipeInput) {
      DOM.dangerWipeInput.addEventListener('input', (e) => {
        const val = e.target.value.trim();
        const isMatch = (val === 'DELETE');
        if (DOM.btnDangerWipe) {
          DOM.btnDangerWipe.disabled = !isMatch;
          DOM.btnDangerWipe.classList.toggle('unlocked', isMatch);
        }
      });
    }

    if (DOM.btnDangerWipe) DOM.btnDangerWipe.addEventListener('click', wipeVaultData);

    const btnAddInlineFormTag = document.getElementById('btn-add-inline-form-tag');
    if (btnAddInlineFormTag) {
      btnAddInlineFormTag.addEventListener('click', () => {
        const tagsInput = document.getElementById('item-tags');
        if (!tagsInput) return;
        const raw = tagsInput.value.trim();
        let currentTags = raw.split(/[,#\s]+/).map(t => t.trim().toLowerCase().replace(/^#/, '')).filter(Boolean);
        tagsInput.value = currentTags.map(t => `#${t}`).join(', ');
        renderInlineFormLabels(currentTags);
        updateNotionPropPills();
      });
    }

    const tagsInputEl = document.getElementById('item-tags');
    if (tagsInputEl) {
      tagsInputEl.addEventListener('input', () => {
        const raw = tagsInputEl.value;
        const currentTags = raw.split(/[,#\s]+/).map(t => t.trim().toLowerCase().replace(/^#/, '')).filter(Boolean);
        renderInlineFormLabels(currentTags);
        updateNotionPropPills();
      });
    }

    const btnChooseItemIcon = document.getElementById('btn-choose-item-icon');
    const itemIconPopover = document.getElementById('item-icon-popover');
    const itemIconSearch = document.getElementById('item-icon-search');
    const btnResetItemIcon = document.getElementById('btn-reset-item-icon');

    const positionItemIconPopover = () => {
      if (!btnChooseItemIcon || !itemIconPopover) return;
      const rect = btnChooseItemIcon.getBoundingClientRect();
      const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
      const topBound = (headerRect ? headerRect.bottom : 0) + 8;
      const popW = Math.min(290, window.innerWidth - 24);
      itemIconPopover.style.position = 'fixed';
      itemIconPopover.style.width = `${popW}px`;
      itemIconPopover.style.right = 'auto';
      itemIconPopover.style.zIndex = '10005';

      let left = rect.right - popW;
      if (left < 12) left = Math.max(12, rect.left);
      if (left + popW > window.innerWidth - 12) {
        left = Math.max(12, window.innerWidth - popW - 12);
      }
      itemIconPopover.style.left = `${left}px`;

      const spaceBelow = Math.max(0, window.innerHeight - rect.bottom - 12);
      const spaceAbove = Math.max(0, rect.top - topBound - 6);
      const iconGrid = document.getElementById('item-icon-grid');

      if (spaceBelow >= 175 || spaceBelow >= spaceAbove) {
        itemIconPopover.style.top = `${Math.round(rect.bottom + 6)}px`;
        itemIconPopover.style.bottom = 'auto';
        const avail = Math.max(120, spaceBelow);
        itemIconPopover.style.maxHeight = `${Math.min(320, avail)}px`;
        if (iconGrid) iconGrid.style.maxHeight = `${Math.min(210, Math.max(76, avail - 92))}px`;
      } else {
        itemIconPopover.style.top = 'auto';
        itemIconPopover.style.bottom = `${Math.round(window.innerHeight - rect.top + 6)}px`;
        const avail = Math.max(120, spaceAbove);
        itemIconPopover.style.maxHeight = `${Math.min(320, avail)}px`;
        if (iconGrid) iconGrid.style.maxHeight = `${Math.min(210, Math.max(76, avail - 92))}px`;
      }
    };

    if (btnChooseItemIcon && itemIconPopover) {
      btnChooseItemIcon.addEventListener('click', (e) => {
        e.stopPropagation();
        const isHidden = itemIconPopover.classList.toggle('hidden');
        if (!isHidden) {
          renderItemIconGrid();
          positionItemIconPopover();
          if (itemIconSearch) {
            itemIconSearch.value = '';
            setTimeout(() => itemIconSearch.focus({ preventScroll: true }), 50);
          }
        }
      });
    }

    if (itemIconPopover) {
      itemIconPopover.addEventListener('click', (e) => e.stopPropagation());
    }

    if (btnResetItemIcon) {
      btnResetItemIcon.addEventListener('click', (e) => {
        e.stopPropagation();
        setItemIconValue('', 'Auto');
        if (itemIconPopover) itemIconPopover.classList.add('hidden');
      });
    }

    if (itemIconSearch) {
      itemIconSearch.addEventListener('input', () => {
        renderItemIconGrid(itemIconSearch.value);
      });
    }

    const btnAddCat = document.getElementById('btn-add-category');
    if (btnAddCat) {
      btnAddCat.addEventListener('click', (e) => {
        e.stopPropagation();
        openInlineCreateCategoryPanel();
      });
    }

    const inlineCreatePanel = document.getElementById('inline-create-category-panel');
    if (inlineCreatePanel) {
      inlineCreatePanel.addEventListener('click', (e) => e.stopPropagation());
    }

    const btnCloseInlineCreateCat = document.getElementById('btn-close-inline-create-cat');
    if (btnCloseInlineCreateCat) btnCloseInlineCreateCat.addEventListener('click', closeInlineCreateCategoryPanel);

    const btnCancelInlineCreateCat = document.getElementById('btn-cancel-inline-create-cat');
    if (btnCancelInlineCreateCat) btnCancelInlineCreateCat.addEventListener('click', closeInlineCreateCategoryPanel);

    const inlineCreateCatForm = document.getElementById('inline-create-category-form');
    if (inlineCreateCatForm) inlineCreateCatForm.addEventListener('submit', handleInlineCreateCategory);

    // Color dots for inline create
    document.querySelectorAll('.inline-create-color-dot').forEach(dot => {
      dot.addEventListener('click', (e) => {
        e.stopPropagation();
        document.querySelectorAll('.inline-create-color-dot').forEach(d => d.style.border = '2px solid transparent');
        dot.style.border = '2px solid #ffffff';
        const colorInput = document.getElementById('inline-create-cat-color');
        if (colorInput) colorInput.value = dot.dataset.color;

        const previewEl = document.getElementById('inline-create-icon-preview');
        const iconInput2 = document.getElementById('inline-create-cat-icon');
        const curIcon2 = iconInput2 ? iconInput2.value : 'fa-folder';
        if (previewEl) previewEl.innerHTML = renderIconGlyphHtml(curIcon2, `color:${dot.dataset.color}; font-size:0.82rem;`);
      });
    });

    // Icon picker for inline create
    const inlineCreateIconBtn = document.getElementById('inline-create-icon-btn');
    const inlineCreateIconPopover = document.getElementById('inline-create-icon-popover');
    const inlineCreateIconSearch = document.getElementById('inline-create-icon-search');
    const inlineCreateIconGrid = document.getElementById('inline-create-icon-grid');

    const renderInlineCreateIconGrid = (query = '') => {
      if (!inlineCreateIconGrid) return;
      const q = query.trim().toLowerCase();
      const filtered = CATEGORY_ICONS.filter(i => !q || i.name.toLowerCase().includes(q) || i.tags.toLowerCase().includes(q));
      const iconInput = document.getElementById('inline-create-cat-icon');
      const currentIcon = iconInput ? iconInput.value : 'fa-folder';

      inlineCreateIconGrid.innerHTML = filtered.map(i => {
        const colorInput = document.getElementById('inline-create-cat-color');
        const curColor = colorInput ? colorInput.value : '#8b5cf6';
        return `
          <button type="button" class="icon-picker-btn ${i.id === currentIcon ? 'active' : ''}" data-icon-id="${i.id}" style="width:24px; height:24px; font-size:0.75rem; border-radius:4px; padding:0; display:inline-flex; align-items:center; justify-content:center;" title="${escapeHtml(i.name)}">
            ${renderIconGlyphHtml(i.id, `color:${curColor};`)}
          </button>
        `;
      }).join('');


      inlineCreateIconGrid.querySelectorAll('.icon-picker-btn').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          const chosenId = b.dataset.iconId;
          if (iconInput) iconInput.value = chosenId;
          const colorInput = document.getElementById('inline-create-cat-color');
          const curColor = colorInput ? colorInput.value : '#8b5cf6';
          const previewEl = document.getElementById('inline-create-icon-preview');
          if (previewEl) previewEl.innerHTML = renderIconGlyphHtml(chosenId, `color:${curColor}; font-size:0.82rem;`);
          if (inlineCreateIconPopover) inlineCreateIconPopover.classList.add('hidden');
        });
      });
    };

    if (inlineCreateIconBtn && inlineCreateIconPopover) {
      inlineCreateIconBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        const isHidden = inlineCreateIconPopover.classList.contains('hidden');
        if (isHidden) {
          renderInlineCreateIconGrid();
          inlineCreateIconPopover.classList.remove('hidden');
          adjustInlineCreatePanelPosition(true);
          if (inlineCreateIconSearch) {
            inlineCreateIconSearch.value = '';
            setTimeout(() => inlineCreateIconSearch.focus({ preventScroll: true }), 50);
          }
        } else {
          inlineCreateIconPopover.classList.add('hidden');
          adjustInlineCreatePanelPosition(false);
        }
      });
    }

    if (inlineCreateIconSearch) {
      inlineCreateIconSearch.addEventListener('input', (e) => {
        renderInlineCreateIconGrid(e.target.value);
      });
      inlineCreateIconSearch.addEventListener('click', (e) => e.stopPropagation());
    }

    if (inlineCreateIconPopover) {
      inlineCreateIconPopover.addEventListener('click', (e) => e.stopPropagation());
    }

    const btnAddTagAction = document.getElementById('btn-add-label-action');
    if (btnAddTagAction) btnAddTagAction.addEventListener('click', handleAddNewLabel);

    const inputNewTagAction = document.getElementById('input-new-label-name');
    if (inputNewTagAction) {
      inputNewTagAction.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          handleAddNewLabel();
        }
      });
    }

    const btnSaveTagsAction = document.getElementById('btn-save-labels-action');
    if (btnSaveTagsAction) btnSaveTagsAction.addEventListener('click', handleSaveItemLabels);

    const btnManualSync = document.getElementById('btn-manual-sync');
    if (btnManualSync) {
      btnManualSync.addEventListener('click', async () => {
        const token = localStorage.getItem('cipher_gh_token');
        if (!token) {
          showToast('Please connect GitHub with a token in Settings first', 'warning');
          return;
        }
        btnManualSync.disabled = true;
        btnManualSync.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Syncing...`;
        await syncVaultToGitHub(false, { mode: 'merge' });
        btnManualSync.disabled = false;
        btnManualSync.innerHTML = `<i class="fa-solid fa-rotate"></i> Sync Now 🔄`;
      });
    }

    if (localStorage.getItem('sidebar_collapsed') === 'true') {
      if (DOM.app) DOM.app.classList.add('sidebar-collapsed');
    }
    const desktopSidebarClose = document.getElementById('desktop-sidebar-close');
    if (desktopSidebarClose) {
      desktopSidebarClose.addEventListener('click', () => {
        if (window.innerWidth <= 992) {
          closeMobileMenu();
          return;
        }
        if (DOM.app) DOM.app.classList.add('sidebar-collapsed');
        localStorage.setItem('sidebar_collapsed', 'true');
      });
    }

    if (DOM.mobileMenuToggle) {
      DOM.mobileMenuToggle.addEventListener('click', () => {
        if (window.innerWidth <= 992) {
          openMobileMenu();
        } else {
          if (DOM.app) DOM.app.classList.remove('sidebar-collapsed');
          localStorage.setItem('sidebar_collapsed', 'false');
        }
      });
    }
    if (DOM.mobileMenuClose) DOM.mobileMenuClose.addEventListener('click', closeMobileMenu);
    if (DOM.mobileBackdrop) DOM.mobileBackdrop.addEventListener('click', closeMobileMenu);

    let lastViewportWidth = window.innerWidth;
    const handleViewportChange = (evt) => {
      if (window.innerWidth > 992) {
        closeMobileMenu();
      }
      const widthChanged = Math.abs(window.innerWidth - lastViewportWidth) > 1 || (evt && evt.type === 'orientationchange');
      lastViewportWidth = window.innerWidth;

      document.querySelectorAll('.card-dropdown-menu:not(.hidden)').forEach(m => m.classList.add('hidden'));
      document.querySelectorAll('.cat-dropdown-menu:not(.hidden)').forEach(m => m.classList.add('hidden'));
      const itemPop = document.getElementById('item-icon-popover');
      if (itemPop) itemPop.classList.add('hidden');
      closeLinkedItemPopover();
      closeMentionAutocomplete();
      closeInlineCreateCategoryPanel();

      const quickPop = document.getElementById('quick-label-popover');
      if (quickPop && !quickPop.classList.contains('hidden')) {
        if (widthChanged) {
          closeQuickLabelPopover();
        } else if (quickLabelState.anchorEl) {
          positionQuickLabelPopover(quickLabelState.anchorEl);
        }
      }
      if (notionMenuState.isOpen) {
        if (widthChanged) {
          closeNotionBlockMenu();
        } else {
          positionNotionPopoverBox(document.getElementById('notion-block-menu'), notionMenuState.anchorEl, 320);
        }
      }
      if (notionContextState.isOpen && widthChanged) {
        closeNotionBlockContextMenu();
      }
      if (widthChanged) {
        const fmtBar = document.getElementById('notion-format-toolbar');
        if (fmtBar) fmtBar.classList.add('hidden');
      }
    };
    window.addEventListener('resize', handleViewportChange, { passive: true });
    window.addEventListener('orientationchange', handleViewportChange, { passive: true });

    if (DOM.itemPassword) {
      DOM.itemPassword.addEventListener('input', (e) => {
        updateItemPasswordStrength(e.target.value);
      });
    }


    function setActiveSidebarButton(targetBtn) {
      document.querySelectorAll('.sidebar .nav-item').forEach(b => b.classList.remove('active'));
      if (targetBtn) targetBtn.classList.add('active');
    }

    async function goHomeVault() {
      const activeViewEl = document.querySelector('.view-section.active');
      const activeViewId = activeViewEl ? activeViewEl.id : 'view-vault';
      const alreadyHome = (
        activeViewId === 'view-vault' &&
        (state.currentCategory || 'all') === 'all' &&
        !state.selectedTag &&
        !(state.searchQuery || '').trim()
      );
      if (!alreadyHome) {
        pushNavSnapshot();
      }
      state.currentCategory = 'all';
      state.selectedTag = null;
      state.searchQuery = '';
      state.currentPreviewId = null;
      state.previewHistory = [];
      if (DOM.searchInput) DOM.searchInput.value = '';
      if (DOM.clearSearch) DOM.clearSearch.classList.add('hidden');
      sessionStorage.setItem('cipher_active_category', 'all');
      sessionStorage.removeItem('cipher_active_tag');
      sessionStorage.removeItem('cipher_search_query');
      setSidebarActiveForState('view-vault');
      switchView(DOM.viewVault);
      await renderVault();
      closeMobileMenu();
    }

    if (DOM.btnSidebarHome) {
      DOM.btnSidebarHome.addEventListener('click', goHomeVault);
    }

    DOM.navItems.forEach(btn => {
      btn.addEventListener('click', async () => {
        pushNavSnapshot();
        setActiveSidebarButton(btn);
        state.currentCategory = btn.dataset.category;
        state.selectedTag = null;
        sessionStorage.setItem('cipher_active_category', state.currentCategory);
        sessionStorage.removeItem('cipher_active_tag');
        switchView(DOM.viewVault);
        await renderVault();
        closeMobileMenu();
      });
    });

    if (DOM.navAuth) {
      DOM.navAuth.addEventListener('click', () => {
        pushNavSnapshot();
        setActiveSidebarButton(DOM.navAuth);
        render2FAAuthenticatorView();
        switchView(DOM.viewAuth);
        closeMobileMenu();
      });
    }

    if (DOM.btnAdd2fa) {
      DOM.btnAdd2fa.addEventListener('click', () => openAddModal({ initialFields: ['totp'] }));
    }

    if (DOM.navGen) {
      DOM.navGen.addEventListener('click', () => {
        pushNavSnapshot();
        setActiveSidebarButton(DOM.navGen);
        switchView(DOM.viewGen);
        closeMobileMenu();
      });
    }

    if (DOM.navSec) {
      DOM.navSec.addEventListener('click', () => {
        pushNavSnapshot();
        setActiveSidebarButton(DOM.navSec);
        renderSecurityAudit();
        switchView(DOM.viewSec);
        closeMobileMenu();
      });
    }

    if (DOM.navSet) {
      DOM.navSet.addEventListener('click', () => {
        pushNavSnapshot();
        setActiveSidebarButton(DOM.navSet);
        setSettingsSubcategory('menu', { pushHistory: false, scrollTop: true });
        switchView(DOM.viewSet);
        closeMobileMenu();
      });
    }

    if (DOM.navDev) {
      DOM.navDev.addEventListener('click', () => {
        pushNavSnapshot();
        setActiveSidebarButton(DOM.navDev);
        switchView(DOM.viewDev);
        closeMobileMenu();
      });
    }

    if (DOM.searchInput) {
      DOM.searchInput.addEventListener('input', async (e) => {
        state.searchQuery = e.target.value;
        if (state.searchQuery) {
          sessionStorage.setItem('cipher_search_query', state.searchQuery);
        } else {
          sessionStorage.removeItem('cipher_search_query');
        }
        if (DOM.clearSearch) DOM.clearSearch.classList.toggle('hidden', !state.searchQuery);
        await renderVault();
      });
    }

    if (DOM.clearSearch) {
      DOM.clearSearch.addEventListener('click', async () => {
        if (DOM.searchInput) DOM.searchInput.value = '';
        state.searchQuery = '';
        sessionStorage.removeItem('cipher_search_query');
        DOM.clearSearch.classList.add('hidden');
        await renderVault();
      });
    }

    if (DOM.sortSelect) {
      DOM.sortSelect.addEventListener('change', async (e) => {
        state.sortBy = e.target.value;
        sessionStorage.setItem('cipher_sort_by', state.sortBy);
        await renderVault();
      });
    }

    function applyVaultViewMode(mode) {
      const valid = (mode === 'list' || mode === 'table' || mode === 'grid') ? mode : 'grid';
      state.currentViewMode = valid;
      sessionStorage.setItem('cipher_view_mode', valid);
      if (DOM.btnViewGrid) DOM.btnViewGrid.classList.toggle('active', valid === 'grid');
      if (DOM.btnViewList) DOM.btnViewList.classList.toggle('active', valid === 'list');
      if (DOM.btnViewTable) DOM.btnViewTable.classList.toggle('active', valid === 'table');
    }

    if (DOM.btnViewGrid) {
      DOM.btnViewGrid.addEventListener('click', async () => {
        applyVaultViewMode('grid');
        await renderVault();
      });
    }

    if (DOM.btnViewList) {
      DOM.btnViewList.addEventListener('click', async () => {
        applyVaultViewMode('list');
        await renderVault();
      });
    }

    if (DOM.btnViewTable) {
      DOM.btnViewTable.addEventListener('click', async () => {
        applyVaultViewMode('table');
        await renderVault();
      });
    }

    if (DOM.btnAddItem) DOM.btnAddItem.addEventListener('click', openAddModal);
    if (DOM.btnEmptyAdd) DOM.btnEmptyAdd.addEventListener('click', openAddModal);
    if (DOM.btnQuickGen) {
      DOM.btnQuickGen.addEventListener('click', () => {
        pushNavSnapshot();
        setSidebarActiveForState('view-generator');
        updateGeneratorView();
        switchView(DOM.viewGen);
      });
    }

    if (DOM.genLength) {
      DOM.genLength.addEventListener('input', (e) => {
        if (DOM.genLengthVal) DOM.genLengthVal.textContent = e.target.value;
        updateGeneratorView();
      });
    }

    [DOM.genUpper, DOM.genLower, DOM.genNum, DOM.genSym, DOM.genAvoid].forEach(chk => {
      if (chk) chk.addEventListener('change', updateGeneratorView);
    });

    if (DOM.btnRegen) DOM.btnRegen.addEventListener('click', updateGeneratorView);
    if (DOM.btnCopyGen) {
      DOM.btnCopyGen.addEventListener('click', () => {
        if (DOM.genResult) copyToClipboard(DOM.genResult.textContent, 'Generated password copied!');
      });
    }

    if (DOM.btnModalGen) {
      DOM.btnModalGen.addEventListener('click', () => {
        if (state.editingLocked) return;
        pushEditorUndoSnapshot();
        const pass = Generator.generate({
          length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true
        });
        if (DOM.itemPassword) DOM.itemPassword.value = pass;
        updateItemPasswordStrength(pass);
        commitEditorStableSnapshot();
        showToast('Generated strong password!', 'info');
      });
    }

    if (DOM.itemForm) DOM.itemForm.addEventListener('submit', handleSaveItem);
    document.querySelectorAll('.close-modal').forEach(btn => btn.addEventListener('click', closeModal));
    if (DOM.itemType) DOM.itemType.addEventListener('change', (e) => switchCategoryFields(e.target.value));

    if (DOM.btnExportEncrypted) DOM.btnExportEncrypted.addEventListener('click', exportEncryptedBackup);
    if (DOM.btnExportCsv) DOM.btnExportCsv.addEventListener('click', exportCSV);
    if (DOM.btnTriggerImport && DOM.importFileInput) {
      DOM.btnTriggerImport.addEventListener('click', () => DOM.importFileInput.click());
      DOM.importFileInput.addEventListener('change', (e) => {
        if (e.target.files[0]) handleImportFile(e.target.files[0]);
        e.target.value = '';
      });
    }

    if (DOM.settingAutolock) {
      DOM.settingAutolock.addEventListener('change', (e) => {
        state.autoLockMinutes = parseInt(e.target.value, 10);
        localStorage.setItem('cipher_autolock_mins', String(state.autoLockMinutes));
        resetAutoLockTimer(true);
        const txt = state.autoLockMinutes === 0 ? 'Auto-lock disabled (Manual Logout Only)' : `Auto-lock set to ${state.autoLockMinutes} mins`;
        showToast(txt, 'info');
      });
    }

    document.querySelectorAll('.outdated-preset-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const days = parseInt(btn.dataset.days, 10);
        applyOutdatedPasswordSetting(days, { persist: true, notify: true, sync: true });
      });
    });

    document.querySelectorAll('.toggle-pass').forEach(btn => {
      btn.addEventListener('click', () => {
        const input = document.getElementById(btn.dataset.target);
        if (input) {
          const isPass = input.type === 'password';
          input.type = isPass ? 'text' : 'password';
          btn.querySelector('i').className = isPass ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
        }
      });
    });

    ['mousedown', 'mousemove', 'keydown', 'scroll', 'touchstart'].forEach(evt => {
      window.addEventListener(evt, resetAutoLockTimer, { passive: true });
    });

    const closeFloatingMenusOnScroll = () => {
      document.querySelectorAll('.item-card .card-dropdown-menu:not(.hidden)').forEach(m => {
        m.classList.add('hidden');
        const c = m.closest('.item-card');
        if (c) c.classList.remove('dropdown-open');
      });
      document.querySelectorAll('.cat-dropdown-menu:not(.hidden)').forEach(m => m.classList.add('hidden'));
      const bulkMoveFlyout = document.getElementById('bulk-move-flyout');
      if (bulkMoveFlyout) bulkMoveFlyout.classList.add('hidden');
      const itemIconPop = document.getElementById('item-icon-popover');
      if (itemIconPop) itemIconPop.classList.add('hidden');
      closeLinkedItemPopover();
      closeMentionAutocomplete();
      closeQuickLabelPopover();
      closeNotionBlockMenu();
      closeNotionBlockContextMenu();
      closeFormatToolbar();
      document.querySelectorAll('.custom-select-wrapper.open').forEach(w => {
        w.classList.remove('open');
        const m = w.querySelector('.custom-select-menu');
        if (m) m.style.display = 'none';
      });
    };

    let scrollSaveTimer = null;
    window.addEventListener('scroll', closeFloatingMenusOnScroll, { passive: true });
    const contentScrollEl = document.querySelector('.content-scroll');
    if (contentScrollEl) {
      contentScrollEl.addEventListener('scroll', () => {
        closeFloatingMenusOnScroll();
        if (scrollSaveTimer) clearTimeout(scrollSaveTimer);
        scrollSaveTimer = setTimeout(() => {
          persistScrollTop();
        }, 120);
      }, { passive: true });
    }
    window.addEventListener('pagehide', () => {
      persistScrollTop();
      persistNavHistory();
    });
    window.addEventListener('beforeunload', () => {
      persistScrollTop();
      persistNavHistory();
    });
    if (DOM.sidebar) {
      DOM.sidebar.addEventListener('scroll', () => {
        if (Date.now() - lastSidebarMenuOpenAt < 300) return;
        if (Math.abs(DOM.sidebar.scrollTop - lastSidebarScrollTop) < 12) return;
        document.querySelectorAll('.cat-dropdown-menu:not(.hidden)').forEach(m => m.classList.add('hidden'));
        closeInlineCreateCategoryPanel();
      }, { passive: true });
    }

    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && DOM.viewItemEdit && DOM.viewItemEdit.classList.contains('active')) {
        const keyLower = e.key.toLowerCase();
        if (keyLower === 'z' && !e.shiftKey) {
          const ae = document.activeElement;
          const isEditingTextField = ae && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA') && !ae.disabled && !ae.readOnly;
          if (!isEditingTextField || (editorHistoryState.undo.length > 0 && !editorHistoryState.typingTimer)) {
            if (undoEditorChange()) {
              e.preventDefault();
              return;
            }
          }
        } else if ((keyLower === 'z' && e.shiftKey) || keyLower === 'y') {
          if (redoEditorChange()) {
            e.preventDefault();
            return;
          }
        }
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (cmdPaletteState.isOpen) {
          closeCommandPalette();
        } else {
          openCommandPalette();
        }
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        if (DOM.searchInput) DOM.searchInput.focus();
      }
      if (e.key === 'Escape') {
        if (cmdPaletteState.isOpen) { closeCommandPalette(); return; }
        const formatToolbar = document.getElementById('notion-format-toolbar');
        if (formatToolbar && !formatToolbar.classList.contains('hidden')) { closeFormatToolbar(); return; }
        const iconPop = document.getElementById('item-icon-popover');
        const catIconPop = document.getElementById('icon-picker-popover');
        const linkedPop = document.getElementById('linked-item-popover');
        const mentionPop = document.getElementById('mention-autocomplete-popover');
        const bulkFlyout = document.getElementById('bulk-move-flyout');
        const inlineCreate = document.getElementById('inline-create-category-panel');
        const quickLabelPop = document.getElementById('quick-label-popover');
        const notionBlockMenu = document.getElementById('notion-block-menu');
        const notionCtxMenu = document.getElementById('notion-block-context-menu');
        const openMenus = document.querySelectorAll('.card-dropdown-menu:not(.hidden), .cat-dropdown-menu:not(.hidden)');

        if (notionCtxMenu && !notionCtxMenu.classList.contains('hidden')) { closeNotionBlockContextMenu(); return; }
        if (notionBlockMenu && !notionBlockMenu.classList.contains('hidden')) { closeNotionBlockMenu(); return; }
        if (quickLabelPop && !quickLabelPop.classList.contains('hidden')) { closeQuickLabelPopover(); return; }
        if (iconPop && !iconPop.classList.contains('hidden')) { iconPop.classList.add('hidden'); return; }
        if (catIconPop && !catIconPop.classList.contains('hidden')) { catIconPop.classList.add('hidden'); return; }
        if (linkedPop && !linkedPop.classList.contains('hidden')) { closeLinkedItemPopover(); return; }
        if (mentionPop && !mentionPop.classList.contains('hidden')) { closeMentionAutocomplete(); return; }
        if (bulkFlyout && !bulkFlyout.classList.contains('hidden')) { bulkFlyout.classList.add('hidden'); return; }
        if (inlineCreate && !inlineCreate.classList.contains('hidden')) { closeInlineCreateCategoryPanel(); return; }
        if (openMenus.length > 0) {
          openMenus.forEach(m => m.classList.add('hidden'));
          return;
        }

        const switchModal = document.getElementById('modal-switch-github');
        if (switchModal && !switchModal.classList.contains('hidden')) {
          switchModal.classList.add('hidden');
          switchModal.style.display = 'none';
          return;
        }

        const activeModals = document.querySelectorAll('.modal-overlay.active');
        if (activeModals.length > 0) {
          closeModal();
          return;
        }

        if (DOM.sidebar && DOM.sidebar.classList.contains('mobile-open')) {
          closeMobileMenu();
          return;
        }

        const activeView = document.querySelector('.view-section.active');
        if (activeView && activeView.id !== 'view-vault' && activeView.id !== 'view-item-edit') {
          navigateBack();
        }
      }
    });

    window.addEventListener('popstate', () => {
      if (state._ignoreNextPopState > 0) {
        state._ignoreNextPopState -= 1;
        return;
      }

      const switchModal = document.getElementById('modal-switch-github');
      if (switchModal && !switchModal.classList.contains('hidden')) {
        switchModal.classList.add('hidden');
        switchModal.style.display = 'none';
        return;
      }

      if (DOM.sidebar && DOM.sidebar.classList.contains('mobile-open')) {
        closeMobileMenu();
        return;
      }

      if (state.navHistory && state.navHistory.length > 0) {
        navigateBack({ fromPopState: true });
      }
    });
  }

  const SETTINGS_SUBCAT_META = {
    menu: {
      title: 'Settings & Data Security',
      subtitle: 'Select a category below to configure cloud sync, audit policy, backups, or vault purge tools.'
    },
    cloud: {
      title: 'Cloud Sync',
      subtitle: 'Manage optional GitHub cloud backup & synchronization (panthernote-db).'
    },
    security: {
      title: 'Security & Audit',
      subtitle: 'Configure when unchanged login passwords are flagged as Outdated.'
    },
    backup: {
      title: 'Backup & Restore',
      subtitle: 'Export encrypted backups or restore items from a JSON or CSV file.'
    },
    danger: {
      title: 'Danger Zone',
      subtitle: 'Permanently erase vault data from this device, GitHub backup, or both.'
    }
  };

  function persistNavHistory() {
    try {
      sessionStorage.setItem('cipher_nav_history', JSON.stringify(state.navHistory || []));
    } catch (_) {}
  }

  function persistScrollTop() {
    const scroller = document.querySelector('.content-scroll');
    if (!scroller) return;
    try {
      sessionStorage.setItem('cipher_active_scroll_top', String(Math.round(scroller.scrollTop || 0)));
    } catch (_) {}
  }

  function setSettingsSubcategory(subcat = 'menu', options = {}) {
    const valid = new Set(['menu', 'cloud', 'security', 'backup', 'danger']);
    const clean = valid.has(subcat) ? subcat : 'menu';
    const { pushHistory = false, scrollTop = false } = options;

    if (pushHistory && clean !== (state.activeSettingsSubcat || 'menu')) {
      pushNavSnapshot();
    }

    state.activeSettingsSubcat = clean;
    sessionStorage.setItem('cipher_active_settings_subcat', clean);

    const menuEl = document.getElementById('settings-category-menu');
    const wrapEl = document.getElementById('settings-sections-wrap');
    const titleEl = document.getElementById('settings-view-title');
    const subEl = document.getElementById('settings-view-subtitle');

    const isMenu = (clean === 'menu');
    if (menuEl) menuEl.classList.toggle('hidden', !isMenu);
    if (wrapEl) wrapEl.classList.toggle('hidden', isMenu);

    const meta = SETTINGS_SUBCAT_META[clean] || SETTINGS_SUBCAT_META.menu;
    if (titleEl) titleEl.textContent = meta.title;
    if (subEl) subEl.textContent = meta.subtitle;

    document.querySelectorAll('.settings-subgroup').forEach(grp => {
      const gCat = grp.dataset.subcat || '';
      grp.classList.toggle('hidden', isMenu || gCat !== clean);
    });

    if (scrollTop) {
      const scroller = document.querySelector('.content-scroll');
      if (scroller) scroller.scrollTop = 0;
      sessionStorage.setItem('cipher_active_scroll_top', '0');
    }
  }

  function setSidebarActiveForState(viewId = 'view-vault') {
    document.querySelectorAll('.sidebar .nav-item').forEach(b => b.classList.remove('active'));
    const viewBtnMap = {
      'view-authenticator': DOM.navAuth,
      'view-generator': DOM.navGen,
      'view-security': DOM.navSec,
      'view-settings': DOM.navSet,
      'view-developer': DOM.navDev
    };
    if (viewBtnMap[viewId]) {
      viewBtnMap[viewId].classList.add('active');
      return;
    }
    if (viewId === 'view-vault') {
      const cat = state.currentCategory || 'all';
      const target = document.querySelector(`.sidebar .nav-item[data-category="${CSS.escape(cat)}"]`);
      if (target) target.classList.add('active');
    }
  }

  function captureNavSnapshot() {
    const activeView = document.querySelector('.view-section.active');
    const scroller = document.querySelector('.content-scroll');
    return {
      viewId: activeView ? activeView.id : 'view-vault',
      category: state.currentCategory || 'all',
      selectedTag: state.selectedTag || null,
      previewId: state.currentPreviewId || null,
      previewHistory: Array.isArray(state.previewHistory) ? state.previewHistory.map(h => ({ ...h })) : [],
      settingsSubcat: state.activeSettingsSubcat || 'menu',
      scrollTop: scroller ? scroller.scrollTop : 0
    };
  }

  function snapshotsEqual(a, b) {
    if (!a || !b) return false;
    return (
      a.viewId === b.viewId &&
      a.category === b.category &&
      a.selectedTag === b.selectedTag &&
      a.previewId === b.previewId &&
      a.settingsSubcat === b.settingsSubcat
    );
  }

  function pushNavSnapshot() {
    const snap = captureNavSnapshot();
    const top = state.navHistory[state.navHistory.length - 1];
    if (snapshotsEqual(top, snap)) return;
    state.navHistory.push(snap);
    if (state.navHistory.length > 30) state.navHistory.shift();
    persistNavHistory();
    try {
      window.history.pushState(
        { pnApp: true, depth: state.navHistory.length },
        '',
        window.location.pathname + window.location.search
      );
    } catch (_) {}
  }

  async function navigateBack(options = {}) {
    const { fromPopState = false } = options;

    if (!Array.isArray(state.navHistory) || state.navHistory.length === 0) {
      const activeView = document.querySelector('.view-section.active');
      if (activeView && activeView.id === 'view-settings' && (state.activeSettingsSubcat || 'menu') !== 'menu') {
        setSettingsSubcategory('menu', { pushHistory: false, scrollTop: true });
        persistNavHistory();
        return;
      }
      state.currentPreviewId = null;
      state.previewHistory = [];
      persistNavHistory();
      setSidebarActiveForState('view-vault');
      switchView(DOM.viewVault);
      await renderVault();
      return;
    }

    const prevSnap = state.navHistory.pop();
    persistNavHistory();

    if (!fromPopState && window.history.state && window.history.state.pnApp && window.history.state.depth > state.navHistory.length) {
      state._ignoreNextPopState += 1;
      try {
        window.history.back();
      } catch (_) {
        state._ignoreNextPopState = Math.max(0, state._ignoreNextPopState - 1);
      }
    }

    state.currentCategory = prevSnap.category || 'all';
    state.selectedTag = prevSnap.selectedTag || null;
    sessionStorage.setItem('cipher_active_category', state.currentCategory);
    if (state.selectedTag) {
      sessionStorage.setItem('cipher_active_tag', state.selectedTag);
    } else {
      sessionStorage.removeItem('cipher_active_tag');
    }

    setSidebarActiveForState(prevSnap.viewId);

    if (prevSnap.viewId === 'view-preview' && prevSnap.previewId) {
      const exists = state.vaultItems.find(i => String(i.id) === String(prevSnap.previewId));
      if (exists) {
        await openPreviewModal(prevSnap.previewId, {
          skipHistoryPush: true,
          restorePreviewHistory: prevSnap.previewHistory
        });
      } else {
        state.currentPreviewId = null;
        state.previewHistory = [];
        setSidebarActiveForState('view-vault');
        switchView(DOM.viewVault);
        await renderVault();
      }
    } else if (prevSnap.viewId === 'view-settings') {
      state.currentPreviewId = null;
      setSettingsSubcategory(prevSnap.settingsSubcat || 'menu', { pushHistory: false, scrollTop: false });
      switchView(DOM.viewSet);
    } else if (prevSnap.viewId === 'view-security') {
      state.currentPreviewId = null;
      renderSecurityAudit();
      switchView(DOM.viewSec);
    } else if (prevSnap.viewId === 'view-authenticator') {
      state.currentPreviewId = null;
      render2FAAuthenticatorView();
      switchView(DOM.viewAuth);
    } else if (prevSnap.viewId === 'view-generator') {
      state.currentPreviewId = null;
      switchView(DOM.viewGen);
    } else if (prevSnap.viewId === 'view-developer') {
      state.currentPreviewId = null;
      switchView(DOM.viewDev);
    } else {
      state.currentPreviewId = null;
      state.previewHistory = [];
      switchView(DOM.viewVault);
      await renderVault();
    }

    const scroller = document.querySelector('.content-scroll');
    if (scroller && typeof prevSnap.scrollTop === 'number') {
      requestAnimationFrame(() => {
        scroller.scrollTop = prevSnap.scrollTop;
        persistScrollTop();
      });
    }
  }

  function switchView(targetView, options = {}) {
    if (!targetView) return;
    const { preserveScroll = false, preserveSessionIds = false } = options;
    document.querySelectorAll('.view-section').forEach(v => v.classList.remove('active'));
    targetView.classList.add('active');
    sessionStorage.setItem('cipher_active_view', targetView.id);

    if (!preserveSessionIds) {
      if (targetView.id === 'view-preview') {
        if (state.currentPreviewId) {
          sessionStorage.setItem('cipher_active_preview_id', state.currentPreviewId);
        }
        sessionStorage.setItem('cipher_active_preview_history', JSON.stringify(state.previewHistory || []));
        sessionStorage.removeItem('cipher_active_edit_id');
      } else if (targetView.id === 'view-item-edit') {
        const editId = DOM.itemId && DOM.itemId.value ? DOM.itemId.value : '__new__';
        sessionStorage.setItem('cipher_active_edit_id', editId);
        sessionStorage.removeItem('cipher_active_preview_id');
        sessionStorage.removeItem('cipher_active_preview_history');
      } else {
        sessionStorage.removeItem('cipher_active_preview_id');
        sessionStorage.removeItem('cipher_active_preview_history');
        sessionStorage.removeItem('cipher_active_edit_id');
      }
    }

    if (!preserveScroll) {
      const scroller = document.querySelector('.content-scroll');
      if (scroller) scroller.scrollTop = 0;
      sessionStorage.setItem('cipher_active_scroll_top', '0');
    }
  }

  function getSidebarViewForTransientState() {
    if (Array.isArray(state.navHistory)) {
      for (let i = state.navHistory.length - 1; i >= 0; i--) {
        const vid = state.navHistory[i] && state.navHistory[i].viewId;
        if (vid && vid !== 'view-preview' && vid !== 'view-item-edit') {
          return vid;
        }
      }
    }
    return 'view-vault';
  }

  function applyRestoredScrollTop(scrollTop) {
    const target = Number.isFinite(scrollTop) && scrollTop > 0 ? scrollTop : 0;
    if (target <= 0) return;
    const scroller = document.querySelector('.content-scroll');
    if (!scroller) return;
    requestAnimationFrame(() => {
      scroller.scrollTop = target;
      setTimeout(() => {
        scroller.scrollTop = target;
      }, 60);
    });
  }

  async function resolvePendingSessionRestore(finalFallback = false) {
    const builtinCats = new Set(['all', 'login', 'card', 'bank', 'note', 'favorite', 'archive', 'trash']);
    if (state.currentCategory && !builtinCats.has(state.currentCategory)) {
      const catExists = (state.customCategories || []).some(c => c.id === state.currentCategory);
      if (!catExists && finalFallback) {
        state.currentCategory = 'all';
        sessionStorage.setItem('cipher_active_category', 'all');
        await renderVault();
      }
    }

    const pending = state._pendingSessionRestore;
    if (!pending) return;

    if (pending.viewId === 'view-preview' && pending.previewId) {
      const found = (state.vaultItems || []).find(i => i.id === pending.previewId);
      if (found) {
        state._pendingSessionRestore = null;
        await openPreviewModal(found.id, {
          skipHistoryPush: true,
          restorePreviewHistory: pending.previewHistory || [],
          preserveScroll: true
        });
        setSidebarActiveForState(getSidebarViewForTransientState());
        applyRestoredScrollTop(pending.scrollTop);
        return;
      }
    } else if (pending.viewId === 'view-item-edit' && pending.editId) {
      const found = (state.vaultItems || []).find(i => i.id === pending.editId);
      if (found) {
        state._pendingSessionRestore = null;
        openEditModal(found.id, { skipHistoryPush: true, preserveScroll: true });
        setSidebarActiveForState(getSidebarViewForTransientState());
        applyRestoredScrollTop(pending.scrollTop);
        return;
      }
    }

    if (finalFallback) {
      state._pendingSessionRestore = null;
      sessionStorage.removeItem('cipher_active_preview_id');
      sessionStorage.removeItem('cipher_active_preview_history');
      sessionStorage.removeItem('cipher_active_edit_id');
      sessionStorage.setItem('cipher_active_view', 'view-vault');
      setSidebarActiveForState('view-vault');
      switchView(DOM.viewVault, { preserveScroll: true });
    }
  }

  async function refreshViewsAfterSync() {
    await renderVault();
    await resolvePendingSessionRestore(false);

    const activeEl = document.querySelector('.view-section.active');
    const activeId = activeEl ? activeEl.id : 'view-vault';

    if (activeId === 'view-authenticator') {
      render2FAAuthenticatorView();
    } else if (activeId === 'view-security') {
      renderSecurityAudit();
    } else if (activeId === 'view-preview' && state.currentPreviewId) {
      const stillThere = (state.vaultItems || []).find(i => i.id === state.currentPreviewId);
      if (stillThere) {
        await openPreviewModal(stillThere.id, {
          skipHistoryPush: true,
          restorePreviewHistory: state.previewHistory,
          preserveScroll: true
        });
      } else {
        state.currentPreviewId = null;
        state.previewHistory = [];
        switchView(DOM.viewVault);
      }
    }

    const sidebarViewId = (activeId === 'view-preview' || activeId === 'view-item-edit')
      ? getSidebarViewForTransientState()
      : activeId;
    setSidebarActiveForState(sidebarViewId);
  }

  async function restoreActivePageFromSession(options = {}) {
    const { hasPendingSync = false } = options;

    const savedViewMode = sessionStorage.getItem('cipher_view_mode');
    if (savedViewMode === 'list' || savedViewMode === 'table' || savedViewMode === 'grid') {
      state.currentViewMode = savedViewMode;
      if (DOM.btnViewGrid) DOM.btnViewGrid.classList.toggle('active', savedViewMode === 'grid');
      if (DOM.btnViewList) DOM.btnViewList.classList.toggle('active', savedViewMode === 'list');
      if (DOM.btnViewTable) DOM.btnViewTable.classList.toggle('active', savedViewMode === 'table');
    }

    const savedSort = sessionStorage.getItem('cipher_sort_by');
    if (savedSort && DOM.sortSelect) {
      const hasOption = Array.from(DOM.sortSelect.options).some(o => o.value === savedSort);
      if (hasOption) {
        state.sortBy = savedSort;
        DOM.sortSelect.value = savedSort;
      }
    }

    const savedSearch = sessionStorage.getItem('cipher_search_query');
    if (savedSearch) {
      state.searchQuery = savedSearch;
      if (DOM.searchInput) DOM.searchInput.value = savedSearch;
      if (DOM.clearSearch) DOM.clearSearch.classList.remove('hidden');
    }

    const savedCat = sessionStorage.getItem('cipher_active_category');
    if (savedCat) {
      const builtinCats = new Set(['all', 'login', 'card', 'bank', 'note', 'favorite', 'archive', 'trash']);
      const isValidCustom = (state.customCategories || []).some(c => c.id === savedCat);
      if (builtinCats.has(savedCat) || isValidCustom || hasPendingSync) {
        state.currentCategory = savedCat;
      } else {
        state.currentCategory = 'all';
        sessionStorage.setItem('cipher_active_category', 'all');
      }
    }

    const savedTag = sessionStorage.getItem('cipher_active_tag');
    if (savedTag) {
      state.selectedTag = savedTag;
    }

    try {
      const rawNavHistory = sessionStorage.getItem('cipher_nav_history');
      if (rawNavHistory) {
        const parsedHistory = JSON.parse(rawNavHistory);
        if (Array.isArray(parsedHistory)) {
          state.navHistory = parsedHistory
            .filter(h => h && typeof h === 'object' && typeof h.viewId === 'string')
            .slice(-30);
        }
      }
    } catch (_) {
      state.navHistory = [];
    }

    const savedSettingsSubcat = sessionStorage.getItem('cipher_active_settings_subcat') || 'menu';
    const savedView = sessionStorage.getItem('cipher_active_view') || 'view-vault';
    const savedPreviewId = sessionStorage.getItem('cipher_active_preview_id');
    const savedEditId = sessionStorage.getItem('cipher_active_edit_id');
    const savedScrollTop = parseInt(sessionStorage.getItem('cipher_active_scroll_top') || '0', 10) || 0;

    let savedPreviewHistory = [];
    try {
      const rawPrevHist = sessionStorage.getItem('cipher_active_preview_history');
      if (rawPrevHist) {
        const parsedPrevHist = JSON.parse(rawPrevHist);
        if (Array.isArray(parsedPrevHist)) {
          savedPreviewHistory = parsedPrevHist.filter(h => h && h.id);
        }
      }
    } catch (_) {}

    await renderVault();

    if (savedView === 'view-preview' && savedPreviewId) {
      const targetItem = (state.vaultItems || []).find(i => i.id === savedPreviewId);
      if (targetItem) {
        await openPreviewModal(savedPreviewId, {
          skipHistoryPush: true,
          restorePreviewHistory: savedPreviewHistory,
          preserveScroll: true
        });
        setSidebarActiveForState(getSidebarViewForTransientState());
        applyRestoredScrollTop(savedScrollTop);
        return;
      }
      if (hasPendingSync) {
        state._pendingSessionRestore = {
          viewId: 'view-preview',
          previewId: savedPreviewId,
          previewHistory: savedPreviewHistory,
          scrollTop: savedScrollTop
        };
        setSidebarActiveForState('view-vault');
        switchView(DOM.viewVault, { preserveScroll: true, preserveSessionIds: true });
        return;
      }
    } else if (savedView === 'view-item-edit' && savedEditId) {
      if (savedEditId === '__new__') {
        openAddModal({ skipHistoryPush: true, preserveScroll: true });
        setSidebarActiveForState(getSidebarViewForTransientState());
        applyRestoredScrollTop(savedScrollTop);
        return;
      }
      const editItem = (state.vaultItems || []).find(i => i.id === savedEditId);
      if (editItem) {
        openEditModal(savedEditId, { skipHistoryPush: true, preserveScroll: true });
        setSidebarActiveForState(getSidebarViewForTransientState());
        applyRestoredScrollTop(savedScrollTop);
        return;
      }
      if (hasPendingSync) {
        state._pendingSessionRestore = {
          viewId: 'view-item-edit',
          editId: savedEditId,
          scrollTop: savedScrollTop
        };
        setSidebarActiveForState('view-vault');
        switchView(DOM.viewVault, { preserveScroll: true, preserveSessionIds: true });
        return;
      }
    } else if (savedView === 'view-settings') {
      setSettingsSubcategory(savedSettingsSubcat, { pushHistory: false, scrollTop: false });
      setSidebarActiveForState('view-settings');
      switchView(DOM.viewSet, { preserveScroll: true });
      applyRestoredScrollTop(savedScrollTop);
      return;
    } else if (savedView === 'view-security') {
      setSidebarActiveForState('view-security');
      renderSecurityAudit();
      switchView(DOM.viewSec, { preserveScroll: true });
      applyRestoredScrollTop(savedScrollTop);
      return;
    } else if (savedView === 'view-authenticator') {
      setSidebarActiveForState('view-authenticator');
      render2FAAuthenticatorView();
      switchView(DOM.viewAuth, { preserveScroll: true });
      applyRestoredScrollTop(savedScrollTop);
      return;
    } else if (savedView === 'view-generator') {
      setSidebarActiveForState('view-generator');
      switchView(DOM.viewGen, { preserveScroll: true });
      applyRestoredScrollTop(savedScrollTop);
      return;
    } else if (savedView === 'view-developer') {
      setSidebarActiveForState('view-developer');
      switchView(DOM.viewDev, { preserveScroll: true });
      applyRestoredScrollTop(savedScrollTop);
      return;
    }

    setSettingsSubcategory('menu', { pushHistory: false, scrollTop: false });
    setSidebarActiveForState('view-vault');
    switchView(DOM.viewVault, { preserveScroll: true });
    applyRestoredScrollTop(savedScrollTop);
  }

  function updateGeneratorView() {
    if (!DOM.genResult) return;
    const opts = {
      length: DOM.genLength ? parseInt(DOM.genLength.value, 10) : 20,
      uppercase: DOM.genUpper ? DOM.genUpper.checked : true,
      lowercase: DOM.genLower ? DOM.genLower.checked : true,
      numbers: DOM.genNum ? DOM.genNum.checked : true,
      symbols: DOM.genSym ? DOM.genSym.checked : true,
      avoidSimilar: DOM.genAvoid ? DOM.genAvoid.checked : false
    };
    const pass = Generator.generate(opts);
    DOM.genResult.textContent = pass;

    const metrics = Generator.calculateStrength(pass);
    if (DOM.genStrengthBadge) {
      DOM.genStrengthBadge.textContent = metrics.text;
      DOM.genStrengthBadge.className = `badge-pill ${metrics.score}`;
    }
    if (DOM.genEntropyVal) DOM.genEntropyVal.textContent = `${metrics.entropy} bits`;
    if (DOM.genCrackTime) DOM.genCrackTime.textContent = metrics.crackTime;
  }

  function updateItemPasswordStrength(pass) {
    if (!DOM.itemStrengthBar) return;
    const st = Generator.calculateStrength(pass);
    DOM.itemStrengthBar.className = `strength-bar ${st.score}`;
  }

  function copyToClipboard(text, msg, btnElement = null) {
    navigator.clipboard.writeText(text).then(() => {
      showToast(msg || 'Copied to clipboard!', 'success');
      if (btnElement) {
        const icon = btnElement.tagName.toLowerCase() === 'i' ? btnElement : btnElement.querySelector('i');
        if (icon) {
          const origClass = icon.className;
          icon.className = 'fa-solid fa-check';
          icon.style.color = 'var(--accent-purple)';
          setTimeout(() => { 
            icon.className = origClass; 
            icon.style.color = '';
          }, 2000);
        }
      }
    }).catch(() => {
      showToast('Failed to copy text', 'error');
    });
  }

  function downloadFile(content, fileName, contentType) {
    const a = document.createElement('a');
    const file = new Blob([content], { type: contentType });
    a.href = URL.createObjectURL(file);
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[m];
    });
  }

  function csvEscape(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/\r?\n/g, ' ').replace(/"/g, '""');
  }

  function parseCsvRows(text) {
    if (!text) return [];
    const rows = [];
    let row = [];
    let field = '';
    let inQuotes = false;
    const str = String(text);
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      if (inQuotes) {
        if (ch === '"' && str[i + 1] === '"') {
          field += '"';
          i++;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          field += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        row.push(field);
        field = '';
      } else if (ch === '\r' || ch === '\n') {
        if (ch === '\r' && str[i + 1] === '\n') i++;
        row.push(field);
        if (row.some(cell => cell.trim() !== '')) rows.push(row);
        row = [];
        field = '';
      } else {
        field += ch;
      }
    }
    row.push(field);
    if (row.some(cell => cell.trim() !== '')) rows.push(row);
    return rows;
  }

  function normalizeExternalUrl(raw) {
    if (raw === null || raw === undefined) return null;
    const trimmed = String(raw).trim();
    if (!trimmed) return null;
    if (/^\s*(javascript|data|vbscript|file):/i.test(trimmed)) return null;
    let candidate = trimmed;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
      if (/\s/.test(candidate) || !candidate.includes('.')) return null;
      candidate = 'https://' + candidate;
    }
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
      return parsed.href;
    } catch (_) {
      return null;
    }
  }

  function formatDate(timestamp) {
    if (!timestamp || isNaN(timestamp)) return 'Recently';
    const date = new Date(timestamp);
    return date.toLocaleDateString('en-IN', { month: 'short', day: 'numeric', year: 'numeric' });
  }

  // --- CUSTOM SELECT UI (Replaces native selects) ---
  function initCustomSelects() {
    const selects = document.querySelectorAll('select.form-select');
    selects.forEach(select => {
      const wrapper = document.createElement('div');
      wrapper.className = 'custom-select-wrapper';
      
      const trigger = document.createElement('div');
      trigger.className = 'custom-select-trigger';
      
      const textSpan = document.createElement('span');
      textSpan.textContent = select.options[select.selectedIndex]?.text || '';
      
      const icon = document.createElement('i');
      icon.className = 'fa-solid fa-chevron-down';
      
      trigger.appendChild(textSpan);
      trigger.appendChild(icon);
      
      const menu = document.createElement('div');
      menu.className = 'custom-select-menu';
      menu.style.display = 'none';
      
      Array.from(select.options).forEach(opt => {
        const item = document.createElement('div');
        item.className = 'custom-select-option';
        item.textContent = opt.text;
        item.dataset.value = opt.value;
        if (opt.selected) item.classList.add('selected');
        
        item.addEventListener('click', (e) => {
          e.stopPropagation();
          select.value = opt.value;
          select.dispatchEvent(new Event('change'));
          textSpan.textContent = opt.text;
          Array.from(menu.children).forEach(c => c.classList.remove('selected'));
          item.classList.add('selected');
          wrapper.classList.remove('open');
          menu.style.display = 'none';
        });
        menu.appendChild(item);
      });
      
      trigger.addEventListener('click', (e) => {
        e.stopPropagation();
        if (select.disabled) return;
        const isOpen = wrapper.classList.contains('open');
        document.querySelectorAll('.custom-select-wrapper').forEach(w => {
          w.classList.remove('open');
          const m = w.querySelector('.custom-select-menu');
          if(m) m.style.display = 'none';
        });
        
        if (!isOpen) {
          wrapper.classList.add('open');
          menu.classList.remove('open-up');
          menu.style.left = '';
          menu.style.right = '';
          menu.style.maxHeight = '';
          menu.style.display = 'flex';

          const trigRect = trigger.getBoundingClientRect();
          const menuRect = menu.getBoundingClientRect();
          const spaceBelow = window.innerHeight - trigRect.bottom - 12;
          const spaceAbove = trigRect.top - 12;

          if (menuRect.bottom > window.innerHeight - 12 && spaceAbove > spaceBelow) {
            menu.classList.add('open-up');
            menu.style.maxHeight = `${Math.max(120, Math.min(300, spaceAbove))}px`;
          } else {
            menu.style.maxHeight = `${Math.max(120, Math.min(300, spaceBelow))}px`;
          }

          const adjustedRect = menu.getBoundingClientRect();
          if (adjustedRect.right > window.innerWidth - 12) {
            menu.style.left = 'auto';
            menu.style.right = '0';
          }
          const leftCheck = menu.getBoundingClientRect();
          if (leftCheck.left < 12) {
            menu.style.left = '0';
            menu.style.right = 'auto';
          }
        }
      });
      
      wrapper.appendChild(trigger);
      wrapper.appendChild(menu);
      
      select.parentNode.insertBefore(wrapper, select);
      wrapper.appendChild(select);
      select.style.display = 'none';
      
      // Override value setter to sync custom UI when changed programmatically
      const originalDescriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
      Object.defineProperty(select, 'value', {
        get: function() { return originalDescriptor.get.call(this); },
        set: function(val) {
          originalDescriptor.set.call(this, val);
          const option = Array.from(this.options).find(o => o.value === val);
          if (option) {
            textSpan.textContent = option.text;
            Array.from(menu.children).forEach(c => {
              if (c.dataset.value === val) c.classList.add('selected');
              else c.classList.remove('selected');
            });
          }
        }
      });
      
      select.addEventListener('change', () => {
        const option = Array.from(select.options).find(o => o.value === select.value);
        if (option) {
          textSpan.textContent = option.text;
          Array.from(menu.children).forEach(c => {
            if (c.dataset.value === select.value) c.classList.add('selected');
            else c.classList.remove('selected');
          });
        }
      });
    });
    
    document.addEventListener('click', () => {
      document.querySelectorAll('.custom-select-wrapper').forEach(w => {
        w.classList.remove('open');
        const m = w.querySelector('.custom-select-menu');
        if(m) m.style.display = 'none';
      });
    });

    // Listen for form resets to sync custom UI
    document.addEventListener('reset', (e) => {
      setTimeout(() => {
        const selectsInForm = e.target.querySelectorAll('select.form-select');
        selectsInForm.forEach(select => {
          select.dispatchEvent(new Event('change'));
        });
      }, 0);
    });
  }

  // --- INITIALIZATION ---
  async function init() {
    // Handle GitHub OAuth Redirect
    if (window.location.hash.startsWith('#oauth_token=')) {
      // Use URLSearchParams to safely parse hash (handles = inside token values)
      const hashParams = new URLSearchParams(window.location.hash.slice(1));
      const token = hashParams.get('oauth_token');
      if (token && token.length > 20 && /^(gho_|ghp_|ghu_|ghs_|github_pat_)/.test(token)) {
        localStorage.setItem('cipher_gh_token', token.trim());
      }
      // Force auth overlay so new users land on setup form, not landing page
      sessionStorage.setItem('cipher_ui_state', 'login');
      // Clean URL hash
      window.history.replaceState(null, null, window.location.pathname + window.location.search);
    }

    const urlParams = new URLSearchParams(window.location.search);
    const sharedData = urlParams.get('share');
    
    if (sharedData) {
      document.getElementById('auth-overlay')?.classList.remove('active');
      document.getElementById('shared-credential-overlay')?.classList.add('active');
      const shareKey = window.location.hash.substring(1);
      
      try {
        if (!shareKey || !/^[0-9a-fA-F]{64}$/.test(shareKey)) {
          throw new Error('Invalid or missing decryption key');
        }

        let encryptedObj = null;
        if (sharedData.includes('.')) {
          const [iv, ciphertext] = sharedData.split('.');
          if (!iv || !ciphertext) throw new Error('Malformed encrypted payload');
          encryptedObj = { iv, ciphertext };
        } else {
          const jsonStr = decodeURIComponent(atob(sharedData));
          encryptedObj = JSON.parse(jsonStr);
        }

        const keyBytes = new Uint8Array(32);
        for (let i = 0; i < 32; i++) {
          keyBytes[i] = parseInt(shareKey.slice(i * 2, i * 2 + 2), 16);
        }
        const cryptoKey = await window.crypto.subtle.importKey(
          'raw',
          keyBytes,
          { name: 'AES-GCM' },
          false,
          ['decrypt']
        );

        const item = await CryptoEngine.decryptData(encryptedObj, cryptoKey);
        if (!item || !Number.isFinite(item.expiresAt) || Date.now() > item.expiresAt) {
          throw new Error('Link Expired');
        }
        
        const statusEl = document.getElementById('shared-credential-status');
        if (statusEl) statusEl.innerHTML = `<i class="fa-solid fa-circle-check text-green"></i> Decrypted successfully.`;
        
        let html = `<div style="font-size:1.2rem; font-weight:700; color:#fff; margin-bottom:1rem; text-align:center; display:flex; flex-direction:column; align-items:center; gap:0.35rem;">
          <div style="display:flex; align-items:center; justify-content:center; gap:0.5rem;">${getIconHtml(item)} <span>${escapeHtml(item.title)}</span></div>
          <div style="font-size:0.65rem; color:var(--text-muted); text-transform:uppercase; margin-top:0.1rem;">${escapeHtml(item.type || 'login')}</div>
        </div>`;
        
        html += await generateItemPreviewHtml(item, { isShared: true });

        const contentEl = document.getElementById('shared-credential-content');
        if (contentEl) {
          contentEl.innerHTML = html;
          contentEl.style.display = 'block';
          bindPreviewActionListeners(contentEl);
        }
        
      } catch (err) {
        const statusEl = document.getElementById('shared-credential-status');
        if (statusEl) statusEl.innerHTML = `<span class="text-danger"><i class="fa-solid fa-triangle-exclamation"></i> Invalid or Expired Link</span>`;
      }
      
      document.getElementById('btn-shared-go-home')?.addEventListener('click', () => {
        window.location.replace(window.location.href.split('?')[0].split('#')[0]);
      });
      
      return;
    }

    initCustomSelects();
    setupEventListeners();
    
    // Restore saved Auto-lock setting
    const savedAutolock = localStorage.getItem('cipher_autolock_mins');
    if (savedAutolock !== null) {
      state.autoLockMinutes = parseInt(savedAutolock, 10) || 0;
      if (DOM.settingAutolock) DOM.settingAutolock.value = String(state.autoLockMinutes);
      resetAutoLockTimer(true);
    }

    // Restore saved Outdated Password Threshold (Default: 30 days)
    const savedOutdatedDays = localStorage.getItem('cipher_outdated_days');
    const savedOutdatedTs = parseInt(localStorage.getItem('cipher_outdated_days_updated_at') || '0', 10) || 0;
    state.outdatedPasswordDays = savedOutdatedDays !== null
      ? normalizeOutdatedDays(savedOutdatedDays)
      : DEFAULT_OUTDATED_PASSWORD_DAYS;
    state.outdatedDaysUpdatedAt = savedOutdatedTs;
    updateOutdatedDaysUI();

    try {
      const savedTagColors = localStorage.getItem('cipher_tag_colors');
      if (savedTagColors) state.tagColors = normalizeTagColorsMap(JSON.parse(savedTagColors));
      state.tagColorsUpdatedAt = parseInt(localStorage.getItem('cipher_tag_colors_updated_at') || '0', 10) || 0;
    } catch (_) {
      state.tagColors = {};
    }
    
    if (DOM.btnGithubLogin) {
      DOM.btnGithubLogin.addEventListener('click', () => {
        window.location.href = 'https://github.com/login/oauth/authorize?client_id=Ov23liz8eHtIME9yWMyj&scope=repo&redirect_uri=https://panthernote-gatekeeper.smandavi2003.workers.dev/';
      });
    }
    
    // Load Local-First Vault Data immediately
    try {
      const localData = localStorage.getItem('cipher_local_vault_items');
      if (localData) {
        const parsedLocal = JSON.parse(localData);
        state.vaultItems = Array.isArray(parsedLocal) ? parsedLocal.filter(Boolean).map(normalizeSyncItem) : [];
      } else {
        const offlineVault = localStorage.getItem('cipher_offline_vault');
        if (offlineVault) {
          try {
            const parsedOffline = JSON.parse(offlineVault);
            if (Array.isArray(parsedOffline)) state.vaultItems = parsedOffline;
          } catch (e) {}
        }
      }
      if (!Array.isArray(state.vaultItems)) state.vaultItems = [];

      const savedCats = localStorage.getItem('cipher_custom_categories');
      if (savedCats) state.customCategories = JSON.parse(savedCats);
      if (!Array.isArray(state.customCategories)) state.customCategories = [];

      const savedOrders = localStorage.getItem('cipher_custom_orders');
      if (savedOrders) state.customOrders = JSON.parse(savedOrders);
      if (!state.customOrders) state.customOrders = {};
    } catch (e) {
      console.warn('Error loading local vault:', e);
      state.vaultItems = [];
    }

    // Bypass auth barriers & render directly
    document.getElementById('auth-overlay')?.classList.remove('active');
    document.getElementById('landing-page')?.classList.remove('active');
    document.querySelector('.app-container')?.classList.remove('blur-content');
    
    // Bind Settings Cloud Sync UI
    document.getElementById('btn-connect-gh-token')?.addEventListener('click', handleConnectGitHubToken);
    document.getElementById('btn-disconnect-gh')?.addEventListener('click', handleDisconnectGitHub);
    document.getElementById('btn-toggle-token-vis')?.addEventListener('click', () => {
      const inp = document.getElementById('input-gh-token');
      const visBtn = document.getElementById('btn-toggle-token-vis');
      if (inp) {
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        const icon = visBtn ? visBtn.querySelector('i') : null;
        if (icon) icon.className = show ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
      }
    });

    const hasGhToken = !!localStorage.getItem('cipher_gh_token');
    updateGitHubSyncStatusUI();
    updateGeneratorView();
    await restoreActivePageFromSession({ hasPendingSync: hasGhToken });
    startTOTPTimer();
    try {
      window.history.replaceState({ pnApp: true, depth: state.navHistory.length }, '', window.location.pathname + window.location.search);
    } catch (_) {}

    // Auto sync in background if token exists (pull & merge, never wipe cloud)
    if (hasGhToken) {
      syncVaultToGitHub(true, { mode: 'merge' });
    }
    
    // Global state and methods for testing and external bindings
    window.state = state;
    window.renderVault = renderVault;
    window.handleDropReorder = handleDropReorder;
    window.CryptoEngine = CryptoEngine;
    window.TOTPEngine = TOTPEngine;
    window.Generator = Generator;
    window.getIconHtml = getIconHtml;
    window.getFilteredAndSortedItems = getFilteredAndSortedItems;
    window.updateCountsAndStats = updateCountsAndStats;
    window.updateBulkActionToolbar = updateBulkActionToolbar;
    window.lockVault = lockVault;
    window.testState = state;
    window.updateGitHubSyncStatusUI = updateGitHubSyncStatusUI;
    window.syncVaultToGitHub = syncVaultToGitHub;
    window.testRenderVault = renderVault;
  }

  document.addEventListener('DOMContentLoaded', init);
})();

// --- LANDING PAGE & DIRECT LAUNCH LOGIC ---
document.addEventListener('DOMContentLoaded', () => {
  const landingPage = document.getElementById('landing-page');
  const authOverlay = document.getElementById('auth-overlay');
  
  if (landingPage) landingPage.classList.remove('active');
  if (authOverlay) authOverlay.classList.remove('active');
  document.querySelector('.app-container')?.classList.remove('blur-content');

  // Hide FOUC shield immediately
  const shield = document.getElementById('fouc-shield');
  if (shield) shield.remove();

  // Mobile Drag and Drop Polyfill Init
  if (typeof MobileDragDrop !== 'undefined' && MobileDragDrop.polyfill) {
    MobileDragDrop.polyfill({
      dragImageTranslateOverride: MobileDragDrop.scrollBehaviourDragImageTranslateOverride,
      holdToDrag: 400
    });
    window.addEventListener('touchmove', function() {}, {passive: false});
  }
});


// Global DragOver listener for smooth auto-scrolling anywhere in viewport
document.addEventListener('dragover', (e) => {
  if (window._draggedCardElement && window.DragAutoScroller) {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
    window.DragAutoScroller.update(e.clientY, window._draggedCardElement);
  }
});
document.addEventListener('dragend', () => {
  if (window.DragAutoScroller) window.DragAutoScroller.stop();
  window._draggedCardElement = null;
});
document.addEventListener('drop', () => {
  if (window.DragAutoScroller) window.DragAutoScroller.stop();
  window._draggedCardElement = null;
});
