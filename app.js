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
    expandedTreeIds: new Set(),
    vaultRenderLimit: 120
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

    // Modal Item / Notion Page Canvas
    viewPreview: document.getElementById('view-preview'),
    viewItemEdit: document.getElementById('view-item-edit'),
    modalItemTitle: document.getElementById('modal-item-title'),
    itemForm: document.getElementById('item-form'),
    itemId: document.getElementById('item-id'),
    itemType: document.getElementById('item-type'),
    itemTitleInput: document.getElementById('item-title-input'),
    itemTags: document.getElementById('item-tags'),
    itemIcon: document.getElementById('item-icon'),
    itemCover: document.getElementById('item-cover'),
    itemFontStyle: document.getElementById('item-font-style'),
    itemSmallText: document.getElementById('item-small-text'),
    itemFullWidth: document.getElementById('item-full-width'),
    notionBlocksEditor: document.getElementById('notion-blocks-editor'),
    notionPropertiesList: document.getElementById('notion-properties-list'),
    notionStarterTemplates: document.getElementById('notion-starter-templates'),
    btnViewTable: document.getElementById('btn-view-table'),
    sidebarFavoritesTree: document.getElementById('sidebar-favorites-tree'),
    sidebarNotionTree: document.getElementById('sidebar-notion-tree'),
    btnAddRootNotionPage: document.getElementById('btn-add-root-notion-page'),
    itemLocked: document.getElementById('item-locked'),
    btnNotionShare: document.getElementById('btn-notion-share'),
    btnNotionLock: document.getElementById('btn-notion-lock'),
    notionCardWidget: document.getElementById('notion-card-widget'),
    notionSelectionToolbar: document.getElementById('notion-selection-toolbar'),
    notionSidebarMenu: document.getElementById('notion-sidebar-menu'),

    // Toast
    toastContainer: document.getElementById('toast-container'),
    vaultStatsGrid: document.querySelector('#view-vault .stats-grid'),

    // Custom Category Elements
    btnAddCategory: document.getElementById('btn-add-category'),
    sidebarCustomCategoriesContainer: document.getElementById('sidebar-custom-categories-container')
  };

  // --- MOBILE DRAWER HANDLERS ---
  function openMobileMenu() {
    const sb = DOM.sidebar || document.querySelector('.sidebar');
    const mb = DOM.mobileBackdrop || document.getElementById('mobile-backdrop');
    if (sb) sb.classList.add('mobile-open');
    if (mb) mb.classList.add('active');
  }

  function closeMobileMenu() {
    const sb = DOM.sidebar || document.querySelector('.sidebar');
    const mb = DOM.mobileBackdrop || document.getElementById('mobile-backdrop');
    if (sb) sb.classList.remove('mobile-open');
    if (mb) mb.classList.remove('active');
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
      <button class="toast-close" onclick="this.closest('.toast').remove()" title="Close"><i class="fa-solid fa-xmark"></i></button>
    `;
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
    if (copy.title && typeof copy.title === 'string' && copy.title.includes('\\')) {
      copy.title = cleanNotionTitle(copy.title);
    }
    if (copy.title && typeof copy.title === 'string') {
      copy.title = copy.title.trim();
    }
    if (typeof copy.tags === 'string') {
      copy.tags = copy.tags.split(/[,#\s]+/).map(t => t.trim().replace(/^#/, '').toLowerCase()).filter(Boolean);
    } else if (!Array.isArray(copy.tags)) {
      copy.tags = [];
    }
    if (!Array.isArray(copy.customFields)) copy.customFields = [];
    if (!Array.isArray(copy.linkedIds)) copy.linkedIds = [];
    if (Array.isArray(copy.blocks)) {
      copy.blocks = cloneNotionBlocks(copy.blocks);
    }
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
      if (!existing) {
        itemMap.set(key, li);
      } else {
        const lTime = getItemVersionTime(li);
        const rTime = getItemVersionTime(existing);
        const lRich = JSON.stringify(li.blocks || []).length + JSON.stringify(li.customFields || []).length + JSON.stringify(li.linkedIds || []).length;
        const rRich = JSON.stringify(existing.blocks || []).length + JSON.stringify(existing.customFields || []).length + JSON.stringify(existing.linkedIds || []).length;
        if (lTime > rTime || (lTime === rTime && lRich > rRich)) {
          itemMap.set(key, li);
        }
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
      const lCatTime = getTimeVal(lc.updatedAt || lc.createdAt);
      const rCatTime = getTimeVal(existing?.updatedAt || existing?.createdAt);
      const lCatSchemaLen = JSON.stringify(lc.schemaProps || []).length;
      const rCatSchemaLen = JSON.stringify(existing?.schemaProps || []).length;
      if (!existing || lCatTime > rCatTime || (lCatTime === rCatTime && lCatSchemaLen > rCatSchemaLen)) {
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

        if (mode === 'merge' && remote.exists && remote.data && Array.isArray(remote.data.items)) {
          if (localItems.length === 0 && localCats.length === 0) {
            state.vaultItems = remote.data.items.map(normalizeSyncItem);
            state.customCategories = Array.isArray(remote.data.categories)
              ? remote.data.categories
              : (Array.isArray(remote.data.customCategories) ? remote.data.customCategories : []);
            state.customOrders = (remote.data.customOrders && typeof remote.data.customOrders === 'object')
              ? remote.data.customOrders
              : {};
            saveLocalData();
            await renderVault();
            if (DOM.viewAuth && DOM.viewAuth.classList.contains('active')) render2FAAuthenticatorView();
            shouldPush = false;
            localStorage.setItem('cipher_last_sync_at', String(Date.now()));
            updateLastSyncTimeUI();
            updateGitHubSyncStatusUI();
            if (!silent) {
              showToast(`Synced! Loaded ${state.vaultItems.length} item(s) from GitHub`, 'success');
            }
            return { ok: true, pulled: true, count: state.vaultItems.length };
          }

          const merged = mergeVaultStates(localItems, localCats, localOrders, remote.data);
          itemsToPush = merged.items;
          catsToPush = merged.categories;
          ordersToPush = merged.customOrders;
          var hadPulledChanges = !!merged.hasLocalChanges;

          if (merged.hasLocalChanges) {
            state.vaultItems = merged.items;
            state.customCategories = merged.categories;
            state.customOrders = merged.customOrders;
            saveLocalData();
            await renderVault();
            if (DOM.viewAuth && DOM.viewAuth.classList.contains('active')) render2FAAuthenticatorView();
          }

          shouldPush = merged.hasRemoteDiff;
        }

        if (!shouldPush) {
          localStorage.setItem('cipher_last_sync_at', String(Date.now()));
          updateLastSyncTimeUI();
          updateGitHubSyncStatusUI();
          if (!silent) {
            showToast(hadPulledChanges ? 'Synced latest updates from GitHub!' : 'Vault is already up to date with GitHub!', 'success');
          }
          return { ok: true, upToDate: !hadPulledChanges };
        }

        const vaultPayload = {
          version: '1.0.0',
          updatedAt: Date.now(),
          items: itemsToPush,
          categories: catsToPush,
          customOrders: ordersToPush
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

      return await attemptSync(false);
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

  function unlockVault() {
    if (DOM.authOverlay) DOM.authOverlay.classList.remove('active');
    if (DOM.app) DOM.app.classList.remove('blur-content');
    const lp = document.getElementById('landing-page');
    if (lp) lp.classList.remove('active');

    const savedView = sessionStorage.getItem('cipher_active_view');
    const savedCat = sessionStorage.getItem('cipher_active_category');
    const savedTag = sessionStorage.getItem('cipher_active_tag');

    if (savedCat) state.currentCategory = savedCat;
    if (savedTag) state.selectedTag = savedTag;
    
    // Update sidebar UI state
    document.querySelectorAll('.sidebar-nav .nav-item').forEach(b => b.classList.remove('active'));
    
    if (savedView === 'view-settings') {
      const settingsBtn = document.querySelector('.nav-item[data-category="settings"]');
      if (settingsBtn) settingsBtn.classList.add('active');
      if (DOM.viewSettings) {
        document.querySelectorAll('.view-section').forEach(v => v.classList.remove('active'));
        DOM.viewSettings.classList.add('active');
      }
    } else if (savedView === 'view-auth') {
      const authBtn = document.getElementById('nav-auth');
      if (authBtn) authBtn.classList.add('active');
      if (DOM.viewAuth) {
        document.querySelectorAll('.view-section').forEach(v => v.classList.remove('active'));
        DOM.viewAuth.classList.add('active');
        render2FAAuthenticatorView();
      }
    } else {
      if (!state.selectedTag) {
        const catBtn = document.querySelector(`.nav-item[data-category="${state.currentCategory}"]`);
        if (catBtn) catBtn.classList.add('active');
      }
      if (DOM.viewVault) {
        document.querySelectorAll('.view-section').forEach(v => v.classList.remove('active'));
        DOM.viewVault.classList.add('active');
      }
    }

    renderVault();
    resetAutoLockTimer();
    startTOTPTimer();
    
    // Proactive Stale Password Check
    const staleCount = state.vaultItems.filter(item => {
      if (item.type !== 'login' || !item.password) return false;
      const pwdTime = item.passwordUpdatedAt || item.updatedAt || item.createdAt || Date.now();
      return ((Date.now() - pwdTime) / (1000 * 60 * 60 * 24)) >= 30;
    }).length;

    if (staleCount > 0) {
      setTimeout(() => {
        showToast(`Security Alert: ${staleCount} password(s) are outdated (> 30 days). Check Health Audit!`, 'error');
      }, 1500);
    }
  }

  function lockVault() {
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

  // --- LIVE TOTP & CLOCK WIDGET TICK TIMER ---
  function startTOTPTimer() {
    if (state.totpTimer) clearInterval(state.totpTimer);
    state.totpTimer = setInterval(async () => {
      const clockEls = document.querySelectorAll('[data-live-clock]');
      if (clockEls.length > 0) {
        const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        clockEls.forEach(c => { c.textContent = nowStr; });
      }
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
          <button class="btn btn-primary mt-4" id="btn-empty-2fa-add">
            <i class="fa-solid fa-plus"></i> Add First 2FA Key
          </button>
        </div>
      `;
      const btn = container.querySelector('#btn-empty-2fa-add');
      if (btn) btn.addEventListener('click', openAddModal);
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
              <i class="fa-solid fa-shield-halved"></i>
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


  function getBrandColorStyle(iconId = '') {
    if (!iconId) return '';
    const id = iconId.toLowerCase();

    const nclrMatch = id.match(/\bnclr-(red|blue|purple|orange|yellow|green|gray|pink|brown|default)\b/);
    if (nclrMatch) {
      const nMap = {
        red: '#eb5757', blue: '#529cca', purple: '#9a6dd7', orange: '#ffa344',
        yellow: '#ffdc49', green: '#4dab9a', gray: '#9b9a97', pink: '#e255a1',
        brown: '#ba856f', default: '#d4d4d2'
      };
      return `color:${nMap[nclrMatch[1]] || '#d4d4d2'};`;
    }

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
    if (id.includes('sbi')) return 'color:#0072BC;';
    if (id.includes('hdfc')) return 'color:#004C8F;';
    if (id.includes('icici')) return 'color:#F37021;';
    if (id.includes('axis')) return 'color:#97144D;';
    if (id.includes('kotak')) return 'color:#EE1C25;';
    if (id.includes('paytm')) return 'color:#00BAF2;';
    if (id.includes('phonepe')) return 'color:#5F259F;';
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
    if (id.includes('paypal')) return 'color:#003087;';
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

  function getIconHtml(item) {
    if (!item) return '<i class="fa-solid fa-globe"></i>';

    // 1. If item has custom chosen icon (emoji: or FontAwesome class), render cleanly
    if (item.icon) {
      if (String(item.icon).startsWith('emoji:')) {
        const em = String(item.icon).slice(6);
        return `<span class="notion-emoji-icon">${escapeHtml(em)}</span>`;
      }
      return `<i class="${formatIconClass(item.icon)}" style="${getBrandColorStyle(item.icon)}"></i>`;
    }

    // 2. Fallback based on item.type
    if (item.type === 'card') return '<i class="fa-regular fa-credit-card" style="color:var(--accent-purple);"></i>';
    if (item.type === 'bank') return '<i class="fa-solid fa-building-columns" style="color:var(--accent-purple);"></i>';
    if (item.type === 'note') return '<i class="fa-regular fa-file-lines" style="color:var(--accent-purple);"></i>';
    
    if (state.customCategories) {
      const cat = state.customCategories.find(c => c.id === item.type);
      if (cat) return `<i class="${formatIconClass(cat.icon || 'fa-folder')}" style="color:${escapeHtml(cat.color || '#8b5cf6')};"></i>`;
    }

    // Auto-detect brand from title or URL string if no custom icon (e.g. Title/URL = "Instagram", "Render", "Jupiter", "SBI", "HDFC", "Truecaller", "Google", "WhatsApp", etc.)
    const searchString = `${item.title || ''} ${item.url || ''}`.toLowerCase();
    if (searchString.trim()) {
      const matchedBrand = CATEGORY_ICONS.find(b => {
        const nameLower = b.name.toLowerCase();
        const tagStr = (b.tags || '').toLowerCase();
        return searchString.includes(nameLower) || (b.id.includes('brand-') && tagStr.split(' ').some(t => t.length > 3 && searchString.includes(t)));
      });
      if (matchedBrand) {
        return `<i class="${formatIconClass(matchedBrand.id)}" style="${getBrandColorStyle(matchedBrand.id)}"></i>`;
      }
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
    if (Array.isArray(item.blocks)) {
      item.blocks.forEach(b => {
        if (!b || b.type === 'secret' || b.type === 'password' || b.type === 'totp') return;
        if (b.text) scanText(b.text);
        if (b.body) scanText(b.body);
      });
    }
    if (Array.isArray(item.customFields)) {
      item.customFields.forEach(cf => {
        if (cf && !cf.isSecret && cf.value) scanText(cf.value);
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
      if (Array.isArray(v.blocks)) {
        v.blocks.forEach(b => {
          if (b && b.text && pattern.test(b.text)) {
            pattern.lastIndex = 0;
            b.text = b.text.replace(pattern, replacement);
          }
          if (b && b.body && pattern.test(b.body)) {
            pattern.lastIndex = 0;
            b.body = b.body.replace(pattern, replacement);
          }
        });
      }
      if (Array.isArray(v.customFields)) {
        v.customFields.forEach(cf => {
          if (cf && !cf.isSecret && cf.value && pattern.test(cf.value)) {
            pattern.lastIndex = 0;
            cf.value = cf.value.replace(pattern, replacement);
          }
        });
      }
    });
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
        out += escapeHtml(str.slice(lastIdx, match.index));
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
      out += escapeHtml(str.slice(lastIdx));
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
      const displayHtml = isSecret
        ? '••••••••••••'
        : (allowRichMentions ? formatRichTextWithMentions(value, isShared) : escapeHtml(value));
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

    const isCard = (item.type === 'card' || !!(item.cardnumber && String(item.cardnumber).trim()));
    const hasBlocks = Array.isArray(item.blocks) && item.blocks.length > 0;

    if (isCard) {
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

    if (item.cardholder) rowsHtml += createDetailRow('Cardholder Name', item.cardholder);
    if (item.cardnumber) rowsHtml += createDetailRow('Card Number', item.cardnumber);
    if (item.exp) rowsHtml += createDetailRow('Expiry Date', item.exp);
    if (item.cvv) rowsHtml += createDetailRow('CVV Security Code', item.cvv, true);

    if (item.bankname) rowsHtml += createDetailRow('Bank Name', item.bankname);
    if (item.accountno) rowsHtml += createDetailRow('Account Number', item.accountno);
    if (item.ifsc) rowsHtml += createDetailRow('IFSC / Routing Code', item.ifsc);
    if (item.pin) rowsHtml += createDetailRow('ATM / UPI PIN', item.pin, true);

    if (!hasBlocks && item.type === 'note' && item.notes) {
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

    if (item.passwordHistory && item.passwordHistory.length > 0) {
      let historyRows = item.passwordHistory.map(hist => {
        const hId = 'hist_val_' + Math.random().toString(36).substr(2, 6);
        return `
          <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem; padding:0.4rem 0; border-bottom:1px solid rgba(255,255,255,0.05);">
            <div style="flex:1; min-width:0;">
              <div style="font-size:0.7rem; color:var(--text-muted); margin-bottom:0.1rem;">${formatDate(hist.date)}</div>
              <div id="${hId}" style="font-family:var(--font-mono); font-size:0.95rem; color:var(--text-light); word-break:break-all;">••••••••</div>
            </div>
            <div class="preview-actions" style="display:flex; gap:0.25rem; flex-shrink:0;">
              <button type="button" class="btn-icon btn-toggle-row-vis" data-target="${hId}" data-real="${escapeHtml(hist.password)}" title="Show/Hide" style="background:transparent; border:none; color:var(--text-muted);">
                <i class="fa-regular fa-eye"></i>
              </button>
              <button type="button" class="btn-icon btn-copy-row-val" data-val="${escapeHtml(hist.password)}" title="Copy" style="background:transparent; border:none; color:var(--text-muted);">
                <i class="fa-regular fa-copy"></i>
              </button>
            </div>
          </div>
        `;
      }).join('');
      
      const accordionId = 'hist_acc_' + Math.random().toString(36).substr(2, 6);
      rowsHtml += `
        <div class="preview-row" style="margin-top:0.75rem;">
          <button type="button" class="btn-toggle-pass-history" data-hist-target="${accordionId}" style="width:100%; display:flex; align-items:center; justify-content:space-between; background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.05); padding:0.6rem 0.75rem; border-radius:var(--radius-md); color:var(--text-light); font-size:0.8rem; font-weight:500; cursor:pointer; transition:all 0.2s ease;">
            <span><i class="fa-solid fa-clock-rotate-left" style="margin-right:0.4rem; color:var(--text-muted);"></i> View Password History (${item.passwordHistory.length})</span>
            <i class="fa-solid fa-chevron-down chevron" style="color:var(--text-muted); transition:transform 0.2s ease;"></i>
          </button>
          <div id="${accordionId}" style="display:none; background:rgba(0,0,0,0.2); border-radius:var(--radius-sm); padding:0 0.5rem; margin-top:0.35rem; border:1px solid rgba(255,255,255,0.02);">
            ${historyRows}
          </div>
        </div>
      `;
    }

    if (item.customFields && Array.isArray(item.customFields) && item.customFields.length > 0) {
      item.customFields.forEach(cf => {
        rowsHtml += createDetailRow(cf.label || 'Custom Field', cf.value, cf.isSecret, !cf.isSecret);
      });
    }

    // Render Notion Rich Blocks (if present on page; also fallback note above if non-note type had notes without blocks)
    if (Array.isArray(item.blocks) && item.blocks.length > 0) {
      const blocksHtml = await renderNotionBlocksPreviewHtml(item, isShared);
      if (blocksHtml) {
        rowsHtml += `<div class="notion-preview-blocks" data-item-id="${escapeHtml(item.id || '')}">${blocksHtml}</div>`;
      }
    } else if (item.type !== 'note' && item.notes) {
      rowsHtml += createDetailRow('Notes', item.notes, false, true);
    }

    if (!isShared) {
      const explicitLinked = Array.isArray(item.linkedIds)
        ? item.linkedIds
            .map(lid => state.vaultItems.find(v => String(v.id) === String(lid) && !v.deleted && v.id !== item.id))
            .filter(Boolean)
        : [];
      const backlinks = getItemBacklinks(item);

      if (explicitLinked.length > 0 || backlinks.length > 0) {
        rowsHtml += `<div class="preview-relations-block">`;

        if (explicitLinked.length > 0) {
          rowsHtml += `
            <div>
              <div class="backlinks-header">
                <i class="fa-solid fa-link" style="color:var(--accent-purple);"></i>
                <span>Linked Items</span>
                <span class="backlinks-count-pill">${explicitLinked.length}</span>
              </div>
              <div style="display:flex; flex-wrap:wrap; gap:0.45rem;">
                ${explicitLinked.map(li => `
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
              <div class="backlinks-grid">
                ${backlinks.map(bk => {
                  const sub = bk.username || bk.email || getItemCategoryDisplayName(bk.type);
                  return `
                    <button type="button" class="backlink-card" data-mention-id="${escapeHtml(bk.id)}" title="Jump to ${escapeHtml(bk.title)}">
                      <div class="backlink-icon">${getIconHtml(bk)}</div>
                      <div class="backlink-info">
                        <span class="backlink-title">${escapeHtml(bk.title)}</span>
                        <span class="backlink-sub">${escapeHtml(getItemCategoryDisplayName(bk.type))}${sub && sub !== getItemCategoryDisplayName(bk.type) ? ' · ' + escapeHtml(sub) : ''}</span>
                      </div>
                      <i class="fa-solid fa-arrow-right" style="font-size:0.75rem; color:var(--text-dim); flex-shrink:0;"></i>
                    </button>
                  `;
                }).join('')}
              </div>
            </div>
          `;
        }

        rowsHtml += `</div>`;
      }
    }

    if (item.tags && item.tags.length > 0) {
      const tagBadges = item.tags.map(t => `<span class="tag-badge">#${escapeHtml(t)}</span>`).join(' ');
      rowsHtml += `
        <div style="margin-top:0.35rem;">
          <span style="font-size:0.75rem; color:#94a3b8; text-transform:uppercase; font-weight:600; display:block; margin-bottom:0.35rem;">Tags</span>
          <div style="display:flex; flex-wrap:wrap; gap:0.35rem;">${tagBadges}</div>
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

    // Password history accordion toggle (CSP-safe)
    contentEl.querySelectorAll('.btn-toggle-pass-history').forEach(btn => {
      btn.addEventListener('click', () => {
        const b = document.getElementById(btn.dataset.histTarget);
        if (!b) return;
        const isClosed = b.style.display === 'none';
        b.style.display = isClosed ? 'block' : 'none';
        const chev = btn.querySelector('i.chevron');
        if (chev) chev.style.transform = isClosed ? 'rotate(180deg)' : 'rotate(0deg)';
      });
    });

    // Live interactive To-do checkboxes inside Notion Preview
    contentEl.querySelectorAll('.notion-preview-todo-chk').forEach(chk => {
      chk.addEventListener('change', async () => {
        const itemId = chk.dataset.itemId;
        const blkIdx = parseInt(chk.dataset.blkIdx, 10);
        const item = state.vaultItems.find(i => String(i.id) === String(itemId));
        if (!item || !Array.isArray(item.blocks) || !item.blocks[blkIdx]) return;
        item.blocks[blkIdx].checked = chk.checked;
        item.updatedAt = Date.now();
        const row = chk.closest('.notion-preview-todo');
        if (row) row.classList.toggle('notion-todo-done', chk.checked);
        await saveVaultToGitHub();
      });
    });
  }

  async function renderNotionBlocksPreviewHtml(item, isShared = false) {
    const blocks = Array.isArray(item?.blocks) ? item.blocks : [];
    if (blocks.length === 0) return '';
    let numCounter = 0;
    const parts = [];

    for (let idx = 0; idx < blocks.length; idx++) {
      const b = blocks[idx];
      if (!b || typeof b !== 'object') continue;
      if (b.type === 'numbered') numCounter += 1;
      else numCounter = 0;

      const colorCls = (b.color && b.color !== 'default') ? `notion-color-${escapeHtml(b.color)}` : '';

      if (b.type === 'divider') {
        parts.push('<div class="notion-blk-divider-wrap"><div class="notion-blk-divider-line"></div></div>');
        continue;
      }
      if (b.type === 'h1') {
        if (b.text) parts.push(`<h1 class="notion-preview-h1 ${colorCls}">${formatRichTextWithMentions(b.text, isShared)}</h1>`);
        continue;
      }
      if (b.type === 'h2') {
        if (b.text) parts.push(`<h2 class="notion-preview-h2 ${colorCls}">${formatRichTextWithMentions(b.text, isShared)}</h2>`);
        continue;
      }
      if (b.type === 'h3') {
        if (b.text) parts.push(`<h3 class="notion-preview-h3 ${colorCls}">${formatRichTextWithMentions(b.text, isShared)}</h3>`);
        continue;
      }
      if (b.type === 'todo') {
        parts.push(`
          <div class="notion-preview-todo ${b.checked ? 'notion-todo-done' : ''} ${colorCls}">
            ${isShared ? `<span style="font-size:0.95rem;">${b.checked ? '☑' : '☐'}</span>` : `<input type="checkbox" class="notion-todo-checkbox notion-preview-todo-chk" data-item-id="${escapeHtml(item.id)}" data-blk-idx="${idx}" ${b.checked ? 'checked' : ''}>`}
            <span class="notion-preview-todo-text">${formatRichTextWithMentions(b.text || '', isShared)}</span>
          </div>
        `);
        continue;
      }
      if (b.type === 'bullet') {
        parts.push(`
          <div class="notion-blk-list-wrap ${colorCls}">
            <span class="notion-list-marker">•</span>
            <div class="notion-preview-p" style="flex:1;">${formatRichTextWithMentions(b.text || '', isShared)}</div>
          </div>
        `);
        continue;
      }
      if (b.type === 'numbered') {
        parts.push(`
          <div class="notion-blk-list-wrap ${colorCls}">
            <span class="notion-list-marker">${numCounter}.</span>
            <div class="notion-preview-p" style="flex:1;">${formatRichTextWithMentions(b.text || '', isShared)}</div>
          </div>
        `);
        continue;
      }
      if (b.type === 'toggle') {
        parts.push(`
          <div class="notion-preview-toggle ${colorCls}">
            <details ${b.open ? 'open' : ''}>
              <summary><i class="fa-solid fa-caret-right" style="color:var(--text-dim);"></i><span>${formatRichTextWithMentions(b.text || 'Toggle', isShared)}</span></summary>
              <div class="notion-preview-toggle-inner">${formatRichTextWithMentions(b.body || '', isShared)}</div>
            </details>
          </div>
        `);
        continue;
      }
      if (b.type === 'quote') {
        parts.push(`<blockquote class="notion-preview-quote ${colorCls}">${formatRichTextWithMentions(b.text || '', isShared)}</blockquote>`);
        continue;
      }
      if (b.type === 'callout') {
        parts.push(`
          <div class="notion-preview-callout ${colorCls}">
            <span style="font-size:1.15rem; flex-shrink:0;">${escapeHtml(b.icon || '💡')}</span>
            <div style="flex:1; white-space:pre-wrap; word-break:break-word;">${formatRichTextWithMentions(b.text || '', isShared)}</div>
          </div>
        `);
        continue;
      }
      if (b.type === 'code' || b.type === 'recovery') {
        const langLabel = b.type === 'recovery' ? 'recovery codes' : (b.lang || 'plain');
        parts.push(`
          <div class="notion-blk-code-wrap">
            <div class="notion-code-head">
              <span class="notion-code-lang">${escapeHtml(langLabel)}</span>
              <button type="button" class="notion-code-copy-btn btn-copy-row-val" data-val="${escapeHtml(b.text || '')}">
                <i class="fa-regular fa-copy"></i> Copy
              </button>
            </div>
            <pre style="margin:0; padding:0.75rem; font-family:var(--font-mono); font-size:0.86rem; color:#e2e8f0; white-space:pre-wrap; word-break:break-word; overflow-x:auto;">${escapeHtml(b.text || '')}</pre>
          </div>
        `);
        continue;
      }
      if (b.type === 'bookmark') {
        const rawUrl = (b.url || b.text || '').trim();
        const safeUrl = /^https?:\/\//i.test(rawUrl) ? rawUrl : (rawUrl ? `https://${rawUrl}` : '');
        if (safeUrl) {
          parts.push(`
            <div class="notion-blk-bookmark-wrap ${colorCls}">
              <i class="fa-solid fa-bookmark" style="color:var(--accent-cyan);"></i>
              <a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" style="flex:1; min-width:0; color:var(--accent-purple); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(b.text || safeUrl)}</a>
              <button type="button" class="notion-prop-act-btn btn-copy-row-val" data-val="${escapeHtml(safeUrl)}" title="Copy URL"><i class="fa-regular fa-copy"></i></button>
            </div>
          `);
        }
        continue;
      }
      if (b.type === 'table' && Array.isArray(b.rows)) {
        const tableRows = b.rows.map((r, rIdx) => `<tr>${(Array.isArray(r) ? r : []).map(cell => `<${rIdx === 0 ? 'th' : 'td'} style="padding:0.45rem 0.65rem; border:1px solid rgba(255,255,255,0.09); font-size:0.85rem; text-align:left;">${formatRichTextWithMentions(String(cell || ''), isShared)}</${rIdx === 0 ? 'th' : 'td'}>`).join('')}</tr>`).join('');
        parts.push(`<div class="notion-blk-table-wrap"><table class="notion-block-table">${tableRows}</table></div>`);
        continue;
      }
      if (b.type === 'password' || b.type === 'secret') {
        const secretId = 'blk_sec_' + Math.random().toString(36).substr(2, 6);
        parts.push(`
          <div class="preview-row">
            <span style="font-size:0.65rem; color:var(--text-muted); opacity:0.7; text-transform:uppercase; font-weight:600; letter-spacing:0.05em; display:block; margin-bottom:0.15rem;">${escapeHtml(b.label || (b.type === 'password' ? 'Password' : 'Secret'))}</span>
            <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem;">
              <span id="${secretId}" style="font-family:var(--font-mono); font-size:1.05rem; color:var(--text-light); word-break:break-all;">••••••••••••</span>
              <div class="preview-actions" style="display:flex; gap:0.25rem; flex-shrink:0;">
                <button type="button" class="btn-icon btn-toggle-row-vis" data-target="${secretId}" data-real="${escapeHtml(b.text || '')}" title="Show/Hide" style="background:transparent; border:none; color:var(--text-muted);"><i class="fa-regular fa-eye"></i></button>
                <button type="button" class="btn-icon btn-copy-row-val" data-val="${escapeHtml(b.text || '')}" title="Copy" style="background:transparent; border:none; color:var(--text-muted);"><i class="fa-regular fa-copy"></i></button>
              </div>
            </div>
          </div>
        `);
        continue;
      }
      if (b.type === 'totp' && b.text) {
        const td = await TOTPEngine.generateTOTP(b.text);
        parts.push(`
          <div data-totp-secret="${escapeHtml(b.text)}" class="preview-row">
            <span style="font-size:0.65rem; color:var(--text-muted); opacity:0.7; text-transform:uppercase; font-weight:600; letter-spacing:0.05em;">
              ${escapeHtml(b.label || 'LIVE 2FA')} <span class="totp-sec-countdown">(${td ? td.secondsLeft : 30}s)</span>
            </span>
            <div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem; margin-top:0.15rem;">
              <span class="totp-code-display" style="font-family:var(--font-mono); font-size:1.2rem; color:var(--text-light); font-weight:600; letter-spacing:0.15em;">${td ? td.code : '------'}</span>
              <button type="button" class="btn-icon btn-copy-totp-val" data-val="${td ? td.rawCode : ''}" title="Copy 2FA Code" style="background:transparent; border:none; color:var(--text-muted);"><i class="fa-regular fa-copy"></i></button>
            </div>
          </div>
        `);
        continue;
      }
      if (b.text) {
        parts.push(`<div class="notion-preview-p ${colorCls}">${formatRichTextWithMentions(b.text, isShared)}</div>`);
      }
    }
    return parts.join('');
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

  function renderPreviewBreadcrumbs(currentItem) {
    const navEl = document.getElementById('preview-breadcrumbs');
    if (!navEl) return;
    if (!state.previewHistory || state.previewHistory.length === 0) {
      navEl.classList.add('hidden');
      navEl.innerHTML = '';
      return;
    }

    let html = `
      <button type="button" class="breadcrumb-btn" data-crumb-vault="true" title="Back to Vault">
        <i class="fa-solid fa-vault"></i><span>Vault</span>
      </button>
    `;

    state.previewHistory.forEach((crumb, idx) => {
      html += `
        <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
        <button type="button" class="breadcrumb-btn" data-crumb-index="${idx}" title="${escapeHtml(crumb.title)}">
          <span>${escapeHtml(crumb.title)}</span>
        </button>
      `;
    });

    html += `
      <i class="fa-solid fa-chevron-right breadcrumb-sep"></i>
      <span class="breadcrumb-current">${escapeHtml(currentItem.title)}</span>
    `;

    navEl.innerHTML = html;
    navEl.classList.remove('hidden');

    navEl.querySelector('[data-crumb-vault]')?.addEventListener('click', () => {
      state.previewHistory = [];
      state.currentPreviewId = null;
      switchView(DOM.viewVault);
    });

    navEl.querySelectorAll('[data-crumb-index]').forEach(btn => {
      btn.addEventListener('click', () => {
        const idx = parseInt(btn.dataset.crumbIndex, 10);
        const target = state.previewHistory[idx];
        if (!target) return;
        state.previewHistory = state.previewHistory.slice(0, idx);
        openPreviewModal(target.id, { fromBack: true });
      });
    });
  }

  // --- PREVIEW LOGIC (Inline Detail View) ---
  function cleanNotionTitle(str) {
    if (!str || typeof str !== 'string') return str || '';
    if (!str.includes('\\')) return str;
    let s = str;
    for (let i = 0; i < 4; i++) {
      const next = s
        .replace(/\\(?:text|textbf|textit|textsf|texttt|mathrm|mathbf|bf|it|sf)\{([^{}]*)\}/gi, '$1')
        .replace(/\\color\{[^{}]*\}/gi, '')
        .replace(/\\(?:colorbox|fcolorbox)\{[^{}]*\}\{([^{}]*)\}/gi, '$1');
      if (next === s) break;
      s = next;
    }
    return s.trim() || str;
  }

  function getNotionPillClass(val = '', propDef = null) {
    const s = String(val || '').trim().toLowerCase();
    if (!s) return 'notion-pill-gray';
    if (propDef && Array.isArray(propDef.options)) {
      const opt = propDef.options.find(o => String(o.name || '').trim().toLowerCase() === s);
      if (opt && opt.color) {
        const c = String(opt.color).toLowerCase();
        if (c === 'default' || c === 'gray') return 'notion-pill-gray';
        if (['brown', 'orange', 'yellow', 'green', 'blue', 'purple', 'pink', 'red'].includes(c)) {
          return `notion-pill-${c}`;
        }
      }
    }
    if (/^(not started|new|unassigned|none|todo|backlog)$/.test(s)) return 'notion-pill-gray';
    if (/^(done|complete|completed|mastered|active|yes|paid|pass|verified|live|biology)$/.test(s)) return 'notion-pill-green';
    if (/^(in progress|progress|studying|review|planned|ongoing|doing|archived|chemistry)$/.test(s)) return 'notion-pill-blue';
    if (/^(physics)$/.test(s)) return 'notion-pill-purple';
    if (/^(high|urgent|overdue|no|fail|failed|blocked|error|hard)$/.test(s)) return 'notion-pill-red';
    if (/^(medium|pending|wait|waiting|paused)$/.test(s)) return 'notion-pill-orange';
    if (/^(easy|to do|later|draft|note|next)$/.test(s)) return 'notion-pill-yellow';
    const pal = ['gray', 'brown', 'orange', 'yellow', 'green', 'blue', 'purple', 'pink', 'red'];
    let h = 0;
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) % 997;
    return `notion-pill-${pal[h % pal.length]}`;
  }

  function sortNotionRowsSmart(rows, schemaCols, sortState = null) {
    const arr = Array.isArray(rows) ? [...rows] : [];
    if (arr.length <= 1) return arr;

    const getValForCol = (item, colKey) => {
      if (colKey === '__name__') return cleanNotionTitle(item.title || '').trim();
      const sc = (schemaCols || []).find(c => String(c.name || '').toLowerCase() === String(colKey || '').toLowerCase());
      const cf = Array.isArray(item.customFields) ? item.customFields.find(f => String(f.label || '').toLowerCase() === String(colKey || '').toLowerCase()) : null;
      if (cf) return String(cf.value || '').trim();
      if (sc && sc.key) return String(item[sc.key] || '').trim();
      return '';
    };

    if (sortState && sortState.col) {
      const dir = sortState.dir === 'desc' ? -1 : 1;
      const sc = (schemaCols || []).find(c => String(c.name || '').toLowerCase() === String(sortState.col).toLowerCase());
      return arr.sort((a, b) => {
        const va = getValForCol(a, sortState.col);
        const vb = getValForCol(b, sortState.col);
        if (!va && !vb) return 0;
        if (!va) return 1;
        if (!vb) return -1;
        if (sc && sc.type === 'number') {
          const na = parseFloat(va.replace(/[^\d.-]/g, ''));
          const nb = parseFloat(vb.replace(/[^\d.-]/g, ''));
          if (!isNaN(na) && !isNaN(nb)) return (na - nb) * dir;
        }
        return va.localeCompare(vb, undefined, { numeric: true, sensitivity: 'base' }) * dir;
      });
    }

    // Smart natural Notion order when DB titles represent numbered chapters, months, weeks, days, or times
    const monthRank = { january: 1, february: 2, march: 3, april: 4, may: 5, june: 6, july: 7, august: 8, september: 9, october: 10, november: 11, december: 12 };
    const dayRank = { monday: 1, tuesday: 2, wednesday: 3, thursday: 4, friday: 5, saturday: 6, sunday: 7 };
    let numCount = 0, monthCount = 0, dayCount = 0, timeCount = 0, weekCount = 0;
    const sample = arr.slice(0, 25);
    sample.forEach(r => {
      const t = cleanNotionTitle(r.title || '').trim();
      const tl = t.toLowerCase();
      if (/^\d+\s*[\.\)\-:]/.test(t)) numCount++;
      if (monthRank[tl]) monthCount++;
      if (dayRank[tl]) dayCount++;
      if (/^week\s*\d+$/i.test(tl)) weekCount++;
      if (/^\d{1,2}:\d{2}$/.test(t)) timeCount++;
    });
    const half = Math.max(2, Math.floor(sample.length * 0.5));
    if (monthCount >= half) {
      return arr.sort((a, b) => (monthRank[cleanNotionTitle(a.title || '').trim().toLowerCase()] || 99) - (monthRank[cleanNotionTitle(b.title || '').trim().toLowerCase()] || 99));
    }
    if (dayCount >= half) {
      return arr.sort((a, b) => (dayRank[cleanNotionTitle(a.title || '').trim().toLowerCase()] || 99) - (dayRank[cleanNotionTitle(b.title || '').trim().toLowerCase()] || 99));
    }
    if (timeCount >= half) {
      const toMin = (s) => {
        const m = String(s || '').trim().match(/^(\d{1,2}):(\d{2})$/);
        if (!m) return 9999;
        let h = parseInt(m[1], 10);
        if (h < 5) h += 24;
        return h * 60 + parseInt(m[2], 10);
      };
      return arr.sort((a, b) => toMin(cleanNotionTitle(a.title || '')) - toMin(cleanNotionTitle(b.title || '')));
    }
    if (numCount >= half || weekCount >= half) {
      return arr.sort((a, b) => cleanNotionTitle(a.title || '').trim().localeCompare(cleanNotionTitle(b.title || '').trim(), undefined, { numeric: true, sensitivity: 'base' }));
    }
    return arr;
  }

  function updateVaultItemCustomProp(item, propName, nextVal, propType = '', scKey = '') {
    if (!item) return;
    if (scKey && ['username', 'email', 'mobile', 'password', 'url', 'pin'].includes(scKey)) {
      item[scKey] = nextVal;
    } else {
      if (!Array.isArray(item.customFields)) item.customFields = [];
      const cf = item.customFields.find(f => String(f.label || '').toLowerCase() === String(propName || '').toLowerCase());
      if (cf) {
        cf.value = nextVal;
        if (propType && !cf.type) cf.type = propType;
      } else {
        item.customFields.push({ label: propName, value: nextVal, type: propType || 'text', isSecret: false });
      }
    }
    item.updatedAt = Date.now();
    if (notionState.editingId && String(notionState.editingId) === String(item.id)) {
      const matchP = notionState.properties.find(p => String(p.label || '').toLowerCase() === String(propName || '').toLowerCase());
      if (matchP) {
        matchP.value = nextVal;
        renderNotionProperties();
      }
    }
    saveLocalData();
  }

  function openNotionOptionPopover({ anchorEl, propDef, currentVal = '', isMulti = false, existingRowValues = [], onSelect }) {
    const pop = document.getElementById('notion-option-popover');
    if (!pop || !anchorEl) return;
    closeAllNotionPopovers('notion-option-popover');

    const map = new Map();
    const addOpt = (name, color = '') => {
      const clean = String(name || '').trim();
      if (!clean) return;
      const k = clean.toLowerCase();
      if (!map.has(k)) map.set(k, { name: clean, color });
    };

    if (propDef && Array.isArray(propDef.options)) {
      propDef.options.forEach(o => addOpt(o.name, o.color));
    }
    if (propDef && propDef.type === 'status' && map.size === 0) {
      addOpt('Not started', 'default');
      addOpt('In progress', 'blue');
      addOpt('Done', 'green');
    }
    (existingRowValues || []).forEach(raw => {
      String(raw || '').split(/,\s*/).forEach(part => addOpt(part));
    });

    const selectedSet = new Set(
      String(currentVal || '').split(/,\s*/).map(s => s.trim().toLowerCase()).filter(Boolean)
    );

    const renderOpts = (query = '') => {
      const q = query.trim().toLowerCase();
      const opts = Array.from(map.values()).filter(o => !q || o.name.toLowerCase().includes(q));
      const listHtml = opts.map(o => {
        const isSel = selectedSet.has(o.name.toLowerCase());
        const pillCls = getNotionPillClass(o.name, propDef || (o.color ? { options: [o] } : null));
        return `
          <button type="button" class="notion-opt-item ${isSel ? 'active' : ''}" data-opt-val="${escapeHtml(o.name)}">
            <span class="notion-pill ${pillCls}">${escapeHtml(o.name)}</span>
            ${isSel ? '<i class="fa-solid fa-check" style="font-size:0.7rem; color:var(--accent-purple);"></i>' : ''}
          </button>
        `;
      }).join('');

      const canCreate = query.trim() && !Array.from(map.keys()).includes(q);
      const listEl = pop.querySelector('.notion-opt-list');
      if (listEl) {
        listEl.innerHTML = listHtml +
          (canCreate ? `<button type="button" class="notion-opt-item" data-create-val="${escapeHtml(query.trim())}"><span style="color:var(--text-muted);">Create</span> <span class="notion-pill ${getNotionPillClass(query.trim(), propDef)}">${escapeHtml(query.trim())}</span></button>` : '') +
          (selectedSet.size > 0 ? `<button type="button" class="notion-opt-item" data-clear-opt="1" style="color:var(--text-dim); margin-top:4px; border-top:1px solid rgba(255,255,255,0.06);"><i class="fa-solid fa-eraser"></i> Clear selection</button>` : '');

        listEl.querySelectorAll('[data-opt-val], [data-create-val]').forEach(btn => {
          btn.addEventListener('click', (e) => {
            e.stopPropagation();
            const val = btn.dataset.optVal || btn.dataset.createVal;
            if (!val) return;
            addOpt(val);
            if (isMulti) {
              const k = val.toLowerCase();
              if (selectedSet.has(k)) selectedSet.delete(k);
              else selectedSet.add(k);
              const nextStr = Array.from(map.values()).filter(o => selectedSet.has(o.name.toLowerCase())).map(o => o.name).join(', ');
              if (onSelect) onSelect(nextStr);
              renderOpts(pop.querySelector('.notion-opt-search')?.value || '');
            } else {
              if (onSelect) onSelect(val);
              pop.classList.add('hidden');
            }
          });
        });
        listEl.querySelector('[data-clear-opt]')?.addEventListener('click', (e) => {
          e.stopPropagation();
          selectedSet.clear();
          if (onSelect) onSelect('');
          pop.classList.add('hidden');
        });
      }
    };

    pop.innerHTML = `
      <input type="text" class="notion-pop-search notion-opt-search" placeholder="Search or add option...">
      <div class="notion-opt-list"></div>
    `;
    renderOpts('');
    const inp = pop.querySelector('.notion-opt-search');
    inp?.addEventListener('click', e => e.stopPropagation());
    inp?.addEventListener('input', () => renderOpts(inp.value));
    inp?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && inp.value.trim()) {
        e.preventDefault();
        const firstBtn = pop.querySelector('.notion-opt-list [data-opt-val], .notion-opt-list [data-create-val]');
        if (firstBtn) firstBtn.click();
      } else if (e.key === 'Escape') {
        pop.classList.add('hidden');
      }
    });

    pop.classList.remove('hidden');
    positionNotionPopover(pop, anchorEl, { width: 225, maxHeight: 300 });
    setTimeout(() => inp?.focus({ preventScroll: true }), 20);
  }

  function formatNotionInlineRichText(rawText, isShared = false) {
    if (!rawText) return '';
    const tokens = [];
    const putToken = (html) => {
      const idx = tokens.length;
      tokens.push(html);
      return `\u0001NTK${idx}\u0002`;
    };

    let work = String(rawText);

    // 1. Protect @[[Title|id]] mentions first
    work = work.replace(/@\[\[([^|\]]+)\|([^\]]+)\]\]/g, (m, label, id) => {
      const target = (state.vaultItems || []).find(v => String(v.id) === String(id) && !v.deleted);
      const displayTitle = target ? target.title : label;
      if (isShared || !target) {
        return putToken(`<span class="mention-link-chip readonly">@${escapeHtml(displayTitle)}</span>`);
      }
      return putToken(`<button type="button" class="mention-link-chip" data-mention-id="${escapeHtml(target.id)}" title="Open ${escapeHtml(target.title)}"><span style="opacity:0.75;">@</span><span>${escapeHtml(displayTitle)}</span></button>`);
    });

    // 2. Protect inline code `...`
    work = work.replace(/`([^`\n]+)`/g, (m, code) => putToken(`<code class="notion-inline-code">${escapeHtml(code)}</code>`));

    // 3. Protect markdown links [label](https://...)
    work = work.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/gi, (m, label, url) => {
      const safeUrl = url.replace(/"/g, '&quot;');
      return putToken(`<a href="${safeUrl}" target="_blank" rel="noopener noreferrer" class="notion-inline-link">${escapeHtml(label)}</a>`);
    });

    // Escape remaining plain text safely
    work = escapeHtml(work);

    // 4. Notion colors & underline {color:blue}...{/color}, {u}...{/u}
    work = work.replace(/\{color:(gray|brown|orange|yellow|green|blue|purple|pink|red)\}([\s\S]*?)\{\/color\}/gi,
      (m, c, inner) => `<span class="notion-color-txt-${c.toLowerCase()}">${inner}</span>`);
    work = work.replace(/\{u\}([\s\S]*?)\{\/u\}/gi, '<u>$1</u>');

    // 5. Bold, Italic, Strike, Highlight, Inline Math ($V_{max}$)
    work = work.replace(/\*\*([^\n*][\s\S]*?)\*\*/g, '<strong>$1</strong>');
    work = work.replace(/(^|[^\*])\*([^\n*]+?)\*(?!\*)/g, '$1<em>$2</em>');
    work = work.replace(/~~([^\n~][\s\S]*?)~~/g, '<s>$1</s>');
    work = work.replace(/==([^\n=][\s\S]*?)==/g, '<mark class="notion-highlight-chip">$1</mark>');
    work = work.replace(/\$([A-Za-z][^$\n]{0,42})\$/g, (m, expr) => {
      const pretty = expr.replace(/\_\{([^{}]+)\}/g, '$1').replace(/\^\{([^{}]+)\}/g, '^$1');
      return `<span class="notion-inline-math">${pretty}</span>`;
    });

    // 6. Auto-link bare URLs
    work = work.replace(/(https?:\/\/[^\s<>"'\u0001\u0002]+)/gi, (u) => {
      return `<a href="${u}" target="_blank" rel="noopener noreferrer" class="notion-inline-link">${u}</a>`;
    });

    // 7. Restore protected inline tokens
    work = work.replace(/\u0001NTK(\d+)\u0002/g, (m, i) => tokens[Number(i)] || '');
    return work;
  }

  async function openPreviewModal(id, opts = {}) {
    const item = state.vaultItems.find(i => i.id === id);
    if (!item) return;

    if (!opts.pushHistory && !opts.fromBack) {
      state.previewHistory = [];
    } else if (opts.pushHistory && state.currentPreviewId && state.currentPreviewId !== item.id) {
      const prevItem = state.vaultItems.find(i => i.id === state.currentPreviewId);
      if (prevItem) {
        const existingIdx = state.previewHistory.findIndex(h => h.id === prevItem.id);
        if (existingIdx !== -1) {
          state.previewHistory = state.previewHistory.slice(0, existingIdx);
        }
        state.previewHistory.push({ id: prevItem.id, title: prevItem.title });
        if (state.previewHistory.length > 8) state.previewHistory.shift();
      }
    }
    state.currentPreviewId = item.id;

    // Unified Notion Page flow: opening any item renders live interactive page directly
    if (DOM.viewItemEdit) {
      openEditModal(item.id, opts);
      return;
    }

    const iconEl = document.getElementById('preview-icon');
    const titleEl = document.getElementById('preview-title');
    const catBadge = document.getElementById('preview-cat-badge');
    const contentEl = document.getElementById('preview-body-content');
    const editBtn = document.getElementById('btn-preview-edit');
    const backBtn = document.getElementById('btn-preview-back');
    const coverEl = document.getElementById('preview-cover-banner');
    const sheetEl = document.getElementById('notion-preview-sheet');
    const favBtn = document.getElementById('btn-preview-favorite');

    renderPreviewBreadcrumbs(item);

    if (coverEl) {
      if (item.cover) {
        coverEl.className = `notion-cover-banner notion-preview-cover ${escapeHtml(item.cover)}`;
      } else {
        coverEl.className = 'notion-cover-banner notion-preview-cover hidden';
      }
    }

    if (sheetEl) {
      sheetEl.classList.toggle('is-full-width', !!item.fullWidth);
      sheetEl.classList.toggle('notion-font-serif', item.fontStyle === 'serif');
      sheetEl.classList.toggle('notion-font-mono', item.fontStyle === 'mono');
      sheetEl.classList.toggle('notion-small-text', !!item.smallText);
    }

    if (favBtn) {
      favBtn.innerHTML = item.favorite
        ? '<i class="fa-solid fa-star" style="color:#f59e0b;"></i>'
        : '<i class="fa-regular fa-star"></i>';
      favBtn.onclick = async () => {
        await toggleFavorite(item.id);
        favBtn.innerHTML = item.favorite
          ? '<i class="fa-solid fa-star" style="color:#f59e0b;"></i>'
          : '<i class="fa-regular fa-star"></i>';
      };
    }

    let iconHtml = getIconHtml(item);
    if (iconEl) iconEl.innerHTML = iconHtml;

    if (titleEl) titleEl.textContent = item.title;
    if (catBadge) catBadge.textContent = getItemCategoryDisplayName(item.type).toUpperCase();

    if (contentEl) {
      contentEl.innerHTML = await generateItemPreviewHtml(item);
      bindPreviewActionListeners(contentEl);
    }

    if (editBtn) {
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
        if (state.previewHistory && state.previewHistory.length > 0) {
          const prev = state.previewHistory.pop();
          openPreviewModal(prev.id, { fromBack: true });
        } else {
          state.currentPreviewId = null;
          switchView(DOM.viewVault);
        }
      };
    }

    switchView(DOM.viewPreview);
    const scroller = document.querySelector('.content-scroll');
    if (scroller) scroller.scrollTop = 0;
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
            i.updatedAt = new Date().toISOString();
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
          i.updatedAt = new Date().toISOString();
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
        const allArchived = selectedItems.every(i => i.archived);
        const targetArchiveState = !allArchived;
        selectedItems.forEach(i => {
          i.archived = targetArchiveState;
          i.updatedAt = new Date().toISOString();
        });
        showToast(targetArchiveState ? `Archived ${selectedItems.length} item(s)` : `Unarchived ${selectedItems.length} item(s)`, 'success');
        state.selectedItemIds.clear();
        renderVault();
        await saveVaultToGitHub();
      });
    }

    if (btnTrash) {
      btnTrash.addEventListener('click', async () => {
        if (!state.selectedItemIds || state.selectedItemIds.size === 0) return;
        const isTrashView = state.currentCategory === 'trash';
        if (isTrashView) {
          if (!confirm(`Permanently delete ${state.selectedItemIds.size} item(s)? This cannot be undone.`)) return;
          state.vaultItems = state.vaultItems.filter(i => !state.selectedItemIds.has(i.id));
          showToast('Items permanently deleted', 'info');
        } else {
          state.vaultItems.forEach(i => {
            if (state.selectedItemIds.has(i.id)) {
              i.deleted = true;
              i.deletedAt = new Date().toISOString();
              i.updatedAt = Date.now();
            }
          });
          showToast('Items moved to Trash', 'success');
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
            <i class="${formatIconClass(cat.icon || 'fa-folder')}" style="color:${cat.color || 'var(--text-muted)'};"></i>
            <span>${escapeHtml(cat.name)}</span>
          </button>
        `).join('');

        moveFlyout.querySelectorAll('.bulk-move-item').forEach(b => {
          b.addEventListener('click', async (evt) => {
            evt.stopPropagation();
            const targetCat = b.dataset.cat;
            state.vaultItems.forEach(i => {
              if (state.selectedItemIds.has(i.id)) {
                i.type = targetCat;
                i.updatedAt = new Date().toISOString();
              }
            });
            moveFlyout.classList.add('hidden');
            showToast(`Moved ${state.selectedItemIds.size} item(s)`, 'success');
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
      if (DOM.emptyState) DOM.emptyState.classList.remove('hidden');
      return;
    }

    DOM.itemsContainer.classList.remove('hidden');
    if (DOM.emptyState) DOM.emptyState.classList.add('hidden');

    DOM.itemsContainer.classList.remove('list-view', 'table-view');
    if (state.currentViewMode === 'list') {
      DOM.itemsContainer.classList.add('list-view');
    } else if (state.currentViewMode === 'table') {
      DOM.itemsContainer.classList.add('table-view');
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
        margin-bottom: 0.5rem;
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
      const activeDbCat = (state.customCategories || []).find(c => String(c.id) === String(state.currentCategory));
      const schemaCols = (activeDbCat && Array.isArray(activeDbCat.schemaProps) && activeDbCat.schemaProps.length > 0)
        ? activeDbCat.schemaProps.slice(0, 8)
        : null;
      const limit = Math.max(200, state.vaultRenderLimit || 200);
      const sortedTableItems = sortNotionRowsSmart(items, schemaCols, state.vaultTableSort);
      const visibleRows = sortedTableItems.slice(0, limit);

      const getTablePropCell = (it, propDef) => {
        const cf = Array.isArray(it.customFields) ? it.customFields.find(f => String(f.label || '').toLowerCase() === String(propDef.name || '').toLowerCase()) : null;
        const val = cf ? cf.value : (it[propDef.key] || '');
        const isSecretProp = !!(cf?.isSecret || propDef.isSecret || /password|pin|cvv|secret|token|key/i.test(propDef.name || ''));
        if (propDef.type === 'checkbox') {
          const isChecked = /^(yes|true|1|done|✓)$/i.test(String(val || '').trim());
          return `<input type="checkbox" class="notion-todo-checkbox btn-tbl-chk" data-item-id="${escapeHtml(it.id)}" data-prop="${escapeHtml(propDef.name)}" ${isChecked ? 'checked' : ''} style="margin:0;">`;
        }
        if (['select', 'status', 'multi_select'].includes(propDef.type)) {
          const vals = String(val || '').split(/,\s*/).filter(Boolean).slice(0, 3);
          const chips = vals.length > 0
            ? vals.map(v => `<span class="notion-pill ${getNotionPillClass(v, propDef)}">${escapeHtml(v)}</span>`).join(' ')
            : `<span style="color:var(--text-dim); font-size:0.74rem;">Set...</span>`;
          return `<button type="button" class="notion-pill-btn btn-tbl-opt" data-item-id="${escapeHtml(it.id)}" data-prop="${escapeHtml(propDef.name)}" data-ptype="${escapeHtml(propDef.type)}" style="background:transparent; padding:1px 0; display:inline-flex; flex-wrap:wrap; gap:0.25rem;" title="Click to change ${escapeHtml(propDef.name)}">${chips}</button>`;
        }
        if (!val) return '<span style="color:var(--text-dim);">—</span>';
        if (propDef.type === 'relation') {
          const relParts = String(val).split(/,\s*/).filter(Boolean).slice(0, 3);
          const chips = relParts.map(rp => {
            const linkedTarget = (Array.isArray(it.linkedIds) ? it.linkedIds : []).map(lid => state.vaultItems.find(v => String(v.id) === String(lid))).find(v => v && String(v.title || '').trim().toLowerCase() === rp.toLowerCase()) ||
              state.vaultItems.find(v => !v.deleted && String(v.title || '').trim().toLowerCase() === rp.toLowerCase());
            if (linkedTarget) {
              return `<button type="button" class="mention-link-chip btn-tbl-rel" data-rel-id="${escapeHtml(linkedTarget.id)}" title="Open ${escapeHtml(linkedTarget.title)}">${escapeHtml(rp)}</button>`;
            }
            return `<span class="notion-pill notion-pill-gray">${escapeHtml(rp)}</span>`;
          }).join(' ');
          return `<div style="display:flex; align-items:center; flex-wrap:wrap; gap:0.25rem;">${chips}</div>`;
        }
        if (isSecretProp) {
          return `
            <div style="display:flex; align-items:center; justify-content:space-between; gap:0.3rem;">
              <span class="notion-tbl-sec" style="font-family:var(--font-mono);">••••••••</span>
              <span class="notion-db-cell-hover-acts">
                <button type="button" class="notion-db-action-btn btn-tbl-copy" data-val="${escapeHtml(val)}" title="Copy secret"><i class="fa-regular fa-copy"></i></button>
              </span>
            </div>
          `;
        }
        return `
          <div style="display:flex; align-items:center; justify-content:space-between; gap:0.3rem;">
            <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:190px;">${escapeHtml(String(val).slice(0, 60))}</span>
            <span class="notion-db-cell-hover-acts">
              <button type="button" class="notion-db-action-btn btn-tbl-copy" data-val="${escapeHtml(val)}" title="Copy"><i class="fa-regular fa-copy"></i></button>
            </span>
          </div>
        `;
      };

      const sortArrow = (k) => (state.vaultTableSort?.col === k ? `<span class="notion-sort-arrow">${state.vaultTableSort.dir === 'desc' ? '↓' : '↑'}</span>` : '');
      const wrap = document.createElement('div');
      wrap.className = 'notion-db-table-wrap';
      wrap.innerHTML = `
        <table class="notion-db-table">
          <thead>
            <tr>
              <th class="notion-db-sort-th" data-tbl-sort="__name__"><i class="fa-solid fa-font" style="margin-right:0.35rem;"></i>Name${sortArrow('__name__')}</th>
              ${schemaCols ? schemaCols.map(c => `<th class="notion-db-sort-th" data-tbl-sort="${escapeHtml(c.name)}">${escapeHtml(c.name)}${sortArrow(c.name)}</th>`).join('') : `
                <th><i class="fa-regular fa-folder" style="margin-right:0.35rem;"></i>Category</th>
                <th><i class="fa-regular fa-user" style="margin-right:0.35rem;"></i>Account / Info</th>
                <th><i class="fa-solid fa-key" style="margin-right:0.35rem;"></i>Secret</th>
                <th><i class="fa-solid fa-tags" style="margin-right:0.35rem;"></i>Tags</th>
                <th><i class="fa-regular fa-clock" style="margin-right:0.35rem;"></i>Updated</th>
              `}
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${visibleRows.map(it => {
              const catLabel = getItemCategoryDisplayName(it.type);
              const accountVal = [it.username, it.email, it.mobile, it.bankname, it.cardnumber].filter(Boolean)[0] ||
                (Array.isArray(it.blocks) && it.blocks.find(b => b && b.text)?.text) || '—';
              const secVal = it.password || it.pin || it.cvv || (Array.isArray(it.customFields) && it.customFields.find(f => f.isSecret && f.value)?.value) || '';
              const tagsStr = Array.isArray(it.tags) && it.tags.length > 0
                ? it.tags.slice(0, 3).map(t => `<span class="notion-pill ${getNotionPillClass(t)}">${escapeHtml(t)}</span>`).join(' ')
                : '<span style="color:var(--text-dim);">—</span>';
              return `
                <tr class="notion-db-row" data-table-id="${escapeHtml(it.id)}">
                  <td>
                    <div class="notion-db-name-wrap">
                      <div class="notion-db-name-cell">
                        <span class="notion-db-mini-icon">${getIconHtml(it)}</span>
                        <span>${escapeHtml(it.title || 'Untitled')}</span>
                        ${it.favorite ? '<i class="fa-solid fa-star" style="color:var(--accent-yellow); font-size:0.75rem;"></i>' : ''}
                      </div>
                      <button type="button" class="notion-db-open-pill btn-tbl-open" data-id="${escapeHtml(it.id)}" title="Open in Side Peek / Page">
                        <i class="fa-solid fa-up-right-and-down-left-from-center"></i> Open
                      </button>
                    </div>
                  </td>
                  ${schemaCols ? schemaCols.map(col => `<td>${getTablePropCell(it, col)}</td>`).join('') : `
                    <td><span class="preview-cat-badge">${escapeHtml(catLabel)}</span></td>
                    <td style="max-width:190px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(String(accountVal).slice(0, 48))}</td>
                    <td>
                      ${secVal ? `<span class="notion-tbl-sec" style="font-family:var(--font-mono);">••••••••</span>` : '<span style="color:var(--text-dim);">—</span>'}
                    </td>
                    <td>${tagsStr}</td>
                    <td style="white-space:nowrap; color:var(--text-muted); font-size:0.78rem;">${formatDate(it.updatedAt)}</td>
                  `}
                  <td style="white-space:nowrap;">
                    <div class="notion-db-cell-hover-acts" style="display:flex; gap:0.25rem;">
                      ${secVal ? `<button type="button" class="notion-db-action-btn btn-tbl-copy" data-val="${escapeHtml(secVal)}" title="Copy secret"><i class="fa-regular fa-copy"></i></button>` : ''}
                      <button type="button" class="notion-db-action-btn btn-tbl-edit" data-id="${escapeHtml(it.id)}" title="Open Page"><i class="fa-solid fa-pen"></i></button>
                    </div>
                  </td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
        <button type="button" class="notion-db-new-row-btn" id="btn-db-new-row">
          <i class="fa-solid fa-plus"></i> New page
        </button>
      `;
      wrap.querySelectorAll('.notion-db-row').forEach(tr => {
        tr.addEventListener('click', (e) => {
          if (e.target.closest('button')) return;
          openPreviewModal(tr.dataset.tableId);
        });
      });
      wrap.querySelectorAll('.btn-tbl-open, .btn-tbl-edit').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          openPreviewModal(b.dataset.id);
        });
      });
      wrap.querySelectorAll('.btn-tbl-copy').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          copyToClipboard(b.dataset.val, 'Copied to clipboard!', b);
        });
      });
      wrap.querySelector('#btn-db-new-row')?.addEventListener('click', () => {
        openAddModal();
      });
      wrap.querySelectorAll('[data-tbl-sort]').forEach(th => {
        th.addEventListener('click', (e) => {
          e.stopPropagation();
          const col = th.dataset.tblSort;
          if (!state.vaultTableSort || state.vaultTableSort.col !== col) {
            state.vaultTableSort = { col, dir: 'asc' };
          } else if (state.vaultTableSort.dir === 'asc') {
            state.vaultTableSort = { col, dir: 'desc' };
          } else {
            state.vaultTableSort = null;
          }
          renderVault();
        });
      });
      wrap.querySelectorAll('.btn-tbl-chk').forEach(chk => {
        chk.addEventListener('click', e => e.stopPropagation());
        chk.addEventListener('change', () => {
          const item = state.vaultItems.find(v => String(v.id) === String(chk.dataset.itemId));
          if (!item) return;
          updateVaultItemCustomProp(item, chk.dataset.prop, chk.checked ? 'Yes' : '', 'checkbox');
          showToast(chk.checked ? 'Checked' : 'Unchecked', 'info');
        });
      });
      wrap.querySelectorAll('.btn-tbl-opt').forEach(optBtn => {
        optBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          const item = state.vaultItems.find(v => String(v.id) === String(optBtn.dataset.itemId));
          const propName = optBtn.dataset.prop;
          if (!item || !propName) return;
          const propDef = activeDbCat?.schemaProps?.find(s => String(s.name || '').toLowerCase() === propName.toLowerCase()) || { name: propName, type: optBtn.dataset.ptype || 'select' };
          const cf = Array.isArray(item.customFields) ? item.customFields.find(f => String(f.label || '').toLowerCase() === propName.toLowerCase()) : null;
          const curVal = cf ? cf.value : '';
          const existingVals = items.map(it => {
            const c = Array.isArray(it.customFields) ? it.customFields.find(f => String(f.label || '').toLowerCase() === propName.toLowerCase()) : null;
            return c ? c.value : '';
          }).filter(Boolean);
          openNotionOptionPopover({
            anchorEl: optBtn,
            propDef,
            currentVal: curVal,
            isMulti: propDef.type === 'multi_select',
            existingRowValues: existingVals,
            onSelect: (nextVal) => {
              updateVaultItemCustomProp(item, propName, nextVal, propDef.type);
              renderVault();
            }
          });
        });
      });
      wrap.querySelectorAll('.btn-tbl-rel').forEach(relBtn => {
        relBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          if (relBtn.dataset.relId) openPreviewModal(relBtn.dataset.relId, { pushHistory: true });
        });
      });
      fragment.appendChild(wrap);
      if (items.length > visibleRows.length) {
        const moreBtn = document.createElement('button');
        moreBtn.type = 'button';
        moreBtn.className = 'btn btn-outline';
        moreBtn.style.cssText = 'margin:0.85rem auto; display:block;';
        moreBtn.textContent = `Load more rows (${items.length - visibleRows.length} remaining)`;
        moreBtn.addEventListener('click', () => {
          state.vaultRenderLimit = (state.vaultRenderLimit || 200) + 200;
          renderVault();
        });
        fragment.appendChild(moreBtn);
      }
      DOM.itemsContainer.appendChild(fragment);
      return;
    }

    const limit = Math.max(120, state.vaultRenderLimit || 120);
    const visibleItems = items.slice(0, limit);
    const cards = await Promise.all(visibleItems.map(item => createItemCard(item)));
    cards.forEach(card => fragment.appendChild(card));
    if (items.length > visibleItems.length) {
      const moreWrap = document.createElement('div');
      moreWrap.style.cssText = 'grid-column:1/-1; display:flex; justify-content:center; padding:1rem 0;';
      moreWrap.innerHTML = `<button type="button" class="btn btn-outline" id="btn-load-more-cards">Show more (${items.length - visibleItems.length} remaining of ${items.length})</button>`;
      moreWrap.querySelector('#btn-load-more-cards').addEventListener('click', () => {
        state.vaultRenderLimit = (state.vaultRenderLimit || 120) + 120;
        renderVault();
      });
      fragment.appendChild(moreWrap);
    }
    DOM.itemsContainer.appendChild(fragment);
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

    let subText = [item.username, item.email].filter(Boolean).join(' • ') || item.cardnumber || item.accountno || item.bankname || (item.type === 'note' ? 'Notion Page' : 'Secure Item');
    let displayPass = item.password ? '••••••••••••' : (item.cvv ? '•••' : (item.pin ? '••••' : (item.type === 'note' ? 'Empty Notion Page' : 'Encrypted Data')));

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

    let tagsHtml = '';
    if (item.tags && item.tags.length > 0) {
      tagsHtml = `<div style="display:flex; flex-wrap:wrap; gap:0.25rem; margin-top:0.2rem;">` +
        item.tags.map(t => `<span class="tag-badge ${state.selectedTag === t ? 'active' : ''}" data-tag="${escapeHtml(t)}">#${escapeHtml(t)}</span>`).join('') +
        `</div>`;
    }


    const isLoginOrCustom = (item.type === 'login' || !['card', 'bank', 'note'].includes(item.type));
    const linkCount = getItemTotalLinksCount(item);

    card.innerHTML = `
      ${item.cover ? `<div class="item-card-cover-strip ${escapeHtml(item.cover)}"></div>` : ''}
      <div class="item-header">
        <div class="item-card-checkbox" title="Select Item">
          <i class="fa-solid fa-check"></i>
        </div>
        <div class="item-favicon" style="cursor:pointer;" title="Click to View Details">${iconHtml}</div>
        <div class="item-title-block" style="cursor:pointer;" title="Click to View Details">
          <div class="item-title" style="display:flex; align-items:center; gap:0.35rem;">
            <span>${escapeHtml(item.title)}</span>
            ${item.favorite ? '<i class="fa-solid fa-star" style="color:var(--accent-yellow); font-size:0.85rem;" title="Pinned"></i>' : ''}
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
                <button type="button" class="dropdown-item btn-manage-labels">
                  <i class="fa-solid fa-tags"></i>
                  <span>Manage Labels</span>
                </button>
                <button type="button" class="dropdown-item btn-edit">
                  <i class="fa-solid fa-pen-to-square"></i>
                  <span>Edit Item</span>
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
              <button type="button" class="btn-icon btn-copy-pass" data-id="${item.id}" title="Copy Code">
                <i class="fa-regular fa-copy"></i>
              </button>
            ` : ''}
            ${(isLoginOrCustom || item.url) && item.url ? `
              <a href="${escapeHtml(item.url)}" target="_blank" class="btn-icon" title="Open Link" onclick="event.stopPropagation();">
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
          ${linkCount > 0 ? `<span class="card-link-count" title="${linkCount} linked item(s) / backlink(s)"><i class="fa-solid fa-link"></i> ${linkCount}</span>` : ''}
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

    card.querySelectorAll('.tag-badge').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const tag = btn.dataset.tag;
        state.selectedTag = state.selectedTag === tag ? null : tag;
        if (state.selectedTag) {
          sessionStorage.setItem('cipher_active_tag', state.selectedTag);
        } else {
          sessionStorage.removeItem('cipher_active_tag');
        }
        renderVault();
      });
    });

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

    const btnManageLabels = card.querySelector('.btn-manage-labels');
    if (btnManageLabels) {
      btnManageLabels.addEventListener('click', (e) => {
        e.stopPropagation();
        if (menuDropdown) menuDropdown.classList.add('hidden');
        openManageLabelsModal(item.id);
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
        window.open(btnLaunch.dataset.val, '_blank');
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
      if (item.title && item.title.includes('\\')) {
        item.title = cleanNotionTitle(item.title);
      }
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
        (Array.isArray(i.blocks) && i.blocks.some(b =>
          b && b.type !== 'password' && b.type !== 'secret' &&
          ((b.text && b.text.toLowerCase().includes(q)) || (b.body && b.body.toLowerCase().includes(q)))
        )) ||
        (i.notes && i.notes.toLowerCase().includes(q)) ||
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
        if (cat === 'all' && !state.searchQuery && !state.selectedTag) {
          const rank = (x) => (x.isDbRow ? 2 : (String(x.id || '').startsWith('notion_') ? 1 : 0));
          const rDiff = rank(a) - rank(b);
          if (rDiff !== 0) return rDiff;
        }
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
        DOM.sidebarTagsContainer.innerHTML = Array.from(tagSet).map(t => `
          <span class="tag-badge ${state.selectedTag === t ? 'active' : ''}" data-tag="${escapeHtml(t)}">#${escapeHtml(t)}</span>
        `).join('');

        DOM.sidebarTagsContainer.querySelectorAll('.tag-badge').forEach(b => {
          b.addEventListener('click', () => {
            const tag = b.dataset.tag;
            state.selectedTag = state.selectedTag === tag ? null : tag;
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

    all.forEach(item => {
      if (item.password && item.password.trim() !== '') {
        const st = Generator.calculateStrength(item.password);
        let isStale = false;
        if (item.type === 'login') {
          const pwdTime = item.passwordUpdatedAt || item.updatedAt || item.createdAt || Date.now();
          const daysOld = (Date.now() - pwdTime) / (1000 * 60 * 60 * 24);
          if (daysOld >= 30) isStale = true;
        }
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

    if (DOM.currentCatTitle) DOM.currentCatTitle.textContent = titleText;
    if (DOM.itemsCounter) DOM.itemsCounter.textContent = `${getFilteredAndSortedItems().length} items displayed`;

    if (DOM.viewVault && DOM.viewVault.classList.contains('active')) {
      document.querySelectorAll('.sidebar-nav .nav-item').forEach(b => {
        if (b.dataset.category) {
          b.classList.toggle('active', !state.selectedTag && b.dataset.category === state.currentCategory);
        } else {
          b.classList.remove('active');
        }
      });
    }

    if (DOM.sidebarFavoritesTree) {
      const favItems = notDeleted.filter(i => !i.archived && i.favorite).slice(0, 8);
      if (favItems.length === 0) {
        DOM.sidebarFavoritesTree.innerHTML = '';
      } else {
        DOM.sidebarFavoritesTree.innerHTML = favItems.map(fi => `
          <button type="button" class="sidebar-fav-page-btn" data-fav-id="${escapeHtml(fi.id)}" title="${escapeHtml(fi.title)}">
            <span class="sidebar-fav-page-icon">${getIconHtml(fi)}</span>
            <span class="sidebar-fav-page-title">${escapeHtml(fi.title || 'Untitled')}</span>
          </button>
        `).join('');
        DOM.sidebarFavoritesTree.querySelectorAll('.sidebar-fav-page-btn').forEach(btn => {
          btn.addEventListener('click', () => {
            openPreviewModal(btn.dataset.favId);
            if (typeof closeMobileMenu === 'function') closeMobileMenu();
          });
        });
      }
    }

    renderCustomCategoriesSidebar();
    renderSidebarNotionTree();
  }

  function openSidebarTreeNodeMenu(node, anchorEl) {
    const pop = DOM.notionSidebarMenu || document.getElementById('notion-sidebar-menu');
    if (!pop || !node) return;
    closeAllNotionPopovers('notion-sidebar-menu');
    pop.innerHTML = `
      <div class="notion-pop-header"><span>${escapeHtml(node.title || 'Untitled')}</span></div>
      <button type="button" class="notion-menu-item" data-sact="open"><span class="notion-menu-item-left"><i class="fa-regular fa-file-lines"></i><span>Open page</span></span></button>
      <button type="button" class="notion-menu-item" data-sact="rename"><span class="notion-menu-item-left"><i class="fa-solid fa-pen"></i><span>Rename</span></span></button>
      <button type="button" class="notion-menu-item" data-sact="subpage"><span class="notion-menu-item-left"><i class="fa-solid fa-plus"></i><span>Add sub-page</span></span></button>
      <button type="button" class="notion-menu-item" data-sact="fav"><span class="notion-menu-item-left"><i class="fa-${node.favorite ? 'solid' : 'regular'} fa-star" style="${node.favorite ? 'color:#f59e0b;' : ''}"></i><span>${node.favorite ? 'Remove from Favorites' : 'Add to Favorites'}</span></span></button>
      <button type="button" class="notion-menu-item" data-sact="dup"><span class="notion-menu-item-left"><i class="fa-regular fa-clone"></i><span>Duplicate</span></span></button>
      <button type="button" class="notion-menu-item" data-sact="share"><span class="notion-menu-item-left"><i class="fa-solid fa-share-nodes"></i><span>Copy Share Link</span></span></button>
      <div class="notion-menu-divider"></div>
      <button type="button" class="notion-menu-item danger" data-sact="trash"><span class="notion-menu-item-left"><i class="fa-solid fa-trash"></i><span>Move to Trash</span></span></button>
    `;
    pop.querySelectorAll('[data-sact]').forEach(btn => {
      btn.addEventListener('click', async (e) => {
        e.stopPropagation();
        const act = btn.dataset.sact;
        pop.classList.add('hidden');
        if (act === 'open') openPreviewModal(node.id);
        else if (act === 'rename') {
          const newTitle = prompt('Rename page:', node.title || 'Untitled');
          if (newTitle !== null && newTitle.trim()) {
            node.title = newTitle.trim();
            node.updatedAt = Date.now();
            await renderVault();
            if (notionState.editingId === node.id && DOM.itemTitleInput) {
              DOM.itemTitleInput.value = node.title;
              renderNotionPageChrome();
            }
            saveLocalData();
            await saveVaultToGitHub();
          }
        }
        else if (act === 'subpage') createAndOpenSubPage(node.id);
        else if (act === 'fav') await toggleFavorite(node.id);
        else if (act === 'dup') await duplicateItem(node.id, { openAfter: true });
        else if (act === 'share') generateShareLink(node.id);
        else if (act === 'trash') {
          node.deleted = true;
          node.deletedAt = Date.now();
          await renderVault();
          showToast('Moved to Trash', 'info');
          await saveVaultToGitHub();
        }
      });
    });
    pop.classList.remove('hidden');
    if (anchorEl && typeof positionNotionPopover === 'function') {
      positionNotionPopover(pop, anchorEl, { width: 220 });
    }
  }

  function createAndOpenSubPage(parentId = 'workspace') {
    openAddModal({ parentId: parentId || 'workspace', isNotionRoot: (!parentId || parentId === 'workspace') });
  }

  function renderSidebarNotionTree() {
    const container = DOM.sidebarNotionTree || document.getElementById('sidebar-notion-tree');
    if (!container) return;

    const activeItems = (state.vaultItems || []).filter(i => i && !i.deleted && !i.archived);
    const byId = new Map();
    const childrenMap = new Map();

    activeItems.forEach(i => byId.set(String(i.id), i));
    activeItems.forEach(i => {
      if (i.parentId && i.parentId !== 'workspace' && byId.has(String(i.parentId))) {
        const pid = String(i.parentId);
        if (!childrenMap.has(pid)) childrenMap.set(pid, []);
        childrenMap.get(pid).push(i);
      }
    });

    // Root pages shown in sidebar hierarchy (Notion workspace pages + user's Notion notes; exclude raw DB table rows)
    const roots = activeItems.filter(i => {
      if (i.title && i.title.includes('\\')) {
        i.title = cleanNotionTitle(i.title);
      }
      if (i.isDbRow && !i.isNotionRoot && !i.isNotionDb) return false;
      if (i.parentId === 'workspace' || i.isNotionRoot) return true;
      if (!i.parentId) {
        return childrenMap.has(String(i.id)) || String(i.id).startsWith('notion_');
      }
      return !byId.has(String(i.parentId));
    });

    // Sort roots cleanly: explicit notion pages & parents first, then title
    roots.sort((a, b) => (a.orderIndex || 0) - (b.orderIndex || 0));

    if (roots.length === 0) {
      container.innerHTML = `<div style="font-size:0.75rem; color:var(--text-dim); padding:0.25rem 0.5rem;">No Notion pages yet — click + to add</div>`;
      return;
    }

    container.innerHTML = '';
    const activeEditId = (DOM.viewItemEdit?.classList.contains('active') && notionState.editingId) ? String(notionState.editingId) : '';
    const visited = new Set();

    const appendTreeNodes = (nodes, depth) => {
      const cap = Math.min(nodes.length, depth === 0 ? 60 : 35);
      for (let k = 0; k < cap; k++) {
        const node = nodes[k];
        const nid = String(node.id);
        if (visited.has(nid)) continue;
        visited.add(nid);

        const childList = childrenMap.get(nid) || [];
        // Keep DB table rows out of sidebar tree noise unless they themselves have children or aren't plain DB template rows
        const visibleChildren = childList.filter(c => c.isNotionRoot || c.isNotionDb || childrenMap.has(String(c.id)) || !c.isDbRow);
        const hasChildren = visibleChildren.length > 0;
        const isOpen = state.expandedTreeIds.has(nid);

        const row = document.createElement('div');
        row.className = 'sidebar-tree-row' + (activeEditId === nid ? ' active' : '');
        row.style.paddingLeft = `${Math.min(72, 8 + depth * 14)}px`;
        row.title = node.title || 'Untitled';
        row.innerHTML = `
          <button type="button" class="sidebar-tree-caret ${hasChildren ? (isOpen ? 'is-open' : '') : 'is-leaf'}" title="${hasChildren ? (isOpen ? 'Collapse' : 'Expand') : ''}">
            <i class="fa-solid fa-caret-right"></i>
          </button>
          <span class="sidebar-tree-icon">${getIconHtml(node)}</span>
          <span class="sidebar-tree-label">${escapeHtml(node.title || 'Untitled')}</span>
          <div class="sidebar-tree-hover-acts">
            <button type="button" class="sidebar-tree-act-btn btn-tree-more" title="Actions"><i class="fa-solid fa-ellipsis"></i></button>
            <button type="button" class="sidebar-tree-act-btn btn-tree-add-child" title="Add page inside"><i class="fa-solid fa-plus"></i></button>
          </div>
        `;

        row.querySelector('.sidebar-tree-caret').addEventListener('click', (e) => {
          e.stopPropagation();
          if (!hasChildren) return;
          if (state.expandedTreeIds.has(nid)) state.expandedTreeIds.delete(nid);
          else state.expandedTreeIds.add(nid);
          renderSidebarNotionTree();
        });

        row.querySelector('.btn-tree-more').addEventListener('click', (e) => {
          e.stopPropagation();
          openSidebarTreeNodeMenu(node, e.currentTarget);
        });

        row.querySelector('.btn-tree-add-child').addEventListener('click', (e) => {
          e.stopPropagation();
          state.expandedTreeIds.add(nid);
          createAndOpenSubPage(nid);
        });

        row.addEventListener('click', () => {
          openPreviewModal(nid);
          if (typeof closeMobileMenu === 'function') closeMobileMenu();
        });

        container.appendChild(row);
        if (hasChildren && isOpen) {
          appendTreeNodes(visibleChildren, depth + 1);
        }
      }
    };

    appendTreeNodes(roots, 0);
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
    // Cloud & Developer Platforms
    { id: 'fa-solid fa-cloud-arrow-up brand-render', name: 'Render', tags: 'render render.com cloud hosting web deploy server' },
    { id: 'fa-solid fa-server brand-heroku', name: 'Heroku', tags: 'heroku heroku.com cloud paas hosting server' },
    { id: 'fa-solid fa-caret-up brand-vercel', name: 'Vercel', tags: 'vercel vercel.com nextjs frontend cloud hosting' },
    { id: 'fa-solid fa-diagram-project brand-netlify', name: 'Netlify', tags: 'netlify netlify.com static jamstack hosting' },
    { id: 'fa-solid fa-bolt brand-supabase', name: 'Supabase', tags: 'supabase supabase.com postgres database firebase' },
    { id: 'fa-solid fa-fire-flame-curved brand-firebase', name: 'Firebase', tags: 'firebase google.firebase database auth' },
    { id: 'fa-solid fa-leaf brand-mongodb', name: 'MongoDB', tags: 'mongodb mongo database nosql' },
    { id: 'fa-solid fa-paper-plane brand-postman', name: 'Postman', tags: 'postman api http test' },

    // Neobanks, UPI & Banking
    { id: 'fa-solid fa-pizza-slice brand-slice', name: 'Slice Bank', tags: 'slice slice.bank.in card neobank finance bank' },
    { id: 'fa-solid fa-rocket brand-jupiter', name: 'Jupiter Money', tags: 'jupiter jupiter.money neobank bank finance' },
    { id: 'fa-solid fa-building-columns brand-sbi', name: 'SBI Bank', tags: 'sbi state bank of india bank building' },
    { id: 'fa-solid fa-money-check-dollar brand-hdfc', name: 'HDFC Bank', tags: 'hdfc hdfcbank bank card finance' },
    { id: 'fa-solid fa-piggy-bank brand-icici', name: 'ICICI Bank', tags: 'icici icicibank bank card finance' },
    { id: 'fa-solid fa-wallet brand-axis', name: 'Axis Bank', tags: 'axis axisbank bank card finance' },
    { id: 'fa-solid fa-shield-halved brand-cred', name: 'CRED', tags: 'cred cred.club credit card rewards finance' },
    { id: 'fa-solid fa-qrcode brand-paytm', name: 'Paytm / Paytm Bank', tags: 'paytm paytmbank upi wallet bank' },
    { id: 'fa-solid fa-mobile-screen-button brand-phonepe', name: 'PhonePe', tags: 'phonepe upi wallet pay' },
    { id: 'fa-solid fa-bolt brand-fi', name: 'Fi Money', tags: 'fi fi.money neobank bank finance' },
    { id: 'fa-solid fa-plane-departure brand-niyo', name: 'Niyo Global', tags: 'niyo goniyo travel card bank' },

    // Social Media & Popular Brands
    { id: 'fa-solid fa-phone-volume brand-truecaller', name: 'Truecaller', tags: 'truecaller caller id phone call contact brand' },
    { id: 'fa-brands fa-github', name: 'GitHub', tags: 'github code repo git social brand' },
    { id: 'fa-brands fa-google', name: 'Google', tags: 'google gmail search drive social brand' },
    { id: 'fa-brands fa-twitter', name: 'Twitter', tags: 'twitter tweet social brand' },
    { id: 'fa-brands fa-x-twitter', name: 'X / Twitter', tags: 'x twitter social brand' },
    { id: 'fa-brands fa-instagram', name: 'Instagram', tags: 'instagram insta photo social brand' },
    { id: 'fa-brands fa-facebook', name: 'Facebook', tags: 'facebook fb meta social brand' },
    { id: 'fa-brands fa-linkedin', name: 'LinkedIn', tags: 'linkedin work job social brand' },
    { id: 'fa-brands fa-youtube', name: 'YouTube', tags: 'youtube video media social brand' },
    { id: 'fa-brands fa-whatsapp', name: 'WhatsApp', tags: 'whatsapp chat message social brand' },
    { id: 'fa-brands fa-telegram', name: 'Telegram', tags: 'telegram chat channel social brand' },
    { id: 'fa-brands fa-discord', name: 'Discord', tags: 'discord chat voice gaming social brand' },
    { id: 'fa-brands fa-spotify', name: 'Spotify', tags: 'spotify music audio streaming brand' },
    { id: 'fa-brands fa-reddit', name: 'Reddit', tags: 'reddit forum discussion social brand' },
    { id: 'fa-brands fa-twitch', name: 'Twitch', tags: 'twitch stream gaming live brand' },
    { id: 'fa-brands fa-tiktok', name: 'TikTok', tags: 'tiktok video short social brand' },
    { id: 'fa-brands fa-snapchat', name: 'Snapchat', tags: 'snapchat photo story social brand' },
    { id: 'fa-brands fa-steam', name: 'Steam', tags: 'steam games store valve brand' },
    { id: 'fa-brands fa-apple', name: 'Apple', tags: 'apple mac iphone ios brand' },
    { id: 'fa-brands fa-amazon', name: 'Amazon', tags: 'amazon shop prime aws brand' },
    { id: 'fa-brands fa-microsoft', name: 'Microsoft', tags: 'microsoft windows office azure brand' },
    { id: 'fa-brands fa-chrome', name: 'Chrome', tags: 'chrome google browser brand' },
    { id: 'fa-brands fa-firefox', name: 'Firefox', tags: 'firefox mozilla browser brand' },
    { id: 'fa-brands fa-stripe', name: 'Stripe', tags: 'stripe payment checkout brand' },
    { id: 'fa-brands fa-paypal', name: 'PayPal', tags: 'paypal payment wallet brand' },
    { id: 'fa-brands fa-bitcoin', name: 'Bitcoin', tags: 'bitcoin btc crypto brand' },
    { id: 'fa-brands fa-ethereum', name: 'Ethereum', tags: 'ethereum eth crypto brand' },
    { id: 'fa-brands fa-dribbble', name: 'Dribbble', tags: 'dribbble design portfolio brand' },
    { id: 'fa-brands fa-figma', name: 'Figma', tags: 'figma design ui mockup brand' },
    { id: 'fa-brands fa-slack', name: 'Slack', tags: 'slack chat work team brand' },
    { id: 'fa-solid fa-book-bookmark brand-notion', name: 'Notion', tags: 'notion notes wiki workspace brand' },
    { id: 'fa-brands fa-trello', name: 'Trello', tags: 'trello kanban board tasks brand' },
    { id: 'fa-brands fa-pinterest', name: 'Pinterest', tags: 'pinterest pin board image brand' },
    { id: 'fa-brands fa-medium', name: 'Medium', tags: 'medium blog article write brand' },
    { id: 'fa-brands fa-quora', name: 'Quora', tags: 'quora qa answer social brand' },
    { id: 'fa-brands fa-vimeo', name: 'Vimeo', tags: 'vimeo video stream brand' },
    { id: 'fa-brands fa-soundcloud', name: 'SoundCloud', tags: 'soundcloud music audio brand' },
    { id: 'fa-brands fa-gitlab', name: 'GitLab', tags: 'gitlab code repo git brand' },
    { id: 'fa-brands fa-bitbucket', name: 'Bitbucket', tags: 'bitbucket code repo git brand' },
    { id: 'fa-brands fa-docker', name: 'Docker', tags: 'docker container devops brand' },
    { id: 'fa-brands fa-aws', name: 'AWS', tags: 'aws amazon cloud server brand' },
    { id: 'fa-brands fa-npm', name: 'npm', tags: 'npm node js package brand' },
    { id: 'fa-brands fa-python', name: 'Python', tags: 'python py code brand' },
    { id: 'fa-brands fa-js', name: 'JavaScript', tags: 'javascript js web brand' },
    { id: 'fa-brands fa-react', name: 'React', tags: 'react js ui web brand' },
    { id: 'fa-brands fa-node', name: 'NodeJS', tags: 'node js server brand' },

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


    grid.innerHTML = filtered.map(icon => {
      const brandStyle = getBrandColorStyle(icon.id);
      return `
        <button type="button" class="icon-picker-btn ${icon.id === currentIcon ? 'active' : ''}" data-icon-id="${icon.id}" title="${escapeHtml(icon.name)}" style="display:inline-flex; align-items:center; justify-content:center;">
          <i class="${formatIconClass(icon.id)}" style="${brandStyle}"></i>
        </button>
      `;
    }).join('');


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
      const brandStyle = getBrandColorStyle(iconData.id);
      const styleStr = brandStyle || `color:${color};`;
      previewEl.innerHTML = `<i class="${formatIconClass(iconData.id)}" style="${styleStr}"></i>`;
    }
    if (labelEl) {
      labelEl.textContent = iconData.name;
    }

    renderIconPickerGrid();
  }

  // --- NOTION EMOJI, COVER & BLOCK CONSTANTS ---
  const NOTION_EMOJI_ICONS = [
    { e: '📄', tags: 'page doc note file blank' },
    { e: '📝', tags: 'note memo write draft' },
    { e: '🔐', tags: 'lock password secret vault auth' },
    { e: '🔑', tags: 'key password login api token' },
    { e: '🛡️', tags: 'shield 2fa totp security protect' },
    { e: '💳', tags: 'card debit credit visa mastercard finance' },
    { e: '🏦', tags: 'bank money account finance ifsc' },
    { e: '🌐', tags: 'web website url domain internet' },
    { e: '📧', tags: 'email gmail mail inbox' },
    { e: '📱', tags: 'mobile phone otp sms device' },
    { e: '💻', tags: 'laptop dev code terminal computer' },
    { e: '⚙️', tags: 'settings config env server' },
    { e: '🚀', tags: 'deploy render vercel launch rocket' },
    { e: '☁️', tags: 'cloud sync storage backup' },
    { e: '🗄️', tags: 'database mongo sql storage archive' },
    { e: '🔥', tags: 'firebase hot important priority' },
    { e: '⚡', tags: 'fast api supabase bolt power' },
    { e: '💡', tags: 'idea callout tip note' },
    { e: '📌', tags: 'pin pinned important bookmark' },
    { e: '⭐', tags: 'star favorite best' },
    { e: '📂', tags: 'folder category collection' },
    { e: '💼', tags: 'work office job linkedin business' },
    { e: '🪙', tags: 'crypto coin bitcoin ethereum wallet' },
    { e: '🎮', tags: 'game steam discord entertainment' },
    { e: '🤖', tags: 'bot ai automation telegram' },
    { e: '🧠', tags: 'brain knowledge wiki mind' },
    { e: '☑️', tags: 'todo checklist task check' },
    { e: '⚠️', tags: 'warning alert recovery backup' },
    { e: '🔖', tags: 'bookmark link save reference' },
    { e: '🕶️', tags: 'private incognito hidden secret' },
    { e: '💎', tags: 'diamond premium vip gem' },
    { e: '🧭', tags: 'explore guide roadmap compass' },
    { e: '🧾', tags: 'receipt recovery invoice codes' },
    { e: '🔗', tags: 'link relation mention connect' },
    { e: '📊', tags: 'analytics stats audit chart' },
    { e: '📦', tags: 'package box archive storage' }
  ];

  const NOTION_COVER_PRESETS = [
    { id: 'cover-aurora', label: 'Aurora' },
    { id: 'cover-ocean', label: 'Ocean' },
    { id: 'cover-sunset', label: 'Sunset' },
    { id: 'cover-emerald', label: 'Emerald' },
    { id: 'cover-lavender', label: 'Lavender' },
    { id: 'cover-crimson', label: 'Crimson' },
    { id: 'cover-gold', label: 'Amber' },
    { id: 'cover-obsidian', label: 'Obsidian' },
    { id: 'cover-mesh', label: 'Mesh' },
    { id: 'cover-grid', label: 'Grid' },
    { id: 'cover-dots', label: 'Dots' }
  ];

  const NOTION_BLOCK_COLORS = [
    { id: 'default', label: 'Default', swatch: 'transparent' },
    { id: 'gray', label: 'Gray', swatch: '#475569' },
    { id: 'purple', label: 'Purple', swatch: '#7c3aed' },
    { id: 'blue', label: 'Blue', swatch: '#2563eb' },
    { id: 'green', label: 'Green', swatch: '#059669' },
    { id: 'yellow', label: 'Yellow', swatch: '#d97706' },
    { id: 'red', label: 'Red', swatch: '#dc2626' }
  ];

  function positionNotionPopover(pop, anchorElOrRect, opts = {}) {
    if (!pop || !anchorElOrRect) return;
    const rect = typeof anchorElOrRect.getBoundingClientRect === 'function'
      ? anchorElOrRect.getBoundingClientRect()
      : anchorElOrRect;
    const headerRect = document.querySelector('.top-header')?.getBoundingClientRect();
    const topBound = (headerRect ? headerRect.bottom : 0) + 6;
    const popW = Math.min(opts.width || 310, window.innerWidth - 20);
    pop.style.position = 'fixed';
    pop.style.width = `${popW}px`;
    pop.style.right = 'auto';
    pop.style.zIndex = String(opts.zIndex || 10045);

    let left = opts.alignRight ? (rect.right - popW) : rect.left;
    if (left + popW > window.innerWidth - 10) left = Math.max(10, window.innerWidth - popW - 10);
    if (left < 10) left = 10;
    pop.style.left = `${Math.round(left)}px`;

    const spaceBelow = Math.max(0, window.innerHeight - rect.bottom - 12);
    const spaceAbove = Math.max(0, rect.top - topBound - 6);
    const maxH = opts.maxHeight || 320;

    if (spaceBelow >= 170 || spaceBelow >= spaceAbove) {
      pop.style.top = `${Math.round(rect.bottom + 6)}px`;
      pop.style.bottom = 'auto';
      pop.style.maxHeight = `${Math.max(130, Math.min(maxH, spaceBelow))}px`;
    } else {
      pop.style.top = 'auto';
      pop.style.bottom = `${Math.round(window.innerHeight - rect.top + 6)}px`;
      pop.style.maxHeight = `${Math.max(130, Math.min(maxH, spaceAbove))}px`;
    }
  }

  // --- ITEM CARD ICON PICKER FUNCTIONS (NOTION EMOJI + BRAND TABBED) ---
  function setItemIconValue(iconId = '', name = '') {
    const input = document.getElementById('item-icon');
    const preview = document.getElementById('item-icon-preview');
    const label = document.getElementById('item-icon-label');
    const slot = document.getElementById('notion-page-icon-slot');
    const slotDisp = document.getElementById('notion-page-icon-display');
    const coverInput = document.getElementById('item-cover');
    const hasCover = !!(coverInput && coverInput.value);

    if (input) input.value = iconId || '';
    if (typeof notionState !== 'undefined') notionState.icon = iconId || '';

    const isEmoji = String(iconId || '').startsWith('emoji:');
    const renderedHtml = !iconId
      ? '<i class="fa-regular fa-face-smile"></i>'
      : (isEmoji
          ? `<span class="notion-emoji-icon">${escapeHtml(iconId.slice(6))}</span>`
          : `<i class="${formatIconClass(iconId)}" style="${getBrandColorStyle(iconId)}"></i>`);

    if (slot && slotDisp) {
      if (iconId) {
        slotDisp.innerHTML = renderedHtml;
        slot.classList.remove('hidden');
        slot.classList.toggle('has-emoji', isEmoji);
        slot.classList.toggle('over-cover', hasCover);
      } else {
        slotDisp.innerHTML = '';
        slot.classList.add('hidden');
        slot.classList.remove('has-emoji', 'over-cover');
      }
    }

    const btnChoose = document.getElementById('btn-choose-item-icon');
    if (btnChoose) btnChoose.classList.toggle('hidden', !!iconId);

    if (preview) {
      preview.innerHTML = iconId ? renderedHtml : '<i class="fa-regular fa-face-smile"></i>';
    }
    if (label) {
      if (!iconId) {
        label.textContent = 'Add icon';
      } else if (name) {
        label.textContent = name;
      } else if (isEmoji) {
        label.textContent = 'Change icon';
      } else {
        const found = CATEGORY_ICONS.find(i => i.id === iconId);
        label.textContent = found ? found.name : 'Change icon';
      }
    }
  }

  function setItemCoverValue(coverId = '') {
    const input = document.getElementById('item-cover');
    const banner = document.getElementById('notion-cover-banner');
    const addCoverBtn = document.getElementById('btn-add-cover');
    const slot = document.getElementById('notion-page-icon-slot');

    if (input) input.value = coverId || '';
    if (typeof notionState !== 'undefined') notionState.cover = coverId || '';

    if (banner) {
      if (coverId) {
        banner.className = `notion-cover-banner ${escapeHtml(coverId)}`;
      } else {
        banner.className = 'notion-cover-banner hidden';
      }
    }
    if (addCoverBtn) {
      addCoverBtn.classList.toggle('hidden', !!coverId);
      addCoverBtn.querySelector('span').textContent = coverId ? 'Change cover' : 'Add cover';
    }
    if (slot) {
      slot.classList.toggle('over-cover', !!(coverId && input && document.getElementById('item-icon')?.value));
    }
  }

  function renderNotionCoverGrid() {
    const grid = document.getElementById('notion-cover-grid');
    if (!grid) return;
    const current = document.getElementById('item-cover')?.value || '';
    grid.innerHTML = NOTION_COVER_PRESETS.map(p => `
      <button type="button" class="notion-cover-swatch ${p.id} ${current === p.id ? 'active' : ''}" data-cover-id="${p.id}">
        <span>${escapeHtml(p.label)}</span>
      </button>
    `).join('');

    grid.querySelectorAll('[data-cover-id]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        setItemCoverValue(btn.dataset.coverId);
        if (typeof markNotionDirty === 'function') markNotionDirty();
        document.getElementById('notion-cover-popover')?.classList.add('hidden');
      });
    });
  }

  function renderItemIconGrid(query = '') {
    const grid = document.getElementById('item-icon-grid');
    if (!grid) return;
    const activeTab = (typeof notionState !== 'undefined' && notionState.iconTab === 'brands') ? 'brands' : 'emoji';
    const currentIcon = document.getElementById('item-icon')?.value || '';
    const q = query.trim().toLowerCase();

    document.querySelectorAll('#item-icon-popover .notion-pop-tab').forEach(t => {
      t.classList.toggle('active', t.dataset.iconTab === activeTab);
    });

    grid.innerHTML = '';

    if (activeTab === 'emoji') {
      const filtered = NOTION_EMOJI_ICONS.filter(item => !q || item.tags.includes(q) || item.e.includes(q));
      if (filtered.length === 0) {
        grid.innerHTML = '<div style="grid-column: 1 / -1; text-align:center; padding:1rem; color:var(--text-dim); font-size:0.76rem;">No emojis found</div>';
        return;
      }
      filtered.forEach(item => {
        const iconVal = `emoji:${item.e}`;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = `notion-emoji-btn ${currentIcon === iconVal ? 'active' : ''}`;
        btn.textContent = item.e;
        btn.title = item.tags;
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          setItemIconValue(iconVal, 'Icon');
          if (typeof markNotionDirty === 'function') markNotionDirty();
          document.getElementById('item-icon-popover')?.classList.add('hidden');
        });
        grid.appendChild(btn);
      });
      return;
    }

    const filtered = CATEGORY_ICONS.filter(i => !q || i.name.toLowerCase().includes(q) || i.tags.toLowerCase().includes(q) || i.id.toLowerCase().includes(q));
    if (filtered.length === 0) {
      grid.innerHTML = '<div style="grid-column: 1 / -1; text-align:center; padding:1rem; color:var(--text-dim); font-size:0.75rem;">No logos found</div>';
      return;
    }

    filtered.forEach(icon => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `notion-emoji-btn ${currentIcon === icon.id ? 'active' : ''}`;
      btn.title = icon.name;
      btn.style.fontSize = '0.95rem';
      btn.innerHTML = `<i class="${formatIconClass(icon.id)}" style="${getBrandColorStyle(icon.id)}"></i>`;
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        setItemIconValue(icon.id, icon.name);
        if (typeof markNotionDirty === 'function') markNotionDirty();
        document.getElementById('item-icon-popover')?.classList.add('hidden');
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

    const newCat = {
      id: 'cat_' + Date.now(),
      name,
      icon,
      color,
      createdAt: new Date().toISOString()
    };

    state.customCategories.push(newCat);
    closeInlineCreateCategoryPanel();

    showToast(`Category "${name}" created!`, 'success');
    renderVault();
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
              <i class="${formatIconClass(cat.icon)}" style="color:${cat.color}; font-size:0.82rem; width:14px; text-align:center;"></i>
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
              <i class="${formatIconClass(cat.icon || 'fa-folder')}" style="color:${escapeHtml(cat.color || '#8b5cf6')}; font-size:0.82rem; width:14px; text-align:center;"></i>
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
        item.updatedAt = new Date().toISOString();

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
      if (item.type === catId) item.type = 'login';
    });

    if (state.currentCategory === catId) state.currentCategory = 'all';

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

    state.customCategories.forEach(cat => {
      if (cat.hideFromSidebar) return;
      const count = notDeleted.filter(i => !i.archived && i.type === cat.id).length;
      const btn = document.createElement('div');
      btn.className = `nav-item ${state.currentCategory === cat.id ? 'active' : ''}`;
      btn.dataset.category = cat.id;
      btn.innerHTML = `
        <i class="${formatIconClass(cat.icon || 'fa-folder')}" style="color:${escapeHtml(cat.color || '#8b5cf6')}; font-size:0.95rem;"></i>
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
                    <span class="inline-cat-icon-preview"><i class="${formatIconClass(cat.icon || 'fa-folder')}" style="color:${escapeHtml(cat.color || '#8b5cf6')}; font-size:0.82rem;"></i></span>
                    <span class="inline-cat-icon-label" style="font-size:0.75rem; color:var(--text-muted);">Change Icon</span>
                  </div>
                  <i class="fa-solid fa-chevron-down" style="font-size:0.65rem; color:var(--text-dim);"></i>
                </button>

                <!-- Icon Picker Popover Grid -->
                <div class="inline-cat-icon-popover hidden" style="position:absolute; left:0; top:calc(100% + 4px); width:100%; background:#252525; border:1px solid rgba(255,255,255,0.09); border-radius:8px; padding:0.4rem; z-index:10050; box-shadow:0 10px 30px rgba(0,0,0,0.5); display:flex; flex-direction:column; gap:0.3rem;">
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
          const brandStyle = getBrandColorStyle(i.id);
          const curColor = colorValInput ? colorValInput.value : '#8b5cf6';
          const styleStr = brandStyle || `color:${curColor};`;
          return `
            <button type="button" class="icon-picker-btn ${i.id === currentIcon ? 'active' : ''}" data-icon-id="${i.id}" style="width:24px; height:24px; font-size:0.75rem; border-radius:4px; padding:0; display:inline-flex; align-items:center; justify-content:center;" title="${escapeHtml(i.name)}">
              <i class="${formatIconClass(i.id)}" style="${styleStr}"></i>
            </button>
          `;
        }).join('');


        iconGrid.querySelectorAll('.icon-picker-btn').forEach(b => {
          b.addEventListener('click', (e) => {
            e.stopPropagation();
            const chosenId = b.dataset.iconId;
            if (iconValInput) iconValInput.value = chosenId;
            const brandStyle = getBrandColorStyle(chosenId);
            const curColor = colorValInput ? colorValInput.value : '#8b5cf6';
            const styleStr = brandStyle || `color:${curColor};`;
            if (iconPreview) iconPreview.innerHTML = `<i class="${formatIconClass(chosenId)}" style="${styleStr} font-size:0.82rem;"></i>`;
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
          const brandStyle = getBrandColorStyle(curIcon);
          const styleStr = brandStyle || `color:${newColor};`;
          if (iconPreview) iconPreview.innerHTML = `<i class="${formatIconClass(curIcon)}" style="${styleStr} font-size:0.82rem;"></i>`;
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

            showToast('Category updated', 'success');
            if (menuDropdown) menuDropdown.classList.add('hidden');
            renderVault();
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
        state.currentCategory = catId;
        state.selectedTag = null;
        sessionStorage.removeItem('cipher_active_tag');
        switchView(DOM.viewVault);
        await renderVault();
        closeMobileMenu();
      });
    });
  }

  function populateItemTypeDropdown() {
    if (typeof renderNotionCategoryPopover === 'function') {
      renderNotionCategoryPopover();
    }
  }

  // --- EXPLICIT LINKED ITEMS PICKER & @MENTION AUTOCOMPLETE ---
  function renderEditingLinkedChips() {
    const currentId = DOM.itemId ? DOM.itemId.value : '';
    const validLinked = (state.editingLinkedIds || [])
      .map(lid => state.vaultItems.find(v => String(v.id) === String(lid) && !v.deleted && v.id !== currentId))
      .filter(Boolean);
    state.editingLinkedIds = validLinked.map(v => v.id);
    if (typeof renderNotionProperties === 'function') {
      renderNotionProperties();
    }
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
        const pid = btn.dataset.pickId;
        if (state.editingLinkedIds.some(id => String(id) === String(pid))) {
          state.editingLinkedIds = state.editingLinkedIds.filter(id => String(id) !== String(pid));
        } else {
          state.editingLinkedIds.push(pid);
        }
        renderEditingLinkedChips();
        const searchEl = document.getElementById('linked-item-search');
        renderLinkedItemOptions(searchEl ? searchEl.value : '');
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

  // --- FULL NOTION CLONE ENGINE (Blank Canvas, Dynamic Properties, Block Editor, Slash Menu, Quick Find) ---
  const NOTION_PROPERTY_DEFS = [
    { key: 'category', label: 'Category / Folder', icon: 'fa-regular fa-folder', singleton: true, desc: 'Assign page folder or collection' },
    { key: 'tags', label: 'Tags / Labels', icon: 'fa-solid fa-tags', singleton: true, desc: 'Multi-select Notion labels' },
    { key: 'linked', label: 'Linked Pages', icon: 'fa-solid fa-link', singleton: true, desc: '@Mention page relations' },
    { key: 'username', label: 'Username', icon: 'fa-regular fa-user', singleton: true, placeholder: 'e.g. sachinmandawi' },
    { key: 'email', label: 'Email', icon: 'fa-regular fa-envelope', singleton: true, placeholder: 'name@example.com' },
    { key: 'mobile', label: 'Mobile / Phone', icon: 'fa-solid fa-mobile-screen-button', singleton: true, placeholder: '+91 98765 43210' },
    { key: 'password', label: 'Password', icon: 'fa-solid fa-key', singleton: true, isSecret: true, hasGen: true, hasStrength: true, placeholder: 'Enter or generate password...' },
    { key: 'totp', label: '2FA Secret (TOTP)', icon: 'fa-solid fa-shield-halved', singleton: true, mono: true, upper: true, placeholder: 'JBSWY3DPEHPK3PXP' },
    { key: 'url', label: 'Website URL', icon: 'fa-solid fa-globe', singleton: true, placeholder: 'https://example.com' },
    { key: 'backupCodes', label: 'Backup / Recovery Codes', icon: 'fa-solid fa-receipt', singleton: true, multiline: true, mono: true, placeholder: 'One recovery code per line...' },
    { key: 'cardholder', label: 'Cardholder Name', icon: 'fa-regular fa-id-card', singleton: true, placeholder: 'Name on card' },
    { key: 'cardnumber', label: 'Card Number', icon: 'fa-regular fa-credit-card', singleton: true, mono: true, placeholder: '4532 •••• •••• 8901' },
    { key: 'exp', label: 'Expiry (MM/YY)', icon: 'fa-regular fa-calendar', singleton: true, placeholder: '12/28' },
    { key: 'cvv', label: 'CVV / CVC', icon: 'fa-solid fa-lock', singleton: true, isSecret: true, mono: true, placeholder: '123' },
    { key: 'bankname', label: 'Bank Name', icon: 'fa-solid fa-building-columns', singleton: true, placeholder: 'e.g. SBI, HDFC' },
    { key: 'accountno', label: 'Account Number', icon: 'fa-solid fa-hashtag', singleton: true, mono: true, placeholder: 'Account number...' },
    { key: 'ifsc', label: 'IFSC / Routing Code', icon: 'fa-solid fa-code-branch', singleton: true, mono: true, upper: true, placeholder: 'SBIN0001234' },
    { key: 'pin', label: 'ATM / UPI PIN', icon: 'fa-solid fa-keypad', singleton: true, isSecret: true, mono: true, placeholder: '••••' },
    { key: 'custom', label: 'Custom Property', icon: 'fa-solid fa-plus-circle', singleton: false, desc: 'Add any text or masked secret field' }
  ];

  const NOTION_SLASH_COMMANDS = [
    { group: 'Basic blocks', type: 'paragraph', title: 'Text', desc: 'Just start writing with plain text.', icon: 'T', shortcut: '' },
    { group: 'Basic blocks', type: 'h1', title: 'Heading 1', desc: 'Big section heading.', icon: 'H₁', shortcut: '#' },
    { group: 'Basic blocks', type: 'h2', title: 'Heading 2', desc: 'Medium section heading.', icon: 'H₂', shortcut: '##' },
    { group: 'Basic blocks', type: 'h3', title: 'Heading 3', desc: 'Small section heading.', icon: 'H₃', shortcut: '###' },
    { group: 'Basic blocks', type: 'todo', title: 'To-do list', desc: 'Track tasks with interactive checkboxes.', icon: '☑', shortcut: '[]' },
    { group: 'Basic blocks', type: 'bullet', title: 'Bulleted list', desc: 'Create a simple bulleted list.', icon: '•', shortcut: '-' },
    { group: 'Basic blocks', type: 'numbered', title: 'Numbered list', desc: 'Create a list with numbering.', icon: '1.', shortcut: '1.' },
    { group: 'Basic blocks', type: 'toggle', title: 'Toggle list', desc: 'Toggles can hide and show content inside.', icon: '▶', shortcut: '>' },
    { group: 'Basic blocks', type: 'quote', title: 'Quote', desc: 'Capture a quote or key note.', icon: '❝', shortcut: '"' },
    { group: 'Basic blocks', type: 'callout', title: 'Callout', desc: 'Make important instructions stand out.', icon: '💡', shortcut: '/callout' },
    { group: 'Basic blocks', type: 'divider', title: 'Divider', desc: 'Visually divide sections.', icon: '—', shortcut: '---' },
    { group: 'Basic blocks', type: 'code', title: 'Code / .env / SSH', desc: 'Monospace code block with 1-click Copy.', icon: '</>', shortcut: '```' },
    { group: 'Basic blocks', type: 'table', title: 'Table', desc: 'Add simple rows & columns.', icon: '⊞', shortcut: '/table' },
    { group: 'Basic blocks', type: 'columns', title: '2 Columns', desc: 'Place blocks side-by-side in 2 columns.', icon: '▥', shortcut: '/columns' },
    { group: 'Basic blocks', type: 'child_page', title: 'Sub-page', desc: 'Create a nested page inside this page.', icon: '📄', shortcut: '/page' },
    { group: 'Basic blocks', type: 'child_db', title: 'Inline Database', desc: 'Embed a database table inside this page.', icon: '🗃️', shortcut: '/database' },
    { group: 'Basic blocks', type: 'bookmark', title: 'Web Bookmark', desc: 'Save a clickable website link block.', icon: '🔖', shortcut: '/bookmark' },
    { group: 'Basic blocks', type: 'media', title: 'File / Media Link', desc: 'Attach a safe external media/file card.', icon: '📎', shortcut: '/file' },
    { group: 'Basic blocks', type: 'embed', title: 'Embed / Widget', desc: 'Embed Clock, Calendar, or Web Link widget.', icon: '🧩', shortcut: '/embed' },
    { group: 'Basic blocks', type: 'button', title: 'Action Button', desc: 'Clickable button to add a quick entry.', icon: '🔘', shortcut: '/button' },
    { group: 'Vault & Security', type: 'password', title: 'Password Field', desc: 'Masked password with generator & audit.', icon: '🔑', shortcut: '/password' },
    { group: 'Vault & Security', type: 'totp', title: '2FA Authenticator (TOTP)', desc: 'Live 30-second 6-digit OTP code.', icon: '🛡️', shortcut: '/2fa' },
    { group: 'Vault & Security', type: 'secret', title: 'Secret / API Key', desc: 'Masked key, PIN, or token block.', icon: '🗝️', shortcut: '/secret' },
    { group: 'Vault & Security', type: 'recovery', title: 'Recovery Codes', desc: 'Backup codes monospace block.', icon: '🧾', shortcut: '/recovery' },
    { group: 'Relations', type: '@mention', title: 'Link to Page (@)', desc: 'Mention and link any existing vault item.', icon: '@', shortcut: '@' }
  ];

  const notionState = {
    isNew: true,
    dirty: false,
    editingId: '',
    type: 'note',
    parentId: '',
    isNotionRoot: false,
    isNotionDb: false,
    locked: false,
    cover: '',
    icon: '',
    fontStyle: 'sans',
    smallText: false,
    fullWidth: false,
    favorite: false,
    iconTab: 'emoji',
    starterDismissed: false,
    showCategoryProp: false,
    tags: [],
    properties: [],
    blocks: [],
    slash: null,
    blockMenuIdx: null,
    activeEditBlockId: null,
    activeSelTarget: null,
    qfIdx: 0
  };
  let _notionAutoSaveTimer = null;

  function createNotionBlock(type = 'paragraph', overrides = {}) {
    const base = {
      id: 'blk_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6),
      type,
      text: '',
      color: 'default'
    };
    if (type === 'todo') base.checked = false;
    if (type === 'toggle') { base.open = true; base.body = ''; base.children = []; }
    if (type === 'callout') base.icon = '💡';
    if (type === 'code') base.lang = 'bash';
    if (type === 'table') base.rows = [['Field', 'Value'], ['', '']];
    if (type === 'columns') base.columns = [[{ ...createNotionBlock('paragraph') }], [{ ...createNotionBlock('paragraph') }]];
    if (type === 'child_page') { base.targetId = ''; base.title = 'Untitled'; }
    if (type === 'child_db') { base.dbCatId = ''; base.title = 'Untitled Database'; }
    if (type === 'media') { base.mediaKind = 'file'; base.url = ''; base.caption = ''; }
    if (type === 'embed') { base.url = ''; base.caption = ''; }
    if (type === 'button') { base.label = 'New Action'; }
    if (type === 'password') base.label = 'Password';
    if (type === 'totp') base.label = '2FA Secret (TOTP)';
    if (type === 'secret') base.label = 'Secret / API Key';
    if (type === 'bookmark') base.url = '';
    return { ...base, ...overrides };
  }

  function autoResizeNotionTextarea(ta) {
    if (!ta) return;
    ta.style.height = 'auto';
    ta.style.height = `${Math.max(26, ta.scrollHeight)}px`;
  }

  function closeAllNotionPopovers(exceptId = '') {
    [
      'item-icon-popover',
      'notion-cover-popover',
      'notion-property-popover',
      'notion-category-popover',
      'notion-tags-popover',
      'notion-page-menu-popover',
      'notion-slash-menu',
      'notion-block-menu',
      'notion-sidebar-menu',
      'notion-option-popover',
      'notion-selection-toolbar'
    ].forEach(id => {
      if (id === exceptId) return;
      const el = document.getElementById(id);
      if (el) el.classList.add('hidden');
    });
    if (exceptId !== 'linked-item-popover') closeLinkedItemPopover();
    if (exceptId !== 'notion-slash-menu') notionState.slash = null;
  }

  function hasAnyNotionPageContent() {
    const titleVal = DOM.itemTitleInput ? DOM.itemTitleInput.value.trim() : '';
    const hasPropVal = notionState.properties.length > 0;
    const hasBlockContent = notionState.blocks.some(b =>
      b && (b.type !== 'paragraph' || (b.text && b.text.trim()) || (b.body && b.body.trim()))
    );
    return !!(titleVal || hasPropVal || hasBlockContent || notionState.tags.length > 0 || (state.editingLinkedIds || []).length > 0 || notionState.cover || notionState.icon);
  }

  function sanitizeNotionBlocksForSave(blks) {
    if (!Array.isArray(blks)) return [];
    const out = [];
    for (const b of blks) {
      if (!b) continue;
      const clone = { ...b };
      delete clone._viewMode;
      delete clone._filter;
      delete clone._sort;
      delete clone._imgFailed;
      if (Array.isArray(b.rows)) clone.rows = b.rows.map(r => [...r]);
      if (Array.isArray(b.children)) clone.children = sanitizeNotionBlocksForSave(b.children);
      if (Array.isArray(b.columns)) clone.columns = b.columns.map(col => sanitizeNotionBlocksForSave(col));
      const keepEmpty = ['divider', 'table', 'columns', 'child_page', 'child_db', 'media', 'embed', 'button'].includes(b.type);
      if (keepEmpty) { out.push(clone); continue; }
      if (b.type === 'toggle' || b.type === 'callout') {
        if ((b.text && b.text.trim()) || (b.body && b.body.trim()) || (clone.children && clone.children.length > 0)) out.push(clone);
        continue;
      }
      if (b.type === 'bookmark') {
        if ((b.url && b.url.trim()) || (b.text && b.text.trim())) out.push(clone);
        continue;
      }
      if (b.text && b.text.trim()) out.push(clone);
    }
    return out;
  }

  function buildCurrentNotionItemPayload() {
    const id = notionState.editingId || (DOM.itemId ? DOM.itemId.value : '');
    const rawTitle = DOM.itemTitleInput ? DOM.itemTitleInput.value.trim() : '';
    const title = rawTitle || 'Untitled';
    const propMap = {};
    const customFields = [];

    notionState.properties.forEach(p => {
      if (p.key === 'custom') {
        if (p.fromSchema && !String(p.value || '').trim()) return;
        if ((p.label && p.label.trim()) || (p.value && p.value.trim())) {
          customFields.push({ label: (p.label || 'Custom').trim(), value: p.value || '', isSecret: !!p.isSecret, type: p.propType || '' });
        }
      } else if (p.key !== 'category' && p.key !== 'tags' && p.key !== 'linked') {
        propMap[p.key] = (p.key === 'password' ? (p.value || '') : (p.value || '').trim());
      }
    });

    const blocksToSave = sanitizeNotionBlocksForSave(notionState.blocks);
    const firstPassBlk = blocksToSave.find(b => b.type === 'password' && b.text);
    const firstTotpBlk = blocksToSave.find(b => b.type === 'totp' && b.text);
    const finalPassword = propMap.password || (firstPassBlk ? firstPassBlk.text : '');
    const finalTotp = (propMap.totp || (firstTotpBlk ? firstTotpBlk.text : '')).toUpperCase();

    const extractSummary = (arr) => (arr || []).map(b => {
      if (b.type === 'toggle') return [b.text, b.body, extractSummary(b.children)].filter(Boolean).join('\n');
      if (b.type === 'columns') return (b.columns || []).map(extractSummary).filter(Boolean).join('\n');
      if (b.type === 'password' || b.type === 'secret' || b.type === 'totp') return '';
      return b.text || b.url || b.title || '';
    }).filter(Boolean).join('\n\n');

    const blocksSummary = extractSummary(blocksToSave).trim();
    const cleanTags = Array.from(new Set(notionState.tags)).filter(t => /^[a-z0-9_-]+$/i.test(t));
    const existingItem = id ? state.vaultItems.find(i => i.id === id) : null;

    const itemData = {
      id: id || 'item_' + Date.now() + '_' + Math.random().toString(36).substr(2, 6),
      type: notionState.type || 'note',
      title,
      username: propMap.username || '',
      email: propMap.email || '',
      mobile: propMap.mobile || '',
      password: finalPassword,
      totp: finalTotp,
      url: propMap.url || '',
      backupCodes: propMap.backupCodes || '',
      cardholder: propMap.cardholder || '',
      cardnumber: propMap.cardnumber || '',
      exp: propMap.exp || '',
      cvv: propMap.cvv || '',
      bankname: propMap.bankname || '',
      accountno: propMap.accountno || '',
      ifsc: propMap.ifsc || '',
      pin: propMap.pin || '',
      notes: blocksSummary,
      tags: cleanTags,
      icon: notionState.icon || '',
      customFields,
      linkedIds: Array.isArray(state.editingLinkedIds) ? Array.from(new Set(state.editingLinkedIds)) : [],
      favorite: !!notionState.favorite,
      archived: existingItem ? (existingItem.archived || false) : false,
      deleted: existingItem ? (existingItem.deleted || false) : false,
      orderIndex: existingItem ? (existingItem.orderIndex || 0) : -Date.now(),
      updatedAt: Date.now(),
      createdAt: existingItem ? (existingItem.createdAt || Date.now()) : Date.now(),
      passwordUpdatedAt: existingItem ? (existingItem.passwordUpdatedAt || Date.now()) : Date.now(),
      passwordHistory: existingItem ? [...(existingItem.passwordHistory || [])] : []
    };

    if (notionState.parentId) itemData.parentId = notionState.parentId;
    if (notionState.isNotionRoot || existingItem?.isNotionRoot) itemData.isNotionRoot = true;
    if (notionState.isNotionDb || existingItem?.isNotionDb) itemData.isNotionDb = true;
    if (existingItem?.isDbRow) itemData.isDbRow = true;
    if (notionState.locked) itemData.locked = true;
    if (notionState.cover) itemData.cover = notionState.cover;
    if (notionState.fontStyle && notionState.fontStyle !== 'sans') itemData.fontStyle = notionState.fontStyle;
    if (notionState.smallText) itemData.smallText = true;
    if (notionState.fullWidth) itemData.fullWidth = true;
    if (blocksToSave.length > 0) itemData.blocks = blocksToSave;
    return { itemData, existingItem };
  }

  function flushLocalNotionAutoSave() {
    if (notionState.isNew || !notionState.editingId) return;
    const { itemData, existingItem } = buildCurrentNotionItemPayload();
    if (!existingItem) return;
    const idx = state.vaultItems.findIndex(i => String(i.id) === String(existingItem.id));
    if (idx === -1) return;
    state.vaultItems[idx] = itemData;
    notionState.dirty = false;
    saveLocalData();
    const statusEl = document.getElementById('notion-save-status');
    if (statusEl) {
      statusEl.textContent = 'Saved';
      statusEl.classList.remove('dirty');
    }
    renderSidebarNotionTree();
  }

  function markNotionDirty(dismissStarter = true) {
    notionState.dirty = true;
    if (dismissStarter && !notionState.starterDismissed) {
      notionState.starterDismissed = true;
    }
    renderNotionPageChrome();
    if (!notionState.isNew && notionState.editingId) {
      clearTimeout(_notionAutoSaveTimer);
      _notionAutoSaveTimer = setTimeout(flushLocalNotionAutoSave, 900);
    }
  }

  function renderNotionCardWidget() {
    const widget = DOM.notionCardWidget || document.getElementById('notion-card-widget');
    if (!widget) return;
    const getProp = (k) => notionState.properties.find(p => p.key === k)?.value || '';
    const cardNum = getProp('cardnumber');
    const isCard = notionState.type === 'card' || !!cardNum.trim();
    if (!isCard) {
      widget.classList.add('hidden');
      widget.innerHTML = '';
      return;
    }
    const displayNum = (cardNum.replace(/\s+/g, '').replace(/(.{4})/g, '$1 ').trim()) || '•••• •••• •••• ••••';
    const holder = getProp('cardholder') || 'CARDHOLDER NAME';
    const exp = getProp('exp') || 'MM/YY';
    const cvv = getProp('cvv') || '•••';

    widget.classList.remove('hidden');
    widget.innerHTML = `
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
                  <div class="cc-value">${escapeHtml(holder)}</div>
                </div>
                <div style="text-align:center; padding:0 0.5rem;">
                  <div class="cc-label">Valid Thru</div>
                  <div class="cc-value">${escapeHtml(exp)}</div>
                </div>
              </div>
            </div>
          </div>
          <div class="cc-back">
            <div class="cc-stripe"></div>
            <div class="cc-cvv-box">
              <span style="font-size:0.6rem; color:#666; margin-right:auto; letter-spacing:0.1em; text-transform:uppercase;">CVV</span>
              ${escapeHtml(cvv)}
            </div>
            <div style="padding:1.5rem 1.5rem 0 1.5rem; color:#fff; opacity:0.4; font-size:0.55rem; text-align:center; margin-top:auto; line-height:1.4;">
              Click card to flip • Stored securely in PantherNote
            </div>
          </div>
        </div>
        <div style="position:absolute; inset:0; z-index:10; background:transparent;"></div>
      </div>
    `;
    const flipEl = widget.querySelector('[data-flip-card]');
    if (flipEl) {
      flipEl.addEventListener('click', (e) => {
        e.stopPropagation();
        flipEl.classList.toggle('flipped');
      });
    }
  }

  function syncTagsHiddenInput() {
    if (DOM.itemTags) {
      DOM.itemTags.value = notionState.tags.map(t => `#${t}`).join(', ');
    }
  }

  function renderNotionPageChrome() {
    const catLabel = getItemCategoryDisplayName(notionState.type);
    const titleText = (DOM.itemTitleInput ? DOM.itemTitleInput.value.trim() : '') || 'Untitled';

    const crumbsEl = document.getElementById('notion-editor-breadcrumbs');
    const pillCat = document.getElementById('notion-category-pill-text');
    const modePill = document.getElementById('modal-item-title');
    const statusEl = document.getElementById('notion-save-status');
    const favBtn = document.getElementById('btn-notion-favorite');
    const lockBtn = DOM.btnNotionLock || document.getElementById('btn-notion-lock');
    const sheet = document.getElementById('notion-sheet');

    if (crumbsEl) {
      // Walk ancestor parentId chain (with cycle guard)
      const ancestors = [];
      const seenAnc = new Set(notionState.editingId ? [String(notionState.editingId)] : []);
      let curParent = notionState.parentId;
      while (curParent && curParent !== 'workspace' && ancestors.length < 4 && !seenAnc.has(String(curParent))) {
        seenAnc.add(String(curParent));
        const ancItem = (state.vaultItems || []).find(v => String(v.id) === String(curParent) && !v.deleted);
        if (!ancItem) break;
        ancestors.unshift(ancItem);
        curParent = ancItem.parentId;
      }

      const parts = [
        `<button type="button" class="notion-crumb-root" data-crumb-vault="1" style="border:none;background:transparent;"><i class="fa-solid fa-vault"></i> Vault</button>`
      ];
      if (ancestors.length > 0) {
        ancestors.forEach(anc => {
          parts.push('<span class="notion-crumb-sep">/</span>');
          parts.push(`<button type="button" class="notion-crumb-cat" data-crumb-id="${escapeHtml(anc.id)}" style="border:none;background:transparent;display:inline-flex;align-items:center;gap:0.28rem;">${getIconHtml(anc)}<span>${escapeHtml(anc.title || 'Untitled')}</span></button>`);
        });
      } else {
        parts.push('<span class="notion-crumb-sep">/</span>');
        parts.push(`<button type="button" class="notion-crumb-cat" id="notion-topbar-cat-label" data-crumb-cat="${escapeHtml(notionState.type || 'all')}" style="border:none;background:transparent;">${escapeHtml(catLabel)}</button>`);
      }
      parts.push('<span class="notion-crumb-sep">/</span>');
      parts.push(`<span id="notion-topbar-page-label" class="notion-crumb-title">${escapeHtml(titleText)}</span>`);
      crumbsEl.innerHTML = parts.join('');

      crumbsEl.querySelector('[data-crumb-vault]')?.addEventListener('click', () => {
        switchView(DOM.viewVault);
      });
      crumbsEl.querySelectorAll('[data-crumb-id]').forEach(btn => {
        btn.addEventListener('click', () => openPreviewModal(btn.dataset.crumbId, { pushHistory: true }));
      });
      crumbsEl.querySelector('[data-crumb-cat]')?.addEventListener('click', () => {
        const targetCat = crumbsEl.querySelector('[data-crumb-cat]')?.dataset.crumbCat;
        if (targetCat) {
          state.selectedTag = null;
          state.searchQuery = '';
          if (DOM.searchInput) DOM.searchInput.value = '';
          sessionStorage.removeItem('cipher_active_tag');
          state.currentCategory = targetCat;
          switchView(DOM.viewVault);
          renderVault();
        }
      });
    }

    if (pillCat) pillCat.textContent = catLabel;
    if (modePill) modePill.textContent = notionState.locked ? 'Locked' : (notionState.isNew ? 'New Page' : 'Page');
    if (statusEl) {
      statusEl.textContent = notionState.dirty ? 'Unsaved changes' : (notionState.isNew ? 'Blank Draft' : 'Saved');
      statusEl.classList.toggle('dirty', !!notionState.dirty);
    }
    if (favBtn) {
      favBtn.classList.toggle('is-fav', !!notionState.favorite);
      favBtn.innerHTML = notionState.favorite ? '<i class="fa-solid fa-star"></i>' : '<i class="fa-regular fa-star"></i>';
    }
    if (lockBtn) {
      lockBtn.innerHTML = notionState.locked
        ? '<i class="fa-solid fa-lock" style="color:#f59e0b;"></i>'
        : '<i class="fa-solid fa-unlock"></i>';
      lockBtn.title = notionState.locked ? 'Page is Locked — click to Unlock' : 'Lock page';
    }
    if (DOM.itemLocked) DOM.itemLocked.value = String(!!notionState.locked);
    if (DOM.itemTitleInput) DOM.itemTitleInput.readOnly = !!notionState.locked;

    if (sheet) {
      sheet.classList.toggle('is-blank-new', !!(notionState.isNew && !hasAnyNotionPageContent()));
      sheet.classList.toggle('notion-is-locked', !!notionState.locked);
      sheet.classList.toggle('is-full-width', !!notionState.fullWidth);
      sheet.classList.toggle('notion-font-serif', notionState.fontStyle === 'serif');
      sheet.classList.toggle('notion-font-mono', notionState.fontStyle === 'mono');
      sheet.classList.toggle('notion-small-text', !!notionState.smallText);
    }
    if (DOM.itemType) DOM.itemType.value = notionState.type || 'note';
    if (DOM.itemFontStyle) DOM.itemFontStyle.value = notionState.fontStyle || 'sans';
    if (DOM.itemSmallText) DOM.itemSmallText.value = String(!!notionState.smallText);
    if (DOM.itemFullWidth) DOM.itemFullWidth.value = String(!!notionState.fullWidth);

    if (DOM.notionStarterTemplates) {
      const showStarter = notionState.isNew && !notionState.starterDismissed && !hasAnyNotionPageContent();
      DOM.notionStarterTemplates.classList.toggle('hidden', !showStarter);
    }
    renderNotionCardWidget();
  }

  function addNotionProperty(key, initialValue = '', label = '', isSecret = false) {
    const def = NOTION_PROPERTY_DEFS.find(d => d.key === key);
    if (!def) return;
    if (key === 'category') {
      notionState.showCategoryProp = true;
      renderNotionProperties();
      return;
    }
    if (key === 'tags') {
      renderNotionProperties();
      const wrap = DOM.notionPropertiesList?.querySelector('.notion-prop-tags-wrap');
      if (wrap) openNotionTagsPopover(wrap);
      return;
    }
    if (key === 'linked') {
      renderNotionProperties();
      const trigger = document.getElementById('btn-open-linked-item-picker');
      if (trigger) trigger.click();
      return;
    }
    if (def.singleton) {
      const existing = notionState.properties.find(p => p.key === key);
      if (existing) {
        if (initialValue && !existing.value) existing.value = initialValue;
        renderNotionProperties();
        const inp = DOM.notionPropertiesList?.querySelector(`[data-prop-id="${existing.id}"] .notion-prop-input, [data-prop-id="${existing.id}"] .notion-prop-textarea`);
        if (inp) inp.focus();
        return;
      }
    }
    const newProp = {
      id: 'prop_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6),
      key,
      label: label || (key === 'custom' ? 'Custom Field' : def.label),
      value: initialValue || '',
      isSecret: !!(isSecret || def.isSecret),
      revealed: false
    };
    notionState.properties.push(newProp);
    markNotionDirty(true);
    renderNotionProperties();
    setTimeout(() => {
      const row = DOM.notionPropertiesList?.querySelector(`[data-prop-id="${newProp.id}"]`);
      const target = row?.querySelector(key === 'custom' && !label ? '.notion-prop-custom-label-input' : '.notion-prop-input, .notion-prop-textarea');
      if (target) target.focus({ preventScroll: true });
    }, 20);
  }

  function renderNotionProperties() {
    const list = DOM.notionPropertiesList;
    if (!list) return;
    list.innerHTML = '';

    // 1. Optional Category row (visible when editing, folder-scoped, or added)
    if (notionState.showCategoryProp || !notionState.isNew || notionState.type !== 'note') {
      const catRow = document.createElement('div');
      catRow.className = 'notion-prop-row';
      catRow.innerHTML = `
        <div class="notion-prop-key"><i class="fa-regular fa-folder"></i><span class="notion-prop-key-label">Category</span></div>
        <div class="notion-prop-val">
          <div class="notion-prop-val-line" style="justify-content:flex-start;">
            <button type="button" class="notion-prop-pill-trigger" id="btn-prop-category-trigger">
              <span>${escapeHtml(getItemCategoryDisplayName(notionState.type))}</span>
              <i class="fa-solid fa-chevron-down" style="font-size:0.65rem; color:var(--text-dim);"></i>
            </button>
          </div>
        </div>
      `;
      catRow.querySelector('#btn-prop-category-trigger').addEventListener('click', (e) => {
        e.stopPropagation();
        openNotionCategoryPopover(e.currentTarget);
      });
      list.appendChild(catRow);
    }

    // 2. Dynamic Typed / Custom Property Rows
    const activeParentDbCat = (state.customCategories || []).find(c => String(c.id) === String(notionState.type));
    const sameDbItems = activeParentDbCat
      ? (state.vaultItems || []).filter(v => v && !v.deleted && String(v.type) === String(activeParentDbCat.id))
      : [];

    notionState.properties.forEach(prop => {
      const def = NOTION_PROPERTY_DEFS.find(d => d.key === prop.key) || NOTION_PROPERTY_DEFS.find(d => d.key === 'custom');
      const row = document.createElement('div');
      row.className = 'notion-prop-row';
      row.dataset.propId = prop.id;

      const pType = prop.propType || '';
      const propIconMap = {
        status: 'fa-regular fa-circle-dot',
        select: 'fa-regular fa-circle-chevron-down',
        multi_select: 'fa-solid fa-list',
        checkbox: 'fa-regular fa-square-check',
        date: 'fa-regular fa-calendar',
        number: 'fa-solid fa-hashtag',
        relation: 'fa-solid fa-arrow-up-right-from-square',
        formula: 'fa-solid fa-square-root-variable',
        rollup: 'fa-solid fa-sigma',
        files: 'fa-solid fa-paperclip',
        people: 'fa-regular fa-user',
        created_time: 'fa-regular fa-clock',
        last_edited_time: 'fa-regular fa-clock'
      };
      const dispIcon = (prop.key === 'custom' && propIconMap[pType]) ? propIconMap[pType] : def.icon;

      const keyHtml = (prop.key === 'custom' && prop.fromSchema)
        ? `<div class="notion-prop-key"><i class="${dispIcon}"></i><span class="notion-prop-key-label" title="${escapeHtml(prop.label)}">${escapeHtml(prop.label)}</span></div>`
        : (prop.key === 'custom'
          ? `<div class="notion-prop-key"><i class="${dispIcon}"></i><input type="text" class="notion-prop-custom-label-input" value="${escapeHtml(prop.label)}" placeholder="Property name"></div>`
          : `<div class="notion-prop-key"><i class="${dispIcon}"></i><span class="notion-prop-key-label">${escapeHtml(def.label)}</span></div>`);

      const showSecretToggle = !!prop.isSecret;
      const inputType = (showSecretToggle && !prop.revealed) ? 'password' : 'text';
      const monoCls = (def.mono || showSecretToggle) ? 'is-mono' : '';
      const schemaDef = activeParentDbCat?.schemaProps?.find(sp => String(sp.name || '').toLowerCase() === String(prop.label || '').toLowerCase()) ||
        (prop.propOptions ? { name: prop.label, type: pType, options: prop.propOptions } : null);

      let valControlHtml = '';
      if (pType === 'checkbox') {
        const isChk = /^(yes|true|1|done|✓)$/i.test(String(prop.value || '').trim());
        valControlHtml = `<label style="display:inline-flex; align-items:center; gap:0.45rem; cursor:pointer; padding:2px 0;"><input type="checkbox" class="notion-todo-checkbox btn-prop-chk" ${isChk ? 'checked' : ''} style="margin:0;"><span style="font-size:0.82rem; color:${isChk ? '#f3f3f2' : 'var(--text-dim)'};">${isChk ? 'Yes' : 'No'}</span></label>`;
      } else if (['status', 'select', 'multi_select'].includes(pType)) {
        const parts = String(prop.value || '').split(/,\s*/).filter(Boolean);
        const pillsHtml = parts.length > 0
          ? parts.map(pv => `<span class="notion-pill ${getNotionPillClass(pv, schemaDef)}">${escapeHtml(pv)}</span>`).join(' ')
          : `<span class="notion-prop-empty-pill">Empty</span>`;
        valControlHtml = `<button type="button" class="notion-pill-btn btn-prop-opt-trigger" style="background:transparent; padding:1px 0; flex:1; justify-content:flex-start; flex-wrap:wrap; gap:0.28rem;">${pillsHtml}</button>`;
      } else if (pType === 'relation') {
        const relParts = String(prop.value || '').split(/,\s*/).filter(Boolean);
        if (relParts.length > 0) {
          const chips = relParts.map(rp => {
            const linkedTarget = (state.editingLinkedIds || []).map(lid => state.vaultItems.find(v => String(v.id) === String(lid))).find(v => v && String(v.title || '').trim().toLowerCase() === rp.toLowerCase()) ||
              state.vaultItems.find(v => !v.deleted && String(v.title || '').trim().toLowerCase() === rp.toLowerCase());
            if (linkedTarget) {
              return `<button type="button" class="mention-link-chip btn-prop-rel-open" data-rel-id="${escapeHtml(linkedTarget.id)}">↗ ${escapeHtml(rp)}</button>`;
            }
            return `<span class="notion-pill notion-pill-gray">${escapeHtml(rp)}</span>`;
          }).join(' ');
          valControlHtml = `<div style="display:flex; flex-wrap:wrap; gap:0.28rem; align-items:center; flex:1;">${chips}</div>`;
        } else {
          valControlHtml = `<span style="color:var(--text-dim); font-size:0.82rem; padding:2px 0; flex:1;">Empty</span>`;
        }
      } else {
        valControlHtml = def.multiline
          ? `<textarea class="notion-prop-textarea" rows="2" placeholder="${escapeHtml(def.placeholder || 'Empty')}">${escapeHtml(prop.value)}</textarea>`
          : `<input type="${inputType}" class="notion-prop-input ${monoCls}" value="${escapeHtml(prop.value)}" placeholder="${escapeHtml(def.placeholder || 'Empty')}" ${prop.readOnly ? 'readonly' : ''} autocomplete="off">`;
      }

      row.innerHTML = `
        ${keyHtml}
        <div class="notion-prop-val">
          <div class="notion-prop-val-line">
            ${valControlHtml}
            <div class="notion-prop-actions">
              ${def.hasGen ? `<button type="button" class="notion-prop-act-btn btn-prop-gen" title="Generate Strong Password"><i class="fa-solid fa-wand-magic-sparkles"></i></button>` : ''}
              ${prop.key === 'url' ? `<button type="button" class="notion-prop-act-btn btn-prop-open-url" title="Open URL"><i class="fa-solid fa-arrow-up-right-from-square"></i></button>` : ''}
              ${prop.key === 'custom' && !prop.fromSchema ? `<button type="button" class="notion-prop-act-btn btn-prop-toggle-secret-mode" title="Toggle Secret Masking"><i class="fa-solid ${prop.isSecret ? 'fa-lock' : 'fa-lock-open'}" style="${prop.isSecret ? 'color:var(--accent-purple);' : ''}"></i></button>` : ''}
              ${showSecretToggle ? `<button type="button" class="notion-prop-act-btn btn-prop-reveal" title="Show/Hide"><i class="fa-regular ${prop.revealed ? 'fa-eye-slash' : 'fa-eye'}"></i></button>` : ''}
              ${prop.value ? `<button type="button" class="notion-prop-act-btn btn-prop-copy" title="Copy"><i class="fa-regular fa-copy"></i></button>` : ''}
              ${!prop.fromSchema ? `<button type="button" class="notion-prop-act-btn danger btn-prop-remove" title="Remove property"><i class="fa-solid fa-xmark"></i></button>` : ''}
            </div>
          </div>
          ${def.hasStrength ? `<div class="notion-prop-strength-track"><div class="strength-bar ${prop.value ? Generator.calculateStrength(prop.value).score : ''}" style="height:100%;"></div></div>` : ''}
          ${prop.key === 'totp' && prop.value ? `
            <div data-totp-secret="${escapeHtml(prop.value)}" style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem; margin-top:0.25rem; padding:0.25rem 0.45rem; border-radius:6px; background:rgba(6,182,212,0.08); border:1px solid rgba(6,182,212,0.22);">
              <span style="font-size:0.72rem; color:var(--accent-cyan);">LIVE 2FA <span class="totp-sec-countdown">(30s)</span></span>
              <span class="totp-code-display" style="font-family:var(--font-mono); font-size:0.95rem; font-weight:700; letter-spacing:0.12em; color:#fff;">------</span>
              <button type="button" class="notion-prop-act-btn btn-copy-live-prop-totp" title="Copy 6-digit OTP"><i class="fa-regular fa-copy"></i></button>
            </div>
          ` : ''}
        </div>
      `;

      const propChk = row.querySelector('.btn-prop-chk');
      if (propChk) {
        propChk.disabled = !!notionState.locked;
        propChk.addEventListener('change', () => {
          prop.value = propChk.checked ? 'Yes' : '';
          markNotionDirty(true);
          renderNotionProperties();
        });
      }

      const optTrigger = row.querySelector('.btn-prop-opt-trigger');
      if (optTrigger) {
        optTrigger.addEventListener('click', (e) => {
          e.stopPropagation();
          if (notionState.locked) return;
          const existingVals = sameDbItems.map(it => {
            const c = Array.isArray(it.customFields) ? it.customFields.find(f => String(f.label || '').toLowerCase() === String(prop.label || '').toLowerCase()) : null;
            return c ? c.value : '';
          }).filter(Boolean);
          openNotionOptionPopover({
            anchorEl: optTrigger,
            propDef: schemaDef || { name: prop.label, type: pType },
            currentVal: prop.value,
            isMulti: pType === 'multi_select',
            existingRowValues: existingVals,
            onSelect: (nextVal) => {
              prop.value = nextVal;
              markNotionDirty(true);
              renderNotionProperties();
            }
          });
        });
      }

      row.querySelectorAll('.btn-prop-rel-open').forEach(relBtn => {
        relBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          if (relBtn.dataset.relId) openPreviewModal(relBtn.dataset.relId, { pushHistory: true });
        });
      });

      const labelInp = row.querySelector('.notion-prop-custom-label-input');
      if (labelInp) {
        labelInp.addEventListener('input', () => {
          prop.label = labelInp.value;
          markNotionDirty(true);
        });
      }

      const valInp = row.querySelector('.notion-prop-input, .notion-prop-textarea');
      if (valInp) {
        if (def.multiline) setTimeout(() => autoResizeNotionTextarea(valInp), 0);
        valInp.addEventListener('input', () => {
          let v = valInp.value;
          if (def.upper) v = v.toUpperCase();
          prop.value = v;
          if (def.multiline) autoResizeNotionTextarea(valInp);
          if (def.hasStrength) {
            const bar = row.querySelector('.strength-bar');
            if (bar) bar.className = `strength-bar ${v ? Generator.calculateStrength(v).score : ''}`;
          }
          if (['cardnumber', 'cardholder', 'exp', 'cvv'].includes(prop.key)) {
            renderNotionCardWidget();
          }
          if (prop.key === 'totp') {
            renderNotionProperties();
            return;
          }
          if (!prop.isSecret && prop.key === 'custom') {
            handleMentionInputCheck(valInp);
          }
          markNotionDirty(true);
        });
        if (!prop.isSecret && prop.key === 'custom') {
          valInp.addEventListener('keydown', handleNotionMentionKeydown, true);
        }
      }

      row.querySelector('.btn-copy-live-prop-totp')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const codeTxt = row.querySelector('.totp-code-display')?.textContent?.replace(/\s+/g, '') || '';
        if (codeTxt && !codeTxt.includes('-')) copyToClipboard(codeTxt, '2FA Code copied!');
      });

      row.querySelector('.btn-prop-gen')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const pass = Generator.generate({ length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true });
        prop.value = pass;
        if (valInp) valInp.value = pass;
        const bar = row.querySelector('.strength-bar');
        if (bar) bar.className = `strength-bar ${Generator.calculateStrength(pass).score}`;
        markNotionDirty(true);
        showToast('Generated strong password!', 'info');
      });

      row.querySelector('.btn-prop-open-url')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const u = (prop.value || '').trim();
        if (u) window.open(/^https?:\/\//i.test(u) ? u : `https://${u}`, '_blank');
      });

      row.querySelector('.btn-prop-toggle-secret-mode')?.addEventListener('click', (e) => {
        e.stopPropagation();
        prop.isSecret = !prop.isSecret;
        prop.revealed = false;
        renderNotionProperties();
        markNotionDirty(true);
      });

      row.querySelector('.btn-prop-reveal')?.addEventListener('click', (e) => {
        e.stopPropagation();
        prop.revealed = !prop.revealed;
        renderNotionProperties();
      });

      row.querySelector('.btn-prop-copy')?.addEventListener('click', (e) => {
        e.stopPropagation();
        if (prop.value) copyToClipboard(prop.value, `${prop.label} copied!`);
      });

      row.querySelector('.btn-prop-remove')?.addEventListener('click', (e) => {
        e.stopPropagation();
        notionState.properties = notionState.properties.filter(p => p.id !== prop.id);
        renderNotionProperties();
        markNotionDirty(true);
      });

      list.appendChild(row);
    });

    // 3. Tags Row (Shown when tags exist)
    if (notionState.tags.length > 0) {
      const tagsRow = document.createElement('div');
      tagsRow.className = 'notion-prop-row';
      tagsRow.innerHTML = `
        <div class="notion-prop-key"><i class="fa-solid fa-tags"></i><span class="notion-prop-key-label">Tags</span></div>
        <div class="notion-prop-val">
          <div class="notion-prop-tags-wrap" id="notion-prop-tags-wrap">
            ${notionState.tags.map(t => `<span class="tag-badge active" style="font-size:0.74rem;">#${escapeHtml(t)}</span>`).join('')}
          </div>
        </div>
      `;
      tagsRow.querySelector('#notion-prop-tags-wrap').addEventListener('click', (e) => {
        e.stopPropagation();
        openNotionTagsPopover(e.currentTarget);
      });
      list.appendChild(tagsRow);
    }

    // 4. Linked Pages Row (Shown when linkedIds exist)
    const validLinked = (state.editingLinkedIds || [])
      .map(lid => state.vaultItems.find(v => String(v.id) === String(lid) && !v.deleted && v.id !== notionState.editingId))
      .filter(Boolean);
    if (validLinked.length > 0) {
      const linkRow = document.createElement('div');
      linkRow.className = 'notion-prop-row';
      linkRow.innerHTML = `
        <div class="notion-prop-key"><i class="fa-solid fa-link"></i><span class="notion-prop-key-label">Linked Pages</span></div>
        <div class="notion-prop-val">
          <div class="linked-items-chips" style="padding:0.15rem 0.25rem;">
            ${validLinked.map(v => `
              <span class="linked-item-chip">
                ${getIconHtml(v)}
                <span>${escapeHtml(v.title)}</span>
                <button type="button" class="linked-chip-remove" data-remove-id="${escapeHtml(v.id)}" title="Unlink">
                  <i class="fa-solid fa-xmark"></i>
                </button>
              </span>
            `).join('')}
          </div>
        </div>
      `;
      linkRow.querySelectorAll('.linked-chip-remove').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          state.editingLinkedIds = state.editingLinkedIds.filter(id => String(id) !== String(b.dataset.removeId));
          renderNotionProperties();
          markNotionDirty(true);
        });
      });
      list.appendChild(linkRow);
    }
  }

  function openNotionPropertyPopover(anchorEl, query = '') {
    const pop = document.getElementById('notion-property-popover');
    const searchEl = document.getElementById('notion-property-search');
    const listEl = document.getElementById('notion-property-options');
    if (!pop || !listEl) return;

    closeAllNotionPopovers('notion-property-popover');
    const q = query.trim().toLowerCase();
    const addedSingletons = new Set(notionState.properties.map(p => p.key));
    const filtered = NOTION_PROPERTY_DEFS.filter(d =>
      (!q || d.label.toLowerCase().includes(q) || d.key.toLowerCase().includes(q)) &&
      (!d.singleton || !addedSingletons.has(d.key))
    );

    if (filtered.length === 0) {
      listEl.innerHTML = '<div class="mention-empty-state">All matching properties added</div>';
    } else {
      listEl.innerHTML = filtered.map(d => `
        <button type="button" class="notion-menu-item" data-add-prop-key="${escapeHtml(d.key)}">
          <span class="notion-menu-item-left"><i class="${d.icon}" style="width:16px; color:var(--text-muted);"></i><span>${escapeHtml(d.label)}</span></span>
        </button>
      `).join('');
      listEl.querySelectorAll('[data-add-prop-key]').forEach(btn => {
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          const key = btn.dataset.addPropKey;
          pop.classList.add('hidden');
          addNotionProperty(key);
        });
      });
    }

    pop.classList.remove('hidden');
    if (anchorEl) positionNotionPopover(pop, anchorEl, { width: 275 });
    if (searchEl && !query) {
      searchEl.value = '';
      setTimeout(() => searchEl.focus({ preventScroll: true }), 30);
    }
  }

  function openNotionCategoryPopover(anchorEl) {
    const pop = document.getElementById('notion-category-popover');
    if (!pop) return;
    closeAllNotionPopovers('notion-category-popover');

    const cats = [
      { id: 'note', name: 'Note / Blank Page', icon: 'fa-regular fa-file-lines' },
      { id: 'login', name: 'Login / Account', icon: 'fa-solid fa-globe' },
      { id: 'card', name: 'Debit Card', icon: 'fa-regular fa-credit-card' },
      { id: 'bank', name: 'Bank Account', icon: 'fa-solid fa-building-columns' },
      ...(state.customCategories || []).map(c => ({ id: c.id, name: c.name, icon: c.icon || 'fa-folder', color: c.color }))
    ];

    pop.innerHTML = `
      <div class="notion-pop-header"><span>Page Folder / Type</span></div>
      <div class="notion-pop-list">
        ${cats.map(c => `
          <button type="button" class="notion-menu-item" data-pick-cat="${escapeHtml(c.id)}">
            <span class="notion-menu-item-left">
              <i class="${formatIconClass(c.icon)}" style="${c.color ? `color:${escapeHtml(c.color)};` : 'color:var(--text-muted);'} width:16px;"></i>
              <span>${escapeHtml(c.name)}</span>
            </span>
            ${notionState.type === c.id ? '<i class="fa-solid fa-check" style="color:var(--accent-purple); font-size:0.75rem;"></i>' : ''}
          </button>
        `).join('')}
      </div>
    `;
    pop.querySelectorAll('[data-pick-cat]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        notionState.type = btn.dataset.pickCat;
        notionState.showCategoryProp = true;
        markNotionDirty(true);
        renderNotionProperties();
        renderNotionPageChrome();
        pop.classList.add('hidden');
      });
    });

    pop.classList.remove('hidden');
    if (anchorEl) positionNotionPopover(pop, anchorEl, { width: 245 });
  }
  const renderNotionCategoryPopover = () => {};

  function openNotionTagsPopover(anchorEl) {
    const pop = document.getElementById('notion-tags-popover');
    const listEl = document.getElementById('notion-tags-options');
    const inputEl = document.getElementById('notion-tag-new-input');
    if (!pop || !listEl) return;

    closeAllNotionPopovers('notion-tags-popover');
    const q = inputEl ? inputEl.value.trim().toLowerCase().replace(/^#/, '') : '';
    const allGlobal = new Set(notionState.tags);
    (state.vaultItems || []).forEach(i => {
      if (Array.isArray(i?.tags)) i.tags.forEach(t => { if (t) allGlobal.add(String(t).replace(/^#/, '').trim().toLowerCase()); });
    });

    const filtered = Array.from(allGlobal).filter(t => t && (!q || t.includes(q)));
    if (filtered.length === 0) {
      listEl.innerHTML = '<div class="mention-empty-state">Type a tag name above and click Add</div>';
    } else {
      listEl.innerHTML = filtered.map(tag => {
        const assigned = notionState.tags.includes(tag);
        return `
          <div class="notion-menu-item" style="padding:0.25rem 0.4rem;">
            <button type="button" class="notion-tag-pick-btn" data-toggle-tag="${escapeHtml(tag)}" style="flex:1; display:flex; align-items:center; gap:0.45rem; background:transparent; border:none; color:inherit; font:inherit; cursor:pointer; text-align:left;">
              <i class="fa-solid ${assigned ? 'fa-square-check' : 'fa-regular fa-square'}" style="color:${assigned ? 'var(--accent-purple)' : 'var(--text-dim)'};"></i>
              <span>#${escapeHtml(tag)}</span>
            </button>
            <button type="button" class="notion-prop-act-btn danger btn-del-tag-pop" data-del-tag="${escapeHtml(tag)}" title="Delete globally"><i class="fa-solid fa-trash"></i></button>
          </div>
        `;
      }).join('');

      listEl.querySelectorAll('.notion-tag-pick-btn').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          const t = b.dataset.toggleTag;
          if (notionState.tags.includes(t)) notionState.tags = notionState.tags.filter(x => x !== t);
          else notionState.tags.push(t);
          syncTagsHiddenInput();
          renderNotionProperties();
          openNotionTagsPopover(anchorEl);
          markNotionDirty(true);
        });
      });

      listEl.querySelectorAll('.btn-del-tag-pop').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          deleteGlobalTag(b.dataset.delTag);
          openNotionTagsPopover(anchorEl);
        });
      });
    }

    pop.classList.remove('hidden');
    if (anchorEl) positionNotionPopover(pop, anchorEl, { width: 270 });
    if (inputEl && document.activeElement !== inputEl) {
      setTimeout(() => inputEl.focus({ preventScroll: true }), 30);
    }
  }

  // Handle Mention Arrow/Enter interception inside Notion textareas & custom properties
  function handleNotionMentionKeydown(e) {
    const mentionPop = document.getElementById('mention-autocomplete-popover');
    if (!mentionPop || mentionPop.classList.contains('hidden')) return false;
    if (e.key === 'ArrowDown') {
      e.preventDefault(); e.stopPropagation();
      if (mentionState.results.length > 0) {
        mentionState.activeIdx = (mentionState.activeIdx + 1) % mentionState.results.length;
        renderMentionAutocomplete();
      }
      return true;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault(); e.stopPropagation();
      if (mentionState.results.length > 0) {
        mentionState.activeIdx = (mentionState.activeIdx - 1 + mentionState.results.length) % mentionState.results.length;
        renderMentionAutocomplete();
      }
      return true;
    }
    if (e.key === 'Enter' || e.key === 'Tab') {
      if (mentionState.results.length > 0) {
        e.preventDefault(); e.stopPropagation();
        lastMentionEnterAt = Date.now();
        const chosen = mentionState.results[mentionState.activeIdx] || mentionState.results[0];
        if (chosen) insertSelectedMention(chosen);
      }
      return true;
    }
    if (e.key === 'Escape') {
      e.preventDefault(); e.stopPropagation();
      closeMentionAutocomplete();
      return true;
    }
    return false;
  }

  function focusNotionBlockById(blockId, pos = 'end') {
    const container = DOM.notionBlocksEditor;
    if (!container || !blockId) return;
    notionState.activeEditBlockId = blockId;
    let host = container.querySelector(`[data-block-id="${CSS.escape(String(blockId))}"]`);
    let el = host ? host.querySelector('textarea.notion-block-focusable, input.notion-block-focusable') : null;
    if (!el) {
      renderNotionBlocks();
      host = container.querySelector(`[data-block-id="${CSS.escape(String(blockId))}"]`);
      el = host ? host.querySelector('.notion-block-focusable') : null;
    }
    if (!el) return;
    el.focus({ preventScroll: true });
    requestAnimationFrame(() => {
      if (document.activeElement !== el) el.focus({ preventScroll: true });
    });
    if (typeof el.setSelectionRange === 'function') {
      const len = (el.value || '').length;
      const targetPos = pos === 'start' ? 0 : (typeof pos === 'number' ? Math.min(pos, len) : len);
      el.setSelectionRange(targetPos, targetPos);
    }
  }

  function focusNotionBlock(idx, pos = 'end') {
    const blk = notionState.blocks[idx];
    if (blk) {
      focusNotionBlockById(blk.id, pos);
    }
  }

  function openNotionSlashMenu(blockIdx, anchorElOrRect, opts = {}) {
    const pop = document.getElementById('notion-slash-menu');
    if (!pop) return;
    closeAllNotionPopovers('notion-slash-menu');

    notionState.slash = {
      blockIdx,
      targetList: Array.isArray(opts.targetList) ? opts.targetList : notionState.blocks,
      mode: opts.mode || 'slash',
      startIdx: typeof opts.startIdx === 'number' ? opts.startIdx : 0,
      endIdx: typeof opts.endIdx === 'number' ? opts.endIdx : 0,
      query: (opts.query || '').toLowerCase(),
      inputEl: opts.inputEl || null,
      activeIdx: 0
    };

    renderNotionSlashMenu(anchorElOrRect);
  }

  function getFilteredSlashCommands() {
    const q = notionState.slash?.query || '';
    return NOTION_SLASH_COMMANDS.filter(cmd =>
      !q ||
      cmd.title.toLowerCase().includes(q) ||
      cmd.type.toLowerCase().includes(q) ||
      cmd.desc.toLowerCase().includes(q) ||
      (cmd.shortcut && cmd.shortcut.toLowerCase().includes(q))
    );
  }

  function renderNotionSlashMenu(anchorElOrRect = null) {
    const pop = document.getElementById('notion-slash-menu');
    if (!pop || !notionState.slash) return;
    const list = getFilteredSlashCommands();
    if (notionState.slash.activeIdx >= list.length) notionState.slash.activeIdx = 0;

    if (list.length === 0) {
      pop.innerHTML = '<div class="mention-empty-state">No matching Notion block</div>';
    } else {
      let lastGroup = '';
      let html = '';
      list.forEach((cmd, idx) => {
        if (cmd.group !== lastGroup) {
          lastGroup = cmd.group;
          html += `<div class="notion-slash-group-label">${escapeHtml(cmd.group)}</div>`;
        }
        html += `
          <button type="button" class="notion-slash-item ${idx === notionState.slash.activeIdx ? 'active' : ''}" data-slash-idx="${idx}">
            <div class="notion-slash-item-icon">${escapeHtml(cmd.icon)}</div>
            <div class="notion-slash-item-meta">
              <span class="notion-slash-item-title">${escapeHtml(cmd.title)}</span>
              <span class="notion-slash-item-desc">${escapeHtml(cmd.desc)}</span>
            </div>
            ${cmd.shortcut ? `<span class="notion-slash-shortcut">${escapeHtml(cmd.shortcut)}</span>` : ''}
          </button>
        `;
      });
      pop.innerHTML = html;
      pop.querySelectorAll('[data-slash-idx]').forEach(btn => {
        btn.addEventListener('mousedown', e => e.preventDefault());
        btn.addEventListener('click', (e) => {
          e.stopPropagation();
          const chosen = list[parseInt(btn.dataset.slashIdx, 10)];
          if (chosen) applySlashCommand(chosen);
        });
      });
    }

    pop.classList.remove('hidden');
    if (anchorElOrRect) {
      positionNotionPopover(pop, anchorElOrRect, { width: 324, maxHeight: 330 });
    }
    const activeItem = pop.querySelector('.notion-slash-item.active');
    if (activeItem) activeItem.scrollIntoView({ block: 'nearest' });
  }

  function applySlashCommand(cmd) {
    if (!notionState.slash || !cmd) return;
    const { blockIdx, targetList, mode, startIdx, endIdx } = notionState.slash;
    const activeList = Array.isArray(targetList) ? targetList : notionState.blocks;
    const blk = activeList[blockIdx];
    document.getElementById('notion-slash-menu')?.classList.add('hidden');
    notionState.slash = null;

    if (cmd.type === '@mention') {
      if (blk) {
        if (mode === 'slash') {
          const val = blk.text || '';
          blk.text = val.slice(0, startIdx) + '@' + val.slice(endIdx);
          renderNotionBlocks();
          focusNotionBlockById(blk.id, startIdx + 1);
        } else {
          blk.text = (blk.text ? blk.text + ' @' : '@');
          renderNotionBlocks();
          focusNotionBlockById(blk.id, 'end');
        }
        const host = DOM.notionBlocksEditor?.querySelector(`[data-block-id="${CSS.escape(String(blk.id))}"]`);
        const ta = host?.querySelector('.notion-block-focusable');
        if (ta) handleMentionInputCheck(ta);
      }
      return;
    }

    let targetIdx = blockIdx;
    if (mode === 'slash' && blk) {
      const cleaned = ((blk.text || '').slice(0, startIdx) + (blk.text || '').slice(endIdx)).replace(/^\s+/, '');
      const fresh = createNotionBlock(cmd.type, { text: cleaned, color: blk.color || 'default', textColor: blk.textColor || 'default' });
      activeList[blockIdx] = fresh;
    } else if (blk && blk.type === 'paragraph' && !(blk.text || '').trim()) {
      activeList[blockIdx] = createNotionBlock(cmd.type, { color: blk.color || 'default', textColor: blk.textColor || 'default' });
    } else {
      targetIdx = blockIdx + 1;
      activeList.splice(targetIdx, 0, createNotionBlock(cmd.type));
    }

    if (cmd.type === 'divider') {
      const next = createNotionBlock('paragraph');
      activeList.splice(targetIdx + 1, 0, next);
      targetIdx = targetIdx + 1;
    } else if (cmd.type === 'child_page') {
      const newPageId = 'item_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7);
      const now = Date.now();
      const parentRef = notionState.editingId || 'workspace';
      const subItem = {
        id: newPageId,
        type: notionState.type || 'note',
        parentId: parentRef,
        title: 'Untitled sub-page',
        notes: '',
        tags: [],
        blocks: [createNotionBlock('paragraph')],
        createdAt: now,
        updatedAt: now,
        orderIndex: -now
      };
      state.vaultItems.unshift(subItem);
      const placed = activeList[targetIdx];
      if (placed) {
        placed.targetId = newPageId;
        placed.title = subItem.title;
      }
      saveLocalData();
      renderSidebarNotionTree();
    } else if (cmd.type === 'child_db') {
      const catId = 'cat_' + Date.now();
      const dbTitle = 'Untitled Database';
      state.customCategories.push({
        id: catId,
        name: dbTitle,
        icon: 'fa-solid fa-table',
        color: '#8b5cf6',
        hideFromSidebar: true,
        schemaProps: [
          { name: 'Status', key: 'status', type: 'status', isSecret: false },
          { name: 'Category / Info', key: 'username', isSecret: false }
        ]
      });
      const placed = activeList[targetIdx];
      if (placed) {
        placed.dbCatId = catId;
        placed.title = dbTitle;
      }
      saveLocalData();
    }

    markNotionDirty(true);
    renderNotionBlocks();
    const targetBlk = activeList[targetIdx];
    if (targetBlk) focusNotionBlockById(targetBlk.id, 'end');
  }

  function openNotionBlockMenu(idx, anchorEl, targetList = null) {
    const activeList = Array.isArray(targetList) ? targetList : notionState.blocks;
    const pop = document.getElementById('notion-block-menu');
    const blk = activeList[idx];
    if (!pop || !blk) return;
    closeAllNotionPopovers('notion-block-menu');
    notionState.blockMenuIdx = idx;

    const turnTypes = ['paragraph', 'h1', 'h2', 'h3', 'todo', 'bullet', 'numbered', 'toggle', 'quote', 'callout', 'code'];
    const textColors = [
      { id: 'default', label: 'Default', hex: '#e2e8f0' },
      { id: 'gray', label: 'Gray', hex: '#9b9a97' },
      { id: 'brown', label: 'Brown', hex: '#ba856f' },
      { id: 'orange', label: 'Orange', hex: '#ffa344' },
      { id: 'yellow', label: 'Yellow', hex: '#ffdc49' },
      { id: 'green', label: 'Green', hex: '#4dab9a' },
      { id: 'blue', label: 'Blue', hex: '#529cca' },
      { id: 'purple', label: 'Purple', hex: '#9a6dd7' },
      { id: 'pink', label: 'Pink', hex: '#e255a1' },
      { id: 'red', label: 'Red', hex: '#ff7369' }
    ];

    pop.innerHTML = `
      <div class="notion-pop-header"><span>Block Actions</span></div>
      <button type="button" class="notion-menu-item" data-bact="dup"><span class="notion-menu-item-left"><i class="fa-regular fa-clone"></i><span>Duplicate</span></span></button>
      ${idx > 0 ? `<button type="button" class="notion-menu-item" data-bact="up"><span class="notion-menu-item-left"><i class="fa-solid fa-arrow-up"></i><span>Move Up</span></span></button>` : ''}
      ${idx < activeList.length - 1 ? `<button type="button" class="notion-menu-item" data-bact="down"><span class="notion-menu-item-left"><i class="fa-solid fa-arrow-down"></i><span>Move Down</span></span></button>` : ''}
      ${blk.text ? `<button type="button" class="notion-menu-item" data-bact="copy"><span class="notion-menu-item-left"><i class="fa-regular fa-copy"></i><span>Copy Content</span></span></button>` : ''}
      <div class="notion-menu-divider"></div>
      <div class="notion-slash-group-label">Turn into</div>
      <div style="display:grid; grid-template-columns:repeat(2, 1fr); gap:0.2rem; padding:0.15rem 0.25rem;">
        ${turnTypes.map(t => {
          const def = NOTION_SLASH_COMMANDS.find(c => c.type === t);
          return `<button type="button" class="notion-menu-item ${blk.type === t ? 'active' : ''}" style="padding:0.28rem 0.4rem; font-size:0.75rem;" data-turn-type="${t}"><span>${escapeHtml(def ? def.title : t)}</span></button>`;
        }).join('')}
      </div>
      <div class="notion-menu-divider"></div>
      <div class="notion-slash-group-label">Text Color</div>
      <div class="notion-color-swatches-row">
        ${textColors.map(c => `<button type="button" class="notion-color-chip ${(blk.textColor || 'default') === c.id ? 'active' : ''}" data-txt-color="${c.id}" style="color:${c.hex}; background:rgba(255,255,255,0.04); font-weight:700; font-size:0.72rem;" title="${c.label} text">A</button>`).join('')}
      </div>
      <div class="notion-slash-group-label">Background Color</div>
      <div class="notion-color-swatches-row">
        ${NOTION_BLOCK_COLORS.map(c => `<button type="button" class="notion-color-chip ${(blk.color || 'default') === c.id ? 'active' : ''}" data-blk-color="${c.id}" style="background:${c.swatch === 'transparent' ? 'rgba(255,255,255,0.06)' : c.swatch};" title="${c.label}"></button>`).join('')}
      </div>
      <div class="notion-menu-divider"></div>
      <button type="button" class="notion-menu-item danger" data-bact="del"><span class="notion-menu-item-left"><i class="fa-solid fa-trash"></i><span>Delete Block</span></span></button>
    `;

    pop.querySelectorAll('[data-bact]').forEach(b => {
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        const act = b.dataset.bact;
        pop.classList.add('hidden');
        if (act === 'dup') {
          activeList.splice(idx + 1, 0, createNotionBlock(blk.type, { ...blk, id: undefined }));
          markNotionDirty(true);
          renderNotionBlocks();
        } else if (act === 'up' && idx > 0) {
          const [m] = activeList.splice(idx, 1);
          activeList.splice(idx - 1, 0, m);
          markNotionDirty(true);
          renderNotionBlocks();
        } else if (act === 'down' && idx < activeList.length - 1) {
          const [m] = activeList.splice(idx, 1);
          activeList.splice(idx + 1, 0, m);
          markNotionDirty(true);
          renderNotionBlocks();
        } else if (act === 'copy') {
          copyToClipboard(blk.text || '', 'Block content copied!');
        } else if (act === 'del') {
          activeList.splice(idx, 1);
          if (activeList === notionState.blocks && activeList.length === 0) {
            activeList.push(createNotionBlock('paragraph'));
          }
          markNotionDirty(true);
          renderNotionBlocks();
        }
      });
    });

    pop.querySelectorAll('[data-turn-type]').forEach(b => {
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        const newType = b.dataset.turnType;
        const fresh = createNotionBlock(newType, { text: blk.text || '', color: blk.color || 'default', textColor: blk.textColor || 'default' });
        activeList[idx] = fresh;
        pop.classList.add('hidden');
        markNotionDirty(true);
        renderNotionBlocks();
        focusNotionBlockById(fresh.id, 'end');
      });
    });

    pop.querySelectorAll('[data-txt-color]').forEach(b => {
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        blk.textColor = b.dataset.txtColor;
        pop.classList.add('hidden');
        markNotionDirty(true);
        renderNotionBlocks();
      });
    });

    pop.querySelectorAll('[data-blk-color]').forEach(b => {
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        blk.color = b.dataset.blkColor;
        pop.classList.add('hidden');
        markNotionDirty(true);
        renderNotionBlocks();
      });
    });

    pop.classList.remove('hidden');
    if (anchorEl) positionNotionPopover(pop, anchorEl, { width: 255, maxHeight: Math.min(340, window.innerHeight - 24) });
  }

  function cloneNotionBlocks(arr) {
    if (!Array.isArray(arr)) return [];
    return arr.map(b => {
      if (!b) return null;
      const copy = { ...b };
      if (Array.isArray(b.rows)) copy.rows = b.rows.map(r => (Array.isArray(r) ? [...r] : []));
      if (Array.isArray(b.children)) copy.children = cloneNotionBlocks(b.children);
      if (Array.isArray(b.columns)) copy.columns = b.columns.map(col => cloneNotionBlocks(col));
      return copy;
    }).filter(Boolean);
  }

  function showNotionSelectionToolbarForInput(ta) {
    const toolbar = DOM.notionSelectionToolbar || document.getElementById('notion-selection-toolbar');
    if (!toolbar || !ta || notionState.locked) return;
    const start = ta.selectionStart;
    const end = ta.selectionEnd;
    if (typeof start !== 'number' || typeof end !== 'number' || end <= start) {
      toolbar.classList.add('hidden');
      notionState.activeSelTarget = null;
      return;
    }
    notionState.activeSelTarget = { inputEl: ta, start, end };
    const rect = getCaretAnchorRect(ta);
    toolbar.classList.remove('hidden');
    const tbW = toolbar.offsetWidth || 220;
    const tbH = toolbar.offsetHeight || 36;
    const left = Math.max(12, Math.min(rect.left, window.innerWidth - tbW - 12));
    const top = Math.max(12, rect.top - tbH - 8);
    toolbar.style.left = `${Math.round(left)}px`;
    toolbar.style.top = `${Math.round(top)}px`;
  }

  function createNotionInlineEditable(blk, opts = {}) {
    const fieldWrap = document.createElement('div');
    fieldWrap.style.width = '100%';
    fieldWrap.style.minWidth = '0';
    const rawVal = opts.isBody ? (blk.body || '') : (blk.text || '');
    const isRichEligible = !opts.forcePlainTextarea && !opts.isBody &&
      ['paragraph', 'h1', 'h2', 'h3', 'bullet', 'numbered', 'quote', 'todo', 'callout', 'toggle'].includes(blk.type);
    const shouldRenderRichView = isRichEligible && !!rawVal.trim() && notionState.activeEditBlockId !== blk.id;

    if (shouldRenderRichView) {
      const viewDiv = document.createElement('div');
      viewDiv.className = 'notion-rich-view';
      viewDiv.innerHTML = formatNotionInlineRichText(rawVal);

      viewDiv.querySelectorAll('[data-mention-id]').forEach(chip => {
        chip.addEventListener('click', (e) => {
          e.stopPropagation();
          openPreviewModal(chip.dataset.mentionId, { pushHistory: true });
        });
      });

      viewDiv.addEventListener('click', (e) => {
        if (e.target.closest('a, [data-mention-id], button')) return;
        if (notionState.locked) return;
        e.stopPropagation();
        notionState.activeEditBlockId = blk.id;
        mountTextarea(true);
      });
      fieldWrap.appendChild(viewDiv);
      return fieldWrap;
    }

    function mountTextarea(autoFocusNow = false) {
      fieldWrap.innerHTML = '';
      const ta = document.createElement('textarea');
      ta.className = 'notion-block-textarea' + (opts.focusable !== false ? ' notion-block-focusable' : '');
      ta.rows = 1;
      ta.readOnly = !!notionState.locked;
      ta.placeholder = opts.placeholder || '';
      if (opts.extraStyle) ta.style.cssText = opts.extraStyle;
      ta.value = opts.isBody ? (blk.body || '') : (blk.text || '');
      if (typeof opts.bindFn === 'function') opts.bindFn(ta, { ...opts, fieldWrap, onReturnToView: () => {
        if (isRichEligible && (opts.isBody ? blk.body : blk.text || '').trim()) {
          if (notionState.activeEditBlockId === blk.id) notionState.activeEditBlockId = null;
          renderNotionBlocks();
        }
      }});
      fieldWrap.appendChild(ta);
      setTimeout(() => {
        autoResizeNotionTextarea(ta);
        if (autoFocusNow) {
          ta.focus({ preventScroll: true });
          const len = ta.value.length;
          if (typeof ta.setSelectionRange === 'function') ta.setSelectionRange(len, len);
        }
      }, 0);
    }

    mountTextarea(false);
    return fieldWrap;
  }

  function renderSingleNotionBlockContent(blk, content, ctx = {}) {
    const activeList = Array.isArray(ctx.list) ? ctx.list : notionState.blocks;
    const idx = typeof ctx.idx === 'number' ? ctx.idx : activeList.indexOf(blk);
    const isTopLevel = !ctx.nested;
    const numCount = ctx.numCount || 1;
    content.dataset.blockId = String(blk.id || '');

    const bindTextBlockEvents = (ta, opts = {}) => {
      setTimeout(() => autoResizeNotionTextarea(ta), 0);
      ta.addEventListener('focus', () => {
        notionState.activeEditBlockId = blk.id;
      });
      ta.addEventListener('blur', () => {
        setTimeout(() => {
          if (!ta.isConnected) return;
          if (notionState.activeSelTarget || document.activeElement?.closest('#notion-selection-toolbar')) return;
          const slashOpen = !document.getElementById('notion-slash-menu')?.classList.contains('hidden');
          const mentionOpen = !document.getElementById('mention-autocomplete-popover')?.classList.contains('hidden');
          if (!slashOpen && !mentionOpen && document.activeElement !== ta && typeof opts.onReturnToView === 'function') {
            opts.onReturnToView();
          }
        }, 180);
      });
      ta.addEventListener('mouseup', () => showNotionSelectionToolbarForInput(ta));
      ta.addEventListener('keyup', (e) => {
        if (e.shiftKey || e.key === 'Shift') showNotionSelectionToolbarForInput(ta);
        else if (ta.selectionStart === ta.selectionEnd) {
          document.getElementById('notion-selection-toolbar')?.classList.add('hidden');
        }
      });

      ta.addEventListener('input', () => {
        if (notionState.locked) return;
        const val = ta.value;
        if (opts.isBody) blk.body = val;
        else blk.text = val;
        autoResizeNotionTextarea(ta);
        markNotionDirty(true);

        if (idx >= 0 && !opts.isBody && (blk.type === 'paragraph' || blk.type === 'bullet' || blk.type === 'todo')) {
          const mdRules = [
            { re: /^#\s$/, type: 'h1' },
            { re: /^##\s$/, type: 'h2' },
            { re: /^###\s$/, type: 'h3' },
            { re: /^[-*]\s$/, type: 'bullet' },
            { re: /^1\.\s$/, type: 'numbered' },
            { re: /^\[\s?\]\s$/, type: 'todo' },
            { re: /^>\s$/, type: 'toggle' },
            { re: /^"\s$/, type: 'quote' },
            { re: /^---$/, type: 'divider' },
            { re: /^```$/, type: 'code' }
          ];
          const hit = mdRules.find(r => r.re.test(val));
          if (hit) {
            const rep = createNotionBlock(hit.type, { color: blk.color || 'default', textColor: blk.textColor || 'default' });
            activeList[idx] = rep;
            if (hit.type === 'divider') {
              const nextP = createNotionBlock('paragraph');
              activeList.splice(idx + 1, 0, nextP);
              renderNotionBlocks();
              focusNotionBlockById(nextP.id, 'start');
            } else {
              renderNotionBlocks();
              focusNotionBlockById(rep.id, 'start');
            }
            return;
          }
        }

        if (idx >= 0 && !opts.isBody && !opts.noSlash && typeof ta.selectionStart === 'number') {
          const before = val.slice(0, ta.selectionStart);
          const sMatch = before.match(/(^|\s)\/([a-z0-9_-]{0,20})$/i);
          if (sMatch) {
            const slashStart = ta.selectionStart - sMatch[2].length - 1;
            openNotionSlashMenu(idx, getCaretAnchorRect(ta), {
              targetList: activeList,
              mode: 'slash',
              startIdx: slashStart,
              endIdx: ta.selectionStart,
              query: sMatch[2],
              inputEl: ta
            });
            closeMentionAutocomplete();
            return;
          }
        }
        if (notionState.slash && notionState.slash.mode === 'slash' && notionState.slash.blockIdx === idx) {
          document.getElementById('notion-slash-menu')?.classList.add('hidden');
          notionState.slash = null;
        }
        handleMentionInputCheck(ta);
      });

      ta.addEventListener('keydown', (e) => {
        if (notionState.locked && !['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Escape'].includes(e.key)) {
          return;
        }
        if (idx >= 0) {
          const slashPop = document.getElementById('notion-slash-menu');
          if (slashPop && !slashPop.classList.contains('hidden') && notionState.slash) {
            const cmds = getFilteredSlashCommands();
            if (e.key === 'ArrowDown') {
              e.preventDefault(); e.stopPropagation();
              if (cmds.length > 0) {
                notionState.slash.activeIdx = (notionState.slash.activeIdx + 1) % cmds.length;
                renderNotionSlashMenu();
              }
              return;
            }
            if (e.key === 'ArrowUp') {
              e.preventDefault(); e.stopPropagation();
              if (cmds.length > 0) {
                notionState.slash.activeIdx = (notionState.slash.activeIdx - 1 + cmds.length) % cmds.length;
                renderNotionSlashMenu();
              }
              return;
            }
            if (e.key === 'Enter' || e.key === 'Tab') {
              e.preventDefault(); e.stopPropagation();
              lastMentionEnterAt = Date.now();
              if (cmds.length > 0) applySlashCommand(cmds[notionState.slash.activeIdx] || cmds[0]);
              return;
            }
            if (e.key === 'Escape') {
              e.preventDefault(); e.stopPropagation();
              slashPop.classList.add('hidden');
              notionState.slash = null;
              return;
            }
          }
        }

        if (handleNotionMentionKeydown(e)) return;

        if (idx >= 0 && e.key === 'Enter' && !e.shiftKey && !opts.allowEnterNewline && !opts.isBody) {
          e.preventDefault();
          if (['bullet', 'numbered', 'todo'].includes(blk.type) && !(blk.text || '').trim()) {
            const rep = createNotionBlock('paragraph');
            activeList[idx] = rep;
            renderNotionBlocks();
            focusNotionBlockById(rep.id, 'start');
            return;
          }
          const pos = ta.selectionStart || 0;
          const cur = blk.text || '';
          blk.text = cur.slice(0, pos);
          const tail = cur.slice(pos);
          const nextType = ['bullet', 'numbered', 'todo'].includes(blk.type) ? blk.type : 'paragraph';
          const nextBlk = createNotionBlock(nextType, { text: tail });
          activeList.splice(idx + 1, 0, nextBlk);
          notionState.activeEditBlockId = nextBlk.id;
          markNotionDirty(true);
          renderNotionBlocks();
          focusNotionBlockById(nextBlk.id, 'start');
          return;
        }

        if (idx >= 0 && e.key === 'Backspace' && !opts.isBody && (ta.selectionStart === 0 && ta.selectionEnd === 0)) {
          if (blk.type !== 'paragraph') {
            e.preventDefault();
            const rep = createNotionBlock('paragraph', { text: blk.text || '', color: blk.color || 'default', textColor: blk.textColor || 'default' });
            activeList[idx] = rep;
            notionState.activeEditBlockId = rep.id;
            markNotionDirty(true);
            renderNotionBlocks();
            focusNotionBlockById(rep.id, 'start');
            return;
          }
          if ((idx > 0 || activeList.length > 1) && !(blk.text || '')) {
            e.preventDefault();
            const prevBlk = activeList[Math.max(0, idx - 1)];
            activeList.splice(idx, 1);
            markNotionDirty(true);
            renderNotionBlocks();
            if (prevBlk && prevBlk !== blk) focusNotionBlockById(prevBlk.id, 'end');
            return;
          }
        }

        if (isTopLevel && idx >= 0) {
          if (e.key === 'ArrowUp' && !opts.isBody && ta.selectionStart === 0 && idx > 0) {
            e.preventDefault();
            focusNotionBlock(idx - 1, 'end');
          } else if (e.key === 'ArrowDown' && !opts.isBody && ta.selectionStart === (ta.value || '').length && idx < notionState.blocks.length - 1) {
            e.preventDefault();
            focusNotionBlock(idx + 1, 'start');
          }
        }
      });
    };

    if (blk.type === 'divider') {
      content.innerHTML = '<div class="notion-blk-divider-wrap"><div class="notion-blk-divider-line"></div></div>';
      return;
    }

    if (blk.type === 'todo') {
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-todo-wrap' + (blk.checked ? ' notion-todo-done' : '');
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.className = 'notion-todo-checkbox';
      chk.checked = !!blk.checked;
      chk.addEventListener('change', (e) => {
        blk.checked = e.target.checked;
        wrap.classList.toggle('notion-todo-done', blk.checked);
        markNotionDirty(true);
      });
      chk.addEventListener('keydown', (e) => {
        if (isTopLevel && idx >= 0 && e.key === 'Enter' && !notionState.locked) {
          e.preventDefault();
          const nb = createNotionBlock('todo');
          notionState.blocks.splice(idx + 1, 0, nb);
          notionState.activeEditBlockId = nb.id;
          markNotionDirty(true);
          renderNotionBlocks();
          focusNotionBlock(idx + 1, 'start');
        }
      });
      wrap.appendChild(chk);
      wrap.appendChild(createNotionInlineEditable(blk, {
        placeholder: 'To-do item (type / for commands)...',
        bindFn: bindTextBlockEvents
      }));
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'bullet' || blk.type === 'numbered') {
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-list-wrap';
      const marker = document.createElement('span');
      marker.className = 'notion-list-marker';
      marker.textContent = blk.type === 'bullet' ? '•' : `${numCount}.`;
      wrap.appendChild(marker);
      wrap.appendChild(createNotionInlineEditable(blk, {
        placeholder: 'List item...',
        bindFn: bindTextBlockEvents
      }));
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'toggle') {
      const hCls = blk.headingLevel ? ` is-h${blk.headingLevel}` : '';
      const head = document.createElement('div');
      head.className = 'notion-blk-toggle-head' + hCls;
      head.innerHTML = `<button type="button" class="notion-toggle-arrow ${blk.open ? 'is-open' : ''}" title="Toggle section"><i class="fa-solid fa-caret-right"></i></button>`;
      head.appendChild(createNotionInlineEditable(blk, {
        placeholder: blk.headingLevel ? `Toggle heading ${blk.headingLevel}...` : 'Toggle heading...',
        extraStyle: 'font-weight:600;',
        bindFn: bindTextBlockEvents
      }));

      const bodyWrap = document.createElement('div');
      bodyWrap.className = 'notion-toggle-body-wrap' + (blk.open ? '' : ' hidden');

      if (blk.body || (!Array.isArray(blk.children) || blk.children.length === 0)) {
        const taBody = document.createElement('textarea');
        taBody.className = 'notion-block-textarea';
        taBody.rows = 1;
        taBody.readOnly = !!notionState.locked;
        taBody.placeholder = 'Toggle body...';
        taBody.value = blk.body || '';
        bindTextBlockEvents(taBody, { isBody: true, allowEnterNewline: true, noSlash: true });
        bodyWrap.appendChild(taBody);
      }

      if (Array.isArray(blk.children) && blk.children.length > 0) {
        let nestedNum = 0;
        blk.children.forEach((ch, chIdx) => {
          if (ch.type === 'numbered') nestedNum += 1;
          else nestedNum = 0;
          const chRow = document.createElement('div');
          chRow.className = 'notion-block-row notion-nested-row';
          chRow.dataset.blockType = ch.type;
          chRow.style.paddingLeft = '0.2rem';
          const chContent = document.createElement('div');
          const chTxtClr = ch.textColor && ch.textColor !== 'default' ? ` notion-color-txt-${ch.textColor}` : '';
          chContent.className = 'notion-block-content' + (ch.color && ch.color !== 'default' ? ` notion-color-${ch.color}` : '') + chTxtClr;
          chContent.style.flex = '1';
          renderSingleNotionBlockContent(ch, chContent, { nested: true, list: blk.children, idx: chIdx, numCount: nestedNum });
          chRow.appendChild(chContent);
          if (!notionState.locked) {
            const miniActs = document.createElement('div');
            miniActs.className = 'notion-nested-mini-acts';
            miniActs.innerHTML = `<button type="button" class="notion-gutter-btn btn-n-menu" title="Block options"><i class="fa-solid fa-ellipsis"></i></button>`;
            miniActs.querySelector('.btn-n-menu').addEventListener('click', (e) => {
              e.stopPropagation();
              openNotionBlockMenu(chIdx, e.currentTarget, blk.children);
            });
            chRow.appendChild(miniActs);
          }
          bodyWrap.appendChild(chRow);
        });
      }

      if (!notionState.locked) {
        const addTogBtn = document.createElement('button');
        addTogBtn.type = 'button';
        addTogBtn.className = 'notion-col-mini-btn';
        addTogBtn.innerHTML = '<i class="fa-solid fa-plus"></i> Add block inside';
        addTogBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          if (!Array.isArray(blk.children)) blk.children = [];
          const nb = createNotionBlock('paragraph');
          blk.children.push(nb);
          blk.open = true;
          markNotionDirty(true);
          renderNotionBlocks();
          focusNotionBlockById(nb.id, 'start');
        });
        bodyWrap.appendChild(addTogBtn);
      }

      head.querySelector('.notion-toggle-arrow').addEventListener('click', (e) => {
        e.stopPropagation();
        blk.open = !blk.open;
        e.currentTarget.classList.toggle('is-open', blk.open);
        bodyWrap.classList.toggle('hidden', !blk.open);
      });
      content.appendChild(head);
      content.appendChild(bodyWrap);
      return;
    }

    if (blk.type === 'columns') {
      const cols = Array.isArray(blk.columns) && blk.columns.length > 0 ? blk.columns : [[createNotionBlock('paragraph')], [createNotionBlock('paragraph')]];
      blk.columns = cols;
      const grid = document.createElement('div');
      grid.className = 'notion-columns-grid';
      grid.style.setProperty('--col-count', String(Math.max(1, Math.min(5, cols.length))));
      cols.forEach((colArr, colIdx) => {
        if (!Array.isArray(colArr)) cols[colIdx] = [createNotionBlock('paragraph')];
        const safeCol = cols[colIdx];
        const pane = document.createElement('div');
        pane.className = 'notion-column-pane';
        let colNum = 0;
        safeCol.forEach((cBlk, cIdx) => {
          if (cBlk.type === 'numbered') colNum += 1;
          else colNum = 0;
          const cRow = document.createElement('div');
          cRow.className = 'notion-block-row notion-nested-row';
          cRow.dataset.blockType = cBlk.type;
          cRow.style.paddingLeft = '0';
          const cContent = document.createElement('div');
          const cTxtClr = cBlk.textColor && cBlk.textColor !== 'default' ? ` notion-color-txt-${cBlk.textColor}` : '';
          cContent.className = 'notion-block-content' + (cBlk.color && cBlk.color !== 'default' ? ` notion-color-${cBlk.color}` : '') + cTxtClr;
          cContent.style.flex = '1';
          renderSingleNotionBlockContent(cBlk, cContent, { nested: true, list: safeCol, idx: cIdx, numCount: colNum });
          cRow.appendChild(cContent);
          if (!notionState.locked) {
            const miniActs = document.createElement('div');
            miniActs.className = 'notion-nested-mini-acts';
            miniActs.innerHTML = `<button type="button" class="notion-gutter-btn btn-c-menu" title="Block options"><i class="fa-solid fa-ellipsis"></i></button>`;
            miniActs.querySelector('.btn-c-menu').addEventListener('click', (e) => {
              e.stopPropagation();
              openNotionBlockMenu(cIdx, e.currentTarget, safeCol);
            });
            cRow.appendChild(miniActs);
          }
          pane.appendChild(cRow);
        });
        if (!notionState.locked) {
          const colTb = document.createElement('div');
          colTb.className = 'notion-col-toolbar';
          colTb.innerHTML = `
            <button type="button" class="notion-col-mini-btn btn-col-add"><i class="fa-solid fa-plus"></i> Block</button>
            <div style="display:flex; gap:2px;">
              ${cols.length < 5 ? `<button type="button" class="notion-col-mini-btn btn-col-dup" title="Add Column">+ Col</button>` : ''}
              ${cols.length > 1 ? `<button type="button" class="notion-col-mini-btn btn-col-del" title="Remove Column">×</button>` : ''}
            </div>
          `;
          colTb.querySelector('.btn-col-add').addEventListener('click', (e) => {
            e.stopPropagation();
            const nb = createNotionBlock('paragraph');
            safeCol.push(nb);
            markNotionDirty(true);
            renderNotionBlocks();
            focusNotionBlockById(nb.id, 'start');
          });
          colTb.querySelector('.btn-col-dup')?.addEventListener('click', (e) => {
            e.stopPropagation();
            const nb = createNotionBlock('paragraph');
            cols.splice(colIdx + 1, 0, [nb]);
            markNotionDirty(true);
            renderNotionBlocks();
            focusNotionBlockById(nb.id, 'start');
          });
          colTb.querySelector('.btn-col-del')?.addEventListener('click', (e) => {
            e.stopPropagation();
            if (cols.length > 1) {
              cols.splice(colIdx, 1);
              markNotionDirty(true);
              renderNotionBlocks();
            }
          });
          pane.appendChild(colTb);
        }
        grid.appendChild(pane);
      });
      content.appendChild(grid);
      return;
    }

    if (blk.type === 'child_page') {
      const target = (state.vaultItems || []).find(v => String(v.id) === String(blk.targetId) && !v.deleted);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'notion-child-page-link notion-block-focusable';
      btn.innerHTML = `
        <span>${target ? getIconHtml(target) : '<i class="fa-regular fa-file-lines"></i>'}</span>
        <span class="notion-child-page-title">${escapeHtml(target ? target.title : (blk.title || blk.text || 'Untitled'))}</span>
        <i class="fa-solid fa-arrow-up-right-from-square" style="font-size:0.7rem; color:var(--text-dim); margin-left:auto;"></i>
      `;
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (target) openPreviewModal(target.id, { pushHistory: true });
        else showToast('Sub-page not found in vault', 'warning');
      });
      content.appendChild(btn);
      return;
    }

    if (blk.type === 'button') {
      const wrap = document.createElement('div');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'notion-blk-button-btn';
      btn.innerHTML = `<i class="fa-solid fa-bolt" style="font-size:0.75rem; color:var(--accent-purple);"></i><span>${escapeHtml(blk.label || blk.text || 'New Action')}</span>`;
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (notionState.locked) return;
        const dbAfter = (activeList || []).find((b, bIdx) => bIdx > idx && b && b.type === 'child_db');
        if (dbAfter && dbAfter.dbCatId) {
          openAddModal({ type: dbAfter.dbCatId, parentId: notionState.editingId || 'workspace' });
          return;
        }
        const nb = createNotionBlock('paragraph');
        activeList.splice(idx + 1, 0, nb);
        markNotionDirty(true);
        renderNotionBlocks();
        focusNotionBlockById(nb.id, 'start');
      });
      wrap.appendChild(btn);
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'child_db') {
      const dbCat = (state.customCategories || []).find(c => String(c.id) === String(blk.dbCatId));
      const allRows = (state.vaultItems || []).filter(i => i && !i.deleted && !i.archived && String(i.type) === String(blk.dbCatId));
      if (!dbCat && allRows.length === 0) {
        const linkedNotice = document.createElement('div');
        linkedNotice.className = 'notion-linked-db-placeholder';
        const availCats = (state.customCategories || []).map(c => {
          const cnt = (state.vaultItems || []).filter(v => !v.deleted && String(v.type) === String(c.id)).length;
          return `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)} (${cnt})</option>`;
        }).join('');
        linkedNotice.innerHTML = `
          <div style="display:flex; align-items:center; gap:0.45rem;">
            <i class="fa-solid fa-link"></i>
            <span>Linked Database View (${escapeHtml(blk.title || 'Untitled')})</span>
          </div>
          ${!notionState.locked ? `<select class="notion-linked-db-select" aria-label="Link to database"><option value="">Connect database...</option>${availCats}</select>` : ''}
        `;
        const selEl = linkedNotice.querySelector('.notion-linked-db-select');
        selEl?.addEventListener('click', e => e.stopPropagation());
        selEl?.addEventListener('change', () => {
          const picked = (state.customCategories || []).find(c => String(c.id) === String(selEl.value));
          if (!picked) return;
          blk.dbCatId = picked.id;
          blk.title = picked.name;
          markNotionDirty(true);
          renderNotionBlocks();
        });
        content.appendChild(linkedNotice);
        return;
      }

      const viewMode = ['table', 'board', 'list', 'gallery'].includes(blk._viewMode) ? blk._viewMode : 'table';
      const filterQ = String(blk._filter || '').trim().toLowerCase();
      const filteredRows = filterQ ? allRows.filter(r =>
        (r.title && r.title.toLowerCase().includes(filterQ)) ||
        (r.username && r.username.toLowerCase().includes(filterQ)) ||
        (r.email && r.email.toLowerCase().includes(filterQ)) ||
        (Array.isArray(r.tags) && r.tags.some(t => t.toLowerCase().includes(filterQ))) ||
        (Array.isArray(r.customFields) && r.customFields.some(f => String(f.value || '').toLowerCase().includes(filterQ)))
      ) : allRows;

      const schemaCols = (dbCat && Array.isArray(dbCat.schemaProps) && dbCat.schemaProps.length > 0) ? dbCat.schemaProps.slice(0, 8) : null;
      const rows = sortNotionRowsSmart(filteredRows, schemaCols, blk._sort);
      const box = document.createElement('div');
      box.className = 'notion-inline-db-block';
      const titleStr = blk.title || dbCat?.name || 'Database';

      const getPropVal = (item, sc) => {
        const cf = Array.isArray(item.customFields) ? item.customFields.find(f => String(f.label || '').toLowerCase() === String(sc.name || '').toLowerCase()) : null;
        return cf ? cf.value : (item[sc.key] || '');
      };

      const renderIdbCell = (r, sc) => {
        const v = getPropVal(r, sc);
        const isSec = !!(sc.isSecret || /password|pin|cvv|secret|token|key/i.test(sc.name || ''));
        if (sc.type === 'checkbox') {
          const isChk = /^(yes|true|1|done|✓)$/i.test(String(v || '').trim());
          return `<td><input type="checkbox" class="notion-todo-checkbox btn-idb-chk" data-item-id="${escapeHtml(r.id)}" data-prop="${escapeHtml(sc.name)}" ${isChk ? 'checked' : ''} style="margin:0;"></td>`;
        }
        if (['select', 'status', 'multi_select'].includes(sc.type)) {
          const vals = String(v || '').split(/,\s*/).filter(Boolean).slice(0, 3);
          const chips = vals.length > 0
            ? vals.map(p => `<span class="notion-pill ${getNotionPillClass(p, sc)}">${escapeHtml(p)}</span>`).join(' ')
            : `<span style="color:var(--text-dim); font-size:0.74rem;">Set...</span>`;
          return `<td><button type="button" class="notion-pill-btn btn-idb-opt" data-item-id="${escapeHtml(r.id)}" data-prop="${escapeHtml(sc.name)}" data-ptype="${escapeHtml(sc.type)}" style="background:transparent; padding:1px 0; display:inline-flex; flex-wrap:wrap; gap:0.22rem;" title="Click to change ${escapeHtml(sc.name)}">${chips}</button></td>`;
        }
        if (!v) {
          if (sc.readOnly) return `<td><span style="color:var(--text-dim);">—</span></td>`;
          return `<td class="idb-editable-cell" data-item-id="${escapeHtml(r.id)}" data-prop="${escapeHtml(sc.name)}" data-ptype="${escapeHtml(sc.type || '')}" title="Double-click to edit"><span style="color:var(--text-dim);">—</span></td>`;
        }
        if (sc.type === 'relation') {
          const relParts = String(v).split(/,\s*/).filter(Boolean).slice(0, 3);
          const chips = relParts.map(rp => {
            const linkedTarget = (Array.isArray(r.linkedIds) ? r.linkedIds : []).map(lid => state.vaultItems.find(x => String(x.id) === String(lid))).find(x => x && String(x.title || '').trim().toLowerCase() === rp.toLowerCase()) ||
              state.vaultItems.find(x => !x.deleted && String(x.title || '').trim().toLowerCase() === rp.toLowerCase());
            if (linkedTarget) {
              return `<button type="button" class="mention-link-chip btn-idb-rel" data-rel-id="${escapeHtml(linkedTarget.id)}">${escapeHtml(rp)}</button>`;
            }
            return `<span class="notion-pill notion-pill-gray">${escapeHtml(rp)}</span>`;
          }).join(' ');
          return `<td><div style="display:flex; flex-wrap:wrap; gap:0.22rem;">${chips}</div></td>`;
        }
        if (isSec) return `<td><span style="font-family:var(--font-mono);">••••••••</span> <button type="button" class="notion-db-action-btn btn-idb-copy" data-val="${escapeHtml(v)}" title="Copy"><i class="fa-regular fa-copy"></i></button></td>`;
        return `<td class="${sc.readOnly ? '' : 'idb-editable-cell'}" data-item-id="${escapeHtml(r.id)}" data-prop="${escapeHtml(sc.name)}" data-ptype="${escapeHtml(sc.type || '')}" title="${sc.readOnly ? escapeHtml(String(v)) : 'Double-click to edit'}" style="max-width:170px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(String(v).slice(0, 50))}</td>`;
      };

      const idbSortArrow = (k) => (blk._sort?.col === k ? `<span class="notion-sort-arrow">${blk._sort.dir === 'desc' ? '↓' : '↑'}</span>` : '');
      const colHeaders = schemaCols
        ? `<th class="notion-db-sort-th" data-idb-sort="__name__">Name${idbSortArrow('__name__')}</th>${schemaCols.map(c => `<th class="notion-db-sort-th" data-idb-sort="${escapeHtml(c.name)}">${escapeHtml(c.name)}${idbSortArrow(c.name)}</th>`).join('')}<th></th>`
        : `<th class="notion-db-sort-th" data-idb-sort="__name__">Name${idbSortArrow('__name__')}</th><th>Info</th><th>Secret</th><th>Tags</th><th></th>`;

      const rowHtml = rows.slice(0, 60).map(r => {
        const secVal = r.password || r.pin || r.cvv || (Array.isArray(r.customFields) && r.customFields.find(f => f.isSecret && f.value)?.value) || '';
        const infoVal = [r.username, r.email, r.mobile, r.url].filter(Boolean)[0] ||
          (Array.isArray(r.customFields) && r.customFields.find(f => !f.isSecret && f.value)?.value) || '—';
        const tagsStr = Array.isArray(r.tags) && r.tags.length > 0
          ? r.tags.slice(0, 2).map(t => `<span class="notion-pill ${getNotionPillClass(t)}">${escapeHtml(t)}</span>`).join(' ')
          : '<span style="color:var(--text-dim);">—</span>';
        const dynamicColsHtml = schemaCols ? schemaCols.map(sc => renderIdbCell(r, sc)).join('') : `
          <td style="max-width:170px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(String(infoVal).slice(0, 48))}</td>
          <td>${secVal ? `<span style="font-family:var(--font-mono);">••••••••</span> <button type="button" class="notion-db-action-btn btn-idb-copy" data-val="${escapeHtml(secVal)}" title="Copy secret"><i class="fa-regular fa-copy"></i></button>` : '<span style="color:var(--text-dim);">—</span>'}</td>
          <td>${tagsStr}</td>
        `;
        return `
          <tr class="notion-db-row" data-idb-row="${escapeHtml(r.id)}">
            <td>
              <div class="notion-db-name-wrap">
                <div class="notion-db-name-cell idb-editable-title" data-item-id="${escapeHtml(r.id)}" title="Double-click to rename">
                  <span class="notion-db-mini-icon">${getIconHtml(r)}</span>
                  <span>${escapeHtml(r.title || 'Untitled')}</span>
                </div>
                <button type="button" class="notion-db-open-pill btn-idb-open" data-id="${escapeHtml(r.id)}">
                  <i class="fa-solid fa-up-right-and-down-left-from-center"></i> Open
                </button>
              </div>
            </td>
            ${dynamicColsHtml}
            <td></td>
          </tr>
        `;
      }).join('');

      const galleryHtml = rows.slice(0, 36).map(r => {
        const sub = [r.username, r.email].filter(Boolean)[0] || (Array.isArray(r.customFields) && r.customFields.find(f => !f.isSecret && f.value)?.value) || '';
        const statusCol = (schemaCols || []).find(c => ['status', 'select'].includes(c.type));
        const stVal = statusCol ? getPropVal(r, statusCol) : '';
        const tags = (Array.isArray(r.tags) ? r.tags.slice(0, 2) : []).map(t => `<span class="notion-pill ${getNotionPillClass(t)}">${escapeHtml(t)}</span>`).join(' ');
        return `
          <button type="button" class="notion-idb-gallery-card" data-idb-card="${escapeHtml(r.id)}">
            ${r.cover ? `<div class="${escapeHtml(r.cover)}" style="height:36px; border-radius:5px; margin:-0.35rem -0.35rem 0.25rem -0.35rem;"></div>` : ''}
            <div style="display:flex; align-items:center; gap:0.4rem; font-weight:600; color:#fff; font-size:0.86rem;">
              <span>${getIconHtml(r)}</span>
              <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(r.title || 'Untitled')}</span>
            </div>
            ${sub ? `<div style="font-size:0.74rem; color:var(--text-muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(sub)}</div>` : ''}
            ${(stVal || tags) ? `<div style="display:flex; flex-wrap:wrap; gap:0.25rem; margin-top:0.15rem;">${stVal ? `<span class="notion-pill ${getNotionPillClass(stVal, statusCol)}">${escapeHtml(stVal)}</span>` : ''}${tags}</div>` : ''}
          </button>
        `;
      }).join('');

      let bodyHtml = '';
      if (viewMode === 'gallery') {
        bodyHtml = `<div class="notion-idb-gallery">${galleryHtml || `<div style="color:var(--text-dim); font-size:0.8rem; grid-column:1/-1; text-align:center; padding:0.85rem;">No matching items</div>`}</div>`;
      } else if (viewMode === 'list') {
        const listRows = rows.slice(0, 60).map(r => {
          const pillCols = (schemaCols || []).filter(c => ['status', 'select', 'multi_select', 'date', 'number'].includes(c.type)).slice(0, 3);
          const rightPills = pillCols.map(pc => {
            const v = getPropVal(r, pc);
            if (!v) return '';
            if (['status', 'select', 'multi_select'].includes(pc.type)) {
              return String(v).split(/,\s*/).filter(Boolean).slice(0, 2).map(p => `<button type="button" class="notion-pill ${getNotionPillClass(p, pc)} notion-pill-btn btn-idb-opt" data-item-id="${escapeHtml(r.id)}" data-prop="${escapeHtml(pc.name)}" data-ptype="${escapeHtml(pc.type)}">${escapeHtml(p)}</button>`).join('');
            }
            return `<span style="font-size:0.75rem; color:var(--text-muted);">${escapeHtml(String(v).slice(0, 24))}</span>`;
          }).filter(Boolean).join('');
          return `
            <div class="notion-idb-list-row" data-idb-row="${escapeHtml(r.id)}">
              <div class="notion-idb-list-left">
                <span class="notion-db-mini-icon">${getIconHtml(r)}</span>
                <span class="notion-idb-list-title">${escapeHtml(r.title || 'Untitled')}</span>
              </div>
              <div class="notion-idb-list-right">${rightPills}</div>
            </div>
          `;
        }).join('');
        bodyHtml = `<div class="notion-idb-list">${listRows || `<div style="color:var(--text-dim); font-size:0.8rem; text-align:center; padding:0.85rem;">No matching items</div>`}</div>`;
      } else if (viewMode === 'board') {
        const groupProp = (schemaCols || []).find(c => c.type === 'status') || (schemaCols || []).find(c => c.type === 'select') || { name: 'Status', type: 'status', options: [] };
        const laneNames = [];
        const seenLanes = new Set();
        const addLane = (nm) => {
          const clean = String(nm || '').trim() || 'No Status';
          const k = clean.toLowerCase();
          if (!seenLanes.has(k)) { seenLanes.add(k); laneNames.push(clean); }
        };
        if (Array.isArray(groupProp.options)) groupProp.options.forEach(o => addLane(o.name));
        rows.forEach(r => addLane(getPropVal(r, groupProp)));
        if (laneNames.length === 0) addLane('All');

        const extraBadges = (schemaCols || []).filter(c => c.name !== groupProp.name && ['select', 'multi_select'].includes(c.type)).slice(0, 2);
        const lanesHtml = laneNames.map(lane => {
          const isNoStatus = lane === 'No Status' || lane === 'All';
          const laneRows = rows.filter(r => {
            const rv = String(getPropVal(r, groupProp) || '').trim();
            if (!rv && isNoStatus) return true;
            return rv.toLowerCase() === lane.toLowerCase();
          });
          const cardsHtml = laneRows.slice(0, 40).map(r => {
            const badgeStr = extraBadges.map(bc => {
              const bv = getPropVal(r, bc);
              if (!bv) return '';
              return String(bv).split(/,\s*/).filter(Boolean).slice(0, 2).map(p => `<span class="notion-pill ${getNotionPillClass(p, bc)}">${escapeHtml(p)}</span>`).join('');
            }).join('');
            return `
              <button type="button" class="notion-idb-board-card" data-idb-card="${escapeHtml(r.id)}">
                <div class="notion-idb-board-card-title">
                  <span>${getIconHtml(r)}</span>
                  <span>${escapeHtml(r.title || 'Untitled')}</span>
                </div>
                ${badgeStr ? `<div style="display:flex; flex-wrap:wrap; gap:0.25rem;">${badgeStr}</div>` : ''}
              </button>
            `;
          }).join('');
          return `
            <div class="notion-idb-board-col">
              <div class="notion-idb-board-col-head">
                <span class="notion-pill ${getNotionPillClass(lane, groupProp)}">${escapeHtml(lane)}</span>
                <span class="notion-idb-board-col-count">${laneRows.length}</span>
              </div>
              <div class="notion-idb-board-cards">${cardsHtml}</div>
              <button type="button" class="notion-idb-board-new btn-board-new" data-lane-prop="${escapeHtml(groupProp.name)}" data-lane-val="${escapeHtml(isNoStatus ? '' : lane)}" data-lane-type="${escapeHtml(groupProp.type || 'status')}">
                <i class="fa-solid fa-plus"></i> New
              </button>
            </div>
          `;
        }).join('');
        bodyHtml = `<div class="notion-idb-board">${lanesHtml}</div>`;
      } else {
        bodyHtml = `
          <div style="overflow-x:auto;">
            <table class="notion-db-table" style="margin:0;">
              <thead><tr>${colHeaders}</tr></thead>
              <tbody>${rowHtml || `<tr><td colspan="9" style="color:var(--text-dim); text-align:center; padding:0.85rem;">Empty database — click + New below</td></tr>`}</tbody>
            </table>
          </div>
        `;
      }

      box.innerHTML = `
        <div class="notion-inline-db-head">
          <div class="notion-inline-db-title">
            <i class="${formatIconClass(dbCat?.icon || 'fa-solid fa-table')}" style="color:${escapeHtml(dbCat?.color || '#8b5cf6')};"></i>
            <span>${escapeHtml(titleStr)}</span>
            <span class="badge-pill" style="font-size:0.65rem; padding:0.1rem 0.4rem;">${rows.length}</span>
          </div>
          <div class="notion-idb-controls">
            <div class="notion-idb-tabs">
              <button type="button" class="notion-idb-tab ${viewMode === 'table' ? 'active' : ''}" data-idb-v="table"><i class="fa-solid fa-table"></i> Table</button>
              <button type="button" class="notion-idb-tab ${viewMode === 'board' ? 'active' : ''}" data-idb-v="board"><i class="fa-solid fa-columns"></i> Board</button>
              <button type="button" class="notion-idb-tab ${viewMode === 'list' ? 'active' : ''}" data-idb-v="list"><i class="fa-solid fa-list"></i> List</button>
              <button type="button" class="notion-idb-tab ${viewMode === 'gallery' ? 'active' : ''}" data-idb-v="gallery"><i class="fa-solid fa-grip"></i> Gallery</button>
            </div>
            <input type="search" class="notion-idb-filter-input" value="${escapeHtml(blk._filter || '')}" placeholder="Filter..." aria-label="Filter database rows">
            ${blk._filter ? `<button type="button" class="notion-table-mini-btn btn-idb-clearfilter" title="Clear filter">×</button>` : ''}
            ${dbCat ? `<button type="button" class="notion-table-mini-btn btn-idb-viewall">Open DB →</button>` : ''}
          </div>
        </div>
        ${bodyHtml}
        <button type="button" class="notion-db-new-row-btn btn-idb-newrow"><i class="fa-solid fa-plus"></i> New</button>
      `;

      box.querySelectorAll('.notion-idb-tab').forEach(tBtn => {
        tBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          blk._viewMode = tBtn.dataset.idbV;
          renderNotionBlocks();
        });
      });
      box.querySelectorAll('[data-idb-sort]').forEach(th => {
        th.addEventListener('click', (e) => {
          e.stopPropagation();
          const col = th.dataset.idbSort;
          if (!blk._sort || blk._sort.col !== col) blk._sort = { col, dir: 'asc' };
          else if (blk._sort.dir === 'asc') blk._sort = { col, dir: 'desc' };
          else blk._sort = null;
          renderNotionBlocks();
        });
      });
      box.querySelector('.btn-idb-clearfilter')?.addEventListener('click', (e) => {
        e.stopPropagation();
        blk._filter = '';
        renderNotionBlocks();
      });
      const filterInp = box.querySelector('.notion-idb-filter-input');
      if (filterInp) {
        filterInp.addEventListener('click', e => e.stopPropagation());
        filterInp.addEventListener('input', () => {
          const curPos = filterInp.selectionStart;
          blk._filter = filterInp.value;
          renderNotionBlocks();
          const newBoxInp = DOM.notionBlocksEditor?.querySelector(`[data-block-id="${CSS.escape(String(blk.id))}"] .notion-idb-filter-input`);
          if (newBoxInp) {
            newBoxInp.focus({ preventScroll: true });
            if (typeof newBoxInp.setSelectionRange === 'function') newBoxInp.setSelectionRange(curPos, curPos);
          }
        });
      }
      box.querySelectorAll('[data-idb-row], [data-idb-card]').forEach(el => {
        el.addEventListener('click', (e) => {
          if (e.target.closest('button, input, select')) return;
          const rid = el.dataset.idbRow || el.dataset.idbCard;
          if (rid) openPreviewModal(rid, { pushHistory: true });
        });
      });
      box.querySelectorAll('.btn-idb-opt').forEach(optBtn => {
        optBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          const item = state.vaultItems.find(v => String(v.id) === String(optBtn.dataset.itemId));
          const propName = optBtn.dataset.prop;
          if (!item || !propName) return;
          const propDef = dbCat?.schemaProps?.find(s => String(s.name || '').toLowerCase() === propName.toLowerCase()) || { name: propName, type: optBtn.dataset.ptype || 'select' };
          const curVal = getPropVal(item, propDef);
          const existingVals = allRows.map(it => getPropVal(it, propDef)).filter(Boolean);
          openNotionOptionPopover({
            anchorEl: optBtn,
            propDef,
            currentVal: curVal,
            isMulti: propDef.type === 'multi_select',
            existingRowValues: existingVals,
            onSelect: (nextVal) => {
              updateVaultItemCustomProp(item, propName, nextVal, propDef.type, propDef.key);
              renderNotionBlocks();
            }
          });
        });
      });
      box.querySelectorAll('.btn-idb-rel').forEach(relBtn => {
        relBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          if (relBtn.dataset.relId) openPreviewModal(relBtn.dataset.relId, { pushHistory: true });
        });
      });
      box.querySelectorAll('.btn-idb-chk').forEach(chk => {
        chk.addEventListener('click', e => e.stopPropagation());
        chk.addEventListener('change', () => {
          const item = state.vaultItems.find(v => String(v.id) === String(chk.dataset.itemId));
          if (!item) return;
          updateVaultItemCustomProp(item, chk.dataset.prop, chk.checked ? 'Yes' : '', 'checkbox');
          showToast(chk.checked ? 'Checked' : 'Unchecked', 'info');
        });
      });
      box.querySelectorAll('.idb-editable-cell').forEach(cell => {
        cell.addEventListener('dblclick', (e) => {
          e.stopPropagation();
          if (notionState.locked) return;
          const item = state.vaultItems.find(v => String(v.id) === String(cell.dataset.itemId));
          const propName = cell.dataset.prop;
          if (!item || !propName) return;
          const scDef = dbCat?.schemaProps?.find(s => String(s.name || '').toLowerCase() === propName.toLowerCase()) || { name: propName, type: cell.dataset.ptype || 'rich_text' };
          const inp = document.createElement('input');
          inp.type = 'text';
          inp.className = 'notion-idb-inline-input';
          inp.value = getPropVal(item, scDef) || '';
          cell.innerHTML = '';
          cell.appendChild(inp);
          inp.focus();
          inp.select();
          const commit = () => {
            updateVaultItemCustomProp(item, propName, inp.value.trim(), scDef.type, scDef.key);
            renderNotionBlocks();
          };
          inp.addEventListener('blur', commit);
          inp.addEventListener('keydown', (ke) => {
            if (ke.key === 'Enter') { ke.preventDefault(); inp.blur(); }
            if (ke.key === 'Escape') renderNotionBlocks();
          });
        });
      });
      box.querySelectorAll('.idb-editable-title').forEach(cell => {
        cell.addEventListener('dblclick', (e) => {
          e.stopPropagation();
          const item = state.vaultItems.find(v => String(v.id) === String(cell.dataset.itemId));
          if (!item) return;
          const inp = document.createElement('input');
          inp.type = 'text';
          inp.className = 'notion-idb-inline-input';
          inp.value = item.title || '';
          cell.innerHTML = '';
          cell.appendChild(inp);
          inp.focus();
          inp.select();
          const commit = () => {
            if (inp.value.trim()) item.title = inp.value.trim();
            item.updatedAt = Date.now();
            saveLocalData();
            renderNotionBlocks();
            renderSidebarNotionTree();
          };
          inp.addEventListener('blur', commit);
          inp.addEventListener('keydown', (ke) => {
            if (ke.key === 'Enter') { ke.preventDefault(); inp.blur(); }
            if (ke.key === 'Escape') renderNotionBlocks();
          });
        });
      });
      box.querySelectorAll('.btn-idb-open').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          openPreviewModal(b.dataset.id, { pushHistory: true });
        });
      });
      box.querySelectorAll('.btn-idb-copy').forEach(b => {
        b.addEventListener('click', (e) => {
          e.stopPropagation();
          copyToClipboard(b.dataset.val, 'Copied!', b);
        });
      });
      box.querySelector('.btn-idb-viewall')?.addEventListener('click', (e) => {
        e.stopPropagation();
        if (dbCat) {
          state.selectedTag = null;
          state.searchQuery = '';
          if (DOM.searchInput) DOM.searchInput.value = '';
          sessionStorage.removeItem('cipher_active_tag');
          state.currentCategory = dbCat.id;
          state.currentViewMode = 'table';
          switchView(DOM.viewVault);
          renderVault();
        }
      });
      box.querySelectorAll('.btn-board-new').forEach(bBtn => {
        bBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          openAddModal({
            type: blk.dbCatId || notionState.type,
            parentId: notionState.editingId || 'workspace',
            defaultProp: bBtn.dataset.laneVal ? { label: bBtn.dataset.laneProp, value: bBtn.dataset.laneVal, type: bBtn.dataset.laneType } : null
          });
        });
      });
      box.querySelector('.btn-idb-newrow')?.addEventListener('click', (e) => {
        e.stopPropagation();
        openAddModal({ type: blk.dbCatId || notionState.type, parentId: notionState.editingId || 'workspace' });
      });
      content.appendChild(box);
      return;
    }

    if (blk.type === 'embed') {
      const eUrl = (blk.url || '').trim();
      if (/widgetbox\.app\/embed\/clock/i.test(eUrl)) {
        const w = document.createElement('div');
        w.className = 'notion-widget-card';
        const now = new Date();
        w.innerHTML = `
          <div style="font-size:0.7rem; text-transform:uppercase; letter-spacing:0.06em; color:var(--text-muted); margin-bottom:0.2rem;">Clock Widget</div>
          <div class="notion-widget-clock-time" data-live-clock="1">${escapeHtml(now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }))}</div>
          <div style="font-size:0.76rem; color:var(--text-muted); margin-top:0.15rem;">${escapeHtml(now.toLocaleDateString([], { weekday: 'long', month: 'short', day: 'numeric', year: 'numeric' }))}</div>
        `;
        content.appendChild(w);
        return;
      }
      if (/widgetbox\.app\/embed\/calendar/i.test(eUrl)) {
        const now = new Date();
        const year = now.getFullYear(), month = now.getMonth(), today = now.getDate();
        const firstDay = new Date(year, month, 1).getDay();
        const daysInMonth = new Date(year, month + 1, 0).getDate();
        const monthName = now.toLocaleDateString([], { month: 'long', year: 'numeric' });
        const dayHeaders = ['S', 'M', 'T', 'W', 'T', 'F', 'S'].map(d => `<div style="color:var(--text-dim); font-weight:600; padding:2px;">${d}</div>`).join('');
        let cells = '';
        for (let b = 0; b < firstDay; b++) cells += `<div></div>`;
        for (let d = 1; d <= daysInMonth; d++) {
          cells += `<div class="notion-widget-cal-day ${d === today ? 'is-today' : ''}" style="padding:3px 0;">${d}</div>`;
        }
        const w = document.createElement('div');
        w.className = 'notion-widget-card';
        w.innerHTML = `
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <span style="font-size:0.82rem; font-weight:700; color:#fff;">${escapeHtml(monthName)}</span>
            <span style="font-size:0.68rem; color:var(--text-dim);">Calendar</span>
          </div>
          <div class="notion-widget-cal-grid">${dayHeaders}${cells}</div>
        `;
        content.appendChild(w);
        return;
      }
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-bookmark-wrap';
      wrap.innerHTML = `
        <i class="fa-solid fa-puzzle-piece" style="color:var(--accent-purple); flex-shrink:0;"></i>
        <input type="url" class="notion-prop-input notion-block-focusable" value="${escapeHtml(eUrl)}" placeholder="https://..." style="flex:1;">
        ${eUrl ? `<button type="button" class="notion-prop-act-btn btn-emb-copy" title="Copy Embed URL"><i class="fa-regular fa-copy"></i></button>` : ''}
        <button type="button" class="notion-prop-act-btn btn-emb-open" title="Open Embed"><i class="fa-solid fa-arrow-up-right-from-square"></i></button>
      `;
      const uInp = wrap.querySelector('input');
      uInp.readOnly = !!notionState.locked;
      uInp.addEventListener('input', () => { blk.url = uInp.value; blk.text = uInp.value; markNotionDirty(true); });
      wrap.querySelector('.btn-emb-copy')?.addEventListener('click', (e) => {
        e.stopPropagation();
        if (blk.url) copyToClipboard(blk.url, 'Embed URL copied!');
      });
      wrap.querySelector('.btn-emb-open')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const u = (blk.url || '').trim();
        if (u) window.open(/^https?:\/\//i.test(u) ? u : `https://${u}`, '_blank');
      });
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'media') {
      const mUrl = (blk.url || '').trim();
      const rawTitle = (blk.caption || blk.text || '').trim();
      const isPdf = blk.mediaKind === 'pdf' || /\.pdf$/i.test(rawTitle);
      const isNotionS3 = /prod-files-secure\.s3/i.test(mUrl);
      const badgeMap = { pdf: 'PDF', image: 'IMG', video: 'VID', audio: 'AUD', file: 'FILE' };
      const badgeText = badgeMap[isPdf ? 'pdf' : (blk.mediaKind || 'file')] || 'FILE';

      const canRenderImgDirectly = blk.mediaKind === 'image' && mUrl && !blk._imgFailed && (
        /^data:image\//i.test(mUrl) ||
        /^(\/|images\/|assets\/)/i.test(mUrl) ||
        /^https:\/\/(?:www\.google\.com|[^/]*\.gstatic\.com)\//i.test(mUrl)
      );
      if (canRenderImgDirectly) {
        const imgWrap = document.createElement('div');
        imgWrap.className = 'notion-blk-image-wrap';
        const imgEl = document.createElement('img');
        imgEl.src = mUrl;
        imgEl.alt = rawTitle || 'Image attachment';
        imgEl.addEventListener('error', () => {
          blk._imgFailed = true;
          renderNotionBlocks();
        });
        imgWrap.appendChild(imgEl);
        content.appendChild(imgWrap);
        return;
      }

      const wrap = document.createElement('div');
      wrap.className = 'notion-file-card';
      const subLabel = isNotionS3
        ? 'Notion Attachment (S3 URL auto-expires; edit link to replace)'
        : (mUrl ? mUrl.replace(/^https?:\/\//i, '').slice(0, 62) : 'No link attached — click 🔗 to add URL');
      wrap.innerHTML = `
        <span class="notion-file-badge ${isPdf ? 'is-pdf' : ''}">${badgeText}</span>
        <div class="notion-file-main">
          <input type="text" class="notion-prop-input notion-block-focusable btn-media-title" value="${escapeHtml(rawTitle)}" placeholder="Attachment title..." style="font-weight:500;">
          <div class="notion-file-sub">${escapeHtml(subLabel)}</div>
          <input type="url" class="notion-prop-input hidden btn-media-url" value="${escapeHtml(mUrl)}" placeholder="Paste https:// link..." style="font-size:0.74rem; color:var(--text-muted); margin-top:0.2rem;">
        </div>
        ${!notionState.locked ? `<button type="button" class="notion-prop-act-btn btn-media-editlink" title="Edit URL"><i class="fa-solid fa-link"></i></button>` : ''}
        ${mUrl ? `<button type="button" class="notion-prop-act-btn btn-media-copy" title="Copy URL"><i class="fa-regular fa-copy"></i></button>` : ''}
        ${mUrl ? `<button type="button" class="notion-prop-act-btn btn-open-media" title="Open"><i class="fa-solid fa-arrow-up-right-from-square"></i></button>` : ''}
      `;
      const capInp = wrap.querySelector('.btn-media-title');
      const urlInp = wrap.querySelector('.btn-media-url');
      if (capInp) {
        capInp.readOnly = !!notionState.locked;
        capInp.addEventListener('input', () => { blk.caption = capInp.value; blk.text = capInp.value; markNotionDirty(true); });
      }
      if (urlInp) {
        urlInp.readOnly = !!notionState.locked;
        urlInp.addEventListener('input', () => { blk.url = urlInp.value; blk._imgFailed = false; markNotionDirty(true); });
      }
      wrap.querySelector('.btn-media-editlink')?.addEventListener('click', (e) => {
        e.stopPropagation();
        urlInp?.classList.toggle('hidden');
        if (urlInp && !urlInp.classList.contains('hidden')) urlInp.focus();
      });
      wrap.querySelector('.btn-media-copy')?.addEventListener('click', (e) => {
        e.stopPropagation();
        if (blk.url) copyToClipboard(blk.url, 'Media link copied!');
      });
      wrap.querySelector('.btn-open-media')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const u = (blk.url || '').trim();
        if (u) window.open(/^https?:\/\//i.test(u) ? u : `https://${u}`, '_blank');
      });
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'quote') {
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-quote-wrap';
      wrap.appendChild(createNotionInlineEditable(blk, {
        placeholder: 'Empty quote...',
        bindFn: bindTextBlockEvents
      }));
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'callout') {
      const emojis = ['💡', '⚠️', '🔐', '📌', '🔥', '✅', '🛡️', '💳'];
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-callout-wrap';
      wrap.innerHTML = `<button type="button" class="notion-callout-emoji-btn" title="Cycle callout emoji">${escapeHtml(blk.icon || '💡')}</button>`;
      wrap.querySelector('.notion-callout-emoji-btn').addEventListener('click', (e) => {
        e.stopPropagation();
        if (notionState.locked) return;
        const curIdx = emojis.indexOf(blk.icon || '💡');
        blk.icon = emojis[(curIdx + 1) % emojis.length];
        e.currentTarget.textContent = blk.icon;
        markNotionDirty(true);
      });
      const bodyCol = document.createElement('div');
      bodyCol.className = 'notion-callout-body-col';
      const hasKids = Array.isArray(blk.children) && blk.children.length > 0;
      if ((blk.text && blk.text.trim()) || !hasKids) {
        bodyCol.appendChild(createNotionInlineEditable(blk, {
          placeholder: 'Write important callout note...',
          allowEnterNewline: true,
          bindFn: bindTextBlockEvents
        }));
      }
      if (hasKids) {
        const chWrap = document.createElement('div');
        chWrap.className = 'notion-callout-children';
        let cNum = 0;
        blk.children.forEach((ch, chIdx) => {
          if (ch.type === 'numbered') cNum += 1;
          else cNum = 0;
          const chRow = document.createElement('div');
          chRow.className = 'notion-block-row notion-nested-row';
          chRow.dataset.blockType = ch.type;
          const chContent = document.createElement('div');
          const chTxtClr = ch.textColor && ch.textColor !== 'default' ? ` notion-color-txt-${ch.textColor}` : '';
          chContent.className = 'notion-block-content' + (ch.color && ch.color !== 'default' ? ` notion-color-${ch.color}` : '') + chTxtClr;
          chContent.style.flex = '1';
          renderSingleNotionBlockContent(ch, chContent, { nested: true, list: blk.children, idx: chIdx, numCount: cNum });
          chRow.appendChild(chContent);
          if (!notionState.locked) {
            const miniActs = document.createElement('div');
            miniActs.className = 'notion-nested-mini-acts';
            miniActs.innerHTML = `<button type="button" class="notion-gutter-btn btn-n-menu" title="Block options"><i class="fa-solid fa-ellipsis"></i></button>`;
            miniActs.querySelector('.btn-n-menu').addEventListener('click', (e) => {
              e.stopPropagation();
              openNotionBlockMenu(chIdx, e.currentTarget, blk.children);
            });
            chRow.appendChild(miniActs);
          }
          chWrap.appendChild(chRow);
        });
        bodyCol.appendChild(chWrap);
      }
      wrap.appendChild(bodyCol);
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'code' || blk.type === 'recovery') {
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-code-wrap';
      const isRec = blk.type === 'recovery';
      wrap.innerHTML = `
        <div class="notion-code-head">
          ${isRec ? '<span class="notion-code-lang">recovery codes</span>' : `
            <select class="notion-code-lang">
              ${['bash', 'env', 'json', 'ssh-key', 'javascript', 'python', 'plain'].map(l => `<option value="${l}" ${(blk.lang || 'bash') === l ? 'selected' : ''}>${l}</option>`).join('')}
            </select>
          `}
          <button type="button" class="notion-code-copy-btn"><i class="fa-regular fa-copy"></i> Copy</button>
        </div>
        <textarea class="notion-block-textarea notion-block-focusable" rows="3" placeholder="${isRec ? 'One backup code per line...' : 'Paste SSH key, .env, or code snippet...'}">${escapeHtml(blk.text)}</textarea>
      `;
      const sel = wrap.querySelector('select.notion-code-lang');
      if (sel) sel.addEventListener('change', () => { blk.lang = sel.value; markNotionDirty(true); });
      wrap.querySelector('.notion-code-copy-btn').addEventListener('click', (e) => {
        e.stopPropagation();
        copyToClipboard(blk.text || '', 'Copied!');
      });
      const codeTa = wrap.querySelector('textarea');
      codeTa.readOnly = !!notionState.locked;
      bindTextBlockEvents(codeTa, { allowEnterNewline: true, noSlash: true });
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'bookmark') {
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-bookmark-wrap';
      wrap.innerHTML = `
        <i class="fa-solid fa-bookmark" style="color:var(--accent-cyan);"></i>
        <input type="url" class="notion-prop-input notion-block-focusable" value="${escapeHtml(blk.url || blk.text || '')}" placeholder="https://example.com" style="flex:1;">
        <button type="button" class="notion-prop-act-btn btn-open-bm" title="Open Link"><i class="fa-solid fa-arrow-up-right-from-square"></i></button>
      `;
      const urlInp = wrap.querySelector('input');
      urlInp.readOnly = !!notionState.locked;
      urlInp.addEventListener('input', () => { blk.url = urlInp.value; blk.text = urlInp.value; markNotionDirty(true); });
      wrap.querySelector('.btn-open-bm').addEventListener('click', (e) => {
        e.stopPropagation();
        const u = (blk.url || '').trim();
        if (u) window.open(/^https?:\/\//i.test(u) ? u : `https://${u}`, '_blank');
      });
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'table') {
      if (!Array.isArray(blk.rows) || blk.rows.length === 0) blk.rows = [['Field', 'Value'], ['', '']];
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-table-wrap';
      const tbl = document.createElement('table');
      tbl.className = 'notion-block-table';
      blk.rows.forEach((r, rIdx) => {
        const tr = document.createElement('tr');
        (Array.isArray(r) ? r : []).forEach((cellVal, cIdx) => {
          const td = document.createElement('td');
          if (rIdx === 0 && blk.hasColHeader !== false) td.classList.add('is-col-header');
          if (cIdx === 0 && blk.hasRowHeader) td.classList.add('is-row-header');
          const inp = document.createElement('input');
          inp.type = 'text';
          inp.readOnly = !!notionState.locked;
          inp.className = 'notion-table-cell-input' + (rIdx === 0 && cIdx === 0 ? ' notion-block-focusable' : '');
          inp.value = cellVal || '';
          inp.placeholder = rIdx === 0 ? `Col ${cIdx + 1}` : 'Value...';
          inp.addEventListener('input', () => { blk.rows[rIdx][cIdx] = inp.value; markNotionDirty(true); });
          td.appendChild(inp);
          tr.appendChild(td);
        });
        tbl.appendChild(tr);
      });
      wrap.appendChild(tbl);
      if (!notionState.locked) {
        const ctrls = document.createElement('div');
        ctrls.className = 'notion-table-controls';
        ctrls.innerHTML = `
          <button type="button" class="notion-table-mini-btn" data-tact="add-row">+ Row</button>
          <button type="button" class="notion-table-mini-btn" data-tact="add-col">+ Col</button>
          ${blk.rows.length > 1 ? '<button type="button" class="notion-table-mini-btn" data-tact="del-row">- Row</button>' : ''}
          ${blk.rows[0].length > 1 ? '<button type="button" class="notion-table-mini-btn" data-tact="del-col">- Col</button>' : ''}
        `;
        ctrls.querySelectorAll('[data-tact]').forEach(btn => {
          btn.addEventListener('click', (e) => {
            e.stopPropagation();
            const act = btn.dataset.tact;
            const colCount = blk.rows[0]?.length || 2;
            if (act === 'add-row') blk.rows.push(new Array(colCount).fill(''));
            else if (act === 'add-col') blk.rows.forEach((r, ri) => r.push(ri === 0 ? `Col ${r.length + 1}` : ''));
            else if (act === 'del-row' && blk.rows.length > 1) blk.rows.pop();
            else if (act === 'del-col' && colCount > 1) blk.rows.forEach(r => r.pop());
            markNotionDirty(true);
            renderNotionBlocks();
          });
        });
        wrap.appendChild(ctrls);
      }
      content.appendChild(wrap);
      return;
    }

    if (blk.type === 'password' || blk.type === 'secret' || blk.type === 'totp') {
      const isTotp = blk.type === 'totp';
      const wrap = document.createElement('div');
      wrap.className = 'notion-blk-vault-widget';
      wrap.innerHTML = `
        <div class="notion-vault-widget-head">
          <input type="text" class="notion-vault-label-input" value="${escapeHtml(blk.label || (isTotp ? '2FA Secret (TOTP)' : (blk.type === 'password' ? 'Password' : 'Secret Key')))}" placeholder="Label...">
          <div class="notion-prop-actions">
            ${blk.type === 'password' ? '<button type="button" class="notion-prop-act-btn btn-blk-gen" title="Generate Strong Password"><i class="fa-solid fa-wand-magic-sparkles"></i></button>' : ''}
            ${!isTotp ? '<button type="button" class="notion-prop-act-btn btn-blk-vis" title="Show/Hide"><i class="fa-regular fa-eye"></i></button>' : ''}
            <button type="button" class="notion-prop-act-btn btn-blk-copy" title="Copy"><i class="fa-regular fa-copy"></i></button>
          </div>
        </div>
        <div class="notion-vault-widget-row">
          <input type="${isTotp ? 'text' : 'password'}" class="notion-vault-widget-input notion-block-focusable" value="${escapeHtml(blk.text)}" placeholder="${isTotp ? 'JBSWY3DPEHPK3PXP' : 'Enter secret value...'}" autocomplete="off">
        </div>
        ${isTotp && blk.text ? `
          <div data-totp-secret="${escapeHtml(blk.text)}" style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem; margin-top:0.35rem; padding:0.35rem 0.6rem; border-radius:6px; background:rgba(6,182,212,0.1); border:1px solid rgba(6,182,212,0.25);">
            <span style="font-size:0.74rem; color:var(--accent-cyan);">LIVE 2FA <span class="totp-sec-countdown">(30s)</span></span>
            <span class="totp-code-display" style="font-family:var(--font-mono); font-size:1.15rem; font-weight:700; letter-spacing:0.15em; color:#fff;">------</span>
            <button type="button" class="notion-prop-act-btn btn-blk-totp-copy" title="Copy OTP"><i class="fa-regular fa-copy"></i></button>
          </div>
        ` : ''}
      `;
      const lblInp = wrap.querySelector('.notion-vault-label-input');
      const valInp = wrap.querySelector('.notion-vault-widget-input');
      lblInp.readOnly = !!notionState.locked;
      valInp.readOnly = !!notionState.locked;
      lblInp.addEventListener('input', () => { blk.label = lblInp.value; markNotionDirty(true); });
      valInp.addEventListener('input', () => {
        blk.text = isTotp ? valInp.value.toUpperCase() : valInp.value;
        markNotionDirty(true);
      });
      wrap.querySelector('.btn-blk-gen')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const pass = Generator.generate({ length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true });
        blk.text = pass;
        valInp.value = pass;
        markNotionDirty(true);
        showToast('Generated password in block!', 'info');
      });
      wrap.querySelector('.btn-blk-vis')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const show = valInp.type === 'password';
        valInp.type = show ? 'text' : 'password';
        const ic = e.currentTarget.querySelector('i');
        if (ic) ic.className = show ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
      });
      wrap.querySelector('.btn-blk-copy')?.addEventListener('click', (e) => {
        e.stopPropagation();
        if (blk.text) copyToClipboard(blk.text, 'Copied!');
      });
      wrap.querySelector('.btn-blk-totp-copy')?.addEventListener('click', (e) => {
        e.stopPropagation();
        const c = wrap.querySelector('.totp-code-display')?.textContent?.replace(/\s+/g, '') || '';
        if (c && !c.includes('-')) copyToClipboard(c, '2FA Code copied!');
      });
      content.appendChild(wrap);
      return;
    }

    const placeholders = {
      h1: 'Heading 1',
      h2: 'Heading 2',
      h3: 'Heading 3',
      paragraph: idx === 0 ? "Press '/' for commands, '@' to link a page..." : "Type '/' for commands..."
    };
    content.appendChild(createNotionInlineEditable(blk, {
      placeholder: placeholders[blk.type] || '',
      bindFn: bindTextBlockEvents
    }));
  }

  function renderNotionBlocks() {
    const container = DOM.notionBlocksEditor;
    if (!container) return;
    if (notionState.blocks.length === 0) notionState.blocks.push(createNotionBlock('paragraph'));

    container.innerHTML = '';
    let numCount = 0;

    notionState.blocks.forEach((blk, idx) => {
      if (blk.type === 'numbered') numCount += 1;
      else numCount = 0;

      const row = document.createElement('div');
      row.className = 'notion-block-row';
      row.dataset.blockIdx = String(idx);
      row.dataset.blockType = blk.type;
      row.setAttribute('draggable', 'false');

      row.addEventListener('dragstart', (e) => {
        if (notionState.locked || row.getAttribute('draggable') !== 'true') { e.preventDefault(); return; }
        row.classList.add('dragging-block');
        if (e.dataTransfer) {
          e.dataTransfer.setData('text/plain', String(idx));
          e.dataTransfer.effectAllowed = 'move';
        }
      });
      row.addEventListener('dragend', () => {
        row.setAttribute('draggable', 'false');
        row.classList.remove('dragging-block');
        container.querySelectorAll('.notion-block-row').forEach(r => r.classList.remove('drag-over-block'));
      });
      row.addEventListener('dragover', (e) => {
        e.preventDefault();
        row.classList.add('drag-over-block');
      });
      row.addEventListener('dragleave', () => row.classList.remove('drag-over-block'));
      row.addEventListener('drop', (e) => {
        e.preventDefault();
        row.classList.remove('drag-over-block');
        const fromIdx = parseInt(e.dataTransfer ? e.dataTransfer.getData('text/plain') : '-1', 10);
        if (!isNaN(fromIdx) && fromIdx !== idx && fromIdx >= 0 && fromIdx < notionState.blocks.length) {
          const [moved] = notionState.blocks.splice(fromIdx, 1);
          notionState.blocks.splice(idx, 0, moved);
          markNotionDirty(true);
          renderNotionBlocks();
        }
      });

      const gutter = document.createElement('div');
      gutter.className = 'notion-block-gutter';
      gutter.innerHTML = `
        <button type="button" class="notion-gutter-btn notion-gutter-add" title="Click to add block below"><i class="fa-solid fa-plus"></i></button>
        <button type="button" class="notion-gutter-btn notion-gutter-drag" title="Drag to reorder / Click for options"><i class="fa-solid fa-grip-vertical"></i></button>
      `;
      gutter.querySelector('.notion-gutter-add').addEventListener('click', (e) => {
        e.stopPropagation();
        openNotionSlashMenu(idx, e.currentTarget, { mode: 'gutter' });
      });
      const dragHandleBtn = gutter.querySelector('.notion-gutter-drag');
      dragHandleBtn.addEventListener('mousedown', () => {
        if (!notionState.locked) row.setAttribute('draggable', 'true');
      });
      dragHandleBtn.addEventListener('mouseup', () => {
        row.setAttribute('draggable', 'false');
      });
      dragHandleBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        row.setAttribute('draggable', 'false');
        openNotionBlockMenu(idx, e.currentTarget);
      });
      row.appendChild(gutter);

      const content = document.createElement('div');
      const txtClrCls = blk.textColor && blk.textColor !== 'default' ? ` notion-color-txt-${blk.textColor}` : '';
      content.className = 'notion-block-content' + (blk.color && blk.color !== 'default' ? ` notion-color-${blk.color}` : '') + txtClrCls;
      renderSingleNotionBlockContent(blk, content, { idx, numCount, nested: false, list: notionState.blocks });

      row.appendChild(content);
      container.appendChild(row);
    });

    // Show direct Sub-pages / Nested Databases not already embedded as explicit blocks
    if (!notionState.isNew && notionState.editingId) {
      const curItem = state.vaultItems.find(v => String(v.id) === String(notionState.editingId));
      const embeddedPageIds = new Set();
      const embeddedDbIds = new Set();
      const collectEmbedded = (arr) => (arr || []).forEach(b => {
        if (!b) return;
        if (b.type === 'child_page' && b.targetId) embeddedPageIds.add(String(b.targetId));
        if (b.type === 'child_db' && b.dbCatId) embeddedDbIds.add(String(b.dbCatId));
        if (Array.isArray(b.children)) collectEmbedded(b.children);
        if (Array.isArray(b.columns)) b.columns.forEach(collectEmbedded);
      });
      collectEmbedded(notionState.blocks);

      const hiddenKids = curItem ? (state.vaultItems || []).filter(v =>
        v && !v.deleted && !v.archived && String(v.parentId) === String(curItem.id) &&
        !embeddedPageIds.has(String(v.id)) && (!v.isDbRow || v.isNotionDb || String(v.id).startsWith('notion_'))
      ).filter(v => !v.isDbRow) : [];

      const childDbs = curItem ? (state.customCategories || []).filter(c => {
        if (!c || embeddedDbIds.has(String(c.id))) return false;
        const dbPageRows = (state.vaultItems || []).filter(v => v && !v.deleted && String(v.type) === String(c.id) && String(v.parentId) === String(curItem.id));
        return dbPageRows.length > 0;
      }) : [];

      if (hiddenKids.length > 0 || childDbs.length > 0) {
        const tray = document.createElement('div');
        tray.className = 'notion-subpages-tray';
        tray.innerHTML = `<div class="notion-subpages-tray-label">Pages & Databases inside</div>`;
        hiddenKids.slice(0, 30).forEach(kid => {
          const kBtn = document.createElement('button');
          kBtn.type = 'button';
          kBtn.className = 'notion-child-page-link';
          kBtn.innerHTML = `<span>${getIconHtml(kid)}</span><span class="notion-child-page-title">${escapeHtml(kid.title || 'Untitled')}</span><i class="fa-solid fa-arrow-up-right-from-square" style="font-size:0.7rem; color:var(--text-dim); margin-left:auto;"></i>`;
          kBtn.addEventListener('click', (e) => { e.stopPropagation(); openPreviewModal(kid.id, { pushHistory: true }); });
          tray.appendChild(kBtn);
        });
        childDbs.forEach(c => {
          const cnt = (state.vaultItems || []).filter(v => !v.deleted && String(v.type) === String(c.id)).length;
          const dBtn = document.createElement('button');
          dBtn.type = 'button';
          dBtn.className = 'notion-child-page-link';
          dBtn.innerHTML = `<i class="${formatIconClass(c.icon || 'fa-solid fa-table')}" style="color:${escapeHtml(c.color || '#8b5cf6')};"></i><span class="notion-child-page-title">${escapeHtml(c.name || 'Database')}</span><span class="badge-pill" style="font-size:0.65rem; padding:0.1rem 0.4rem;">${cnt}</span><i class="fa-solid fa-arrow-right" style="font-size:0.7rem; color:var(--text-dim); margin-left:auto;"></i>`;
          dBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            state.selectedTag = null;
            state.searchQuery = '';
            if (DOM.searchInput) DOM.searchInput.value = '';
            state.currentCategory = c.id;
            state.currentViewMode = 'table';
            switchView(DOM.viewVault);
            renderVault();
          });
          tray.appendChild(dBtn);
        });
        container.appendChild(tray);
      }

      // Show clickable Notion Backlinks below blocks if any existing page mentions/links here
      const backlinks = curItem ? getItemBacklinks(curItem) : [];
      if (backlinks.length > 0) {
        const bkWrap = document.createElement('div');
        bkWrap.className = 'preview-relations-block';
        bkWrap.style.marginTop = '1.25rem';
        bkWrap.innerHTML = `
          <div class="backlinks-header">
            <i class="fa-solid fa-diagram-project" style="color:var(--accent-cyan);"></i>
            <span>Linked in (Backlinks)</span>
            <span class="backlinks-count-pill">${backlinks.length}</span>
          </div>
          <div class="backlinks-grid">
            ${backlinks.map(bk => `
              <button type="button" class="backlink-card" data-bk-id="${escapeHtml(bk.id)}" title="Open ${escapeHtml(bk.title)}">
                <div class="backlink-icon">${getIconHtml(bk)}</div>
                <div class="backlink-info">
                  <span class="backlink-title">${escapeHtml(bk.title)}</span>
                  <span class="backlink-sub">${escapeHtml(getItemCategoryDisplayName(bk.type))}</span>
                </div>
                <i class="fa-solid fa-arrow-right" style="font-size:0.75rem; color:var(--text-dim); flex-shrink:0;"></i>
              </button>
            `).join('')}
          </div>
        `;
        bkWrap.querySelectorAll('[data-bk-id]').forEach(btn => {
          btn.addEventListener('click', (e) => {
            e.stopPropagation();
            openPreviewModal(btn.dataset.bkId, { pushHistory: true });
          });
        });
        container.appendChild(bkWrap);
      }
    }
  }

  function applyNotionStarterTemplate(tplKey) {
    notionState.starterDismissed = true;
    if (tplKey === 'blank') {
      renderNotionPageChrome();
      focusNotionBlock(0, 'start');
      return;
    }
    if (tplKey === 'login') {
      if (!notionState.type || notionState.type === 'note') notionState.type = 'login';
      ['username', 'email', 'password', 'url', 'totp'].forEach(k => {
        if (!notionState.properties.some(p => p.key === k)) {
          addNotionProperty(k);
        }
      });
      renderNotionPageChrome();
      return;
    }
    if (tplKey === 'card') {
      notionState.type = 'card';
      setItemIconValue('emoji:💳', 'Icon');
      ['cardholder', 'cardnumber', 'exp', 'cvv'].forEach(k => addNotionProperty(k));
      renderNotionPageChrome();
      return;
    }
    if (tplKey === 'bank') {
      notionState.type = 'bank';
      setItemIconValue('emoji:🏦', 'Icon');
      ['bankname', 'accountno', 'ifsc', 'pin'].forEach(k => addNotionProperty(k));
      renderNotionPageChrome();
      return;
    }
    if (tplKey === 'checklist') {
      setItemIconValue('emoji:☑️', 'Icon');
      notionState.blocks = [
        createNotionBlock('h2', { text: 'Action Checklist' }),
        createNotionBlock('todo', { text: 'Verify account recovery email' }),
        createNotionBlock('todo', { text: 'Enable 2FA / Save backup codes' })
      ];
      markNotionDirty(true);
      renderNotionBlocks();
      focusNotionBlock(1, 'end');
      return;
    }
    if (tplKey === 'api') {
      setItemIconValue('emoji:🛡️', 'Icon');
      notionState.blocks = [
        createNotionBlock('callout', { icon: '🔒', text: 'Keep API keys & recovery tokens private.' }),
        createNotionBlock('secret', { label: 'API Secret Token', text: '' }),
        createNotionBlock('code', { lang: 'env', text: 'API_KEY=' })
      ];
      markNotionDirty(true);
      renderNotionBlocks();
      focusNotionBlock(1, 'end');
    }
  }

  function openNotionPageStyleMenu(anchorEl) {
    const pop = document.getElementById('notion-page-menu-popover');
    if (!pop) return;
    closeAllNotionPopovers('notion-page-menu-popover');

    pop.innerHTML = `
      <div class="notion-pop-header"><span>Page Style &amp; Options</span></div>
      <div class="notion-style-font-cards">
        ${[
          { id: 'sans', label: 'Default', style: 'font-family:var(--font-sans);' },
          { id: 'serif', label: 'Serif', style: 'font-family:Georgia, serif;' },
          { id: 'mono', label: 'Mono', style: 'font-family:var(--font-mono);' }
        ].map(f => `
          <button type="button" class="notion-font-card ${notionState.fontStyle === f.id ? 'active' : ''}" data-pick-font="${f.id}">
            <span class="notion-font-card-sample" style="${f.style}">Ag</span>
            <span class="notion-font-card-label">${f.label}</span>
          </button>
        `).join('')}
      </div>
      <button type="button" class="notion-menu-item" id="btn-pm-small-text">
        <span class="notion-menu-item-left"><i class="fa-solid fa-text-height"></i><span>Small text</span></span>
        <span class="notion-switch-pill ${notionState.smallText ? 'on' : ''}"></span>
      </button>
      <button type="button" class="notion-menu-item" id="btn-pm-full-width">
        <span class="notion-menu-item-left"><i class="fa-solid fa-arrows-left-right"></i><span>Full width</span></span>
        <span class="notion-switch-pill ${notionState.fullWidth ? 'on' : ''}"></span>
      </button>
      <div class="notion-menu-divider"></div>
      <button type="button" class="notion-menu-item" id="btn-pm-cover"><span class="notion-menu-item-left"><i class="fa-regular fa-image"></i><span>${notionState.cover ? 'Change cover' : 'Add cover'}</span></span></button>
      <button type="button" class="notion-menu-item" id="btn-pm-icon"><span class="notion-menu-item-left"><i class="fa-regular fa-face-smile"></i><span>${notionState.icon ? 'Change icon' : 'Add icon'}</span></span></button>
      <button type="button" class="notion-menu-item" id="btn-pm-cat"><span class="notion-menu-item-left"><i class="fa-regular fa-folder"></i><span>Move to folder</span></span></button>
      ${!notionState.isNew ? `
        <div class="notion-menu-divider"></div>
        <button type="button" class="notion-menu-item" id="btn-pm-dup"><span class="notion-menu-item-left"><i class="fa-regular fa-clone"></i><span>Duplicate page</span></span></button>
        <button type="button" class="notion-menu-item danger" id="btn-pm-trash"><span class="notion-menu-item-left"><i class="fa-solid fa-trash"></i><span>Move to Trash</span></span></button>
      ` : ''}
    `;

    pop.querySelectorAll('[data-pick-font]').forEach(b => {
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        notionState.fontStyle = b.dataset.pickFont;
        markNotionDirty(false);
        openNotionPageStyleMenu(anchorEl);
      });
    });
    pop.querySelector('#btn-pm-small-text')?.addEventListener('click', (e) => {
      e.stopPropagation();
      notionState.smallText = !notionState.smallText;
      markNotionDirty(false);
      openNotionPageStyleMenu(anchorEl);
    });
    pop.querySelector('#btn-pm-full-width')?.addEventListener('click', (e) => {
      e.stopPropagation();
      notionState.fullWidth = !notionState.fullWidth;
      markNotionDirty(false);
      openNotionPageStyleMenu(anchorEl);
    });
    pop.querySelector('#btn-pm-cover')?.addEventListener('click', (e) => {
      e.stopPropagation();
      pop.classList.add('hidden');
      const covPop = document.getElementById('notion-cover-popover');
      if (covPop) {
        renderNotionCoverGrid();
        covPop.classList.remove('hidden');
        positionNotionPopover(covPop, anchorEl, { width: 295, alignRight: true });
      }
    });
    pop.querySelector('#btn-pm-icon')?.addEventListener('click', (e) => {
      e.stopPropagation();
      pop.classList.add('hidden');
      document.getElementById('btn-choose-item-icon')?.click();
    });
    pop.querySelector('#btn-pm-cat')?.addEventListener('click', (e) => {
      e.stopPropagation();
      pop.classList.add('hidden');
      openNotionCategoryPopover(anchorEl);
    });
    pop.querySelector('#btn-pm-dup')?.addEventListener('click', async (e) => {
      e.stopPropagation();
      pop.classList.add('hidden');
      await duplicateItem(notionState.editingId, { openAfter: true });
    });
    pop.querySelector('#btn-pm-trash')?.addEventListener('click', async (e) => {
      e.stopPropagation();
      pop.classList.add('hidden');
      await moveToTrash(notionState.editingId);
      switchView(DOM.viewVault);
    });

    pop.classList.remove('hidden');
    if (anchorEl) positionNotionPopover(pop, anchorEl, { width: 260, alignRight: true, maxHeight: 420 });
  }

  // Notion Quick Find / Command Palette (Ctrl+K)
  function openNotionQuickFind() {
    const overlay = document.getElementById('notion-quick-find-overlay');
    const inp = document.getElementById('notion-qf-input');
    if (!overlay || !inp) return;
    closeAllNotionPopovers();
    inp.value = '';
    notionState.qfIdx = 0;
    overlay.classList.remove('hidden');
    renderNotionQuickFindResults('');
    setTimeout(() => inp.focus({ preventScroll: true }), 30);
  }

  function closeNotionQuickFind() {
    document.getElementById('notion-quick-find-overlay')?.classList.add('hidden');
  }

  function getNotionQuickFindEntries(query = '') {
    const q = query.trim().toLowerCase();
    const actions = [
      { kind: 'action', id: 'new-page', title: 'New Blank Page', sub: 'Create an empty Notion page', iconHtml: '<i class="fa-regular fa-pen-to-square" style="color:var(--accent-purple);"></i>', run: () => openAddModal() },
      { kind: 'action', id: 'nav-all', title: 'All Vault Pages', sub: 'Switch to All Items view', iconHtml: '<i class="fa-solid fa-vault"></i>', run: () => document.querySelector('.nav-item[data-category="all"]')?.click() },
      { kind: 'action', id: 'nav-2fa', title: '2FA Authenticator', sub: 'Open live TOTP codes', iconHtml: '<i class="fa-solid fa-shield-halved" style="color:var(--accent-cyan);"></i>', run: () => DOM.navAuth?.click() },
      { kind: 'action', id: 'nav-audit', title: 'Security Health Audit', sub: 'Check weak & reused passwords', iconHtml: '<i class="fa-solid fa-shield-heart" style="color:#f59e0b;"></i>', run: () => DOM.navSec?.click() },
      { kind: 'action', id: 'nav-settings', title: 'Settings & GitHub Sync', sub: 'Manage backup & sync', iconHtml: '<i class="fa-solid fa-gear"></i>', run: () => DOM.navSet?.click() }
    ];
    const itemById = new Map((state.vaultItems || []).filter(Boolean).map(v => [String(v.id), v]));
    const pages = (state.vaultItems || []).filter(i => i && !i.deleted).map(i => {
      const cleanT = cleanNotionTitle(i.title || 'Untitled');
      const pObj = (i.parentId && i.parentId !== 'workspace') ? itemById.get(String(i.parentId)) : null;
      const gpObj = (pObj && pObj.parentId && pObj.parentId !== 'workspace') ? itemById.get(String(pObj.parentId)) : null;
      const trail = [gpObj?.title, pObj?.title].filter(Boolean).map(t => cleanNotionTitle(t)).join(' › ');
      const cat = getItemCategoryDisplayName(i.type);
      const subParts = [trail ? `${trail} (${cat})` : cat, i.username || i.email || ''].filter(Boolean);
      const rankBoost = (i.isNotionRoot ? 0 : (i.isDbRow ? (/^\d{2}:\d{2}$/.test(cleanT) ? 3 : 2) : 1));
      return {
        kind: 'page',
        id: i.id,
        title: cleanT || 'Untitled',
        sub: subParts.join(' · '),
        rankBoost,
        iconHtml: getIconHtml(i),
        run: () => openPreviewModal(i.id)
      };
    });
    const matchedPages = pages
      .filter(p => !q || p.title.toLowerCase().includes(q) || p.sub.toLowerCase().includes(q))
      .sort((a, b) => a.rankBoost - b.rankBoost || a.title.localeCompare(b.title, undefined, { numeric: true }))
      .slice(0, 14);
    const matchedActions = actions.filter(a => !q || a.title.toLowerCase().includes(q) || a.sub.toLowerCase().includes(q));
    return q ? [...matchedPages, ...matchedActions] : [...matchedActions.slice(0, 2), ...matchedPages.slice(0, 8), ...matchedActions.slice(2)];
  }

  function renderNotionQuickFindResults(query = '') {
    const resEl = document.getElementById('notion-qf-results');
    if (!resEl) return;
    const entries = getNotionQuickFindEntries(query);
    if (notionState.qfIdx >= entries.length) notionState.qfIdx = 0;

    if (entries.length === 0) {
      resEl.innerHTML = '<div class="mention-empty-state">No pages or commands match your search</div>';
      return;
    }

    resEl.innerHTML = entries.map((entry, idx) => `
      <button type="button" class="notion-qf-item ${idx === notionState.qfIdx ? 'active' : ''}" data-qf-idx="${idx}">
        <div class="mention-suggestion-icon">${entry.iconHtml}</div>
        <div class="mention-suggestion-meta">
          <span class="mention-suggestion-title">${escapeHtml(entry.title)}</span>
          <span class="mention-suggestion-sub">${escapeHtml(entry.sub)}</span>
        </div>
        <span class="mention-suggestion-cat">${entry.kind === 'page' ? 'Page' : 'Action'}</span>
      </button>
    `).join('');

    resEl.querySelectorAll('[data-qf-idx]').forEach(btn => {
      btn.addEventListener('click', () => {
        const chosen = entries[parseInt(btn.dataset.qfIdx, 10)];
        closeNotionQuickFind();
        if (chosen) chosen.run();
      });
    });
  }

  // --- ITEM CRUD & NOTION BLANK-FIRST MODAL ---
  function openAddModal(opts = {}) {
    if (!DOM.viewItemEdit) return;
    clearTimeout(_notionAutoSaveTimer);
    closeAllNotionPopovers();

    let defaultType = opts.type || 'note';
    if (!opts.type && state.currentCategory && !['all', 'favorite', 'archive', 'trash'].includes(state.currentCategory)) {
      defaultType = state.currentCategory;
    }

    notionState.isNew = true;
    notionState.dirty = false;
    notionState.editingId = '';
    notionState.type = defaultType;
    notionState.parentId = opts.parentId || '';
    notionState.isNotionRoot = !!opts.isNotionRoot;
    notionState.isNotionDb = false;
    notionState.locked = false;
    notionState.activeEditBlockId = null;
    notionState.cover = '';
    notionState.icon = '';
    notionState.fontStyle = 'sans';
    notionState.smallText = false;
    notionState.fullWidth = false;
    notionState.favorite = false;
    notionState.starterDismissed = false;
    notionState.showCategoryProp = false;
    notionState.tags = [];
    notionState.properties = [];
    if (opts.defaultProp && opts.defaultProp.label) {
      notionState.properties.push({
        id: 'prop_def_' + Date.now(),
        key: 'custom',
        label: opts.defaultProp.label,
        value: opts.defaultProp.value || '',
        propType: opts.defaultProp.type || 'status',
        fromSchema: true,
        isSecret: false,
        revealed: false
      });
    }
    notionState.blocks = [createNotionBlock('paragraph')];

    if (DOM.itemId) DOM.itemId.value = '';
    if (DOM.itemTitleInput) {
      DOM.itemTitleInput.value = '';
      DOM.itemTitleInput.style.height = 'auto';
    }
    state.editingLinkedIds = [];
    syncTagsHiddenInput();
    setItemCoverValue('');
    setItemIconValue('', 'Add icon');
    renderNotionProperties();
    renderNotionBlocks();
    renderNotionPageChrome();
    renderSidebarNotionTree();
    closeMentionAutocomplete();

    switchView(DOM.viewItemEdit);
    if (typeof closeMobileMenu === 'function') closeMobileMenu();
    const scroller = document.querySelector('.content-scroll');
    if (scroller) scroller.scrollTop = 0;
    setTimeout(() => DOM.itemTitleInput?.focus({ preventScroll: true }), 40);
  }

  function openEditModal(id, opts = {}) {
    const item = state.vaultItems.find(i => i.id === id);
    if (!item || !DOM.viewItemEdit) return;
    clearTimeout(_notionAutoSaveTimer);
    closeAllNotionPopovers();

    notionState.isNew = false;
    notionState.dirty = false;
    notionState.editingId = item.id;
    notionState.type = item.type || 'login';
    notionState.parentId = item.parentId || '';
    notionState.isNotionRoot = !!item.isNotionRoot;
    notionState.isNotionDb = !!item.isNotionDb;
    notionState.locked = !!item.locked;
    notionState.activeEditBlockId = null;
    notionState.cover = item.cover || '';
    notionState.icon = item.icon || '';
    notionState.fontStyle = item.fontStyle || 'sans';
    notionState.smallText = !!item.smallText;
    notionState.fullWidth = !!item.fullWidth;
    notionState.favorite = !!item.favorite;
    notionState.starterDismissed = true;
    notionState.showCategoryProp = true;
    notionState.tags = Array.isArray(item.tags)
      ? item.tags.map(t => String(t).replace(/^#/, '').trim().toLowerCase()).filter(Boolean)
      : (typeof item.tags === 'string' ? item.tags.split(/[,#\s]+/).map(t => t.replace(/^#/, '').trim().toLowerCase()).filter(Boolean) : []);

    // Expand parent ancestors in sidebar so active Notion page shows highlighted
    let ancId = item.parentId;
    const ancSeen = new Set();
    while (ancId && ancId !== 'workspace' && !ancSeen.has(String(ancId))) {
      ancSeen.add(String(ancId));
      state.expandedTreeIds.add(String(ancId));
      const p = state.vaultItems.find(v => String(v.id) === String(ancId));
      ancId = p ? p.parentId : '';
    }

    // Hydrate only populated structured properties (keep screen ultra clean!)
    notionState.properties = [];
    const propFieldKeys = ['username', 'email', 'mobile', 'password', 'totp', 'url', 'backupCodes', 'cardholder', 'cardnumber', 'exp', 'cvv', 'bankname', 'accountno', 'ifsc', 'pin'];
    propFieldKeys.forEach(key => {
      if (item[key] && String(item[key]).trim() !== '') {
        const def = NOTION_PROPERTY_DEFS.find(d => d.key === key);
        notionState.properties.push({
          id: 'prop_' + key,
          key,
          label: def ? def.label : key,
          value: String(item[key]),
          isSecret: !!(def && def.isSecret),
          revealed: false
        });
      }
    });
    const dbCatForProps = (state.customCategories || []).find(c => String(c.id) === String(item.type));
    const schemaByLower = new Map();
    if (dbCatForProps && Array.isArray(dbCatForProps.schemaProps)) {
      dbCatForProps.schemaProps.forEach(sp => schemaByLower.set(String(sp.name || '').trim().toLowerCase(), sp));
    }

    if (Array.isArray(item.customFields)) {
      item.customFields.forEach((cf, i) => {
        const sc = schemaByLower.get(String(cf.label || '').trim().toLowerCase());
        notionState.properties.push({
          id: 'prop_cf_' + i + '_' + Math.random().toString(36).slice(2, 5),
          key: 'custom',
          label: cf.label || 'Custom Field',
          value: cf.value || '',
          propType: cf.type || (sc ? sc.type : ''),
          propOptions: sc?.options || null,
          readOnly: !!(sc && sc.readOnly),
          isSecret: !!cf.isSecret,
          revealed: false
        });
      });
    }

    if (dbCatForProps && Array.isArray(dbCatForProps.schemaProps)) {
      const existingLabels = new Set(notionState.properties.map(p => String(p.label || '').trim().toLowerCase()));
      const existingKeys = new Set(notionState.properties.map(p => p.key).filter(k => k && k !== 'custom'));
      dbCatForProps.schemaProps.forEach((sp, i) => {
        const lbl = String(sp.name || '').trim().toLowerCase();
        if (!lbl || existingLabels.has(lbl)) return;
        if (sp.key && existingKeys.has(sp.key)) return;
        notionState.properties.push({
          id: 'prop_sc_' + i + '_' + Math.random().toString(36).slice(2, 5),
          key: sp.key || 'custom',
          label: sp.name,
          value: '',
          propType: sp.type || 'rich_text',
          propOptions: sp.options || null,
          fromSchema: true,
          readOnly: !!sp.readOnly,
          isSecret: !!sp.isSecret,
          revealed: false
        });
      });
    }

    // Hydrate Notion blocks recursively cleanly
    if (Array.isArray(item.blocks) && item.blocks.length > 0) {
      notionState.blocks = cloneNotionBlocks(item.blocks);
    } else if (item.notes && item.notes.trim()) {
      notionState.blocks = item.notes.split(/\n{2,}/).map(chunk => createNotionBlock('paragraph', { text: chunk }));
    } else {
      notionState.blocks = [createNotionBlock('paragraph')];
    }

    if (DOM.itemId) DOM.itemId.value = item.id;
    if (DOM.itemTitleInput) DOM.itemTitleInput.value = item.title || '';
    state.editingLinkedIds = Array.isArray(item.linkedIds) ? [...item.linkedIds] : [];
    syncTagsHiddenInput();
    setItemCoverValue(item.cover || '');
    setItemIconValue(item.icon || '');
    renderNotionProperties();
    renderNotionBlocks();
    renderNotionPageChrome();
    renderSidebarNotionTree();
    closeMentionAutocomplete();
    if (!state.totpTimer) startTOTPTimer();

    switchView(DOM.viewItemEdit);
    if (typeof closeMobileMenu === 'function') closeMobileMenu();
    const scroller = document.querySelector('.content-scroll');
    if (scroller) scroller.scrollTop = 0;
    setTimeout(() => autoResizeNotionTextarea(DOM.itemTitleInput), 20);
  }

  function closeModal() {
    const filePrevModal = document.getElementById('modal-file-preview');
    if (filePrevModal) filePrevModal.classList.remove('active');
    const labelsModal = document.getElementById('modal-manage-labels');
    if (labelsModal) labelsModal.classList.remove('active');
    closeAllNotionPopovers();
    closeNotionQuickFind();
  }

  function switchCategoryFields() {}

  async function handleSaveItem(e) {
    if (e) e.preventDefault();
    if (Date.now() - lastMentionEnterAt < 300) return;
    clearTimeout(_notionAutoSaveTimer);

    const rawTitle = DOM.itemTitleInput ? DOM.itemTitleInput.value.trim() : '';
    if (!rawTitle && !hasAnyNotionPageContent()) {
      showToast('Add a title, property, or block first', 'warning');
      if (DOM.itemTitleInput) DOM.itemTitleInput.focus();
      return;
    }

    const { itemData, existingItem } = buildCurrentNotionItemPayload();
    const id = notionState.editingId || (DOM.itemId ? DOM.itemId.value : '');

    if (id && existingItem) {
      const idx = state.vaultItems.findIndex(i => String(i.id) === String(id));
      if (idx !== -1) {
        if (existingItem.title && existingItem.title.trim() !== itemData.title) {
          syncRenamedItemMentions(existingItem.title, itemData.title);
        }
        if (existingItem.password !== itemData.password) {
          itemData.passwordUpdatedAt = Date.now();
          if (existingItem.password) {
            itemData.passwordHistory.push({ password: existingItem.password, date: Date.now() });
          }
          if (itemData.passwordHistory.length > 5) {
            itemData.passwordHistory = itemData.passwordHistory.slice(-5);
          }
        }
        state.vaultItems[idx] = itemData;
      }
    } else {
      state.vaultItems.unshift(itemData);
    }

    notionState.isNew = false;
    notionState.dirty = false;
    notionState.editingId = itemData.id;

    await renderVault();
    if (DOM.viewAuth && DOM.viewAuth.classList.contains('active')) render2FAAuthenticatorView();

    switchView(DOM.viewVault);
    closeModal();
    showToast(id ? 'Page updated!' : 'Notion page saved!', 'success');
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
      linkedIds: Array.isArray(orig.linkedIds) ? [...orig.linkedIds] : [],
      favorite: false,
      archived: false,
      deleted: false,
      passwordHistory: [],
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
    const idx = state.vaultItems.findIndex(i => i.id === id);
    if (idx === -1) return;
    state.vaultItems[idx].deleted = true;
    state.vaultItems[idx].deletedAt = Date.now(); // timestamp for 30-day auto-delete
    state.vaultItems[idx].updatedAt = Date.now();
    await saveVaultToGitHub();
    renderVault();
    showToast('Item moved to Trash', 'info', 'Auto-deleted after 30 days');
  }

  async function restoreFromTrash(id) {
    const idx = state.vaultItems.findIndex(i => i.id === id);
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
    const idx = state.vaultItems.findIndex(i => i.id === id);
    if (idx === -1) return;
    state.vaultItems[idx].archived = !state.vaultItems[idx].archived;
    state.vaultItems[idx].updatedAt = Date.now();
    await saveVaultToGitHub();
    renderVault();
    showToast(state.vaultItems[idx].archived ? 'Item archived' : 'Item unarchived', 'info');
  }

  async function deleteItem(id) {
    if (confirm('Are you sure you want to delete this vault item?')) {
      state.vaultItems = state.vaultItems.filter(i => i.id !== id);
      await renderVault();
      if (DOM.viewAuth && DOM.viewAuth.classList.contains('active')) render2FAAuthenticatorView();

      await saveVaultToGitHub();
      showToast('Item deleted from vault.', 'info');
    }
  }

  // --- INLINE ITEM LABEL & TAG MANAGEMENT ---
  function openManageLabelsModal(itemId) {
    openEditModal(itemId);
    setTimeout(() => {
      const anchor = document.getElementById('notion-prop-tags-wrap') || document.getElementById('btn-add-notion-property');
      if (anchor) openNotionTagsPopover(anchor);
    }, 100);
  }

  function renderInlineFormLabels() {
    renderNotionProperties();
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
      notionState.tags = notionState.tags.filter(t => t !== tag);
      syncTagsHiddenInput();
      renderNotionProperties();
      renderVault();
      saveVaultToGitHub();
      showToast(`Label #${tag} deleted globally`, 'success');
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

    all.forEach(item => {
      if (item.password && item.password.trim() !== '') {
        const st = Generator.calculateStrength(item.password);
        
        let isStale = false;
        if (item.type === 'login') {
          const pwdTime = item.passwordUpdatedAt || item.updatedAt || item.createdAt || Date.now();
          const daysOld = (Date.now() - pwdTime) / (1000 * 60 * 60 * 24);
          if (daysOld >= 30) isStale = true;
        }

        if (st.score === 'weak' || st.score === 'fair' || isStale) {
          weakItems.push({ ...item, _isStale: isStale, _stScore: st.score });
        }
        
        reusedMap[item.password] = reusedMap[item.password] || [];
        reusedMap[item.password].push(item);
      }
    });

    let reusedItems = [];
    Object.values(reusedMap).forEach(list => {
      if (list.length > 1) reusedItems.push(...list);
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
        <h3><i class="fa-solid fa-list-check text-danger"></i> Action Required: Vulnerable Credentials</h3>
        <p>The following items use weak or duplicated passwords and should be rotated immediately.</p>
        
        <div class="mt-4">
          ${weakItems.length === 0 && reusedItems.length === 0 ? `
            <div class="info-banner">
              <i class="fa-solid fa-circle-check text-green"></i>
              <span>Great job! All your stored passwords pass strength & uniqueness security checks.</span>
            </div>
          ` : ''}

          ${weakItems.map(item => `
            <div class="item-body audit-item-row mt-2">
              <div class="audit-item-info">
                <strong>${escapeHtml(item.title)}</strong> <span style="color:var(--text-muted); font-size:0.85rem;">(${escapeHtml(item.username || 'No user')})</span>
                ${item._isStale ? '<span class="badge-pill ml-2" style="white-space:nowrap; background:#fbbf24; color:#000;"><i class="fa-solid fa-triangle-exclamation"></i> Outdated</span>' : ''}
                ${item._stScore === 'weak' || item._stScore === 'fair' ? '<span class="badge-pill weak ml-2" style="white-space:nowrap;">Weak</span>' : ''}
              </div>
              <button class="btn btn-outline btn-sm btn-edit" data-id="${item.id}" style="flex-shrink:0;">Fix Password</button>
            </div>
          `).join('')}

          ${reusedItems.map(item => `
            <div class="item-body audit-item-row mt-2">
              <div class="audit-item-info">
                <strong>${escapeHtml(item.title)}</strong> <span style="color:var(--text-muted); font-size:0.85rem;">(${escapeHtml(item.username || 'No user')})</span>
                <span class="badge-pill fair ml-2" style="white-space:nowrap;">Reused</span>
              </div>
              <button class="btn btn-outline btn-sm btn-edit" data-id="${item.id}" style="flex-shrink:0;">Fix Password</button>
            </div>
          `).join('')}
        </div>
      </div>
    `;

    container.querySelectorAll('.btn-edit').forEach(btn => {
      btn.addEventListener('click', () => openEditModal(btn.dataset.id));
    });
  }

  // --- SECURE SHARING ---
  async function generateShareLink(id) {
    const item = state.vaultItems.find(i => i.id === id);
    if (!item) return;

    const rawKey = window.crypto.getRandomValues(new Uint8Array(32));
    const shareKeyHex = Array.from(rawKey).map(b => b.toString(16).padStart(2, '0')).join('');
    
    // Create a compact payload excluding empty fields and internal metadata
    const sharePayload = {};
    for (const key in item) {
      const val = item[key];
      if (val !== '' && val !== null && val !== undefined &&
          key !== 'id' && key !== 'passwordHistory' && key !== 'linkedIds' &&
          key !== 'favorite' && key !== 'deleted' && key !== 'archived' && 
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
        customOrders: state.customOrders || {}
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
        if (file.name.endsWith('.json')) {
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
          const existingIds = new Set((state.vaultItems || []).map(i => i.id));
          const newItemsToAdd = [];

          for (const item of decItems) {
            if (item && item.title) {
              if (existingIds.has(item.id)) {
                item.id = 'item_' + Date.now() + '_' + Math.random().toString(36).substr(2, 6);
              }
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
          await syncVaultToGitHub(true);
          showToast(`🎉 Successfully imported ${newItemsToAdd.length} items from database!`, 'success');
        } else if (file.name.endsWith('.csv')) {
          const lines = content.split('\n').filter(l => l.trim());
          let count = 0;
          for (let i = 1; i < lines.length; i++) {
            const cols = lines[i].split(',').map(c => c.replace(/^"|"$/g, '').trim());
            if (cols[0]) {
              state.vaultItems.push({
                id: 'imp_' + Date.now() + '_' + i,
                type: cols[1] || 'login',
                title: cols[0],
                username: cols[2] || '',
                password: cols[3] || '',
                url: cols[4] || '',
                notes: cols[5] || '',
                updatedAt: Date.now()
              });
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
      state.vaultItems = [];
      state.customCategories = [];
      state.customOrders = {};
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
        const vaultPayload = { version: '1.0.0', updatedAt: Date.now(), items: [], categories: [], customOrders: {} };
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
      if (token) {
        try {
          const remote = await fetchPlainRemoteVault(token, username);
          const vaultPayload = { version: '1.0.0', updatedAt: Date.now(), items: [], categories: [], customOrders: {} };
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
      state.vaultItems = [];
      state.customCategories = [];
      state.customOrders = {};
      await renderVault();
      showToast('Full vault purge completed (Local + GitHub wiped)', 'info');
    }

    const confirmInput = document.getElementById('danger-wipe-confirm-input');
    const wipeBtn = document.getElementById('btn-danger-wipe');
    if (confirmInput) confirmInput.value = '';
    if (wipeBtn) wipeBtn.disabled = true;
  }

  function setupCollapsibleHeaders() {
    const headerNotion = document.getElementById('header-notion-pages');
    const navNotion = document.getElementById('sidebar-notion-tree');
    const headerWork = document.getElementById('header-work');
    const navWork = document.getElementById('nav-work');
    const headerPrivate = document.getElementById('header-private');
    const navPrivate = document.getElementById('sidebar-custom-categories-container');
    const headerCollections = document.getElementById('header-collections');
    const navCollections = document.getElementById('nav-collections');

    if (localStorage.getItem('cipher_notion_collapsed') === 'true') {
      if (headerNotion) headerNotion.classList.add('collapsed');
      if (navNotion) navNotion.classList.add('collapsed');
    }
    if (headerNotion && navNotion) {
      headerNotion.addEventListener('click', (e) => {
        if (e.target.closest('#btn-add-root-notion-page')) return;
        const isCollapsed = navNotion.classList.toggle('collapsed');
        headerNotion.classList.toggle('collapsed', isCollapsed);
        localStorage.setItem('cipher_notion_collapsed', isCollapsed);
      });
    }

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
        if (notionState.isNew && !notionState.editingId && hasAnyNotionPageContent()) {
          const { itemData } = buildCurrentNotionItemPayload();
          state.vaultItems.unshift(itemData);
          notionState.isNew = false;
          notionState.editingId = itemData.id;
          saveLocalData();
          saveVaultToGitHub();
        } else {
          flushLocalNotionAutoSave();
        }
        if (state.previewHistory && state.previewHistory.length > 0) {
          const prev = state.previewHistory.pop();
          openPreviewModal(prev.id, { fromBack: true });
        } else {
          state.currentPreviewId = null;
          switchView(DOM.viewVault);
          renderVault();
        }
      });
    }

    document.getElementById('btn-notion-mobile-menu')?.addEventListener('click', (e) => {
      e.stopPropagation();
      if (typeof openMobileMenu === 'function') openMobileMenu();
    });
    document.getElementById('btn-notion-quick-find')?.addEventListener('click', (e) => {
      e.stopPropagation();
      openNotionQuickFind();
    });
    
    const btnItemEditCancel = document.getElementById('btn-item-edit-cancel');
    if (btnItemEditCancel) {
      btnItemEditCancel.addEventListener('click', () => {
        switchView(DOM.viewVault);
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
        window.open('https://github.com/logout', '_blank');
        btnLogoutStep.innerHTML = '<i class="fa-solid fa-circle-check" style="color:#10b981;"></i> Step 1 Opened (Sign out done? Proceed to Step 2)';
        if (btnAuthStep) {
          btnAuthStep.style.boxShadow = '0 0 20px rgba(139, 92, 246, 0.6)';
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
      if (!e.target.closest('#btn-choose-item-icon') && !e.target.closest('#notion-page-icon-slot') && !e.target.closest('#item-icon-popover')) {
        const itemPopover = document.getElementById('item-icon-popover');
        if (itemPopover) itemPopover.classList.add('hidden');
      }
      if (!e.target.closest('#btn-add-cover') && !e.target.closest('#btn-change-cover') && !e.target.closest('#notion-cover-popover')) {
        document.getElementById('notion-cover-popover')?.classList.add('hidden');
      }
      if (!e.target.closest('#btn-add-notion-property') && !e.target.closest('#notion-property-popover')) {
        document.getElementById('notion-property-popover')?.classList.add('hidden');
      }
      if (!e.target.closest('#btn-notion-category-pill') && !e.target.closest('#btn-prop-category-trigger') && !e.target.closest('#notion-category-popover')) {
        document.getElementById('notion-category-popover')?.classList.add('hidden');
      }
      if (!e.target.closest('#notion-prop-tags-wrap') && !e.target.closest('#notion-tags-popover')) {
        document.getElementById('notion-tags-popover')?.classList.add('hidden');
      }
      if (!e.target.closest('#btn-notion-page-menu') && !e.target.closest('#notion-page-menu-popover')) {
        document.getElementById('notion-page-menu-popover')?.classList.add('hidden');
      }
      if (!e.target.closest('.notion-gutter-add') && !e.target.closest('#btn-insert-block-bottom') && !e.target.closest('#notion-slash-menu')) {
        const sPop = document.getElementById('notion-slash-menu');
        if (sPop && !e.target.classList?.contains('notion-block-textarea')) {
          sPop.classList.add('hidden');
          notionState.slash = null;
        }
      }
      if (!e.target.closest('.notion-gutter-drag') && !e.target.closest('#notion-block-menu')) {
        document.getElementById('notion-block-menu')?.classList.add('hidden');
      }
      if (!e.target.closest('.btn-tree-more') && !e.target.closest('#notion-sidebar-menu')) {
        document.getElementById('notion-sidebar-menu')?.classList.add('hidden');
      }
      if (!e.target.closest('#notion-selection-toolbar') && !e.target.classList?.contains('notion-block-textarea')) {
        document.getElementById('notion-selection-toolbar')?.classList.add('hidden');
      }
      if (!e.target.closest('#btn-open-linked-item-picker') && !e.target.closest('#linked-item-popover')) {
        closeLinkedItemPopover();
      }
      if (!e.target.closest('#mention-autocomplete-popover') &&
          !e.target.classList?.contains('notion-block-textarea') &&
          !e.target.classList?.contains('notion-prop-input')) {
        closeMentionAutocomplete();
      }
    });

    // Linked Items (@Mention picker) bindings
    const btnOpenLinkedPicker = document.getElementById('btn-open-linked-item-picker');
    const linkedPopover = document.getElementById('linked-item-popover');
    const linkedSearch = document.getElementById('linked-item-search');
    const btnCloseLinkedPop = document.getElementById('btn-close-linked-popover');

    if (btnOpenLinkedPicker && linkedPopover) {
      btnOpenLinkedPicker.addEventListener('click', (e) => {
        e.stopPropagation();
        closeAllNotionPopovers('linked-item-popover');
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

    const itemEditBody = document.querySelector('#view-item-edit .item-edit-body');
    if (itemEditBody) {
      itemEditBody.addEventListener('scroll', () => {
        closeMentionAutocomplete();
        closeLinkedItemPopover();
      }, { passive: true });
    }

    // --- NOTION PAGE CANVAS CONTROLS ---
    if (DOM.itemTitleInput) {
      DOM.itemTitleInput.addEventListener('input', () => {
        autoResizeNotionTextarea(DOM.itemTitleInput);
        markNotionDirty(false);
        renderNotionPageChrome();
      });
      DOM.itemTitleInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          notionState.starterDismissed = true;
          renderNotionPageChrome();
          focusNotionBlock(0, 'start');
        }
      });
    }

    document.getElementById('btn-notion-favorite')?.addEventListener('click', (e) => {
      e.stopPropagation();
      notionState.favorite = !notionState.favorite;
      markNotionDirty(false);
    });

    (DOM.btnNotionLock || document.getElementById('btn-notion-lock'))?.addEventListener('click', (e) => {
      e.stopPropagation();
      notionState.locked = !notionState.locked;
      renderNotionPageChrome();
      renderNotionBlocks();
      if (!notionState.isNew) flushLocalNotionAutoSave();
      showToast(notionState.locked ? 'Page locked — editing disabled' : 'Page unlocked', 'info');
    });

    (DOM.btnNotionShare || document.getElementById('btn-notion-share'))?.addEventListener('click', (e) => {
      e.stopPropagation();
      if (notionState.editingId) {
        generateShareLink(notionState.editingId);
      } else {
        showToast('Save this page first to create an encrypted Share link', 'info');
      }
    });

    (DOM.btnAddRootNotionPage || document.getElementById('btn-add-root-notion-page'))?.addEventListener('click', (e) => {
      e.stopPropagation();
      if (typeof closeMobileMenu === 'function') closeMobileMenu();
      createAndOpenSubPage('workspace');
    });

    const selToolbar = DOM.notionSelectionToolbar || document.getElementById('notion-selection-toolbar');
    if (selToolbar) {
      selToolbar.addEventListener('mousedown', (e) => e.preventDefault());
      selToolbar.addEventListener('click', (e) => {
        e.stopPropagation();
        const btn = e.target.closest('.notion-sel-btn');
        const selInfo = notionState.activeSelTarget;
        if (!btn || !selInfo || !selInfo.inputEl) return;
        const ta = selInfo.inputEl;
        const start = ta.selectionStart ?? selInfo.start;
        const end = ta.selectionEnd ?? selInfo.end;
        const val = ta.value || '';
        const slice = val.slice(start, end);
        const wrappers = {
          bold: ['**', '**'],
          italic: ['*', '*'],
          strike: ['~~', '~~'],
          code: ['`', '`'],
          highlight: ['==', '==']
        };
        const fmt = btn.dataset.fmt;
        selToolbar.classList.add('hidden');
        notionState.activeSelTarget = null;
        if (fmt === 'mention') {
          ta.value = val.slice(0, start) + '@' + slice + val.slice(end);
          ta.focus({ preventScroll: true });
          const pos = start + 1;
          ta.setSelectionRange(pos, pos);
          ta.dispatchEvent(new Event('input', { bubbles: true }));
          return;
        }
        const pair = wrappers[fmt];
        if (!pair) return;
        ta.value = val.slice(0, start) + pair[0] + slice + pair[1] + val.slice(end);
        ta.focus({ preventScroll: true });
        ta.setSelectionRange(start + pair[0].length, end + pair[0].length);
        ta.dispatchEvent(new Event('input', { bubbles: true }));
      });
    }

    document.getElementById('btn-notion-page-menu')?.addEventListener('click', (e) => {
      e.stopPropagation();
      const pop = document.getElementById('notion-page-menu-popover');
      if (pop && !pop.classList.contains('hidden')) {
        pop.classList.add('hidden');
        return;
      }
      openNotionPageStyleMenu(e.currentTarget);
    });

    document.getElementById('notion-page-menu-popover')?.addEventListener('click', e => e.stopPropagation());
    document.getElementById('notion-slash-menu')?.addEventListener('click', e => e.stopPropagation());
    document.getElementById('notion-block-menu')?.addEventListener('click', e => e.stopPropagation());
    document.getElementById('notion-category-popover')?.addEventListener('click', e => e.stopPropagation());
    document.getElementById('notion-tags-popover')?.addEventListener('click', e => e.stopPropagation());
    document.getElementById('notion-property-popover')?.addEventListener('click', e => e.stopPropagation());
    document.getElementById('notion-cover-popover')?.addEventListener('click', e => e.stopPropagation());

    document.getElementById('btn-add-notion-property')?.addEventListener('click', (e) => {
      e.stopPropagation();
      const pop = document.getElementById('notion-property-popover');
      if (pop && !pop.classList.contains('hidden')) {
        pop.classList.add('hidden');
        return;
      }
      openNotionPropertyPopover(e.currentTarget);
    });

    document.getElementById('notion-property-search')?.addEventListener('input', (e) => {
      openNotionPropertyPopover(document.getElementById('btn-add-notion-property'), e.target.value);
    });

    document.getElementById('btn-notion-category-pill')?.addEventListener('click', (e) => {
      e.stopPropagation();
      openNotionCategoryPopover(e.currentTarget);
    });

    const addNotionTagFromInput = () => {
      const inp = document.getElementById('notion-tag-new-input');
      if (!inp) return;
      const raw = inp.value.split(/[,#\s]+/).map(t => t.trim().toLowerCase().replace(/^#/, '')).filter(Boolean);
      raw.forEach(t => {
        if (/^[a-z0-9_-]+$/i.test(t) && !notionState.tags.includes(t)) notionState.tags.push(t);
      });
      inp.value = '';
      syncTagsHiddenInput();
      renderNotionProperties();
      openNotionTagsPopover(document.getElementById('notion-prop-tags-wrap') || document.getElementById('btn-add-notion-property'));
      markNotionDirty(true);
    };
    document.getElementById('btn-notion-tag-create')?.addEventListener('click', addNotionTagFromInput);
    document.getElementById('notion-tag-new-input')?.addEventListener('input', () => {
      openNotionTagsPopover(document.getElementById('notion-prop-tags-wrap') || document.getElementById('btn-add-notion-property'));
    });
    document.getElementById('notion-tag-new-input')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        addNotionTagFromInput();
      }
    });

    // Cover actions
    const openCoverPickerFromBtn = (btnEl) => {
      const pop = document.getElementById('notion-cover-popover');
      if (!pop) return;
      closeAllNotionPopovers('notion-cover-popover');
      renderNotionCoverGrid();
      pop.classList.remove('hidden');
      positionNotionPopover(pop, btnEl, { width: 295 });
    };
    document.getElementById('btn-add-cover')?.addEventListener('click', (e) => {
      e.stopPropagation();
      openCoverPickerFromBtn(e.currentTarget);
    });
    document.getElementById('btn-change-cover')?.addEventListener('click', (e) => {
      e.stopPropagation();
      openCoverPickerFromBtn(e.currentTarget);
    });
    const clearCoverHandler = (e) => {
      e.stopPropagation();
      setItemCoverValue('');
      markNotionDirty(true);
      document.getElementById('notion-cover-popover')?.classList.add('hidden');
    };
    document.getElementById('btn-remove-cover')?.addEventListener('click', clearCoverHandler);
    document.getElementById('btn-clear-cover-pop')?.addEventListener('click', clearCoverHandler);

    // Starter Templates strip
    document.querySelectorAll('.notion-starter-pill[data-template]').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        applyNotionStarterTemplate(btn.dataset.template);
      });
    });

    // Tail empty click & bottom Add block trigger
    document.getElementById('notion-canvas-tail')?.addEventListener('click', () => {
      if (notionState.blocks.length === 0) notionState.blocks.push(createNotionBlock('paragraph'));
      const lastIdx = notionState.blocks.length - 1;
      const last = notionState.blocks[lastIdx];
      if (last && (last.type !== 'paragraph' || (last.text || '').trim())) {
        notionState.blocks.push(createNotionBlock('paragraph'));
        renderNotionBlocks();
        focusNotionBlock(notionState.blocks.length - 1, 'start');
      } else {
        focusNotionBlock(lastIdx, 'end');
      }
    });

    document.getElementById('btn-insert-block-bottom')?.addEventListener('click', (e) => {
      e.stopPropagation();
      if (notionState.blocks.length === 0) notionState.blocks.push(createNotionBlock('paragraph'));
      openNotionSlashMenu(notionState.blocks.length - 1, e.currentTarget, { mode: 'gutter' });
    });

    // Quick Find Modal bindings
    document.getElementById('btn-sidebar-quick-find')?.addEventListener('click', () => {
      if (typeof closeMobileMenu === 'function') closeMobileMenu();
      openNotionQuickFind();
    });
    document.getElementById('btn-quick-find-trigger')?.addEventListener('click', openNotionQuickFind);
    document.getElementById('btn-sidebar-new-page')?.addEventListener('click', () => {
      if (typeof closeMobileMenu === 'function') closeMobileMenu();
      openAddModal({ parentId: 'workspace', isNotionRoot: true });
    });
    const qfOverlay = document.getElementById('notion-quick-find-overlay');
    const qfInput = document.getElementById('notion-qf-input');
    if (qfOverlay) {
      qfOverlay.addEventListener('click', (e) => {
        if (e.target === qfOverlay) closeNotionQuickFind();
      });
    }
    if (qfInput) {
      qfInput.addEventListener('input', (e) => {
        notionState.qfIdx = 0;
        renderNotionQuickFindResults(e.target.value);
      });
      qfInput.addEventListener('keydown', (e) => {
        const entries = getNotionQuickFindEntries(qfInput.value);
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          if (entries.length > 0) {
            notionState.qfIdx = (notionState.qfIdx + 1) % entries.length;
            renderNotionQuickFindResults(qfInput.value);
          }
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          if (entries.length > 0) {
            notionState.qfIdx = (notionState.qfIdx - 1 + entries.length) % entries.length;
            renderNotionQuickFindResults(qfInput.value);
          }
        } else if (e.key === 'Enter') {
          e.preventDefault();
          const chosen = entries[notionState.qfIdx] || entries[0];
          closeNotionQuickFind();
          if (chosen) chosen.run();
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeNotionQuickFind();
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

    const btnChooseItemIcon = document.getElementById('btn-choose-item-icon');
    const pageIconSlot = document.getElementById('notion-page-icon-slot');
    const itemIconPopover = document.getElementById('item-icon-popover');
    const itemIconSearch = document.getElementById('item-icon-search');
    const btnResetItemIcon = document.getElementById('btn-reset-item-icon');
    const btnRandomItemIcon = document.getElementById('btn-random-item-icon');

    const togglePageIconPopover = (anchorEl) => {
      if (!itemIconPopover || !anchorEl) return;
      closeAllNotionPopovers('item-icon-popover');
      const isHidden = itemIconPopover.classList.toggle('hidden');
      if (!isHidden) {
        renderItemIconGrid();
        positionNotionPopover(itemIconPopover, anchorEl, { width: 300 });
        if (itemIconSearch) {
          itemIconSearch.value = '';
          setTimeout(() => itemIconSearch.focus({ preventScroll: true }), 40);
        }
      }
    };

    if (btnChooseItemIcon && itemIconPopover) {
      btnChooseItemIcon.addEventListener('click', (e) => {
        e.stopPropagation();
        togglePageIconPopover(btnChooseItemIcon);
      });
    }
    if (pageIconSlot && itemIconPopover) {
      pageIconSlot.addEventListener('click', (e) => {
        e.stopPropagation();
        togglePageIconPopover(pageIconSlot);
      });
    }

    if (itemIconPopover) {
      itemIconPopover.addEventListener('click', (e) => e.stopPropagation());
      itemIconPopover.querySelectorAll('.notion-pop-tab').forEach(tabBtn => {
        tabBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          notionState.iconTab = tabBtn.dataset.iconTab || 'emoji';
          renderItemIconGrid(itemIconSearch ? itemIconSearch.value : '');
        });
      });
    }

    if (btnRandomItemIcon) {
      btnRandomItemIcon.addEventListener('click', (e) => {
        e.stopPropagation();
        const pick = NOTION_EMOJI_ICONS[Math.floor(Math.random() * NOTION_EMOJI_ICONS.length)];
        if (pick) {
          setItemIconValue(`emoji:${pick.e}`, 'Icon');
          markNotionDirty(true);
        }
        itemIconPopover?.classList.add('hidden');
      });
    }

    if (btnResetItemIcon) {
      btnResetItemIcon.addEventListener('click', (e) => {
        e.stopPropagation();
        setItemIconValue('', 'Add icon');
        markNotionDirty(true);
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
        const brandStyle2 = getBrandColorStyle(curIcon2);
        const styleStr2 = brandStyle2 || `color:${dot.dataset.color};`;
        if (previewEl) previewEl.innerHTML = `<i class="${formatIconClass(curIcon2)}" style="${styleStr2} font-size:0.82rem;"></i>`;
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
        const brandStyle = getBrandColorStyle(i.id);
        const colorInput = document.getElementById('inline-create-cat-color');
        const curColor = colorInput ? colorInput.value : '#8b5cf6';
        const styleStr = brandStyle || `color:${curColor};`;
        return `
          <button type="button" class="icon-picker-btn ${i.id === currentIcon ? 'active' : ''}" data-icon-id="${i.id}" style="width:24px; height:24px; font-size:0.75rem; border-radius:4px; padding:0; display:inline-flex; align-items:center; justify-content:center;" title="${escapeHtml(i.name)}">
            <i class="${formatIconClass(i.id)}" style="${styleStr}"></i>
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
          const brandStyle = getBrandColorStyle(chosenId);
          const styleStr = brandStyle || `color:${curColor};`;
          const previewEl = document.getElementById('inline-create-icon-preview');
          if (previewEl) previewEl.innerHTML = `<i class="${formatIconClass(chosenId)}" style="${styleStr} font-size:0.82rem;"></i>`;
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

    const handleViewportChange = () => {
      if (window.innerWidth > 992) {
        closeMobileMenu();
      }
      document.querySelectorAll('.card-dropdown-menu:not(.hidden)').forEach(m => m.classList.add('hidden'));
      document.querySelectorAll('.cat-dropdown-menu:not(.hidden)').forEach(m => m.classList.add('hidden'));
      closeAllNotionPopovers();
      closeMentionAutocomplete();
      closeInlineCreateCategoryPanel();
    };
    window.addEventListener('resize', handleViewportChange, { passive: true });
    window.addEventListener('orientationchange', handleViewportChange, { passive: true });

    if (DOM.itemPassword) {
      DOM.itemPassword.addEventListener('input', (e) => {
        updateItemPasswordStrength(e.target.value);
      });
    }


    function setActiveSidebarButton(targetBtn) {
      document.querySelectorAll('.sidebar-nav .nav-item').forEach(b => b.classList.remove('active'));
      if (targetBtn) targetBtn.classList.add('active');
    }

    DOM.navItems.forEach(btn => {
      btn.addEventListener('click', async () => {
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
        setActiveSidebarButton(DOM.navAuth);
        render2FAAuthenticatorView();
        switchView(DOM.viewAuth);
        closeMobileMenu();
      });
    }

    if (DOM.btnAdd2fa) {
      DOM.btnAdd2fa.addEventListener('click', openAddModal);
    }

    if (DOM.navGen) {
      DOM.navGen.addEventListener('click', () => {
        setActiveSidebarButton(DOM.navGen);
        switchView(DOM.viewGen);
        closeMobileMenu();
      });
    }

    if (DOM.navSec) {
      DOM.navSec.addEventListener('click', () => {
        setActiveSidebarButton(DOM.navSec);
        renderSecurityAudit();
        switchView(DOM.viewSec);
        closeMobileMenu();
      });
    }

    if (DOM.navSet) {
      DOM.navSet.addEventListener('click', () => {
        setActiveSidebarButton(DOM.navSet);
        switchView(DOM.viewSet);
        closeMobileMenu();
      });
    }

    if (DOM.navDev) {
      DOM.navDev.addEventListener('click', () => {
        setActiveSidebarButton(DOM.navDev);
        switchView(DOM.viewDev);
        closeMobileMenu();
      });
    }

    if (DOM.searchInput) {
      DOM.searchInput.addEventListener('input', async (e) => {
        state.searchQuery = e.target.value;
        if (DOM.clearSearch) DOM.clearSearch.classList.toggle('hidden', !state.searchQuery);
        await renderVault();
      });
    }

    if (DOM.clearSearch) {
      DOM.clearSearch.addEventListener('click', async () => {
        if (DOM.searchInput) DOM.searchInput.value = '';
        state.searchQuery = '';
        DOM.clearSearch.classList.add('hidden');
        await renderVault();
      });
    }

    if (DOM.sortSelect) {
      DOM.sortSelect.addEventListener('change', async (e) => {
        state.sortBy = e.target.value;
        await renderVault();
      });
    }

    const setActiveViewModeBtn = (mode) => {
      state.currentViewMode = mode;
      DOM.btnViewGrid?.classList.toggle('active', mode === 'grid');
      DOM.btnViewList?.classList.toggle('active', mode === 'list');
      DOM.btnViewTable?.classList.toggle('active', mode === 'table');
    };

    if (DOM.btnViewGrid) {
      DOM.btnViewGrid.addEventListener('click', async () => {
        setActiveViewModeBtn('grid');
        await renderVault();
      });
    }

    if (DOM.btnViewList) {
      DOM.btnViewList.addEventListener('click', async () => {
        setActiveViewModeBtn('list');
        await renderVault();
      });
    }

    if (DOM.btnViewTable) {
      DOM.btnViewTable.addEventListener('click', async () => {
        setActiveViewModeBtn('table');
        await renderVault();
      });
    }

    if (DOM.btnAddItem) DOM.btnAddItem.addEventListener('click', openAddModal);
    if (DOM.btnEmptyAdd) DOM.btnEmptyAdd.addEventListener('click', openAddModal);
    if (DOM.btnQuickGen) {
      DOM.btnQuickGen.addEventListener('click', () => {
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
        const pass = Generator.generate({
          length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true
        });
        if (DOM.itemPassword) DOM.itemPassword.value = pass;
        updateItemPasswordStrength(pass);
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
      closeAllNotionPopovers();
      closeMentionAutocomplete();
      document.querySelectorAll('.custom-select-wrapper.open').forEach(w => {
        w.classList.remove('open');
        const m = w.querySelector('.custom-select-menu');
        if (m) m.style.display = 'none';
      });
    };

    window.addEventListener('scroll', closeFloatingMenusOnScroll, { passive: true });
    const contentScrollEl = document.querySelector('.content-scroll');
    if (contentScrollEl) {
      contentScrollEl.addEventListener('scroll', closeFloatingMenusOnScroll, { passive: true });
    }
    if (DOM.sidebar) {
      DOM.sidebar.addEventListener('scroll', () => {
        if (Date.now() - lastSidebarMenuOpenAt < 300) return;
        if (Math.abs(DOM.sidebar.scrollTop - lastSidebarScrollTop) < 12) return;
        document.querySelectorAll('.cat-dropdown-menu:not(.hidden)').forEach(m => m.classList.add('hidden'));
        closeInlineCreateCategoryPanel();
      }, { passive: true });
    }

    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        const qf = document.getElementById('notion-quick-find-overlay');
        if (qf && !qf.classList.contains('hidden')) closeNotionQuickFind();
        else openNotionQuickFind();
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        if (DOM.viewItemEdit && DOM.viewItemEdit.classList.contains('active')) {
          e.preventDefault();
          handleSaveItem(e);
          return;
        }
      }
      if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        if (DOM.searchInput) DOM.searchInput.focus();
      }
      if (e.key === 'Escape') {
        closeAllNotionPopovers();
        closeNotionQuickFind();
        const activeModals = document.querySelectorAll('.modal-overlay.active');
        if (activeModals.length > 0) closeModal();
      }
    });
  }

  function switchView(targetView) {
    if (!targetView) return;
    document.querySelectorAll('.view-section').forEach(v => v.classList.remove('active'));
    targetView.classList.add('active');
    if (DOM.app) {
      DOM.app.classList.toggle('notion-page-mode', targetView === DOM.viewItemEdit);
    }
    sessionStorage.setItem('cipher_active_view', targetView.id);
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
    return String(str).replace(/"/g, '""').replace(/\n/g, ' ');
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
        if (!shareKey) throw new Error('No decryption key found in URL hash');
        
        const jsonStr = decodeURIComponent(atob(sharedData));
        const encryptedObj = JSON.parse(jsonStr);
        const decryptedPayload = await CryptoEngine.decryptItem(encryptedObj, shareKey);
        const item = JSON.parse(decryptedPayload);
        
        if (Date.now() > item.expiresAt) {
          throw new Error('Link Expired');
        }
        
        const statusEl = document.getElementById('shared-credential-status');
        if (statusEl) statusEl.innerHTML = `<i class="fa-solid fa-circle-check text-green"></i> Decrypted successfully.`;
        
        let html = `<div style="font-size:1.2rem; font-weight:700; color:#fff; margin-bottom:1rem; text-align:center;">
          ${item.type === 'card' ? '<i class="fa-regular fa-credit-card"></i>' : (item.type === 'bank' ? '<i class="fa-solid fa-building-columns"></i>' : (item.type === 'note' ? '<i class="fa-regular fa-note-sticky"></i>' : '<i class="fa-solid fa-globe"></i>'))} 
          ${escapeHtml(item.title)}
          <div style="font-size:0.65rem; color:var(--text-muted); text-transform:uppercase; margin-top:0.25rem;">${escapeHtml(item.type || 'login')}</div>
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
        window.location.href = window.location.href.split('?')[0].split('#')[0];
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
    
    if (DOM.btnGithubLogin) {
      DOM.btnGithubLogin.addEventListener('click', () => {
        window.location.href = 'https://github.com/login/oauth/authorize?client_id=Ov23liz8eHtIME9yWMyj&scope=repo&redirect_uri=https://panthernote-gatekeeper.smandavi2003.workers.dev/';
      });
    }
    
    // Load Local-First Vault Data immediately
    try {
      const localData = localStorage.getItem('cipher_local_vault_items');
      if (localData) {
        state.vaultItems = JSON.parse(localData);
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

    updateGitHubSyncStatusUI();
    startTOTPTimer();
    await renderVault();
    updateGeneratorView();

    // Auto sync in background if token exists (pull & merge, never wipe cloud)
    if (localStorage.getItem('cipher_gh_token')) {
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
