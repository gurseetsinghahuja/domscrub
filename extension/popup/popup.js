import { getStorageStats } from '../lib/db.js';
import {
  DEFAULT_PII_CATEGORIES,
  loadSettings,
  normalizePiiCategories,
  resolveStudioTheme,
  saveSettings
} from '../lib/settings.js';
import { checkCapturableUrl, formatBytes } from '../lib/utils.js';

const btnFull = document.getElementById('btnFull');
const kbdFull = document.getElementById('kbdFull');
const fullBtnSub = document.getElementById('fullBtnSub');
const btnVisible = document.getElementById('btnVisible');
const btnArea = document.getElementById('btnArea');
const btnElement = document.getElementById('btnElement');
const btnScreenSnap = document.getElementById('btnScreenSnap');
const btnFileScrubber = document.getElementById('btnFileScrubber');
const btnHistory = document.getElementById('btnHistory');
const btnShortcuts = document.getElementById('btnShortcuts');
const btnOptions = document.getElementById('btnOptions');
const btnTheme = document.getElementById('btnTheme');

const optAutoScrub = document.getElementById('optAutoScrub');
const piiCatRow = document.getElementById('piiCatRow');
const catChips = Array.from(document.querySelectorAll('.cat-chip'));

const optAutoCopy = document.getElementById('optAutoCopy');
const optHideFixed = document.getElementById('optHideFixed');
const optIncognito = document.getElementById('optIncognito');
const statusBanner = document.getElementById('statusBanner');
const historyCount = document.getElementById('historyCount');
const storageInfo = document.getElementById('storageInfo');
const segBtns = Array.from(document.querySelectorAll('.seg-btn'));

let selectedDelay = 0;
let currentTab = null;
let piiCategories = { ...DEFAULT_PII_CATEGORIES };
let autoScrubStyle = 'pixelate';
let autoDownloadEnabled = false;
let currentImageFormat = 'png';

function syncFullButtonSubtitle() {
  if (!fullBtnSub) return;
  const copyOn = optAutoCopy ? optAutoCopy.checked : true;
  if (autoDownloadEnabled) {
    const fmt = (currentImageFormat || 'png').toUpperCase();
    fullBtnSub.textContent = copyOn
      ? `Auto-saves ${fmt} & copies scrubbed PNG`
      : `Auto-saves scrubbed ${fmt} directly`;
    return;
  }
  fullBtnSub.textContent = copyOn
    ? 'Scrolls, auto-redacts PII & copies PNG'
    : 'Scrolls, stitches & auto-redacts PII';
}

function showBanner(text, type = 'error') {
  statusBanner.textContent = text;
  statusBanner.classList.remove('hidden', 'warn');
  if (type === 'warn') statusBanner.classList.add('warn');
}

function hideBanner() {
  statusBanner.classList.add('hidden');
}

function setCaptureButtonsDisabled(disabled) {
  btnFull.disabled = disabled;
  btnVisible.disabled = disabled;
  btnArea.disabled = disabled;
  btnElement.disabled = disabled;
}

function updateDelayUI(val) {
  selectedDelay = Number(val) || 0;
  for (const btn of segBtns) {
    btn.classList.toggle('active', Number(btn.dataset.delay) === selectedDelay);
  }
}

function renderCategoryChips() {
  piiCatRow.classList.toggle('disabled', !optAutoScrub.checked);
  for (const chip of catChips) {
    const key = chip.dataset.cat;
    chip.classList.toggle('active', Boolean(piiCategories[key]));
  }
}

function applyTheme(theme) {
  const active = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.theme = active;
  if (btnTheme) {
    const label = active === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
    btnTheme.title = label;
    btnTheme.setAttribute('aria-label', label);
  }
}

async function init() {
  const prefs = await loadSettings();
  applyTheme(resolveStudioTheme(prefs.studioTheme));
  updateDelayUI(prefs.delaySec);
  if (optAutoCopy) optAutoCopy.checked = prefs.autoCopyClipboard !== false;
  optHideFixed.checked = Boolean(prefs.hideFixedAfterFirst);
  optIncognito.checked = Boolean(prefs.incognitoMode);
  optAutoScrub.checked = prefs.autoScrubPii !== false;
  piiCategories = normalizePiiCategories(prefs.piiCategories);
  autoScrubStyle = prefs.autoScrubStyle || 'pixelate';
  autoDownloadEnabled = Boolean(prefs.autoDownload);
  currentImageFormat = prefs.imageFormat || 'png';
  renderCategoryChips();
  syncFullButtonSubtitle();

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tab || null;

  if (!currentTab) {
    setCaptureButtonsDisabled(true);
    showBanner('No active tab detected.');
  } else {
    const check = checkCapturableUrl(currentTab.url);
    if (!check.allowed) {
      setCaptureButtonsDisabled(true);
      showBanner(check.reason, 'warn');
      if (check.restricted) {
        btnScreenSnap.classList.remove('hidden');
      }
    } else if (
      currentTab.url &&
      currentTab.url.startsWith('file://') &&
      typeof chrome.extension?.isAllowedFileSchemeAccess === 'function'
    ) {
      const allowedFile = await chrome.extension.isAllowedFileSchemeAccess();
      if (!allowedFile) {
        setCaptureButtonsDisabled(true);
        showBanner(
          'To capture local file:// pages, enable "Allow access to file URLs" in extension details for DOMScrub.',
          'warn'
        );
      }
    }
  }

  try {
    const status = await chrome.runtime.sendMessage({ type: 'DOMSCRUB_STATUS' });
    if (status?.busy) {
      showBanner('A capture is currently running on the page. Press Esc to cancel.', 'warn');
      setCaptureButtonsDisabled(true);
    }
  } catch {
    // Ignore
  }

  try {
    const stats = await getStorageStats();
    historyCount.textContent = String(stats.count);
    storageInfo.textContent = `${formatBytes(stats.totalBytes)} local`;
  } catch {
    storageInfo.textContent = 'Offline ready';
  }

  try {
    if (typeof chrome !== 'undefined' && chrome.commands?.getAll) {
      const cmds = await chrome.commands.getAll();
      const fullCmd = Array.isArray(cmds) ? cmds.find((c) => c.name === 'capture-full-page') : null;
      const visCmd = Array.isArray(cmds) ? cmds.find((c) => c.name === 'capture-visible') : null;
      if (kbdFull && fullCmd?.shortcut) {
        kbdFull.textContent = fullCmd.shortcut;
      }
      if (btnVisible && visCmd?.shortcut) {
        btnVisible.title = `Capture and auto-redact visible viewport (${visCmd.shortcut})`;
      }
    }
  } catch {
    // Ignore shortcut lookup failure
  }
}

async function triggerCapture(mode) {
  if (!currentTab) return;
  hideBanner();

  const payload = {
    type: 'DOMSCRUB_START_CAPTURE',
    tabId: currentTab.id,
    mode,
    delaySec: mode === 'area' || mode === 'element' ? 0 : selectedDelay,
    hideFixedAfterFirst: optHideFixed.checked,
    incognitoMode: optIncognito.checked,
    autoCopyClipboard: optAutoCopy ? optAutoCopy.checked : true,
    autoScrubPii: optAutoScrub.checked,
    piiCategories,
    autoScrubStyle
  };

  chrome.runtime.sendMessage(payload).catch(() => {});
  window.close();
}

for (const btn of segBtns) {
  btn.addEventListener('click', () => {
    const val = Number(btn.dataset.delay) || 0;
    updateDelayUI(val);
    saveSettings({ delaySec: val });
  });
}

optAutoScrub.addEventListener('change', () => {
  renderCategoryChips();
  saveSettings({ autoScrubPii: optAutoScrub.checked });
});

for (const chip of catChips) {
  chip.addEventListener('click', () => {
    const key = chip.dataset.cat;
    piiCategories = { ...piiCategories, [key]: !piiCategories[key] };
    renderCategoryChips();
    saveSettings({ piiCategories });
  });
}

if (optAutoCopy) {
  optAutoCopy.addEventListener('change', () => {
    syncFullButtonSubtitle();
    saveSettings({ autoCopyClipboard: optAutoCopy.checked });
  });
}

optHideFixed.addEventListener('change', () => {
  saveSettings({ hideFixedAfterFirst: optHideFixed.checked });
});

optIncognito.addEventListener('change', () => {
  saveSettings({ incognitoMode: optIncognito.checked });
});

btnFull.addEventListener('click', () => triggerCapture('full'));
btnVisible.addEventListener('click', () => triggerCapture('visible'));
btnArea.addEventListener('click', () => triggerCapture('area'));
btnElement.addEventListener('click', () => triggerCapture('element'));

btnFileScrubber.addEventListener('click', () => {
  chrome.tabs.create({
    url: chrome.runtime.getURL('viewer/viewer.html?tool=file-scrubber')
  });
  window.close();
});

btnScreenSnap.addEventListener('click', () => {
  const priv = optIncognito.checked ? '1' : '0';
  chrome.tabs.create({
    url: chrome.runtime.getURL(`viewer/viewer.html?action=screen-capture&private=${priv}`)
  });
  window.close();
});

btnHistory.addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('viewer/viewer.html?view=history') });
  window.close();
});

if (btnTheme) {
  btnTheme.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    saveSettings({ studioTheme: next });
  });
}

if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((_changes, area) => {
    if (area === 'local') {
      loadSettings().then((s) => applyTheme(resolveStudioTheme(s.studioTheme)));
    }
  });
}

if (btnShortcuts) {
  btnShortcuts.addEventListener('click', () => {
    const isFirefox = typeof navigator !== 'undefined' && /Firefox\//i.test(navigator.userAgent || '');
    const targetUrl = isFirefox ? 'about:addons' : 'chrome://extensions/shortcuts';
    chrome.tabs.create({ url: targetUrl }).catch(() => {
      chrome.runtime.openOptionsPage?.();
    });
    window.close();
  });
}

btnOptions.addEventListener('click', () => {
  if (typeof chrome !== 'undefined' && chrome.runtime?.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  } else {
    chrome.tabs.create({ url: chrome.runtime.getURL('options/options.html') });
  }
  window.close();
});

init();
