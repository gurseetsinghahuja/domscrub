import { clearAllCaptures, getStorageStats } from '../lib/db.js';
import {
  DEFAULT_PII_CATEGORIES,
  loadSettings,
  normalizePiiCategories,
  resolveStudioTheme,
  sanitizeDownloadDir,
  saveSettings
} from '../lib/settings.js';
import { formatBytes } from '../lib/utils.js';

const saveStatus = document.getElementById('saveStatus');
const btnOpenScrubber = document.getElementById('btnOpenScrubber');
const btnOpenStudio = document.getElementById('btnOpenStudio');
const btnTheme = document.getElementById('btnTheme');

const optAutoScrub = document.getElementById('optAutoScrub');
const styleBtns = Array.from(document.querySelectorAll('#redactStyleSeg .seg-btn'));
const catSecrets = document.getElementById('catSecrets');
const catFinancial = document.getElementById('catFinancial');
const catNationalId = document.getElementById('catNationalId');
const catEmails = document.getElementById('catEmails');
const catPhones = document.getElementById('catPhones');
const catInputs = document.getElementById('catInputs');

const formatBtns = Array.from(document.querySelectorAll('#formatSeg .seg-btn'));
const optHideFixed = document.getElementById('optHideFixed');
const optPdfLayout = document.getElementById('optPdfLayout');
const optPdfOrientation = document.getElementById('optPdfOrientation');
const optPdfMargin = document.getElementById('optPdfMargin');
const optPdfQuality = document.getElementById('optPdfQuality');
const optPdfSmartBreaks = document.getElementById('optPdfSmartBreaks');
const optPdfHeaderFooter = document.getElementById('optPdfHeaderFooter');
const optDownloadDir = document.getElementById('optDownloadDir');
const optSaveAs = document.getElementById('optSaveAs');
const optAutoCopy = document.getElementById('optAutoCopy');
const optAutoDownload = document.getElementById('optAutoDownload');
const optFitClipboard = document.getElementById('optFitClipboard');
const optIncognito = document.getElementById('optIncognito');
const storageSummary = document.getElementById('storageSummary');
const btnClearHistory = document.getElementById('btnClearHistory');
const navLinks = Array.from(document.querySelectorAll('.nav-link'));

let statusTimer = null;
let piiCategories = { ...DEFAULT_PII_CATEGORIES };

function flashSaved(msg = 'Saved locally') {
  saveStatus.textContent = msg;
  saveStatus.style.opacity = '1';
  clearTimeout(statusTimer);
  statusTimer = setTimeout(() => {
    saveStatus.textContent = 'Saved locally';
  }, 1500);
}

async function persist(patch) {
  await saveSettings(patch);
  flashSaved('Saved!');
}

async function refreshStorage() {
  try {
    const stats = await getStorageStats();
    storageSummary.textContent = `${stats.count} saved capture${stats.count === 1 ? '' : 's'} using ${formatBytes(stats.totalBytes)} in local IndexedDB.`;
  } catch {
    storageSummary.textContent = 'Local IndexedDB ready.';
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
  const s = await loadSettings();
  applyTheme(resolveStudioTheme(s.studioTheme));

  optAutoScrub.checked = s.autoScrubPii !== false;
  for (const btn of styleBtns) {
    btn.classList.toggle('active', btn.dataset.style === (s.autoScrubStyle || 'pixelate'));
  }

  piiCategories = normalizePiiCategories(s.piiCategories);
  catSecrets.checked = piiCategories.secrets;
  catFinancial.checked = piiCategories.financial;
  catNationalId.checked = piiCategories.nationalId;
  catEmails.checked = piiCategories.emails;
  if (catPhones) catPhones.checked = piiCategories.phones !== false;
  catInputs.checked = piiCategories.inputs;

  for (const btn of formatBtns) {
    btn.classList.toggle('active', btn.dataset.format === s.imageFormat);
  }
  optHideFixed.checked = Boolean(s.hideFixedAfterFirst);
  optPdfLayout.value = s.pdfLayout;
  optPdfOrientation.value = s.pdfOrientation;
  optPdfMargin.value = String(s.pdfMarginPt);
  if (optPdfQuality) optPdfQuality.value = s.pdfQuality || 'lossless';
  optPdfSmartBreaks.checked = Boolean(s.pdfSmartBreaks);
  optPdfHeaderFooter.checked = Boolean(s.pdfHeaderFooter);
  optDownloadDir.value = s.downloadDir || '';
  optSaveAs.checked = Boolean(s.saveAs);
  if (optAutoCopy) optAutoCopy.checked = s.autoCopyClipboard !== false;
  optAutoDownload.checked = Boolean(s.autoDownload);
  optFitClipboard.checked = Boolean(s.fitClipboardLimit);
  optIncognito.checked = Boolean(s.incognitoMode);

  await refreshStorage();
}

optAutoScrub.addEventListener('change', () => persist({ autoScrubPii: optAutoScrub.checked }));

for (const btn of styleBtns) {
  btn.addEventListener('click', () => {
    for (const b of styleBtns) b.classList.remove('active');
    btn.classList.add('active');
    persist({ autoScrubStyle: btn.dataset.style });
  });
}

function bindCategory(el, key) {
  el.addEventListener('change', () => {
    piiCategories = { ...piiCategories, [key]: el.checked };
    persist({ piiCategories });
  });
}

bindCategory(catSecrets, 'secrets');
bindCategory(catFinancial, 'financial');
bindCategory(catNationalId, 'nationalId');
bindCategory(catEmails, 'emails');
if (catPhones) bindCategory(catPhones, 'phones');
bindCategory(catInputs, 'inputs');

for (const btn of formatBtns) {
  btn.addEventListener('click', () => {
    for (const b of formatBtns) b.classList.remove('active');
    btn.classList.add('active');
    persist({ imageFormat: btn.dataset.format });
  });
}

optHideFixed.addEventListener('change', () => persist({ hideFixedAfterFirst: optHideFixed.checked }));
optPdfLayout.addEventListener('change', () => persist({ pdfLayout: optPdfLayout.value }));
optPdfOrientation.addEventListener('change', () => persist({ pdfOrientation: optPdfOrientation.value }));
optPdfMargin.addEventListener('change', () => persist({ pdfMarginPt: Number(optPdfMargin.value) }));
if (optPdfQuality) {
  optPdfQuality.addEventListener('change', () => persist({ pdfQuality: optPdfQuality.value }));
}
optPdfSmartBreaks.addEventListener('change', () => persist({ pdfSmartBreaks: optPdfSmartBreaks.checked }));
optPdfHeaderFooter.addEventListener('change', () => persist({ pdfHeaderFooter: optPdfHeaderFooter.checked }));

optDownloadDir.addEventListener('blur', () => {
  const clean = sanitizeDownloadDir(optDownloadDir.value);
  optDownloadDir.value = clean;
  persist({ downloadDir: clean });
});
optDownloadDir.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') optDownloadDir.blur();
});

optSaveAs.addEventListener('change', () => persist({ saveAs: optSaveAs.checked }));
if (optAutoCopy) {
  optAutoCopy.addEventListener('change', () => persist({ autoCopyClipboard: optAutoCopy.checked }));
}
optAutoDownload.addEventListener('change', () => persist({ autoDownload: optAutoDownload.checked }));
optFitClipboard.addEventListener('change', () => persist({ fitClipboardLimit: optFitClipboard.checked }));
optIncognito.addEventListener('change', () => persist({ incognitoMode: optIncognito.checked }));

btnTheme.addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  persist({ studioTheme: next });
});

if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((_changes, area) => {
    if (area === 'local') {
      loadSettings().then((s) => applyTheme(resolveStudioTheme(s.studioTheme)));
    }
  });
}

btnOpenStudio.addEventListener('click', () => {
  if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
    chrome.tabs.create({ url: chrome.runtime.getURL('viewer/viewer.html?view=history') });
  } else {
    location.href = '../viewer/viewer.html';
  }
});

btnOpenScrubber.addEventListener('click', () => {
  if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
    chrome.tabs.create({ url: chrome.runtime.getURL('viewer/viewer.html?tool=file-scrubber') });
  } else {
    location.href = '../viewer/viewer.html?tool=file-scrubber';
  }
});

btnClearHistory.addEventListener('click', async () => {
  const stats = await getStorageStats();
  if (stats.count === 0) {
    flashSaved('History already empty');
    return;
  }
  if (!confirm(`Delete all ${stats.count} local captures permanently?`)) return;
  await clearAllCaptures();
  await refreshStorage();
  flashSaved('History cleared');
});

for (const link of navLinks) {
  link.addEventListener('click', () => {
    for (const l of navLinks) l.classList.remove('active');
    link.classList.add('active');
  });
}

init();
