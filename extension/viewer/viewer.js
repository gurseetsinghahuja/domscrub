import {
  clearAllCaptures,
  deleteCapture,
  getCapture,
  listCaptures,
  saveCapture,
  updateCaptureMeta
} from '../lib/db.js';
import {
  buildScrubbedFilename,
  scrubHarContent,
  stripImageMetadata
} from '../lib/file-scrubber.js';
import { estimatePdfPageCount, exportCanvasToPdf, exportHdStripsToPdf } from '../lib/pdf-writer.js';
import {
  fitDimensionsToPixelLimit,
  joinDownloadPath,
  loadSettings,
  resolveStudioTheme,
  saveSettings
} from '../lib/settings.js';
import {
  buildFilename,
  createId,
  formatBytes,
  formatSafeDisplayUrl,
  formatTimestamp
} from '../lib/utils.js';
import { ScreenshotEditor } from './editor.js';

const MODE_LABELS = {
  full: 'Full Page',
  visible: 'Visible',
  area: 'Area',
  element: 'Element',
  screen: 'Screen / Tab',
  import: 'Imported'
};

// DOM references
const titleInput = document.getElementById('titleInput');
const metaDims = document.getElementById('metaDims');
const metaMode = document.getElementById('metaMode');
const metaPrivacy = document.getElementById('metaPrivacy');
const btnKeepPrivate = document.getElementById('btnKeepPrivate');
const btnOpenScrubber = document.getElementById('btnOpenScrubber');
const btnEmptyScrubber = document.getElementById('btnEmptyScrubber');
const btnTheme = document.getElementById('btnTheme');
const btnOptions = document.getElementById('btnOptions');
const btnImportImage = document.getElementById('btnImportImage');
const btnEmptyImport = document.getElementById('btnEmptyImport');
const fileImportInput = document.getElementById('fileImportInput');
const btnHistory = document.getElementById('btnHistory');
const btnEmptyHistory = document.getElementById('btnEmptyHistory');
const btnCopy = document.getElementById('btnCopy');
const btnDownloadPng = document.getElementById('btnDownloadPng');
const saveBtnLabel = document.getElementById('saveBtnLabel');
const btnDownloadMenu = document.getElementById('btnDownloadMenu');
const downloadPopover = document.getElementById('downloadPopover');
const btnPdfModal = document.getElementById('btnPdfModal');

const toolBtns = Array.from(document.querySelectorAll('.tool-btn'));
const swatchBtns = Array.from(document.querySelectorAll('.swatch'));
const sizeBtns = Array.from(document.querySelectorAll('#sizeSelector .mini-btn'));
const redactSelector = document.getElementById('redactSelector');
const sizeSelector = document.getElementById('sizeSelector');
const redactBtns = Array.from(document.querySelectorAll('#redactSelector .mini-btn'));
const chkFrame = document.getElementById('chkFrame');
const selFramePreset = document.getElementById('selFramePreset');

// Auto-PII Toolbar & Review Panel
const piiToolbarGroup = document.getElementById('piiToolbarGroup');
const btnPiiStatusPill = document.getElementById('btnPiiStatusPill');
const piiStatusText = document.getElementById('piiStatusText');
const btnToggleAutoPii = document.getElementById('btnToggleAutoPii');
const piiReviewPanel = document.getElementById('piiReviewPanel');
const piiPanelTitle = document.getElementById('piiPanelTitle');
const piiPanelSub = document.getElementById('piiPanelSub');
const btnClosePiiPanel = document.getElementById('btnClosePiiPanel');
const btnAllPixelate = document.getElementById('btnAllPixelate');
const btnAllBlackout = document.getElementById('btnAllBlackout');
const btnAddManualRedact = document.getElementById('btnAddManualRedact');
const piiBoxList = document.getElementById('piiBoxList');

const btnUndo = document.getElementById('btnUndo');
const btnRedo = document.getElementById('btnRedo');
const btnDeleteSel = document.getElementById('btnDeleteSel');
const btnResetCrop = document.getElementById('btnResetCrop');

const cropBar = document.getElementById('cropBar');
const btnCancelCrop = document.getElementById('btnCancelCrop');
const btnApplyCrop = document.getElementById('btnApplyCrop');

const workspace = document.getElementById('workspace');
const emptyState = document.getElementById('emptyState');
const screenCaptureState = document.getElementById('screenCaptureState');
const btnPickDisplayMedia = document.getElementById('btnPickDisplayMedia');
const btnScreenToHistory = document.getElementById('btnScreenToHistory');
const stageWrap = document.getElementById('stageWrap');
const framePreviewShell = document.getElementById('framePreviewShell');
const framePreviewBar = document.getElementById('framePreviewBar');
const framePreviewUrl = document.getElementById('framePreviewUrl');
const editorCanvas = document.getElementById('editorCanvas');
const textOverlay = document.getElementById('textOverlay');

const zoomPill = document.getElementById('zoomPill');
const btnZoomOut = document.getElementById('btnZoomOut');
const btnZoomIn = document.getElementById('btnZoomIn');
const zoomLabel = document.getElementById('zoomLabel');
const btnFitWidth = document.getElementById('btnFitWidth');
const btnActualSize = document.getElementById('btnActualSize');

// Offline HAR & EXIF GPS Scrubber Modal
const scrubberModalBackdrop = document.getElementById('scrubberModalBackdrop');
const btnCloseScrubber = document.getElementById('btnCloseScrubber');
const btnCancelScrubber = document.getElementById('btnCancelScrubber');
const scrubberDropZone = document.getElementById('scrubberDropZone');
const scrubberFileInput = document.getElementById('scrubberFileInput');
const chkHarScrubPii = document.getElementById('chkHarScrubPii');
const scrubberResultCard = document.getElementById('scrubberResultCard');
const scrubberResultTitle = document.getElementById('scrubberResultTitle');
const scrubberResultBadge = document.getElementById('scrubberResultBadge');
const scrubberResultSummary = document.getElementById('scrubberResultSummary');
const btnDownloadScrubbed = document.getElementById('btnDownloadScrubbed');
const btnOpenScrubbedInStudio = document.getElementById('btnOpenScrubbedInStudio');

// PDF Modal
const pdfModalBackdrop = document.getElementById('pdfModalBackdrop');
const btnClosePdf = document.getElementById('btnClosePdf');
const btnCancelPdf = document.getElementById('btnCancelPdf');
const btnConfirmPdf = document.getElementById('btnConfirmPdf');
const pdfLayoutBtns = Array.from(document.querySelectorAll('#pdfLayoutGroup .layout-card'));
const pdfPaginatedFields = document.getElementById('pdfPaginatedFields');
const pdfOrientation = document.getElementById('pdfOrientation');
const pdfMargin = document.getElementById('pdfMargin');
const pdfSmartBreaks = document.getElementById('pdfSmartBreaks');
const pdfQuality = document.getElementById('pdfQuality');
const pdfHeaderFooter = document.getElementById('pdfHeaderFooter');
const pdfEstimateText = document.getElementById('pdfEstimateText');

// History Drawer
const historyDrawer = document.getElementById('historyDrawer');
const drawerBackdrop = document.getElementById('drawerBackdrop');
const btnCloseHistory = document.getElementById('btnCloseHistory');
const historyStats = document.getElementById('historyStats');
const historySearch = document.getElementById('historySearch');
const btnClearHistory = document.getElementById('btnClearHistory');
const historyList = document.getElementById('historyList');

const toastEl = document.getElementById('toast');

let currentRecord = null;
let currentImageObjectUrl = null;
let thumbObjectUrls = [];
let persistTimer = null;
let toastTimer = null;
let selectedPdfLayout = 'continuous';
let currentSettings = null;
let lastScrubbedArtifact = null;

const editor = new ScreenshotEditor({
  canvas: editorCanvas,
  stageWrap,
  textOverlay,
  onChange: handleEditorChange
});

/* ======================== Toast & Theme ======================== */

function showToast(message, isError = false) {
  toastEl.textContent = message;
  toastEl.classList.remove('hidden', 'error');
  if (isError) toastEl.classList.add('error');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 2800);
}

function applyTheme(themePref) {
  const active = resolveStudioTheme(themePref);
  document.documentElement.dataset.theme = active;
  if (btnTheme) {
    const label = active === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
    btnTheme.title = label;
    btnTheme.setAttribute('aria-label', label);
  }
}

function applySettingsToUi(s) {
  currentSettings = s;
  applyTheme(s.studioTheme);
  const fmt = s.imageFormat || 'png';
  const label = fmt === 'jpeg' ? 'Save JPG' : fmt === 'webp' ? 'Save WebP' : 'Save PNG';
  if (saveBtnLabel) saveBtnLabel.textContent = label;

  const rStyle = s.autoScrubStyle || 'pixelate';
  editor.redactMode = rStyle;
  for (const rb of redactBtns) {
    rb.classList.toggle('active', rb.dataset.redact === rStyle);
  }

  selectedPdfLayout = s.pdfLayout || 'continuous';
  for (const c of pdfLayoutBtns) {
    c.classList.toggle('active', c.dataset.layout === selectedPdfLayout);
  }
  pdfOrientation.value = s.pdfOrientation || 'portrait';
  pdfMargin.value = String(s.pdfMarginPt ?? 24);
  pdfSmartBreaks.checked = s.pdfSmartBreaks !== false;
  if (pdfQuality) pdfQuality.value = s.pdfQuality || 'lossless';
  pdfHeaderFooter.checked = s.pdfHeaderFooter !== false;
}

async function initSettings() {
  const s = await loadSettings();
  applySettingsToUi(s);
}

if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((_changes, area) => {
    if (area === 'local') {
      loadSettings().then(applySettingsToUi);
    }
  });
}

btnTheme.addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  saveSettings({ studioTheme: next });
});

btnOptions.addEventListener('click', () => {
  if (typeof chrome !== 'undefined' && chrome.runtime?.openOptionsPage) {
    chrome.runtime.openOptionsPage();
  } else {
    window.open('../options/options.html', '_blank');
  }
});

/* ======================== Auto-PII Toolbar & Review Panel ======================== */

function getDetectedPiiList() {
  return Array.isArray(currentRecord?.detectedPii) ? currentRecord.detectedPii : [];
}

function syncAutoPiiUi() {
  if (!currentRecord) {
    piiToolbarGroup.classList.add('hidden');
    piiReviewPanel.classList.add('hidden');
    return;
  }

  piiToolbarGroup.classList.remove('hidden');
  const detected = getDetectedPiiList();
  const activeIds = editor.getActiveAutoPiiIds();
  const activeCount = activeIds.size;
  const totalCount = detected.length;

  btnPiiStatusPill.classList.remove('clean', 'scrubbed', 'unmasked');

  if (totalCount === 0) {
    btnPiiStatusPill.classList.add('clean');
    piiStatusText.textContent = '0 PII detected offline';
    btnToggleAutoPii.classList.add('hidden');
  } else if (activeCount > 0) {
    btnPiiStatusPill.classList.add('scrubbed');
    piiStatusText.textContent = `Auto-Scrubbed ${activeCount} PII item${activeCount === 1 ? '' : 's'} offline`;
    btnToggleAutoPii.classList.remove('hidden');
    btnToggleAutoPii.textContent = activeCount === totalCount ? 'Hide PII Boxes' : 'Restore All PII';
  } else {
    btnPiiStatusPill.classList.add('unmasked');
    piiStatusText.textContent = `${totalCount} PII item${totalCount === 1 ? '' : 's'} unmasked`;
    btnToggleAutoPii.classList.remove('hidden');
    btnToggleAutoPii.textContent = 'Apply Auto-Scrub';
  }

  if (!piiReviewPanel.classList.contains('hidden')) {
    renderPiiReviewList();
  }
}

function renderPiiReviewList() {
  const detected = getDetectedPiiList();
  const activeIds = editor.getActiveAutoPiiIds();
  const scanNote = currentRecord?.piiScanMs ? ` (scanned in ${currentRecord.piiScanMs}ms)` : '';

  piiPanelTitle.textContent =
    detected.length > 0
      ? `${activeIds.size} of ${detected.length} Auto-PII Boxes Active`
      : 'No Pre-Capture PII Detected';
  piiPanelSub.textContent =
    detected.length > 0
      ? `Toggle individual boxes or press B to draw custom redactions${scanNote}`
      : 'Use the Redact tool (B) to draw custom pixelate or blackout boxes';

  piiBoxList.innerHTML = '';

  if (detected.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'pii-box-empty';
    empty.textContent = 'No mathematical IDs, IBANs, emails, password fields, or live API keys were detected on this capture.';
    piiBoxList.appendChild(empty);
    return;
  }

  for (const box of detected) {
    const row = document.createElement('div');
    row.className = 'pii-box-item';

    const labelWrap = document.createElement('label');
    labelWrap.className = 'pii-box-check';

    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.checked = activeIds.has(box.id);
    chk.addEventListener('change', () => {
      editor.toggleSingleAutoPiiBox(box, chk.checked, currentSettings?.autoScrubStyle || 'pixelate');
    });

    const meta = document.createElement('div');
    meta.className = 'pii-box-meta';

    const title = document.createElement('strong');
    title.textContent = box.piiLabel || 'Sensitive Item';

    const sub = document.createElement('small');
    sub.textContent = `${box.piiMasked || '••••••'}  (${Math.round(box.x)}, ${Math.round(box.y)})`;

    meta.appendChild(title);
    meta.appendChild(sub);
    labelWrap.appendChild(chk);
    labelWrap.appendChild(meta);

    const jumpBtn = document.createElement('button');
    jumpBtn.type = 'button';
    jumpBtn.className = 'pii-jump-btn';
    jumpBtn.textContent = 'Locate';
    jumpBtn.addEventListener('click', () => {
      if (!editor.getActiveAutoPiiIds().has(box.id)) {
        editor.toggleSingleAutoPiiBox(box, true, currentSettings?.autoScrubStyle || 'pixelate');
      }
      const bounds = editor.selectAnnotationById(box.id);
      if (bounds) {
        const targetTop = Math.max(0, bounds.y * editor.zoom - workspace.clientHeight * 0.35);
        workspace.scrollTo({ top: targetTop, behavior: 'smooth' });
      }
    });

    row.appendChild(labelWrap);
    row.appendChild(jumpBtn);
    piiBoxList.appendChild(row);
  }
}

btnPiiStatusPill.addEventListener('click', () => {
  const willOpen = piiReviewPanel.classList.contains('hidden');
  piiReviewPanel.classList.toggle('hidden', !willOpen);
  if (willOpen) renderPiiReviewList();
});

btnClosePiiPanel.addEventListener('click', () => {
  piiReviewPanel.classList.add('hidden');
});

btnToggleAutoPii.addEventListener('click', () => {
  const detected = getDetectedPiiList();
  if (detected.length === 0) return;
  const activeIds = editor.getActiveAutoPiiIds();
  const shouldEnable = activeIds.size < detected.length;
  editor.setAutoPiiEnabled(detected, shouldEnable, currentSettings?.autoScrubStyle || 'pixelate');
  showToast(
    shouldEnable
      ? `Applied ${detected.length} Auto-PII redaction box${detected.length === 1 ? '' : 'es'}.`
      : 'Hid Auto-PII boxes (Ctrl+Z to undo).'
  );
});

btnAllPixelate.addEventListener('click', () => {
  btnAllPixelate.classList.add('active');
  btnAllBlackout.classList.remove('active');
  editor.setAllAutoPiiStyle('pixelate');
  saveSettings({ autoScrubStyle: 'pixelate' });
});

btnAllBlackout.addEventListener('click', () => {
  btnAllBlackout.classList.add('active');
  btnAllPixelate.classList.remove('active');
  editor.setAllAutoPiiStyle('blackout');
  saveSettings({ autoScrubStyle: 'blackout' });
});

btnAddManualRedact.addEventListener('click', () => {
  piiReviewPanel.classList.add('hidden');
  editor.setTool('redact');
  showToast('Drag anywhere on the screenshot to draw a redaction box.');
});

/* ======================== Load Capture ======================== */

async function loadCaptureById(id) {
  const rec = await getCapture(id);
  if (!rec || !rec.blob) {
    showEmptyState();
    return false;
  }

  currentRecord = rec;
  emptyState.classList.add('hidden');
  screenCaptureState.classList.add('hidden');
  stageWrap.classList.remove('hidden');
  zoomPill.classList.remove('hidden');

  titleInput.value = rec.title || 'Untitled Capture';
  document.title = `${titleInput.value} - DOMScrub`;
  metaMode.textContent = MODE_LABELS[rec.mode] || 'Capture';

  if (rec.ephemeral) {
    metaPrivacy.textContent = 'Private (not saved)';
    metaPrivacy.classList.add('private-mode');
    btnKeepPrivate.classList.remove('hidden');
  } else {
    metaPrivacy.textContent = '100% Offline';
    metaPrivacy.classList.remove('private-mode');
    btnKeepPrivate.classList.add('hidden');
  }

  framePreviewUrl.textContent = formatSafeDisplayUrl(rec.url || 'localhost') || 'localhost';

  if (currentImageObjectUrl) {
    URL.revokeObjectURL(currentImageObjectUrl);
    currentImageObjectUrl = null;
  }
  currentImageObjectUrl = URL.createObjectURL(rec.blob);

  const img = new Image();
  await new Promise((resolve, reject) => {
    img.onload = resolve;
    img.onerror = () => reject(new Error('Could not decode captured screenshot.'));
    img.src = currentImageObjectUrl;
  });

  editor.loadImage(img, {
    dpr: rec.dpr || 1,
    annotations: rec.annotations || [],
    crop: rec.crop || null
  });

  fitToWidth();
  syncAutoPiiUi();

  const activeAutoCount = editor.getActiveAutoPiiIds().size;
  if (rec.wasScaled && Array.isArray(rec.hdStrips) && rec.hdStrips.length > 0) {
    showToast('Tall capture ready: preview scaled for canvas limits; paginated PDF exports at full native HD.');
  } else if (rec.wasScaled) {
    showToast('Ultra-tall page scaled smoothly to fit browser canvas limits.');
  } else if (activeAutoCount > 0) {
    showToast(`Auto-Scrubbed ${activeAutoCount} PII item${activeAutoCount === 1 ? '' : 's'} offline.`);
  }
  return true;
}

function showEmptyState() {
  currentRecord = null;
  screenCaptureState.classList.add('hidden');
  emptyState.classList.remove('hidden');
  stageWrap.classList.add('hidden');
  zoomPill.classList.add('hidden');
  titleInput.value = 'DOMScrub Studio';
  metaDims.textContent = '0 x 0 px';
  syncAutoPiiUi();
}

function showScreenCaptureState() {
  currentRecord = null;
  emptyState.classList.add('hidden');
  screenCaptureState.classList.remove('hidden');
  stageWrap.classList.add('hidden');
  zoomPill.classList.add('hidden');
  titleInput.value = 'Protected Tab / Screen Snap';
  metaDims.textContent = '0 x 0 px';
  syncAutoPiiUi();
}

async function captureProtectedTabOrScreen(ephemeral = false) {
  let stream = null;
  btnPickDisplayMedia.disabled = true;
  btnPickDisplayMedia.textContent = 'Waiting for selection...';
  try {
    stream = await navigator.mediaDevices.getDisplayMedia({
      video: { displaySurface: 'browser' },
      audio: false,
      selfBrowserSurface: 'exclude'
    });
    const video = document.createElement('video');
    video.srcObject = stream;
    video.muted = true;
    video.playsInline = true;
    await video.play();

    await new Promise((resolve) => {
      if (typeof video.requestVideoFrameCallback === 'function') {
        video.requestVideoFrameCallback(() => resolve());
      } else {
        setTimeout(resolve, 120);
      }
    });

    const w = video.videoWidth;
    const h = video.videoHeight;
    if (!w || !h) {
      throw new Error('Could not read video frame from selected tab/window.');
    }

    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d', { alpha: false });
    ctx.drawImage(video, 0, 0, w, h);

    stream.getTracks().forEach((t) => t.stop());
    stream = null;

    const blob = await canvasToBlobAsync(canvas, 'image/png');

    const scale = Math.min(1, 320 / w);
    const thumbW = Math.max(1, Math.round(w * scale));
    const thumbH = Math.min(220, Math.max(1, Math.round(h * scale)));
    const srcH = Math.min(h, Math.round(thumbH / scale));
    const thumbCanvas = document.createElement('canvas');
    thumbCanvas.width = thumbW;
    thumbCanvas.height = thumbH;
    thumbCanvas.getContext('2d', { alpha: false }).drawImage(canvas, 0, 0, w, srcH, 0, 0, thumbW, thumbH);
    const thumbnailBlob = await canvasToBlobAsync(thumbCanvas, 'image/jpeg', 0.78);

    const id = createId();
    const record = {
      id,
      title: 'Protected Tab / Screen Snap',
      url: '',
      mode: 'screen',
      width: w,
      height: h,
      cssWidth: w,
      cssHeight: h,
      dpr: window.devicePixelRatio || 1,
      wasScaled: false,
      frameCount: 1,
      createdAt: Date.now(),
      ephemeral,
      blob,
      thumbnailBlob,
      detectedPii: [],
      annotations: [],
      crop: null
    };

    await saveCapture(record);
    const nextUrl = new URL(location.href);
    nextUrl.searchParams.set('id', id);
    nextUrl.searchParams.delete('action');
    nextUrl.searchParams.delete('private');
    history.replaceState(null, '', nextUrl);
    await loadCaptureById(id);
    if ((currentSettings?.autoCopyClipboard ?? true) !== false) {
      await runInitialAutoCopy();
    } else {
      showToast('Captured protected tab cleanly.');
    }
  } catch (err) {
    if (err?.name !== 'AbortError' && err?.name !== 'NotAllowedError') {
      showToast(`Screen capture failed: ${err?.message || err}`, true);
    }
  } finally {
    if (stream) stream.getTracks().forEach((t) => t.stop());
    btnPickDisplayMedia.disabled = false;
    btnPickDisplayMedia.textContent = 'Choose Tab / Window to Snap';
  }
}

function fitToWidth() {
  const dims = editor.getExportDimensions();
  if (!dims.width) return;
  const availW = Math.max(320, workspace.clientWidth - 96);
  const targetZoom = Math.min(1, availW / dims.width);
  editor.setZoom(targetZoom);
  workspace.scrollTop = 0;
}

/* ======================== Editor State Sync ======================== */

function hasActiveHdStrips() {
  return Boolean(
    currentRecord &&
      Array.isArray(currentRecord.hdStrips) &&
      currentRecord.hdStrips.length > 0 &&
      currentRecord.nativeWidth > currentRecord.width
  );
}

function getEffectivePdfDimensions() {
  const baseDims = editor.getExportDimensions();
  if (!baseDims.width || !baseDims.height) return { width: 0, height: 0, hd: false };
  if (hasActiveHdStrips() && selectedPdfLayout !== 'continuous' && !chkFrame.checked) {
    const scaleX = currentRecord.nativeWidth / Math.max(1, currentRecord.width);
    const scaleY = currentRecord.nativeHeight / Math.max(1, currentRecord.height);
    return {
      width: Math.round(baseDims.width * scaleX),
      height: Math.round(baseDims.height * scaleY),
      hd: true
    };
  }
  return { ...baseDims, hd: false };
}

function handleEditorChange(state) {
  for (const btn of toolBtns) {
    btn.classList.toggle('active', btn.dataset.tool === state.tool);
  }

  btnUndo.disabled = !state.canUndo;
  btnRedo.disabled = !state.canRedo;
  btnDeleteSel.disabled = !state.hasSelection;
  btnResetCrop.classList.toggle('hidden', !state.hasCrop);
  cropBar.classList.toggle('hidden', !state.isCropping);

  const isRedact = state.tool === 'redact';
  redactSelector.classList.toggle('hidden', !isRedact);
  sizeSelector.classList.toggle('hidden', isRedact || state.tool === 'highlight' || state.tool === 'crop');

  if (state.exportDims.width > 0) {
    const suffix = state.hasCrop ? ' (cropped)' : '';
    const hdTag =
      hasActiveHdStrips() && !state.hasCrop
        ? ` | HD PDF ${currentRecord.nativeWidth} x ${currentRecord.nativeHeight} px`
        : '';
    metaDims.textContent = `${state.exportDims.width} x ${state.exportDims.height} px${suffix}${hdTag}`;
  }
  zoomLabel.textContent = `${Math.round(state.zoom * 100)}%`;

  syncAutoPiiUi();
  schedulePersistEdits();
}

function schedulePersistEdits() {
  if (!currentRecord || currentRecord.ephemeral) return;
  clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    const ser = editor.getSerializableState();
    updateCaptureMeta(currentRecord.id, {
      title: titleInput.value.trim() || currentRecord.title,
      annotations: ser.annotations,
      crop: ser.crop
    }).catch(() => {});
  }, 450);
}

titleInput.addEventListener('input', () => {
  document.title = `${titleInput.value || 'DOMScrub'} - DOMScrub`;
  schedulePersistEdits();
});

btnKeepPrivate.addEventListener('click', async () => {
  if (!currentRecord) return;
  currentRecord.ephemeral = false;
  await updateCaptureMeta(currentRecord.id, { ephemeral: false });
  metaPrivacy.textContent = '100% Offline';
  metaPrivacy.classList.remove('private-mode');
  btnKeepPrivate.classList.add('hidden');
  showToast('Saved to local history.');
});

/* ======================== Tool Controls ======================== */

for (const btn of toolBtns) {
  btn.addEventListener('click', () => editor.setTool(btn.dataset.tool));
}

for (const sw of swatchBtns) {
  sw.addEventListener('click', () => {
    for (const b of swatchBtns) b.classList.remove('active');
    sw.classList.add('active');
    editor.setColor(sw.dataset.color);
  });
}

for (const sb of sizeBtns) {
  sb.addEventListener('click', () => {
    for (const b of sizeBtns) b.classList.remove('active');
    sb.classList.add('active');
    editor.setSize(sb.dataset.size);
  });
}

for (const rb of redactBtns) {
  rb.addEventListener('click', () => {
    for (const b of redactBtns) b.classList.remove('active');
    rb.classList.add('active');
    editor.setRedactMode(rb.dataset.redact);
  });
}

btnUndo.addEventListener('click', () => editor.undo());
btnRedo.addEventListener('click', () => editor.redo());
btnDeleteSel.addEventListener('click', () => editor.deleteSelected());
btnResetCrop.addEventListener('click', () => editor.resetCrop());
btnApplyCrop.addEventListener('click', () => {
  editor.applyDraftCrop();
  fitToWidth();
});
btnCancelCrop.addEventListener('click', () => editor.cancelDraftCrop());

/* ======================== Browser Frame Live Toggle ======================== */

function updateFramePreview() {
  const on = chkFrame.checked;
  const preset = selFramePreset.value;
  selFramePreset.classList.toggle('hidden', !on);
  framePreviewShell.classList.toggle('with-frame', on);
  framePreviewShell.classList.remove('preset-slate', 'preset-ocean', 'preset-light');
  if (on) framePreviewShell.classList.add(`preset-${preset}`);
  framePreviewBar.classList.toggle('hidden', !on);
}

chkFrame.addEventListener('change', updateFramePreview);
selFramePreset.addEventListener('change', updateFramePreview);

/* ======================== Zoom & Pan ======================== */

btnZoomIn.addEventListener('click', () => editor.setZoom(editor.zoom * 1.2));
btnZoomOut.addEventListener('click', () => editor.setZoom(editor.zoom / 1.2));
btnFitWidth.addEventListener('click', fitToWidth);
btnActualSize.addEventListener('click', () => editor.setZoom(1));

workspace.addEventListener(
  'wheel',
  (e) => {
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
    editor.setZoom(editor.zoom * factor);
  },
  { passive: false }
);

let panState = null;
workspace.addEventListener('pointerdown', (e) => {
  if (!editor.spacePanning) return;
  panState = {
    startX: e.clientX,
    startY: e.clientY,
    scrollLeft: workspace.scrollLeft,
    scrollTop: workspace.scrollTop
  };
  e.preventDefault();
});
window.addEventListener('pointermove', (e) => {
  if (!panState) return;
  workspace.scrollLeft = panState.scrollLeft - (e.clientX - panState.startX);
  workspace.scrollTop = panState.scrollTop - (e.clientY - panState.startY);
});
window.addEventListener('pointerup', () => {
  panState = null;
});

/* ======================== Offline HAR & EXIF GPS Sanitizer Modal ======================== */

function openScrubberModal() {
  scrubberModalBackdrop.classList.remove('hidden');
}

function closeScrubberModal() {
  scrubberModalBackdrop.classList.add('hidden');
}

async function processScrubberFile(file) {
  if (!file) return;
  const rawName = file.name || 'capture';
  const lower = rawName.toLowerCase();

  try {
    if (lower.endsWith('.har') || file.type === 'application/json') {
      const text = await file.text();
      const { scrubbedJson, stats } = scrubHarContent(text, {
        scrubPii: chkHarScrubPii.checked
      });
      const outBlob = new Blob([scrubbedJson], { type: 'application/octet-stream' });
      const outName = buildScrubbedFilename(lower.endsWith('.har') ? rawName : `${rawName}.har`);

      lastScrubbedArtifact = {
        kind: 'har',
        blob: outBlob,
        filename: outName
      };

      const fmtCount = (n, singular, pluralForm = `${singular}s`) =>
        `${n} ${n === 1 ? singular : pluralForm}`;

      scrubberResultTitle.textContent = outName;
      scrubberResultBadge.textContent =
        stats.totalRedactions > 0
          ? `Scrubbed ${stats.totalRedactions} secret${stats.totalRedactions === 1 ? '' : 's'}`
          : 'Clean HAR verified';
      scrubberResultSummary.textContent =
        `Scanned ${fmtCount(stats.entriesScanned, 'network entry', 'network entries')} offline: ` +
        `${fmtCount(stats.headersRedacted, 'auth/cookie header')}, ` +
        `${fmtCount(stats.cookiesRedacted, 'cookie value')}, ` +
        `${fmtCount(stats.queryParamsRedacted, 'query token')}, and ` +
        `${fmtCount(stats.bodyItemsRedacted, 'payload secret/PII item', 'payload secrets/PII items')} redacted.`;
      btnDownloadScrubbed.textContent = `Download ${outName}`;
      btnOpenScrubbedInStudio.classList.add('hidden');
      scrubberResultCard.classList.remove('hidden');
      return;
    }

    const bytes = new Uint8Array(await file.arrayBuffer());
    const { cleanBytes, mimeType, report } = stripImageMetadata(bytes);
    const outBlob = new Blob([cleanBytes], { type: mimeType });
    const outName = buildScrubbedFilename(rawName);

    lastScrubbedArtifact = {
      kind: 'image',
      blob: outBlob,
      filename: outName
    };

    scrubberResultTitle.textContent = outName;
    scrubberResultBadge.textContent = report.hasGps
      ? 'GPS 0x8825 Stripped'
      : report.removedCount > 0
        ? 'EXIF Metadata Stripped'
        : 'Clean Pixels Verified';

    const segDesc = report.segmentsFound.length > 0 ? report.segmentsFound.join(', ') : 'none present';
    scrubberResultSummary.textContent =
      `Format: ${report.format.toUpperCase()} | ` +
      `GPS coordinates: ${report.hasGps ? 'DETECTED & REMOVED' : 'none'} | ` +
      `Removed segments: ${segDesc} (${formatBytes(report.bytesRemoved)} stripped without re-encoding pixels).`;
    btnDownloadScrubbed.textContent = `Download ${outName}`;
    btnOpenScrubbedInStudio.classList.remove('hidden');
    scrubberResultCard.classList.remove('hidden');
  } catch (err) {
    lastScrubbedArtifact = null;
    scrubberResultCard.classList.add('hidden');
    showToast(`File scrub failed: ${err?.message || err}`, true);
  }
}

btnOpenScrubber.addEventListener('click', openScrubberModal);
btnEmptyScrubber.addEventListener('click', openScrubberModal);
btnCloseScrubber.addEventListener('click', closeScrubberModal);
btnCancelScrubber.addEventListener('click', closeScrubberModal);
scrubberModalBackdrop.addEventListener('click', (e) => {
  if (e.target === scrubberModalBackdrop) closeScrubberModal();
});

scrubberDropZone.addEventListener('click', () => scrubberFileInput.click());
scrubberDropZone.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    scrubberFileInput.click();
  }
});

scrubberFileInput.addEventListener('change', async () => {
  const file = scrubberFileInput.files?.[0];
  scrubberFileInput.value = '';
  if (file) await processScrubberFile(file);
});

scrubberDropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  scrubberDropZone.classList.add('drag-active');
});
scrubberDropZone.addEventListener('dragleave', () => {
  scrubberDropZone.classList.remove('drag-active');
});
scrubberDropZone.addEventListener('drop', async (e) => {
  e.preventDefault();
  scrubberDropZone.classList.remove('drag-active');
  const file = e.dataTransfer?.files?.[0];
  if (file) await processScrubberFile(file);
});

btnDownloadScrubbed.addEventListener('click', async () => {
  if (!lastScrubbedArtifact) return;
  try {
    await triggerBlobDownload(lastScrubbedArtifact.blob, lastScrubbedArtifact.filename);
    showToast(`Saved ${lastScrubbedArtifact.filename} (${formatBytes(lastScrubbedArtifact.blob.size)}).`);
  } catch (err) {
    showToast(`Download failed: ${err?.message || err}`, true);
  }
});

btnOpenScrubbedInStudio.addEventListener('click', async () => {
  if (!lastScrubbedArtifact || lastScrubbedArtifact.kind !== 'image') return;
  closeScrubberModal();
  await importImageBlob(lastScrubbedArtifact.blob, lastScrubbedArtifact.filename);
});

/* ======================== Copy & Download Helpers ======================== */

function getExportCanvas() {
  return editor.buildExportCanvas({
    withFrame: chkFrame.checked,
    framePreset: selFramePreset.value,
    url: currentRecord?.url || ''
  });
}

function canvasToBlobAsync(canvas, mimeType, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (b) => (b ? resolve(b) : reject(new Error('Failed to encode image'))),
      mimeType,
      quality
    );
  });
}

async function importImageBlob(blob, rawName = 'Imported Image') {
  try {
    const bmp = await createImageBitmap(blob);
    const w = bmp.width;
    const h = bmp.height;

    const scale = Math.min(1, 320 / w);
    const thumbW = Math.max(1, Math.round(w * scale));
    const thumbH = Math.min(220, Math.max(1, Math.round(h * scale)));
    const srcH = Math.min(h, Math.round(thumbH / scale));
    const thumbCanvas = document.createElement('canvas');
    thumbCanvas.width = thumbW;
    thumbCanvas.height = thumbH;
    thumbCanvas.getContext('2d', { alpha: false }).drawImage(bmp, 0, 0, w, srcH, 0, 0, thumbW, thumbH);
    bmp.close();

    const thumbnailBlob = await canvasToBlobAsync(thumbCanvas, 'image/jpeg', 0.78);
    const cleanTitle = String(rawName || 'Imported Image').replace(/\.[^.]+$/, '');
    const id = createId();

    await saveCapture({
      id,
      title: cleanTitle,
      url: '',
      mode: 'import',
      width: w,
      height: h,
      cssWidth: w,
      cssHeight: h,
      dpr: 1,
      wasScaled: false,
      frameCount: 1,
      createdAt: Date.now(),
      ephemeral: Boolean(currentSettings?.incognitoMode),
      blob,
      thumbnailBlob,
      detectedPii: [],
      annotations: [],
      crop: null
    });

    const nextUrl = new URL(location.href);
    nextUrl.searchParams.set('id', id);
    nextUrl.searchParams.delete('action');
    nextUrl.searchParams.delete('view');
    nextUrl.searchParams.delete('tool');
    history.replaceState(null, '', nextUrl);

    await loadCaptureById(id);
    showToast(`Opened "${cleanTitle}" in DOMScrub Studio.`);
  } catch (err) {
    showToast(`Could not open image: ${err?.message || err}`, true);
  }
}

btnImportImage.addEventListener('click', () => fileImportInput.click());
btnEmptyImport.addEventListener('click', () => fileImportInput.click());

fileImportInput.addEventListener('change', async () => {
  const file = fileImportInput.files?.[0];
  fileImportInput.value = '';
  if (file) await importImageBlob(file, file.name);
});

workspace.addEventListener('dragover', (e) => {
  if (e.dataTransfer?.types?.includes('Files')) {
    e.preventDefault();
    workspace.classList.add('drag-over');
  }
});
workspace.addEventListener('dragleave', () => workspace.classList.remove('drag-over'));
workspace.addEventListener('drop', async (e) => {
  workspace.classList.remove('drag-over');
  const files = [...(e.dataTransfer?.files || [])];
  const harFile = files.find((f) => f.name.toLowerCase().endsWith('.har'));
  if (harFile) {
    e.preventDefault();
    openScrubberModal();
    await processScrubberFile(harFile);
    return;
  }
  const imgFile = files.find((f) => f.type.startsWith('image/'));
  if (!imgFile) return;
  e.preventDefault();
  await importImageBlob(imgFile, imgFile.name);
});

window.addEventListener('paste', async (e) => {
  const tag = document.activeElement?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA') return;
  const item = [...(e.clipboardData?.items || [])].find((i) => i.type.startsWith('image/'));
  if (!item) return;
  const blob = item.getAsFile();
  if (!blob) return;
  e.preventDefault();
  await importImageBlob(blob, 'Pasted Image');
});

async function triggerBlobDownload(blob, filename) {
  const settings = currentSettings || (await loadSettings());
  const finalFilename = joinDownloadPath(settings.downloadDir, filename);
  const url = URL.createObjectURL(blob);
  try {
    if (typeof chrome !== 'undefined' && chrome.downloads?.download) {
      await chrome.downloads.download({
        url,
        filename: finalFilename,
        saveAs: Boolean(settings.saveAs)
      });
      setTimeout(() => URL.revokeObjectURL(url), 15000);
      return;
    }
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  } catch (err) {
    URL.revokeObjectURL(url);
    throw err;
  }
}

async function copyImageToClipboard({ auto = false } = {}) {
  if (!currentRecord) return false;
  try {
    const settings = currentSettings || (await loadSettings());
    let outCanvas = getExportCanvas();
    let resizedForLimit = false;

    if (settings.fitClipboardLimit !== false) {
      const fitted = fitDimensionsToPixelLimit(outCanvas.width, outCanvas.height, 25_000_000);
      if (fitted.wasResized) {
        const scaled = document.createElement('canvas');
        scaled.width = fitted.width;
        scaled.height = fitted.height;
        const sctx = scaled.getContext('2d', { alpha: false });
        sctx.imageSmoothingEnabled = true;
        sctx.imageSmoothingQuality = 'high';
        sctx.drawImage(outCanvas, 0, 0, fitted.width, fitted.height);
        outCanvas = scaled;
        resizedForLimit = true;
      }
    }

    const blob = await canvasToBlobAsync(outCanvas, 'image/png');
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
    if (auto) {
      const activeAutoCount = editor.getActiveAutoPiiIds().size;
      const fitNote = resizedForLimit ? ' (fitted under 25 MP)' : '';
      showToast(
        activeAutoCount > 0
          ? `Auto-Scrubbed ${activeAutoCount} PII item${activeAutoCount === 1 ? '' : 's'} & copied PNG to clipboard${fitNote}.`
          : `Auto-copied PNG to clipboard${fitNote} (Ctrl+V ready).`
      );
    } else {
      showToast(
        resizedForLimit
          ? 'Copied scrubbed image to clipboard (fitted under 25 MP).'
          : 'Copied scrubbed image to clipboard.'
      );
    }
    return true;
  } catch (err) {
    if (!auto) {
      showToast(`Clipboard copy failed: ${err?.message || err}`, true);
    }
    return false;
  }
}

async function runInitialAutoCopy() {
  if (!currentRecord || !navigator.clipboard?.write || typeof ClipboardItem === 'undefined') {
    return;
  }
  if (document.hasFocus()) {
    await copyImageToClipboard({ auto: true });
    return;
  }
  await new Promise((resolve) => {
    let settled = false;
    const onFocus = async () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      await copyImageToClipboard({ auto: true });
      resolve();
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      window.removeEventListener('focus', onFocus);
      resolve();
    }, 3500);
    window.addEventListener('focus', onFocus, { once: true });
  });
}

async function downloadImage(fmt = 'png') {
  if (!currentRecord) return;
  downloadPopover.classList.add('hidden');
  try {
    const outCanvas = getExportCanvas();
    let mime = 'image/png';
    let quality = undefined;
    let ext = 'png';
    if (fmt === 'jpeg') {
      mime = 'image/jpeg';
      quality = 0.92;
      ext = 'jpg';
    } else if (fmt === 'webp') {
      mime = 'image/webp';
      quality = 0.9;
      ext = 'webp';
    }
    const blob = await canvasToBlobAsync(outCanvas, mime, quality);
    const filename = buildFilename({
      url: currentRecord.url,
      title: titleInput.value.trim() || currentRecord.title,
      createdAt: currentRecord.createdAt,
      ext
    });
    await triggerBlobDownload(blob, filename);
    showToast(`Saved ${ext.toUpperCase()} (${formatBytes(blob.size)}).`);
  } catch (err) {
    showToast(`Download failed: ${err?.message || err}`, true);
  }
}

btnCopy.addEventListener('click', () => copyImageToClipboard());
btnDownloadPng.addEventListener('click', () => downloadImage(currentSettings?.imageFormat || 'png'));

btnDownloadMenu.addEventListener('click', (e) => {
  e.stopPropagation();
  downloadPopover.classList.toggle('hidden');
});

for (const item of downloadPopover.querySelectorAll('.pop-item')) {
  item.addEventListener('click', () => downloadImage(item.dataset.fmt));
}

document.addEventListener('click', (e) => {
  if (!downloadPopover.classList.contains('hidden') && !e.target.closest('#downloadGroup')) {
    downloadPopover.classList.add('hidden');
  }
  if (
    !piiReviewPanel.classList.contains('hidden') &&
    !e.target.closest('#piiReviewPanel') &&
    !e.target.closest('#piiToolbarGroup')
  ) {
    piiReviewPanel.classList.add('hidden');
  }
});

/* ======================== PDF Export Modal ======================== */

function updatePdfEstimate() {
  const dims = getEffectivePdfDimensions();
  if (!dims.width || !dims.height) return;

  const isContinuous = selectedPdfLayout === 'continuous';
  pdfPaginatedFields.classList.toggle('hidden', isContinuous);

  if (isContinuous) {
    pdfEstimateText.textContent = 'Output: 1 continuous single page (zero splits)';
    return;
  }

  const count = estimatePdfPageCount(dims.width, dims.height, {
    layout: selectedPdfLayout,
    orientation: pdfOrientation.value,
    marginPt: Number(pdfMargin.value),
    includeHeaderFooter: pdfHeaderFooter.checked
  });
  const labelMap = { a4: 'A4', letter: 'US Letter', legal: 'US Legal' };
  const label = labelMap[selectedPdfLayout] || 'A4';
  const hdBadge = dims.hd ? ', Native HD' : '';
  pdfEstimateText.textContent = `Estimated output: ${count} ${label} page${count === 1 ? '' : 's'} (${pdfOrientation.value}${hdBadge})`;
}

function openPdfModal() {
  if (!currentRecord) return;
  updatePdfEstimate();
  pdfModalBackdrop.classList.remove('hidden');
}

function closePdfModal() {
  pdfModalBackdrop.classList.add('hidden');
}

btnPdfModal.addEventListener('click', openPdfModal);
btnClosePdf.addEventListener('click', closePdfModal);
btnCancelPdf.addEventListener('click', closePdfModal);
pdfModalBackdrop.addEventListener('click', (e) => {
  if (e.target === pdfModalBackdrop) closePdfModal();
});

for (const card of pdfLayoutBtns) {
  card.addEventListener('click', () => {
    for (const c of pdfLayoutBtns) c.classList.remove('active');
    card.classList.add('active');
    selectedPdfLayout = card.dataset.layout;
    saveSettings({ pdfLayout: selectedPdfLayout });
    updatePdfEstimate();
  });
}

pdfOrientation.addEventListener('change', () => {
  saveSettings({ pdfOrientation: pdfOrientation.value });
  updatePdfEstimate();
});
pdfMargin.addEventListener('change', () => {
  saveSettings({ pdfMarginPt: Number(pdfMargin.value) });
  updatePdfEstimate();
});
pdfSmartBreaks.addEventListener('change', () => {
  saveSettings({ pdfSmartBreaks: pdfSmartBreaks.checked });
});
if (pdfQuality) {
  pdfQuality.addEventListener('change', () => {
    saveSettings({ pdfQuality: pdfQuality.value });
  });
}
pdfHeaderFooter.addEventListener('change', () => {
  saveSettings({ pdfHeaderFooter: pdfHeaderFooter.checked });
  updatePdfEstimate();
});

btnConfirmPdf.addEventListener('click', async () => {
  if (!currentRecord) return;
  btnConfirmPdf.disabled = true;
  btnConfirmPdf.textContent = 'Generating PDF...';
  try {
    const shouldScrubMeta =
      currentSettings?.autoScrubPii !== false ||
      editor.annotations.some((a) => a.type === 'redact');
    const chosenQuality = pdfQuality ? pdfQuality.value : (currentSettings?.pdfQuality || 'lossless');
    const pdfOpts = {
      layout: selectedPdfLayout,
      orientation: pdfOrientation.value,
      marginPt: selectedPdfLayout === 'continuous' ? 0 : Number(pdfMargin.value),
      smartBreaks: pdfSmartBreaks.checked,
      includeHeaderFooter: pdfHeaderFooter.checked,
      quality: chosenQuality,
      scrubMetadata: shouldScrubMeta,
      title: titleInput.value.trim() || currentRecord.title,
      url: currentRecord.url,
      createdAt: currentRecord.createdAt
    };

    let exportResult;
    if (selectedPdfLayout !== 'continuous' && hasActiveHdStrips() && !chkFrame.checked) {
      const scaleX = currentRecord.nativeWidth / Math.max(1, currentRecord.width);
      const scaleY = currentRecord.nativeHeight / Math.max(1, currentRecord.height);
      const hdCrop = editor.crop
        ? {
            x: editor.crop.x * scaleX,
            y: editor.crop.y * scaleY,
            width: editor.crop.width * scaleX,
            height: editor.crop.height * scaleY
          }
        : null;
      exportResult = await exportHdStripsToPdf(
        {
          strips: currentRecord.hdStrips,
          width: currentRecord.nativeWidth,
          height: currentRecord.nativeHeight,
          crop: hdCrop,
          renderOverlays: (ctx, sliceRectHd) =>
            editor.renderAnnotationsOnHdSlice(
              ctx,
              sliceRectHd,
              currentRecord.nativeWidth,
              currentRecord.nativeHeight
            )
        },
        pdfOpts
      );
    } else {
      const outCanvas = getExportCanvas();
      exportResult = await exportCanvasToPdf(outCanvas, pdfOpts);
    }

    const { blob, pageCount } = exportResult;
    const filename = buildFilename({
      url: currentRecord.url,
      title: titleInput.value.trim() || currentRecord.title,
      createdAt: currentRecord.createdAt,
      ext: 'pdf'
    });
    await triggerBlobDownload(blob, filename);
    closePdfModal();
    showToast(`Saved ${pageCount}-page smart PDF (${formatBytes(blob.size)}).`);
  } catch (err) {
    showToast(`PDF export failed: ${err?.message || err}`, true);
  } finally {
    btnConfirmPdf.disabled = false;
    btnConfirmPdf.textContent = 'Download PDF';
  }
});

/* ======================== Local History Drawer ======================== */

function revokeThumbUrls() {
  for (const u of thumbObjectUrls) URL.revokeObjectURL(u);
  thumbObjectUrls = [];
}

async function renderHistoryList() {
  revokeThumbUrls();
  const query = historySearch.value.trim().toLowerCase();
  const all = await listCaptures(200);

  let totalBytes = 0;
  for (const item of all) totalBytes += item.byteSize || 0;
  historyStats.textContent = `${all.length} capture${all.length === 1 ? '' : 's'} | ${formatBytes(totalBytes)} stored locally`;

  const filtered = query
    ? all.filter(
        (c) =>
          (c.title || '').toLowerCase().includes(query) ||
          (c.url || '').toLowerCase().includes(query)
      )
    : all;

  historyList.innerHTML = '';
  if (filtered.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'history-empty';
    empty.textContent = query ? 'No local captures match your filter.' : 'No local captures saved yet.';
    historyList.appendChild(empty);
    return;
  }

  for (const item of filtered) {
    const card = document.createElement('div');
    card.className = `history-card${currentRecord && currentRecord.id === item.id ? ' active' : ''}`;

    const img = document.createElement('img');
    img.className = 'history-thumb';
    img.alt = '';
    if (item.thumbnailBlob) {
      const url = URL.createObjectURL(item.thumbnailBlob);
      thumbObjectUrls.push(url);
      img.src = url;
    }

    const info = document.createElement('div');
    info.className = 'history-info';

    const title = document.createElement('div');
    title.className = 'history-title';
    title.textContent = item.title || 'Untitled';

    const urlEl = document.createElement('div');
    urlEl.className = 'history-url';
    urlEl.textContent = item.url ? formatSafeDisplayUrl(item.url) : 'Local page';

    const piiTag = item.piiCount > 0 ? ` | ${item.piiCount} PII` : '';
    const meta = document.createElement('div');
    meta.className = 'history-meta';
    meta.textContent = `${MODE_LABELS[item.mode] || 'Capture'} | ${item.width}x${item.height}${piiTag} | ${formatBytes(item.byteSize)} | ${formatTimestamp(item.createdAt)}`;

    info.appendChild(title);
    info.appendChild(urlEl);
    info.appendChild(meta);

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'history-del';
    delBtn.title = 'Delete capture';
    delBtn.textContent = '✕';
    delBtn.addEventListener('click', async (e) => {
      e.stopPropagation();
      await deleteCapture(item.id);
      if (currentRecord && currentRecord.id === item.id) {
        const remaining = await listCaptures(1);
        if (remaining.length) await loadCaptureById(remaining[0].id);
        else showEmptyState();
      }
      renderHistoryList();
      showToast('Deleted capture from local storage.');
    });

    card.addEventListener('click', async () => {
      await loadCaptureById(item.id);
      const nextUrl = new URL(location.href);
      nextUrl.searchParams.set('id', item.id);
      nextUrl.searchParams.delete('view');
      history.replaceState(null, '', nextUrl);
      closeHistoryDrawer();
    });

    card.appendChild(img);
    card.appendChild(info);
    card.appendChild(delBtn);
    historyList.appendChild(card);
  }
}

function openHistoryDrawer() {
  historyDrawer.classList.remove('hidden');
  drawerBackdrop.classList.remove('hidden');
  renderHistoryList();
}

function closeHistoryDrawer() {
  historyDrawer.classList.add('hidden');
  drawerBackdrop.classList.add('hidden');
}

btnHistory.addEventListener('click', openHistoryDrawer);
btnEmptyHistory.addEventListener('click', openHistoryDrawer);
btnScreenToHistory.addEventListener('click', openHistoryDrawer);
btnCloseHistory.addEventListener('click', closeHistoryDrawer);
drawerBackdrop.addEventListener('click', closeHistoryDrawer);
historySearch.addEventListener('input', renderHistoryList);

btnClearHistory.addEventListener('click', async () => {
  const all = await listCaptures(500);
  if (all.length === 0) return;
  if (!confirm(`Delete all ${all.length} local screenshots permanently?`)) return;
  await clearAllCaptures();
  if (currentRecord && !currentRecord.ephemeral) {
    showEmptyState();
  }
  renderHistoryList();
  showToast('Cleared all local capture history.');
});

/* ======================== Global Keyboard Shortcuts ======================== */

window.addEventListener('keydown', (e) => {
  const tag = document.activeElement?.tagName;
  const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

  if (e.code === 'Space' && !typing && !e.repeat) {
    editor.spacePanning = true;
    workspace.classList.add('panning');
    e.preventDefault();
    return;
  }

  if (e.key === 'Escape') {
    if (!scrubberModalBackdrop.classList.contains('hidden')) {
      closeScrubberModal();
      return;
    }
    if (!pdfModalBackdrop.classList.contains('hidden')) {
      closePdfModal();
      return;
    }
    if (!piiReviewPanel.classList.contains('hidden')) {
      piiReviewPanel.classList.add('hidden');
      return;
    }
    if (!historyDrawer.classList.contains('hidden')) {
      closeHistoryDrawer();
      return;
    }
    if (editor.tool === 'crop') {
      editor.cancelDraftCrop();
      return;
    }
  }

  if (typing) return;

  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
    e.preventDefault();
    if (e.shiftKey) editor.redo();
    else editor.undo();
    return;
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'y') {
    e.preventDefault();
    editor.redo();
    return;
  }
  if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'c') {
    e.preventDefault();
    copyImageToClipboard();
    return;
  }

  if (e.key === 'Delete' || e.key === 'Backspace') {
    if (editor.selectedId) {
      e.preventDefault();
      editor.deleteSelected();
    }
    return;
  }

  if (e.key === 'Enter' && editor.tool === 'crop') {
    e.preventDefault();
    editor.applyDraftCrop();
    fitToWidth();
    return;
  }

  if (e.ctrlKey || e.metaKey || e.altKey) return;

  const toolMap = {
    v: 'select',
    c: 'crop',
    a: 'arrow',
    r: 'rect',
    h: 'highlight',
    p: 'pen',
    t: 'text',
    n: 'step',
    b: 'redact'
  };
  const mapped = toolMap[e.key.toLowerCase()];
  if (mapped) {
    editor.setTool(mapped);
    return;
  }

  if (e.key === '=' || e.key === '+') editor.setZoom(editor.zoom * 1.2);
  else if (e.key === '-') editor.setZoom(editor.zoom / 1.2);
  else if (e.key === '0') fitToWidth();
  else if (e.key === '1') editor.setZoom(1);
});

window.addEventListener('keyup', (e) => {
  if (e.code === 'Space') {
    editor.spacePanning = false;
    workspace.classList.remove('panning');
    panState = null;
  }
});

window.addEventListener('pagehide', () => {
  if (currentRecord && currentRecord.ephemeral) {
    deleteCapture(currentRecord.id).catch(() => {});
  }
});

/* ======================== Bootstrap ======================== */

async function bootstrap() {
  await initSettings();
  const params = new URLSearchParams(location.search);
  const id = params.get('id');
  const view = params.get('view');
  const action = params.get('action');
  const tool = params.get('tool');
  const isPrivate = params.get('private') === '1';
  const shouldAutoCopy = params.get('autocopy') === '1';

  if (shouldAutoCopy) {
    const cleanUrl = new URL(location.href);
    cleanUrl.searchParams.delete('autocopy');
    history.replaceState(null, '', cleanUrl);
  }

  btnPickDisplayMedia.addEventListener('click', () => captureProtectedTabOrScreen(isPrivate));

  if (action === 'screen-capture') {
    showScreenCaptureState();
    return;
  }

  if (id) {
    const loaded = await loadCaptureById(id);
    if (loaded && shouldAutoCopy) {
      await runInitialAutoCopy();
    }
  } else {
    const recent = await listCaptures(1);
    if (recent.length > 0) {
      await loadCaptureById(recent[0].id);
    } else {
      showEmptyState();
    }
  }

  if (view === 'history') {
    openHistoryDrawer();
  }
  if (tool === 'file-scrubber') {
    openScrubberModal();
  }
}

bootstrap();
