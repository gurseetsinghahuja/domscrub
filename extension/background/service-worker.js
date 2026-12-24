/**
 * DOMScrub MV3 Service Worker.
 * Orchestrates capture pacing (respecting browser captureVisibleTab quota),
 * receives pre-raster DOM PII & secret coordinates, stitches high-res images locally
 * using OffscreenCanvas, pre-populates non-destructive PII redaction boxes in IndexedDB,
 * and opens the offline Studio tab. Makes zero network requests.
 */

import { saveCapture, listCaptures, deleteCapture } from '../lib/db.js';
import { mapPiiRectsToImageAnnotations } from '../lib/pii-engine.js';
import { joinDownloadPath, loadSettings, normalizePiiCategories } from '../lib/settings.js';
import { bakeRedactionsIntoBlob, stitchFrames } from '../lib/stitcher.js';
import {
  buildFilename,
  checkCapturableUrl,
  createId,
  dataUrlToBlob,
  isTrustedExtensionSender
} from '../lib/utils.js';

const MIN_CAPTURE_INTERVAL_MS = 540;
const MAX_CAPTURE_FRAMES = 65;

let activeCapture = null;
let lastCaptureCallTs = 0;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function purgeStaleEphemeralCaptures() {
  try {
    const items = await listCaptures(200, { includeEphemeral: true });
    const cutoff = Date.now() - 2 * 60 * 60 * 1000;
    for (const item of items) {
      if (item.ephemeral && item.createdAt < cutoff) {
        await deleteCapture(item.id);
      }
    }
  } catch {
    // Non-fatal startup hygiene
  }
}

chrome.runtime.onStartup.addListener(purgeStaleEphemeralCaptures);
chrome.runtime.onInstalled.addListener(purgeStaleEphemeralCaptures);

/**
 * Ensure both the mathematical PII engine and capture content script are injected.
 */
async function ensureContentScript(tabId) {
  try {
    const pong = await chrome.tabs.sendMessage(tabId, { type: 'DOMSCRUB_PING' });
    if (pong && pong.ok && pong.hasPiiEngine) return;
  } catch {
    // Not yet injected
  }
  await chrome.scripting.executeScript({
    target: { tabId },
    files: ['lib/pii-core.js', 'content/capture.js']
  });
}

async function waitCapturePacing() {
  const elapsed = Date.now() - lastCaptureCallTs;
  if (elapsed < MIN_CAPTURE_INTERVAL_MS) {
    await sleep(MIN_CAPTURE_INTERVAL_MS - elapsed);
  }
}

async function captureVisibleTabPaced(windowId) {
  for (let attempt = 0; attempt < 4; attempt++) {
    await waitCapturePacing();
    lastCaptureCallTs = Date.now();

    try {
      const dataUrl = await chrome.tabs.captureVisibleTab(windowId, { format: 'png' });
      return dataUrlToBlob(dataUrl);
    } catch (err) {
      const msg = String(err?.message || err || '');
      if (msg.includes('MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND') && attempt < 3) {
        await sleep(650 + attempt * 250);
        continue;
      }
      throw err;
    }
  }
  throw new Error('Could not capture visible tab after retries.');
}

async function setBadge(text, color = '#2563eb') {
  try {
    await chrome.action.setBadgeBackgroundColor({ color });
    await chrome.action.setBadgeText({ text });
  } catch {
    // Ignore badge errors
  }
}

async function isTabStillActive(tabId, windowId) {
  try {
    const tab = await chrome.tabs.get(tabId);
    return Boolean(tab && tab.active && tab.windowId === windowId);
  } catch {
    return false;
  }
}

async function blobToDataUrl(blob) {
  const bytes = new Uint8Array(await blob.arrayBuffer());
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return `data:${blob.type || 'image/png'};base64,${btoa(binary)}`;
}

async function convertBlobFormat(pngBlob, format) {
  if (!format || format === 'png') {
    return { blob: pngBlob, ext: 'png' };
  }
  const bmp = await createImageBitmap(pngBlob);
  try {
    const canvas = new OffscreenCanvas(bmp.width, bmp.height);
    const ctx = canvas.getContext('2d', { alpha: false });
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, bmp.width, bmp.height);
    ctx.drawImage(bmp, 0, 0);
    if (format === 'jpeg') {
      return { blob: await canvas.convertToBlob({ type: 'image/jpeg', quality: 0.92 }), ext: 'jpg' };
    }
    if (format === 'webp') {
      return { blob: await canvas.convertToBlob({ type: 'image/webp', quality: 0.9 }), ext: 'webp' };
    }
    return { blob: pngBlob, ext: 'png' };
  } finally {
    bmp.close();
  }
}

async function saveAndOpenViewer({
  tab,
  mode,
  stitched,
  incognitoMode = false,
  frameCount = 1,
  autoScrubPii = true,
  detectedPii = [],
  piiScanMs = 0
}) {
  const settings = await loadSettings();
  const id = createId();
  const createdAt = Date.now();
  const initialAnnotations = autoScrubPii && detectedPii.length > 0 ? structuredClone(detectedPii) : [];

  const record = {
    id,
    title: tab.title || 'Untitled Page',
    url: tab.url || '',
    mode,
    width: stitched.width,
    height: stitched.height,
    cssWidth: stitched.cssWidth,
    cssHeight: stitched.cssHeight,
    dpr: stitched.outputScale,
    wasScaled: stitched.wasScaled,
    frameCount,
    createdAt,
    ephemeral: Boolean(incognitoMode),
    blob: stitched.blob,
    thumbnailBlob: stitched.thumbnailBlob,
    detectedPii,
    piiScanMs: Math.round((piiScanMs || 0) * 10) / 10,
    autoScrubApplied: Boolean(autoScrubPii && detectedPii.length > 0),
    annotations: initialAnnotations,
    crop: null
  };

  if (!incognitoMode || !settings.autoDownload) {
    await saveCapture(record);
  }

  if (settings.autoDownload) {
    const safePng =
      initialAnnotations.length > 0
        ? await bakeRedactionsIntoBlob(stitched.blob, initialAnnotations)
        : stitched.blob;
    const { blob: outBlob, ext } = await convertBlobFormat(safePng, settings.imageFormat);
    const baseName = buildFilename({
      url: record.url,
      title: record.title,
      createdAt,
      ext
    });
    const filename = joinDownloadPath(settings.downloadDir, baseName);
    const useObjectUrl = typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function';
    const downloadUrl = useObjectUrl ? URL.createObjectURL(outBlob) : await blobToDataUrl(outBlob);
    try {
      await chrome.downloads.download({
        url: downloadUrl,
        filename,
        saveAs: false
      });
    } finally {
      if (useObjectUrl) {
        setTimeout(() => URL.revokeObjectURL(downloadUrl), 60000);
      }
    }
    await setBadge('OK', '#10b981');
    if (activeCapture) activeCapture.keepOkBadge = true;
    setTimeout(() => setBadge(''), 1800);
    return { ok: true, id, autoDownloaded: true, piiCount: initialAnnotations.length };
  }

  const viewerUrl = chrome.runtime.getURL(`viewer/viewer.html?id=${encodeURIComponent(id)}`);
  await chrome.tabs.create({
    url: viewerUrl,
    windowId: tab.windowId,
    index: typeof tab.index === 'number' ? tab.index + 1 : undefined,
    active: true
  });

  return { ok: true, id, piiCount: detectedPii.length };
}

async function captureScrollableRange(tab, options) {
  const {
    hideFixedAfterFirst = true,
    cropDocRect = null,
    allowInnerScroll = true,
    piiCategories = null
  } = options;

  const prep = await chrome.tabs.sendMessage(tab.id, {
    type: 'DOMSCRUB_PREPARE_CAPTURE',
    options: { hideFixedAfterFirst, allowInnerScroll, piiCategories }
  });

  if (!prep || !prep.ok) {
    throw new Error(prep?.error || 'Failed to prepare page for capture.');
  }

  try {
    const frames = [];
    const mergedPiiItems = Array.isArray(prep.piiItems) ? [...prep.piiItems] : [];
    const seenPiiKeys = new Set(
      mergedPiiItems.map(
        (it) => `${it.type}|${Math.round((it.docX || 0) / 4)}|${Math.round((it.docY || 0) / 4)}`
      )
    );
    const appendIncrementalPii = (list) => {
      if (!Array.isArray(list) || list.length === 0) return;
      for (const it of list) {
        if (it.fixedZone) continue;
        const key = `${it.type}|${Math.round((it.docX || 0) / 4)}|${Math.round((it.docY || 0) / 4)}`;
        if (!seenPiiKeys.has(key)) {
          seenPiiKeys.add(key);
          mergedPiiItems.push(it);
        }
      }
    };

    if (prep.innerScroll) {
      const { rect, scrollHeight } = prep.innerScroll;
      let dynamicScrollHeight = scrollHeight;
      let maxCoveredInnerY = 0;
      let nextY = 0;
      let lastActualY = -1;
      let frameIdx = 0;

      while (frameIdx < MAX_CAPTURE_FRAMES) {
        if (activeCapture?.cancelled) return { cancelled: true };
        if (!(await isTabStillActive(tab.id, tab.windowId))) {
          throw new Error('Capture stopped because the tab was switched or closed.');
        }

        const estTotal = Math.max(1, Math.ceil(dynamicScrollHeight / Math.max(80, rect.height)));

        if (frameIdx > 0) {
          chrome.tabs
            .sendMessage(tab.id, {
              type: 'DOMSCRUB_SHOW_PROGRESS',
              current: frameIdx,
              total: estTotal,
              text: `Captured ${frameIdx} of ${estTotal}...`
            })
            .catch(() => {});
          await waitCapturePacing();
        }

        const isFirst = frameIdx === 0;
        const isLast = nextY + rect.height >= dynamicScrollHeight - 2;
        await setBadge(`${frameIdx + 1}/${Math.max(estTotal, frameIdx + 1)}`);

        const stepRes = await chrome.tabs.sendMessage(tab.id, {
          type: 'DOMSCRUB_SCROLL_FRAME',
          targetX: 0,
          targetY: nextY,
          isFirst,
          isLast,
          current: frameIdx + 1,
          total: Math.max(estTotal, frameIdx + 1)
        });
        if (stepRes?.cancelled) return { cancelled: true };

        if (stepRes?.innerScrollHeight && stepRes.innerScrollHeight > dynamicScrollHeight) {
          dynamicScrollHeight = Math.min(stepRes.innerScrollHeight, scrollHeight + rect.height * 10);
        }
        appendIncrementalPii(stepRes?.piiItems);

        if (frameIdx > 0 && Math.abs(stepRes.scrollY - lastActualY) < 2) {
          break;
        }

        const blob = await captureVisibleTabPaced(tab.windowId);
        const post = await chrome.tabs.sendMessage(tab.id, { type: 'DOMSCRUB_READ_SCROLL' }).catch(() => null);
        const capturedX = post?.ok ? post.scrollX : stepRes.scrollX;
        const capturedY = post?.ok ? post.scrollY : stepRes.scrollY;

        frames.push({
          blob,
          scrollX: capturedX,
          scrollY: capturedY,
          innerWidth: stepRes.innerWidth,
          innerHeight: stepRes.innerHeight,
          clientWidth: stepRes.clientWidth,
          clientHeight: stepRes.clientHeight
        });

        lastActualY = capturedY;
        frameIdx++;

        const covered = capturedY + rect.height;
        maxCoveredInnerY = Math.max(maxCoveredInnerY, covered);
        if (covered >= dynamicScrollHeight - 1) break;
        nextY = covered;
      }

      const finalInnerScroll = {
        ...prep.innerScroll,
        scrollHeight: Math.max(
          rect.height,
          Math.min(dynamicScrollHeight, maxCoveredInnerY || dynamicScrollHeight)
        )
      };

      const stitched = await stitchFrames(frames, {
        totalWidth: prep.totalWidth,
        totalHeight: prep.totalHeight,
        innerScroll: finalInnerScroll
      });
      return {
        ok: true,
        stitched,
        frameCount: frames.length,
        clientHeight: prep.clientHeight,
        innerScroll: finalInnerScroll,
        piiItems: mergedPiiItems,
        piiElapsedMs: prep.piiElapsedMs || 0
      };
    }

    const startX = cropDocRect ? Math.max(0, cropDocRect.x) : 0;
    const endX = cropDocRect
      ? Math.min(prep.totalWidth, cropDocRect.x + cropDocRect.width)
      : prep.totalWidth <= prep.innerWidth + 2
        ? prep.clientWidth
        : prep.totalWidth;

    const startY = cropDocRect ? Math.max(0, cropDocRect.y) : 0;
    let endY = cropDocRect
      ? Math.min(prep.totalHeight, cropDocRect.y + cropDocRect.height)
      : prep.totalHeight;

    const stepX = Math.max(120, prep.clientWidth);
    const targetsX = [];
    for (let x = startX; x < endX; x += stepX) {
      targetsX.push(x);
      if (targetsX.length >= 8) break;
    }
    if (targetsX.length === 0) targetsX.push(startX);

    let stepNum = 0;
    let maxReachedBottomY = 0;

    for (let cx = 0; cx < targetsX.length; cx++) {
      let nextY = startY;
      let lastActualY = -1;
      let rowIdx = 0;

      while (rowIdx < MAX_CAPTURE_FRAMES && frames.length < MAX_CAPTURE_FRAMES) {
        if (activeCapture?.cancelled) return { cancelled: true };
        if (!(await isTabStillActive(tab.id, tab.windowId))) {
          throw new Error('Capture stopped because the tab was switched or closed.');
        }

        const estRows = Math.max(1, Math.ceil((endY - startY) / Math.max(120, prep.clientHeight)));
        const estTotal = Math.max(stepNum + 1, targetsX.length * estRows);

        if (stepNum > 0) {
          chrome.tabs
            .sendMessage(tab.id, {
              type: 'DOMSCRUB_SHOW_PROGRESS',
              current: stepNum,
              total: estTotal,
              text: `Captured ${stepNum} of ${estTotal}...`
            })
            .catch(() => {});
          await waitCapturePacing();
        }

        stepNum++;
        await setBadge(`${stepNum}/${estTotal}`);

        const isFirst = cx === 0 && rowIdx === 0;
        const isLast = nextY + prep.clientHeight >= endY - 2;

        const stepRes = await chrome.tabs.sendMessage(tab.id, {
          type: 'DOMSCRUB_SCROLL_FRAME',
          targetX: targetsX[cx],
          targetY: nextY,
          isFirst,
          isLast,
          current: stepNum,
          total: estTotal
        });

        if (stepRes?.cancelled) return { cancelled: true };
        appendIncrementalPii(stepRes?.piiItems);

        if (rowIdx > 0 && Math.abs(stepRes.scrollY - lastActualY) < 2) {
          break;
        }

        const blob = await captureVisibleTabPaced(tab.windowId);
        const post = await chrome.tabs.sendMessage(tab.id, { type: 'DOMSCRUB_READ_SCROLL' }).catch(() => null);
        const capturedX = post?.ok ? post.scrollX : stepRes.scrollX;
        const capturedY = post?.ok ? post.scrollY : stepRes.scrollY;

        frames.push({
          blob,
          scrollX: capturedX,
          scrollY: capturedY,
          innerWidth: stepRes.innerWidth,
          innerHeight: stepRes.innerHeight,
          clientWidth: stepRes.clientWidth,
          clientHeight: stepRes.clientHeight
        });

        lastActualY = capturedY;
        rowIdx++;

        if (!cropDocRect && stepRes.totalHeight > endY) {
          endY = Math.min(stepRes.totalHeight, prep.totalHeight + prep.clientHeight * 3);
        }

        const coveredBottom = capturedY + stepRes.clientHeight;
        maxReachedBottomY = Math.max(maxReachedBottomY, coveredBottom);

        if (coveredBottom >= endY - 1) {
          break;
        }
        nextY = coveredBottom;
      }
    }

    const finalTotalHeight = cropDocRect
      ? Math.max(prep.totalHeight, endY)
      : Math.max(prep.clientHeight, Math.min(Math.max(prep.totalHeight, endY), maxReachedBottomY || endY));

    const stitched = await stitchFrames(frames, {
      totalWidth: Math.max(prep.totalWidth, endX),
      totalHeight: finalTotalHeight,
      cropDocRect
    });
    return {
      ok: true,
      stitched,
      frameCount: frames.length,
      clientHeight: prep.clientHeight,
      innerScroll: null,
      piiItems: mergedPiiItems,
      piiElapsedMs: prep.piiElapsedMs || 0
    };
  } finally {
    await chrome.tabs.sendMessage(tab.id, { type: 'DOMSCRUB_CLEANUP' }).catch(() => {});
  }
}

async function runCapture({
  tabId,
  mode = 'full',
  delaySec = 0,
  hideFixedAfterFirst,
  incognitoMode,
  autoScrubPii,
  piiCategories,
  autoScrubStyle
}) {
  if (activeCapture) {
    return { ok: false, error: 'A capture is already running. Please wait or press Esc to cancel.' };
  }

  const saved = await loadSettings();
  const useHideFixed = hideFixedAfterFirst ?? saved.hideFixedAfterFirst;
  const useIncognito = incognitoMode ?? saved.incognitoMode;
  const useAutoScrub = autoScrubPii ?? saved.autoScrubPii;
  const useCategories = normalizePiiCategories(piiCategories || saved.piiCategories);
  const useStyle = autoScrubStyle || saved.autoScrubStyle || 'pixelate';

  let tab;
  if (tabId != null) {
    tab = await chrome.tabs.get(tabId);
  } else {
    const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
    tab = active;
  }

  if (!tab || !tab.id) {
    return { ok: false, error: 'No active browser tab found.' };
  }

  const check = checkCapturableUrl(tab.url);
  if (!check.allowed) {
    return { ok: false, error: check.reason };
  }

  activeCapture = { tabId: tab.id, mode, cancelled: false };

  try {
    await ensureContentScript(tab.id);

    if (delaySec > 0 && (mode === 'full' || mode === 'visible')) {
      await setBadge(`${delaySec}s`, '#2563eb');
      const cd = await chrome.tabs.sendMessage(tab.id, {
        type: 'DOMSCRUB_COUNTDOWN',
        seconds: delaySec
      });
      if (cd?.cancelled || activeCapture.cancelled) {
        return { ok: false, cancelled: true };
      }
    }

    // Mode 1: Visible viewport
    if (mode === 'visible') {
      await setBadge('...', '#2563eb');
      const metrics = await chrome.tabs.sendMessage(tab.id, {
        type: 'DOMSCRUB_GET_METRICS',
        piiCategories: useCategories
      });
      const blob = await captureVisibleTabPaced(tab.windowId);
      const stitched = await stitchFrames(
        [
          {
            blob,
            scrollX: 0,
            scrollY: 0,
            innerWidth: metrics.innerWidth,
            innerHeight: metrics.innerHeight,
            clientWidth: metrics.clientWidth,
            clientHeight: metrics.clientHeight
          }
        ],
        {
          totalWidth: metrics.clientWidth,
          totalHeight: metrics.clientHeight
        }
      );
      const detectedPii = mapPiiRectsToImageAnnotations(metrics.piiItems || [], {
        mode: 'visible',
        outputScale: stitched.outputScale,
        outputScaleX: stitched.outputScaleX,
        outputScaleY: stitched.outputScaleY,
        outWidth: stitched.width,
        outHeight: stitched.height,
        redactStyle: useStyle
      });
      return await saveAndOpenViewer({
        tab,
        mode,
        stitched,
        incognitoMode: useIncognito,
        frameCount: 1,
        autoScrubPii: useAutoScrub,
        detectedPii,
        piiScanMs: metrics.piiElapsedMs
      });
    }

    // Mode 2: Interactive Area drag picker
    if (mode === 'area') {
      const picked = await chrome.tabs.sendMessage(tab.id, {
        type: 'DOMSCRUB_PICK_AREA',
        piiCategories: useCategories
      });
      if (!picked || picked.cancelled || activeCapture.cancelled) {
        return { ok: false, cancelled: true };
      }
      await setBadge('...', '#2563eb');
      const blob = await captureVisibleTabPaced(tab.windowId);
      const stitched = await stitchFrames(
        [
          {
            blob,
            scrollX: 0,
            scrollY: 0,
            innerWidth: picked.innerWidth,
            innerHeight: picked.innerHeight,
            clientWidth: picked.clientWidth,
            clientHeight: picked.clientHeight
          }
        ],
        {
          totalWidth: picked.clientWidth,
          totalHeight: picked.clientHeight,
          cropDocRect: picked.rect
        }
      );
      const detectedPii = mapPiiRectsToImageAnnotations(picked.piiItems || [], {
        mode: 'area',
        viewportCrop: picked.rect,
        outputScale: stitched.outputScale,
        outputScaleX: stitched.outputScaleX,
        outputScaleY: stitched.outputScaleY,
        outWidth: stitched.width,
        outHeight: stitched.height,
        redactStyle: useStyle
      });
      return await saveAndOpenViewer({
        tab,
        mode,
        stitched,
        incognitoMode: useIncognito,
        frameCount: 1,
        autoScrubPii: useAutoScrub,
        detectedPii,
        piiScanMs: picked.piiElapsedMs
      });
    }

    // Mode 3: Interactive DOM Element picker
    if (mode === 'element') {
      const picked = await chrome.tabs.sendMessage(tab.id, {
        type: 'DOMSCRUB_PICK_ELEMENT',
        piiCategories: useCategories
      });
      if (!picked || picked.cancelled || activeCapture.cancelled) {
        return { ok: false, cancelled: true };
      }

      if (picked.fitsInViewport) {
        await setBadge('...', '#2563eb');
        const blob = await captureVisibleTabPaced(tab.windowId);
        const stitched = await stitchFrames(
          [
            {
              blob,
              scrollX: 0,
              scrollY: 0,
              innerWidth: picked.innerWidth,
              innerHeight: picked.innerHeight,
              clientWidth: picked.clientWidth,
              clientHeight: picked.clientHeight
            }
          ],
          {
            totalWidth: picked.clientWidth,
            totalHeight: picked.clientHeight,
            cropDocRect: picked.viewportRect
          }
        );
        const detectedPii = mapPiiRectsToImageAnnotations(picked.piiItems || [], {
          mode: 'element',
          viewportCrop: picked.viewportRect,
          outputScale: stitched.outputScale,
          outputScaleX: stitched.outputScaleX,
          outputScaleY: stitched.outputScaleY,
          outWidth: stitched.width,
          outHeight: stitched.height,
          redactStyle: useStyle
        });
        return await saveAndOpenViewer({
          tab,
          mode,
          stitched,
          incognitoMode: useIncognito,
          frameCount: 1,
          autoScrubPii: useAutoScrub,
          detectedPii,
          piiScanMs: picked.piiElapsedMs
        });
      }

      const res = await captureScrollableRange(tab, {
        hideFixedAfterFirst: useHideFixed,
        cropDocRect: picked.docRect,
        allowInnerScroll: false,
        piiCategories: useCategories
      });
      if (res.cancelled) return { ok: false, cancelled: true };
      const detectedPii = mapPiiRectsToImageAnnotations(res.piiItems || [], {
        mode: 'element',
        docCrop: picked.docRect,
        outputScale: res.stitched.outputScale,
        outputScaleX: res.stitched.outputScaleX,
        outputScaleY: res.stitched.outputScaleY,
        outWidth: res.stitched.width,
        outHeight: res.stitched.height,
        cssHeight: res.stitched.cssHeight,
        clientHeight: res.clientHeight,
        redactStyle: useStyle
      });
      return await saveAndOpenViewer({
        tab,
        mode,
        stitched: res.stitched,
        incognitoMode: useIncognito,
        frameCount: res.frameCount,
        autoScrubPii: useAutoScrub,
        detectedPii,
        piiScanMs: res.piiElapsedMs
      });
    }

    // Mode 4: Full Page Capture (default)
    const res = await captureScrollableRange(tab, {
      hideFixedAfterFirst: useHideFixed,
      cropDocRect: null,
      allowInnerScroll: true,
      piiCategories: useCategories
    });
    if (res.cancelled) return { ok: false, cancelled: true };

    const detectedPii = mapPiiRectsToImageAnnotations(res.piiItems || [], {
      mode: 'full',
      outputScale: res.stitched.outputScale,
      outputScaleX: res.stitched.outputScaleX,
      outputScaleY: res.stitched.outputScaleY,
      outWidth: res.stitched.width,
      outHeight: res.stitched.height,
      cssHeight: res.stitched.cssHeight,
      clientHeight: res.clientHeight,
      innerScroll: res.innerScroll,
      redactStyle: useStyle
    });

    return await saveAndOpenViewer({
      tab,
      mode: 'full',
      stitched: res.stitched,
      incognitoMode: useIncognito,
      frameCount: res.frameCount,
      autoScrubPii: useAutoScrub,
      detectedPii,
      piiScanMs: res.piiElapsedMs
    });
  } catch (err) {
    console.error('[DOMScrub] Capture failed:', err);
    return {
      ok: false,
      error: err?.message || 'Capture failed. Reload the tab and try again.'
    };
  } finally {
    const keepOkBadge = activeCapture?.keepOkBadge;
    activeCapture = null;
    if (!keepOkBadge) await setBadge('');
  }
}

/* ======================== Listeners ======================== */

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== 'string') return false;
  // Accept privileged capture commands from trusted extension UI pages (toolbar popup and extension tabs),
  // while rejecting content scripts (http/https/file sender.url) and external senders.
  const extOriginPrefix = chrome.runtime.getURL('');
  if (!isTrustedExtensionSender(sender, chrome.runtime.id, extOriginPrefix)) {
    return false;
  }

  if (msg.type === 'DOMSCRUB_START_CAPTURE') {
    runCapture(msg).then(sendResponse);
    return true;
  }

  if (msg.type === 'DOMSCRUB_STATUS') {
    sendResponse({ busy: Boolean(activeCapture) });
    return false;
  }

  if (msg.type === 'DOMSCRUB_CANCEL_ACTIVE') {
    if (activeCapture) {
      activeCapture.cancelled = true;
      chrome.tabs.sendMessage(activeCapture.tabId, { type: 'DOMSCRUB_CANCEL' }).catch(() => {});
    }
    sendResponse({ ok: true });
    return false;
  }

  return false;
});

chrome.commands.onCommand.addListener(async (command) => {
  const stored = await loadSettings();
  if (command === 'capture-full-page') {
    runCapture({
      mode: 'full',
      delaySec: 0,
      hideFixedAfterFirst: stored.hideFixedAfterFirst,
      incognitoMode: stored.incognitoMode,
      autoScrubPii: stored.autoScrubPii,
      piiCategories: stored.piiCategories,
      autoScrubStyle: stored.autoScrubStyle
    });
  } else if (command === 'capture-visible') {
    runCapture({
      mode: 'visible',
      delaySec: 0,
      hideFixedAfterFirst: stored.hideFixedAfterFirst,
      incognitoMode: stored.incognitoMode,
      autoScrubPii: stored.autoScrubPii,
      piiCategories: stored.piiCategories,
      autoScrubStyle: stored.autoScrubStyle
    });
  }
});
