/**
 * Shared utility helpers for DOMScrub (zero network calls, 100% offline).
 */

import {
  formatSafeDisplayUrl,
  sanitizeMetadataText,
  sanitizeMetadataUrl
} from './pii-engine.js';

export { formatSafeDisplayUrl, sanitizeMetadataText, sanitizeMetadataUrl };

/**
 * Convert a base64 data URL directly into a Blob without calling outbound APIs,
 * keeping everything compatible with strict CSP (`connect-src 'none'`).
 * @param {string} dataUrl
 * @returns {Blob}
 */
export function dataUrlToBlob(dataUrl) {
  const commaIdx = dataUrl.indexOf(',');
  if (commaIdx === -1) {
    throw new Error('Invalid data URL');
  }
  const header = dataUrl.slice(0, commaIdx);
  const base64 = dataUrl.slice(commaIdx + 1);
  const mimeMatch = /^data:([^;]+)/i.exec(header);
  const mimeType = mimeMatch ? mimeMatch[1] : 'image/png';
  const binary = atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: mimeType });
}

/**
 * Convert a Blob to a Uint8Array.
 * @param {Blob} blob
 * @returns {Promise<Uint8Array>}
 */
export async function blobToUint8Array(blob) {
  const buf = await blob.arrayBuffer();
  return new Uint8Array(buf);
}

/**
 * Build a clean, filesystem-safe filename from page URL, title, and timestamp.
 * Example: `localhost-3000_dashboard_2026-12-04_20-15-03.png`
 * @param {{ url?: string, title?: string, createdAt?: number, ext?: string }} opts
 * @returns {string}
 */
export function buildFilename({ url = '', title = '', createdAt = Date.now(), ext = 'png' }) {
  let hostPart = 'capture';
  let pathPart = '';

  if (url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === 'file:') {
        hostPart = 'local-file';
        const segs = parsed.pathname.split('/').filter(Boolean);
        const rawBase = segs.length ? segs[segs.length - 1].replace(/\.[^.]+$/, '') : '';
        pathPart = sanitizeMetadataText(rawBase, { replacement: '', decodePercent: true }).trim();
      } else {
        hostPart = parsed.host.replace(/:/g, '-');
        const segs = parsed.pathname
          .split('/')
          .filter(Boolean)
          .map((seg) => sanitizeMetadataText(seg, { replacement: '', decodePercent: true }).trim())
          .filter(Boolean);
        if (segs.length) {
          pathPart = segs.slice(0, 2).join('-');
        }
      }
    } catch {
      hostPart = 'page';
    }
  }

  const clean = (str, maxLen) =>
    String(str || '')
      .normalize('NFKD')
      .replace(/[^\w\s-]/g, '')
      .trim()
      .replace(/[\s_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .toLowerCase()
      .slice(0, maxLen);

  const safeTitle = sanitizeMetadataText(title, { replacement: '', decodePercent: true });
  const safeHost = clean(hostPart, 36) || 'capture';
  const safeSlug = clean(pathPart || safeTitle, 40);

  const d = new Date(createdAt);
  const pad = (n) => String(n).padStart(2, '0');
  const stamp =
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}_` +
    `${pad(d.getHours())}-${pad(d.getMinutes())}-${pad(d.getSeconds())}`;

  const parts = [safeHost, safeSlug, stamp].filter(Boolean);
  const safeExt = String(ext || 'png').replace(/[^a-z0-9.]/gi, '').replace(/^\.+/, '').toLowerCase() || 'png';
  return `${parts.join('_')}.${safeExt}`;
}

/**
 * Format byte count into human-readable units.
 * @param {number} bytes
 * @returns {string}
 */
export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 10 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

/**
 * Format timestamp nicely for UI cards and PDF footers.
 * @param {number} ts
 * @returns {string}
 */
export function formatTimestamp(ts) {
  let d = new Date(ts);
  if (Number.isNaN(d.getTime())) d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/**
 * Check whether browser security rules forbid content script injection on a given URL.
 * @param {string} url
 * @returns {{ allowed: boolean, restricted?: boolean, reason?: string }}
 */
export function checkCapturableUrl(url) {
  if (!url) {
    return {
      allowed: false,
      restricted: true,
      reason:
        'Browsers block content script scrolling on internal and store pages (chrome://, about:, extension pages). You can still snap the visible tab or scrub local HAR/image files below.'
    };
  }
  const lower = url.toLowerCase();
  const blockedPrefixes = [
    'chrome://',
    'chrome-extension://',
    'moz-extension://',
    'edge://',
    'brave://',
    'opera://',
    'vivaldi://',
    'about:',
    'devtools://',
    'view-source:',
    'https://chrome.google.com/webstore',
    'https://chromewebstore.google.com',
    'https://microsoftedge.microsoft.com/addons',
    'https://addons.mozilla.org'
  ];
  for (const prefix of blockedPrefixes) {
    if (lower.startsWith(prefix)) {
      return {
        allowed: false,
        restricted: true,
        reason:
          'Browsers block content script scrolling on internal and store pages. You can still snap the visible tab or scrub local HAR/image files below.'
      };
    }
  }
  return { allowed: true, restricted: false };
}

/**
 * Generate a lightweight unique ID (zero external dependencies).
 * @returns {string}
 */
export function createId() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `ds_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Clamp a number between min and max.
 */
export function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}

/**
 * Verify a runtime message sender belongs strictly to an extension UI page (toolbar popup or
 * chrome-extension:// / moz-extension:// tab), rejecting content scripts and external extensions.
 * @param {object} sender
 * @param {string} runtimeId
 * @param {string} extOriginPrefix
 * @returns {boolean}
 */
export function isTrustedExtensionSender(sender, runtimeId, extOriginPrefix) {
  if (!sender || !runtimeId || sender.id !== runtimeId) return false;
  if (!extOriginPrefix || typeof sender.url !== 'string') return false;
  return sender.url.startsWith(extOriginPrefix);
}
