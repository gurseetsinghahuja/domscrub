/**
 * Shared local settings schema & storage helper for DOMScrub.
 * Stored 100% locally in chrome.storage.local (never synced to any cloud account).
 */

export const DEFAULT_PII_CATEGORIES = {
  secrets: true,
  financial: true,
  nationalId: true,
  emails: true,
  phones: true,
  inputs: true
};

export const DEFAULT_SETTINGS = {
  // Capture defaults
  delaySec: 0,
  hideFixedAfterFirst: true,
  incognitoMode: false,

  // Auto-PII Pre-Capture Scanner defaults (enabled by default)
  autoScrubPii: true,
  autoScrubStyle: 'pixelate', // 'pixelate' | 'blackout'
  piiCategories: { ...DEFAULT_PII_CATEGORIES },

  // Image & Download settings
  imageFormat: 'png', // 'png' | 'jpeg' | 'webp'
  downloadDir: '', // e.g. 'DOMScrub' or 'screenshots/redacted'
  saveAs: false,
  autoDownload: false,
  autoCopyClipboard: true, // Auto-copy scrubbed PNG to clipboard right after capture
  fitClipboardLimit: true, // Fit clipboard copies under 25,000,000 px (Docs / Notion / GitHub safe)

  // PDF defaults (remembered between Studio & Options)
  pdfLayout: 'continuous', // 'continuous' | 'a4' | 'letter' | 'legal'
  pdfOrientation: 'portrait', // 'portrait' | 'landscape'
  pdfMarginPt: 24,
  pdfSmartBreaks: true,
  pdfHeaderFooter: true,
  pdfQuality: 'lossless', // 'lossless' | 'compact'

  // Studio appearance ('light' Daylight-First default | 'dark' Mineral Indigo-Slate)
  studioTheme: 'light'
};

/**
 * Resolve stored theme preference ('light' | 'dark' | 'auto') into an active 'light' or 'dark' token.
 * Defaults to Daylight 'light' unless 'dark' is selected or 'auto' matches OS dark preference.
 * @param {string} [themePref]
 * @returns {'light' | 'dark'}
 */
export function resolveStudioTheme(themePref) {
  if (themePref === 'dark' || themePref === 'light') return themePref;
  if (
    themePref === 'auto' &&
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-color-scheme: dark)').matches
  ) {
    return 'dark';
  }
  return 'light';
}

/**
 * Normalize a partial or saved PII categories map against defaults.
 * @param {object} [raw]
 * @returns {typeof DEFAULT_PII_CATEGORIES}
 */
export function normalizePiiCategories(raw) {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_PII_CATEGORIES };
  }
  return {
    secrets: raw.secrets !== false,
    financial: raw.financial !== false,
    nationalId: raw.nationalId !== false,
    emails: raw.emails !== false,
    phones: raw.phones !== false,
    inputs: raw.inputs !== false
  };
}

/**
 * Sanitize a relative Downloads subfolder path cleanly (letters, numbers, dashes,
 * underscores, and single forward slashes; blocks path traversal like `..`).
 * @param {string} raw
 * @returns {string}
 */
export function sanitizeDownloadDir(raw) {
  if (!raw || typeof raw !== 'string') return '';
  return raw
    .replace(/\\/g, '/')
    .split('/')
    .map((seg) =>
      seg
        .replace(/[^a-zA-Z0-9_-]/g, '')
        .replace(/^\.+|\.+$/g, '')
        .slice(0, 48)
    )
    .filter(Boolean)
    .slice(0, 4)
    .join('/');
}

/**
 * Prefix a filename with the sanitized subfolder if configured.
 * @param {string} dir
 * @param {string} filename
 * @returns {string}
 */
export function joinDownloadPath(dir, filename) {
  const cleanDir = sanitizeDownloadDir(dir);
  return cleanDir ? `${cleanDir}/${filename}` : filename;
}

/**
 * Compute target dimensions to keep clipboard copies safely under maxPixels (25 MP default).
 * @param {number} width
 * @param {number} height
 * @param {number} [maxPixels=25000000]
 * @returns {{ width: number, height: number, wasResized: boolean }}
 */
export function fitDimensionsToPixelLimit(width, height, maxPixels = 25_000_000) {
  const total = width * height;
  if (!Number.isFinite(total) || total <= maxPixels || width <= 0 || height <= 0) {
    return { width: Math.round(width), height: Math.round(height), wasResized: false };
  }
  const scale = Math.sqrt(maxPixels / total);
  return {
    width: Math.max(1, Math.floor(width * scale)),
    height: Math.max(1, Math.floor(height * scale)),
    wasResized: true
  };
}

/**
 * Read all DOMScrub settings merged with defaults.
 * Safe when invoked outside extension context (e.g. Node unit tests or local preview).
 * @returns {Promise<typeof DEFAULT_SETTINGS>}
 */
export async function loadSettings() {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const data = await chrome.storage.local.get(DEFAULT_SETTINGS);
      return {
        ...DEFAULT_SETTINGS,
        ...data,
        piiCategories: normalizePiiCategories(data?.piiCategories)
      };
    }
  } catch {
    // Fallback to defaults
  }
  return {
    ...DEFAULT_SETTINGS,
    piiCategories: { ...DEFAULT_PII_CATEGORIES }
  };
}

/**
 * Save partial settings updates into local storage.
 * @param {Partial<typeof DEFAULT_SETTINGS>} patch
 * @returns {Promise<void>}
 */
export async function saveSettings(patch) {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      await chrome.storage.local.set(patch);
    }
  } catch {
    // Ignore outside extension context
  }
}
