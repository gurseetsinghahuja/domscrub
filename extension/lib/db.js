/**
 * 100% local IndexedDB storage for DOMScrub captures.
 * Stores full-resolution PNG blobs, thumbnails, metadata, detected PII boxes,
 * and editor annotations exclusively inside the local browser profile.
 */

const DB_NAME = 'domscrub_local_db';
const DB_VERSION = 1;
const STORE_CAPTURES = 'captures';

/** @type {Promise<IDBDatabase> | null} */
let dbPromise = null;

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_CAPTURES)) {
        const store = db.createObjectStore(STORE_CAPTURES, { keyPath: 'id' });
        store.createIndex('createdAt', 'createdAt', { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => {
      dbPromise = null;
      reject(req.error || new Error('Failed to open local capture database'));
    };
  });
  return dbPromise;
}

/**
 * Save or update a capture record in IndexedDB.
 * @param {object} record
 * @returns {Promise<void>}
 */
export async function saveCapture(record) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_CAPTURES, 'readwrite');
    tx.objectStore(STORE_CAPTURES).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('Failed to save capture'));
  });
}

/**
 * Retrieve a single capture record by ID.
 * @param {string} id
 * @returns {Promise<object | null>}
 */
export async function getCapture(id) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_CAPTURES, 'readonly');
    const req = tx.objectStore(STORE_CAPTURES).get(id);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error || new Error('Failed to read capture'));
  });
}

/**
 * List capture summaries (sorted newest first) without holding full blobs in memory.
 * @param {number} [limit=100]
 * @returns {Promise<Array<object>>}
 */
export async function listCaptures(limit = 100, { includeEphemeral = false } = {}) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_CAPTURES, 'readonly');
    const index = tx.objectStore(STORE_CAPTURES).index('createdAt');
    const results = [];
    const req = index.openCursor(null, 'prev');
    req.onsuccess = () => {
      const cursor = req.result;
      if (!cursor || results.length >= limit) {
        resolve(results);
        return;
      }
      const val = cursor.value;
      if (!includeEphemeral && val.ephemeral) {
        cursor.continue();
        return;
      }
      results.push({
        id: val.id,
        title: val.title,
        url: val.url,
        mode: val.mode,
        width: val.width,
        height: val.height,
        dpr: val.dpr,
        piiCount: Array.isArray(val.detectedPii) ? val.detectedPii.length : 0,
        byteSize: val.blob ? val.blob.size : 0,
        createdAt: val.createdAt,
        ephemeral: Boolean(val.ephemeral),
        thumbnailBlob: val.thumbnailBlob || null
      });
      cursor.continue();
    };
    req.onerror = () => reject(req.error || new Error('Failed to list captures'));
  });
}

/**
 * Delete a capture by ID.
 * @param {string} id
 * @returns {Promise<void>}
 */
export async function deleteCapture(id) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_CAPTURES, 'readwrite');
    tx.objectStore(STORE_CAPTURES).delete(id);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('Failed to delete capture'));
  });
}

/**
 * Delete all local captures.
 * @returns {Promise<void>}
 */
export async function clearAllCaptures() {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_CAPTURES, 'readwrite');
    tx.objectStore(STORE_CAPTURES).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('Failed to clear captures'));
  });
}

/**
 * Update metadata/annotations on an existing capture without touching the image blob.
 * @param {string} id
 * @param {object} patch
 * @returns {Promise<void>}
 */
export async function updateCaptureMeta(id, patch) {
  const existing = await getCapture(id);
  if (!existing) return;
  await saveCapture({ ...existing, ...patch });
}

/**
 * Compute total local storage usage across all saved captures.
 * @returns {Promise<{ count: number, totalBytes: number }>}
 */
export async function getStorageStats() {
  const items = await listCaptures(500);
  let totalBytes = 0;
  for (const item of items) {
    totalBytes += item.byteSize || 0;
    if (item.thumbnailBlob) totalBytes += item.thumbnailBlob.size;
  }
  return { count: items.length, totalBytes };
}
