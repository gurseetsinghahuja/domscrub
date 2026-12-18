/**
 * Cross-browser MV3 packager for DOMScrub.
 * Generates clean unpacked directories and spec-compliant ZIP distributions for:
 *  1. Chromium family (Google Chrome, Pure Chromium, Ungoogled-Chromium, Brave, Edge, Vivaldi)
 *  2. Firefox MV3 (injecting `browser_specific_settings.gecko` and Firefox MV3 background module support)
 *
 * Pure Node.js (uses built-in `node:zlib` raw DEFLATE + CRC32; zero external dependencies or OS binaries).
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const EXTENSION_ROOT = path.resolve(__dirname, '..');

const RUNTIME_DIRS = ['background', 'content', 'icons', 'lib', 'options', 'popup', 'viewer'];

/* ======================== 1. Browser Manifest Builders ======================== */

/**
 * Produce a warning-free Chromium / Pure-Chromium MV3 manifest.
 * @param {object} baseManifest
 */
export function buildChromiumManifest(baseManifest) {
  const out = structuredClone(baseManifest);
  delete out.browser_specific_settings;
  return out;
}

/**
 * Produce a Firefox MV3 compatible manifest with `browser_specific_settings.gecko`
 * and Firefox MV3 `background.scripts` module support.
 * @param {object} baseManifest
 */
export function buildFirefoxManifest(baseManifest) {
  const out = structuredClone(baseManifest);
  if (typeof out.name === 'string' && out.name.length > 45) {
    out.name = 'DOMScrub: Offline PII Redactor & Smart PDF';
  }
  const swPath = out.background?.service_worker || 'background/service-worker.js';
  out.background = {
    scripts: [swPath],
    type: 'module'
  };
  out.browser_specific_settings = {
    gecko: {
      id: 'domscrub@domscrub.com',
      strict_min_version: '140.0',
      data_collection_permissions: {
        required: ['none']
      }
    },
    gecko_android: {
      strict_min_version: '142.0'
    }
  };
  return out;
}

/* ======================== 2. Pure-Node Zero-Dep ZIP Writer ======================== */

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Build a deterministic PKZIP archive buffer from an array of `{ name, data }` entries.
 * Uses forward slashes for all archive paths per ZIP spec (required by Chrome Web Store & AMO).
 * @param {Array<{ name: string, data: Buffer | Uint8Array }>} entries
 * @returns {Buffer}
 */
export function createZipBuffer(entries) {
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;

  // Deterministic DOS timestamp (2026-01-01 00:00:00) for reproducible builds
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  const sorted = [...entries].sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of sorted) {
    const posixName = entry.name.replace(/\\/g, '/');
    const nameBuf = Buffer.from(posixName, 'utf8');
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const crc = crc32(rawBuf);

    const deflated = zlib.deflateRawSync(rawBuf, { level: 9 });
    const useDeflate = deflated.length < rawBuf.length;
    const method = useDeflate ? 8 : 0;
    const bodyBuf = useDeflate ? deflated : rawBuf;

    // Local file header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // PK\x03\x04
    localHeader.writeUInt16LE(20, 4); // Version needed (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(bodyBuf.length, 18);
    localHeader.writeUInt32LE(rawBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    // Central directory header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // PK\x01\x02
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(bodyBuf.length, 20);
    centralHeader.writeUInt32LE(rawBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    localChunks.push(localHeader, nameBuf, bodyBuf);
    centralChunks.push(centralHeader, nameBuf);

    offset += localHeader.length + nameBuf.length + bodyBuf.length;
  }

  const centralDirBuf = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // PK\x05\x06
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuf, eocd]);
}

/* ======================== 3. Runtime File Collector & Packager ======================== */

function collectRuntimeFiles(rootDir) {
  const files = [];
  const walk = (relDir) => {
    const absDir = path.join(rootDir, relDir);
    if (!fs.existsSync(absDir)) return;
    for (const entry of fs.readdirSync(absDir, { withFileTypes: true })) {
      if (entry.name.startsWith('.')) continue;
      const relPath = path.posix.join(relDir.replace(/\\/g, '/'), entry.name);
      if (entry.isDirectory()) {
        walk(relPath);
      } else if (entry.isFile()) {
        files.push({
          name: relPath,
          data: fs.readFileSync(path.join(rootDir, relPath))
        });
      }
    }
  };

  for (const dir of RUNTIME_DIRS) {
    walk(dir);
  }
  return files;
}

/**
 * Package both Chromium/Pure-Chromium and Firefox MV3 unpacked + zip builds.
 * @param {{ outDir?: string, writeUnpacked?: boolean, writeZip?: boolean }} [opts]
 */
export function packageExtension(opts = {}) {
  const outDir = opts.outDir || path.join(EXTENSION_ROOT, 'dist');
  const writeUnpacked = opts.writeUnpacked !== false;
  const writeZip = opts.writeZip !== false;

  const baseManifest = JSON.parse(
    fs.readFileSync(path.join(EXTENSION_ROOT, 'manifest.json'), 'utf8')
  );
  const version = baseManifest.version || '1.0.1';
  const runtimeFiles = collectRuntimeFiles(EXTENSION_ROOT);

  const chromiumManifest = buildChromiumManifest(baseManifest);
  const firefoxManifest = buildFirefoxManifest(baseManifest);

  const chromiumEntries = [
    { name: 'manifest.json', data: Buffer.from(JSON.stringify(chromiumManifest, null, 2) + '\n', 'utf8') },
    ...runtimeFiles
  ];
  const firefoxEntries = [
    { name: 'manifest.json', data: Buffer.from(JSON.stringify(firefoxManifest, null, 2) + '\n', 'utf8') },
    ...runtimeFiles
  ];

  const chromiumZip = createZipBuffer(chromiumEntries);
  const firefoxZip = createZipBuffer(firefoxEntries);

  const result = {
    version,
    fileCount: chromiumEntries.length,
    chromiumManifest,
    firefoxManifest,
    chromiumZipBytes: chromiumZip.length,
    firefoxZipBytes: firefoxZip.length,
    chromiumZipPath: path.join(outDir, `domscrub-chromium-v${version}.zip`),
    firefoxZipPath: path.join(outDir, `domscrub-firefox-v${version}.zip`)
  };

  if (writeUnpacked || writeZip) {
    fs.mkdirSync(outDir, { recursive: true });
  }

  if (writeUnpacked) {
    for (const [targetName, entries] of [
      ['chromium', chromiumEntries],
      ['firefox', firefoxEntries]
    ]) {
      const targetRoot = path.join(outDir, targetName);
      fs.rmSync(targetRoot, { recursive: true, force: true });
      for (const item of entries) {
        const dest = path.join(targetRoot, item.name);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, item.data);
      }
    }
  }

  if (writeZip) {
    fs.writeFileSync(result.chromiumZipPath, chromiumZip);
    fs.writeFileSync(result.firefoxZipPath, firefoxZip);
  }

  return result;
}

// Run as CLI when executed directly
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dryRun = process.argv.includes('--dry-run');
  const res = packageExtension({
    writeUnpacked: !dryRun,
    writeZip: !dryRun
  });
  console.log(
    `DOMScrub v${res.version} packaged (${res.fileCount} runtime files): ` +
      `Chromium ZIP = ${res.chromiumZipBytes} B, Firefox ZIP = ${res.firefoxZipBytes} B`
  );
}
