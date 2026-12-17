/**
 * Pure-Node, zero-dependency anti-aliased RGBA PNG icon generator for DOMScrub.
 * Renders the custom DOMScrub Shield + Camera Viewfinder + Redaction Mosaic emblem
 * at 4x supersampling (16x16, 32x32, 48x48, 128x128) and writes spec-valid PNGs.
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ICONS_DIR = path.resolve(__dirname, '..', 'icons');

/* ======================== CRC32 & PNG Encoder ======================== */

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

function makeChunk(type, data) {
  const typeBytes = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBytes, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBytes, data, crcBuf]);
}

function encodeRgbaPng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // 8-bit depth
  ihdr[9] = 6; // RGBA color type
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const rawScanlines = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowOut = y * (stride + 1);
    rawScanlines[rowOut] = 0; // Filter type 0 (None)
    const rowIn = y * stride;
    for (let i = 0; i < stride; i++) {
      rawScanlines[rowOut + 1 + i] = rgba[rowIn + i];
    }
  }

  const compressed = zlib.deflateSync(rawScanlines, { level: 9 });
  return Buffer.concat([
    signature,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0))
  ]);
}

/* ======================== Signed-Distance Vector Shader (128x128 normalized space) ======================== */

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function inRoundedRect(nx, ny, x, y, w, h, r) {
  const cx = Math.max(x + r, Math.min(x + w - r, nx));
  const cy = Math.max(y + r, Math.min(y + h - r, ny));
  if (nx >= x + r && nx <= x + w - r && ny >= y && ny <= y + h) return true;
  if (ny >= y + r && ny <= y + h - r && nx >= x && nx <= x + w) return true;
  return Math.hypot(nx - cx, ny - cy) <= r;
}

function inShield(nx, ny) {
  if (ny < 26 || ny > 104) return false;
  const dx = Math.abs(nx - 64);
  if (ny <= 38) {
    // Top peaked roof from (64, 26) out to (94, 38)
    const maxDx = ((ny - 26) / 12) * 30;
    return dx <= maxDx;
  }
  if (ny <= 62) {
    return dx <= 30;
  }
  // Curved lower shield tapering smoothly to (64, 104)
  const t = (ny - 62) / 42;
  const maxDx = 30 * Math.pow(1 - t * t, 0.68);
  return dx <= maxDx;
}

function inCornerBracket(nx, ny) {
  const stroke = 5.6;
  // Top-left
  if (nx >= 20 && nx <= 41 && ny >= 20 && ny <= 41) {
    if ((nx <= 20 + stroke && ny >= 22) || (ny <= 20 + stroke && nx >= 22)) return true;
  }
  // Top-right
  if (nx >= 87 && nx <= 108 && ny >= 20 && ny <= 41) {
    if ((nx >= 108 - stroke && ny >= 22) || (ny <= 20 + stroke && nx <= 106)) return true;
  }
  // Bottom-left
  if (nx >= 20 && nx <= 41 && ny >= 87 && ny <= 108) {
    if ((nx <= 20 + stroke && ny <= 106) || (ny >= 108 - stroke && nx >= 22)) return true;
  }
  // Bottom-right
  if (nx >= 87 && nx <= 108 && ny >= 87 && ny <= 108) {
    if ((nx >= 108 - stroke && ny <= 106) || (ny >= 108 - stroke && nx <= 106)) return true;
  }
  return false;
}

function sampleEmblem(nx, ny) {
  // Outside rounded card: transparent
  if (!inRoundedRect(nx, ny, 6, 6, 116, 116, 28)) {
    return [0, 0, 0, 0];
  }

  const diag = clamp01((nx + ny) / 256);
  // Deep mineral indigo-slate background gradient (#0b101d -> #17213a)
  let r = lerp(11, 23, diag);
  let g = lerp(16, 33, diag);
  let b = lerp(29, 58, diag);

  // Subtle sky-cobalt inner card border
  if (!inRoundedRect(nx, ny, 9.5, 9.5, 109, 109, 24.5)) {
    r = lerp(r, 96, 0.34);
    g = lerp(g, 165, 0.34);
    b = lerp(b, 250, 0.34);
  }

  // Viewfinder corner brackets (#60a5fa -> #818cf8)
  if (inCornerBracket(nx, ny)) {
    const vert = clamp01((ny - 20) / 88);
    return [
      lerp(96, 129, vert),
      lerp(165, 140, vert),
      lerp(250, 248, vert),
      255
    ];
  }

  // Central DOMScrub Royal Cobalt -> Indigo Shield (#3b82f6 -> #2563eb -> #4f46e5)
  if (inShield(nx, ny)) {
    const st = clamp01(((nx - 34) + (ny - 26)) / 138);
    if (st < 0.5) {
      const t = st * 2;
      r = lerp(59, 37, t);
      g = lerp(130, 99, t);
      b = lerp(246, 235, t);
    } else {
      const t = (st - 0.5) * 2;
      r = lerp(37, 79, t);
      g = lerp(99, 70, t);
      b = lerp(235, 229, t);
    }

    // Camera aperture lens inside upper shield
    const lensDist = Math.hypot(nx - 64, ny - 56);
    if (lensDist <= 6.2) {
      return [248, 250, 252, 255];
    }
    if (lensDist <= 13.5) {
      return [11, 16, 29, 255];
    }

    // Pixelated redaction mosaic bars across lower shield (crisp #93c5fd center mosaic block)
    if (ny >= 75 && ny <= 83) {
      if ((nx >= 48 && nx <= 58) || (nx >= 71 && nx <= 79)) {
        return [11, 16, 29, 255];
      }
      if (nx >= 60 && nx <= 69) {
        return [147, 197, 253, 255];
      }
    }

    return [r, g, b, 255];
  }

  return [r, g, b, 255];
}

function renderIconSize(size) {
  const ss = size <= 32 ? 6 : 4; // 6x supersampling on tiny toolbar sizes for razor-sharp edges
  const rgba = new Uint8Array(size * size * 4);
  const scale = 128 / size;

  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let accR = 0, accG = 0, accB = 0, accA = 0;
      for (let sy = 0; sy < ss; sy++) {
        const ny = (py + (sy + 0.5) / ss) * scale;
        for (let sx = 0; sx < ss; sx++) {
          const nx = (px + (sx + 0.5) / ss) * scale;
          const [sr, sg, sb, sa] = sampleEmblem(nx, ny);
          const alphaWeight = sa / 255;
          accR += sr * alphaWeight;
          accG += sg * alphaWeight;
          accB += sb * alphaWeight;
          accA += sa;
        }
      }
      const samples = ss * ss;
      const outA = Math.round(accA / samples);
      const outIdx = (py * size + px) * 4;
      if (outA === 0) {
        rgba[outIdx] = 0;
        rgba[outIdx + 1] = 0;
        rgba[outIdx + 2] = 0;
        rgba[outIdx + 3] = 0;
      } else {
        const totalAlphaWeight = accA / 255;
        rgba[outIdx] = Math.min(255, Math.round(accR / totalAlphaWeight));
        rgba[outIdx + 1] = Math.min(255, Math.round(accG / totalAlphaWeight));
        rgba[outIdx + 2] = Math.min(255, Math.round(accB / totalAlphaWeight));
        rgba[outIdx + 3] = outA;
      }
    }
  }

  return encodeRgbaPng(size, size, rgba);
}

fs.mkdirSync(ICONS_DIR, { recursive: true });
for (const size of [16, 32, 48, 128]) {
  const png = renderIconSize(size);
  const target = path.join(ICONS_DIR, `icon${size}.png`);
  fs.writeFileSync(target, png);
  console.log(`Generated ${target} (${png.length} bytes)`);
}
