/**
 * Pure-JS, zero-dependency PDF 1.4 generator with smart whitespace page breaks.
 * Runs 100% locally in-browser (and in Node.js for tests). Zero external libraries or network calls.
 */

import { sanitizeMetadataText, sanitizeMetadataUrl } from './pii-engine.js';
import { blobToUint8Array, formatTimestamp } from './utils.js';

const PAGE_SIZES_PT = {
  a4: { width: 595.28, height: 841.89 },
  letter: { width: 612, height: 792 },
  legal: { width: 612, height: 1008 }
};

// PDF 1.4 / Acrobat max user-space coordinate is 14,400 pt (200 inches).
const MAX_PDF_PAGE_PT = 14000;

const encoder = new TextEncoder();

// Windows-1252 / PDF WinAnsiEncoding code point map for 0x80..0x9F characters
const WIN_ANSI_EXT = new Map([
  [0x20ac, 0x80], [0x201a, 0x82], [0x0192, 0x83], [0x201e, 0x84], [0x2026, 0x85],
  [0x2020, 0x86], [0x2021, 0x87], [0x02c6, 0x88], [0x2030, 0x89], [0x0160, 0x8a],
  [0x2039, 0x8b], [0x0152, 0x8c], [0x017d, 0x8e], [0x2018, 0x91], [0x2019, 0x92],
  [0x201c, 0x93], [0x201d, 0x94], [0x2022, 0x95], [0x2013, 0x96], [0x2014, 0x97],
  [0x02dc, 0x98], [0x2122, 0x99], [0x0161, 0x9a], [0x203a, 0x9b], [0x0153, 0x9c],
  [0x017e, 0x9e], [0x0178, 0x9f]
]);

/**
 * Encode PDF literal string safely into pure 7-bit ASCII for /WinAnsiEncoding Type1 Helvetica.
 * Non-ASCII WinAnsi bytes (0x80..0xFF) are emitted as 3-digit PDF octal escapes (\ddd) so
 * UTF-8 TextEncoder preserves exact 1:1 byte offsets with zero mojibake.
 * @param {string} text
 * @returns {string}
 */
export function escapePdfString(text) {
  const normalized = String(text || '').replace(/[\r\n\t]+/g, ' ');
  let out = '';
  for (let i = 0; i < normalized.length; i++) {
    const code = normalized.charCodeAt(i);
    if (code === 0x5c) {
      out += '\\\\';
    } else if (code === 0x28) {
      out += '\\(';
    } else if (code === 0x29) {
      out += '\\)';
    } else if (code >= 0x20 && code <= 0x7e) {
      out += normalized[i];
    } else if (code >= 0xa0 && code <= 0xff) {
      out += '\\' + code.toString(8).padStart(3, '0');
    } else if (WIN_ANSI_EXT.has(code)) {
      out += '\\' + WIN_ANSI_EXT.get(code).toString(8).padStart(3, '0');
    } else {
      out += '?';
    }
  }
  return out;
}

/**
 * Compute smart page break Y positions (in image pixels) so paginated PDFs avoid
 * slicing straight through lines of text whenever a clean whitespace gap exists nearby.
 *
 * @param {Uint8ClampedArray | Uint8Array} rgba - RGBA pixel buffer
 * @param {number} width - Image width in pixels
 * @param {number} height - Image height in pixels
 * @param {number} targetSliceHeight - Nominal page slice height in pixels
 * @param {{ searchBandRatio?: number, varianceThreshold?: number }} [opts]
 * @returns {Array<{ startY: number, endY: number }>}
 */
export function computeSmartPageSlices(rgba, width, height, targetSliceHeight, opts = {}) {
  const nominal = Math.max(100, Math.floor(targetSliceHeight));
  if (height <= nominal) {
    return [{ startY: 0, endY: height }];
  }

  const searchBandRatio = opts.searchBandRatio ?? 0.1;
  const varianceThreshold = opts.varianceThreshold ?? 14;
  const stepX = Math.max(1, Math.floor(width / 180));
  const slices = [];
  let cursorY = 0;

  const rowVariance = (y) => {
    const rowOffset = y * width * 4;
    let sumR = 0, sumG = 0, sumB = 0;
    let count = 0;
    for (let x = 0; x < width; x += stepX) {
      const idx = rowOffset + x * 4;
      sumR += rgba[idx];
      sumG += rgba[idx + 1];
      sumB += rgba[idx + 2];
      count++;
    }
    if (count === 0) return 0;
    const avgR = sumR / count;
    const avgG = sumG / count;
    const avgB = sumB / count;
    let diffSum = 0;
    for (let x = 0; x < width; x += stepX) {
      const idx = rowOffset + x * 4;
      diffSum +=
        Math.abs(rgba[idx] - avgR) +
        Math.abs(rgba[idx + 1] - avgG) +
        Math.abs(rgba[idx + 2] - avgB);
    }
    return diffSum / (count * 3);
  };

  while (cursorY < height) {
    // Absorb tiny <= 4% trailing tails into the final page to avoid awkward orphan pages
    if (height - cursorY <= Math.ceil(nominal * 1.04)) {
      slices.push({ startY: cursorY, endY: height });
      break;
    }
    const nominalEnd = cursorY + nominal;
    if (nominalEnd >= height) {
      slices.push({ startY: cursorY, endY: height });
      break;
    }

    const searchBand = Math.min(Math.floor(nominal * searchBandRatio), nominal - 60);
    const minSearchY = Math.max(cursorY + 60, nominalEnd - searchBand);

    let bestY = nominalEnd;
    let bestScore = Infinity;

    for (let y = nominalEnd; y >= minSearchY; y -= 2) {
      const v = rowVariance(y);
      const distancePenalty = ((nominalEnd - y) / Math.max(1, searchBand)) * 2.5;
      const score = v + distancePenalty;
      if (v <= varianceThreshold && score < bestScore) {
        bestScore = score;
        bestY = y;
        if (v < 1.5) break;
      }
    }

    slices.push({ startY: cursorY, endY: bestY });
    cursorY = bestY;
  }

  return slices;
}

/**
 * Compute uniform fixed-height slices (when Smart Break is disabled).
 */
export function computeFixedPageSlices(height, targetSliceHeight) {
  const nominal = Math.max(100, Math.floor(targetSliceHeight));
  const slices = [];
  let cursorY = 0;
  while (cursorY < height) {
    const endY = Math.min(height, cursorY + nominal);
    slices.push({ startY: cursorY, endY });
    cursorY = endY;
  }
  return slices;
}

/**
 * Build a spec-compliant PDF 1.4 binary Uint8Array from JPEG-encoded page specs.
 * Pure function: runs identically in browser and Node.js.
 */
export function buildPdfFromJpegs(pages, meta = {}) {
  if (!pages || pages.length === 0) {
    throw new Error('Cannot build PDF with zero pages');
  }

  const chunks = [];
  let byteOffset = 0;
  const pushBytes = (bytes) => {
    chunks.push(bytes);
    byteOffset += bytes.length;
  };
  const pushText = (str) => {
    const buf = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
      buf[i] = str.charCodeAt(i) & 0xff;
    }
    pushBytes(buf);
  };

  pushText('%PDF-1.4\n');
  pushBytes(new Uint8Array([0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  const totalObjects = 4 + pages.length * 3;
  const offsets = new Array(totalObjects + 1).fill(0);

  const startObj = (id) => {
    offsets[id] = byteOffset;
    pushText(`${id} 0 obj\n`);
  };
  const endObj = () => {
    pushText('endobj\n');
  };

  // Obj 1: Catalog
  startObj(1);
  pushText('<< /Type /Catalog /Pages 2 0 R >>\n');
  endObj();

  // Obj 2: Pages
  const pageObjIds = pages.map((_, i) => 5 + i * 3 + 2);
  startObj(2);
  pushText(
    `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pages.length} >>\n`
  );
  endObj();

  // Obj 3: Standard Helvetica Font
  startObj(3);
  pushText('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\n');
  endObj();

  // Obj 4: Document Info (guard against NaN / Invalid Date timestamps)
  let d = new Date(meta.createdAt ?? Date.now());
  if (Number.isNaN(d.getTime())) {
    d = new Date();
  }
  const pad = (n) => String(n).padStart(2, '0');
  const pdfDate =
    `D:${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;

  const scrubMeta = meta.scrubMetadata !== false;
  const rawDocTitle = meta.title || 'DOMScrub Capture';
  const safeDocTitle = (scrubMeta ? sanitizeMetadataText(rawDocTitle) : rawDocTitle).trim() || 'DOMScrub Capture';

  startObj(4);
  pushText(
    `<< /Title (${escapePdfString(safeDocTitle)}) ` +
      `/Creator (DOMScrub Offline Browser Extension) ` +
      `/Producer (DOMScrub Pure-JS Smart PDF Writer) ` +
      `/CreationDate (${pdfDate}) >>\n`
  );
  endObj();

  // Per-page objects
  for (let i = 0; i < pages.length; i++) {
    const p = pages[i];
    const imgObjId = 5 + i * 3;
    const contentObjId = imgObjId + 1;
    const pageObjId = imgObjId + 2;

    startObj(imgObjId);
    pushText(
      `<< /Type /XObject /Subtype /Image /Width ${Math.round(p.imgWidth)} /Height ${Math.round(p.imgHeight)} ` +
        `/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${p.jpegBytes.length} >>\n` +
        `stream\n`
    );
    pushBytes(p.jpegBytes);
    pushText('\nendstream\n');
    endObj();

    const commands = [];
    commands.push('q');
    commands.push(
      `${p.drawW.toFixed(2)} 0 0 ${p.drawH.toFixed(2)} ${p.drawX.toFixed(2)} ${p.drawY.toFixed(2)} cm`
    );
    commands.push('/Im0 Do');
    commands.push('Q');

    const safeHeader = p.headerText
      ? scrubMeta
        ? sanitizeMetadataText(p.headerText)
        : p.headerText
      : '';
    if (safeHeader) {
      const yTop = p.pageHeightPt - 15;
      commands.push('BT');
      commands.push('/F1 8 Tf');
      commands.push('0.42 0.45 0.50 rg');
      commands.push(`1 0 0 1 ${Math.max(16, p.drawX).toFixed(2)} ${yTop.toFixed(2)} Tm`);
      commands.push(`(${escapePdfString(safeHeader)}) Tj`);
      commands.push('ET');
    }

    const safeFooterLeft = p.footerLeft
      ? scrubMeta
        ? sanitizeMetadataUrl(p.footerLeft)
        : p.footerLeft
      : '';
    if (safeFooterLeft) {
      commands.push('BT');
      commands.push('/F1 8 Tf');
      commands.push('0.42 0.45 0.50 rg');
      commands.push(`1 0 0 1 ${Math.max(16, p.drawX).toFixed(2)} 10 Tm`);
      commands.push(`(${escapePdfString(safeFooterLeft)}) Tj`);
      commands.push('ET');
    }

    if (p.footerRight) {
      const approxTextW = p.footerRight.length * 4.4;
      const rightX = Math.max(16, p.pageWidthPt - Math.max(16, p.drawX) - approxTextW);
      commands.push('BT');
      commands.push('/F1 8 Tf');
      commands.push('0.42 0.45 0.50 rg');
      commands.push(`1 0 0 1 ${rightX.toFixed(2)} 10 Tm`);
      commands.push(`(${escapePdfString(p.footerRight)}) Tj`);
      commands.push('ET');
    }

    const streamBytes = encoder.encode(commands.join('\n') + '\n');
    startObj(contentObjId);
    pushText(`<< /Length ${streamBytes.length} >>\nstream\n`);
    pushBytes(streamBytes);
    pushText('endstream\n');
    endObj();

    startObj(pageObjId);
    pushText(
      `<< /Type /Page /Parent 2 0 R ` +
        `/MediaBox [0 0 ${p.pageWidthPt.toFixed(2)} ${p.pageHeightPt.toFixed(2)}] ` +
        `/Resources << /XObject << /Im0 ${imgObjId} 0 R >> /Font << /F1 3 0 R >> >> ` +
        `/Contents ${contentObjId} 0 R >>\n`
    );
    endObj();
  }

  const xrefOffset = byteOffset;
  pushText(`xref\n0 ${totalObjects + 1}\n`);
  pushText('0000000000 65535 f \n');
  for (let id = 1; id <= totalObjects; id++) {
    const padded = String(offsets[id]).padStart(10, '0');
    pushText(`${padded} 00000 n \n`);
  }

  pushText(
    `trailer\n<< /Size ${totalObjects + 1} /Root 1 0 R /Info 4 0 R >>\n` +
      `startxref\n${xrefOffset}\n%%EOF\n`
  );

  const out = new Uint8Array(byteOffset);
  let pos = 0;
  for (const chunk of chunks) {
    out.set(chunk, pos);
    pos += chunk.length;
  }
  return out;
}

/**
 * Preview how many PDF pages a canvas will produce with the selected PDF options.
 */
export function estimatePdfPageCount(imgWidth, imgHeight, options = {}) {
  const layout = options.layout || 'a4';
  if (layout === 'continuous') return 1;

  const base = PAGE_SIZES_PT[layout] || PAGE_SIZES_PT.a4;
  const landscape = options.orientation === 'landscape';
  const pageW = landscape ? base.height : base.width;
  const pageH = landscape ? base.width : base.height;
  const margin = Number(options.marginPt ?? 24);
  const headerFooterExtra = options.includeHeaderFooter ? 16 : 0;

  const contentW = Math.max(40, pageW - margin * 2);
  const contentH = Math.max(40, pageH - Math.max(margin, headerFooterExtra) * 2);
  const pxPerPt = imgWidth / contentW;
  const slicePxH = Math.max(100, contentH * pxPerPt);

  return Math.max(1, Math.ceil(imgHeight / slicePxH));
}

/**
 * Export an HTMLCanvasElement to a local PDF Blob.
 */
export async function exportCanvasToPdf(sourceCanvas, options = {}) {
  const layout = options.layout || 'continuous';
  const orientation = options.orientation || 'portrait';
  const marginPt = Number(options.marginPt ?? (layout === 'continuous' ? 0 : 24));
  const smartBreaks = options.smartBreaks !== false;
  const includeHeaderFooter = Boolean(options.includeHeaderFooter);
  const jpegQuality = Number(options.jpegQuality ?? 0.92);
  const scrubMeta = options.scrubMetadata !== false;
  const rawTitle = options.title || 'DOMScrub Capture';
  const rawUrl = options.url || '';
  const title = (scrubMeta ? sanitizeMetadataText(rawTitle) : rawTitle).trim() || 'DOMScrub Capture';
  const url = rawUrl ? (scrubMeta ? sanitizeMetadataUrl(rawUrl) : rawUrl) : '';
  const createdAt = options.createdAt || Date.now();

  const imgW = sourceCanvas.width;
  const imgH = sourceCanvas.height;

  const canvasSliceToJpeg = async (sy, sh) => {
    const sliceCanvas = document.createElement('canvas');
    sliceCanvas.width = imgW;
    sliceCanvas.height = sh;
    const sctx = sliceCanvas.getContext('2d', { alpha: false });
    sctx.fillStyle = '#ffffff';
    sctx.fillRect(0, 0, imgW, sh);
    sctx.drawImage(sourceCanvas, 0, sy, imgW, sh, 0, 0, imgW, sh);
    const blob = await new Promise((resolve, reject) => {
      sliceCanvas.toBlob(
        (b) => (b ? resolve(b) : reject(new Error('Failed to encode PDF page image'))),
        'image/jpeg',
        jpegQuality
      );
    });
    return blobToUint8Array(blob);
  };

  const truncate = (str, max) => (str.length > max ? str.slice(0, max - 3) + '...' : str);
  const footerDate = formatTimestamp(createdAt);

  if (layout === 'continuous') {
    const headerExtra = includeHeaderFooter ? 24 : 0;
    const footerExtra = includeHeaderFooter ? 22 : 0;
    const topPad = Math.max(marginPt, headerExtra);
    const bottomPad = Math.max(marginPt, footerExtra);

    let drawW = 595.28 - marginPt * 2;
    let drawH = (imgH / imgW) * drawW;

    const maxDrawH = MAX_PDF_PAGE_PT - topPad - bottomPad;
    if (drawH > maxDrawH) {
      const shrink = maxDrawH / drawH;
      drawH = maxDrawH;
      drawW *= shrink;
    }

    const pageW = drawW + marginPt * 2;
    const pageH = drawH + topPad + bottomPad;

    const jpegBytes = await canvasSliceToJpeg(0, imgH);
    const pdfBytes = buildPdfFromJpegs(
      [
        {
          jpegBytes,
          imgWidth: imgW,
          imgHeight: imgH,
          pageWidthPt: pageW,
          pageHeightPt: pageH,
          drawX: marginPt,
          drawY: bottomPad,
          drawW,
          drawH,
          headerText: includeHeaderFooter ? truncate(title, 90) : '',
          footerLeft: includeHeaderFooter ? truncate(url || 'Local capture', 75) : '',
          footerRight: includeHeaderFooter ? footerDate : ''
        }
      ],
      { title, createdAt, scrubMetadata: scrubMeta }
    );

    return {
      blob: new Blob([pdfBytes], { type: 'application/pdf' }),
      pageCount: 1
    };
  }

  const base = PAGE_SIZES_PT[layout] || PAGE_SIZES_PT.a4;
  const isLandscape = orientation === 'landscape';
  const pageW = isLandscape ? base.height : base.width;
  const pageH = isLandscape ? base.width : base.height;

  const topPad = Math.max(marginPt, includeHeaderFooter ? 26 : 0);
  const bottomPad = Math.max(marginPt, includeHeaderFooter ? 24 : 0);
  const sidePad = marginPt;

  const contentW = Math.max(40, pageW - sidePad * 2);
  const contentH = Math.max(40, pageH - topPad - bottomPad);

  const pxPerPt = imgW / contentW;
  const targetSlicePxH = Math.floor(contentH * pxPerPt);

  let slices;
  if (smartBreaks && imgH > targetSlicePxH) {
    const sctx = sourceCanvas.getContext('2d', { willReadFrequently: true });
    const imgData = sctx.getImageData(0, 0, imgW, imgH);
    slices = computeSmartPageSlices(imgData.data, imgW, imgH, targetSlicePxH);
  } else {
    slices = computeFixedPageSlices(imgH, targetSlicePxH);
  }

  const pdfPages = [];
  for (let i = 0; i < slices.length; i++) {
    const { startY, endY } = slices[i];
    const sh = Math.max(1, endY - startY);
    const jpegBytes = await canvasSliceToJpeg(startY, sh);
    const rawDrawH = sh / pxPerPt;
    const fitScale = rawDrawH > contentH ? contentH / rawDrawH : 1;
    const drawW = contentW * fitScale;
    const drawH = rawDrawH * fitScale;
    const drawX = sidePad + (contentW - drawW) / 2;
    const drawY = pageH - topPad - drawH;

    pdfPages.push({
      jpegBytes,
      imgWidth: imgW,
      imgHeight: sh,
      pageWidthPt: pageW,
      pageHeightPt: pageH,
      drawX,
      drawY,
      drawW,
      drawH,
      headerText: includeHeaderFooter ? truncate(title, 78) : '',
      footerLeft: includeHeaderFooter ? truncate(url || footerDate, 68) : '',
      footerRight: includeHeaderFooter ? `Page ${i + 1} of ${slices.length}  |  ${footerDate}` : ''
    });
  }

  const pdfBytes = buildPdfFromJpegs(pdfPages, { title, createdAt, scrubMetadata: scrubMeta });
  return {
    blob: new Blob([pdfBytes], { type: 'application/pdf' }),
    pageCount: pdfPages.length
  };
}
