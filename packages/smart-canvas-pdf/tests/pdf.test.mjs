import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

import {
  MAX_PDF_PAGE_PT,
  PAPER_SIZES,
  buildPdfFromImages,
  buildPdfFromJpegs,
  canvasToSmartPdf,
  computeFixedPageSlices,
  computeSmartPageSlices,
  encodeRgbaToFlateRgb,
  escapePdfString,
  estimatePdfPageCount,
  parseJpegDimensions,
  resolvePaperSize,
  sanitizePdfMetadataText,
  sanitizePdfUrl
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');

/**
 * Construct a spec-valid binary JPEG frame containing SOI, APP0 JFIF, DQT, DHT (0xFFC4),
 * SOF0/SOF2 frame header with exact dimensions and components, SOS, and EOI.
 *
 * @param {number} width
 * @param {number} height
 * @param {{ components?: 1 | 3 | 4, progressive?: boolean, padFillBytes?: boolean }} [opts]
 * @returns {Uint8Array}
 */
function makeSyntheticJpeg(width, height, opts = {}) {
  const components = opts.components ?? 3;
  const sofMarker = opts.progressive ? 0xc2 : 0xc0;

  const bytes = [
    // SOI
    0xff, 0xd8,
    // APP0 (JFIF stub, length = 16)
    0xff, 0xe0, 0x00, 0x10,
    0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x48, 0x00, 0x48, 0x00, 0x00,
    // DHT (0xFFC4 Huffman stub, length = 5) to ensure parser never confuses 0xFFC4 with SOF!
    0xff, 0xc4, 0x00, 0x05, 0x00, 0x00, 0x00
  ];

  if (opts.padFillBytes) {
    // Spec-legal repeated 0xFF fill bytes before marker
    bytes.push(0xff, 0xff, 0xff);
  }

  const sofLen = 8 + components * 3;
  bytes.push(
    0xff,
    sofMarker,
    (sofLen >> 8) & 0xff,
    sofLen & 0xff,
    0x08, // 8 bits per component
    (height >> 8) & 0xff,
    height & 0xff,
    (width >> 8) & 0xff,
    width & 0xff,
    components
  );

  for (let c = 1; c <= components; c += 1) {
    bytes.push(c, 0x11, 0x00);
  }

  // Minimal SOS + 2 entropy bytes + EOI
  bytes.push(0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x7f, 0x00, 0xff, 0xd9);
  return new Uint8Array(bytes);
}

/**
 * Decode a Uint8Array as 1-byte Latin-1 string so character indices equal raw byte offsets 1:1.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToLatin1(bytes) {
  return Buffer.from(bytes).toString('latin1');
}

/**
 * Assert that a generated PDF 1.4 Uint8Array has valid header, trailer, 20-byte xref lines,
 * and exact byte-offset alignment for every indirect object in the document.
 *
 * @param {Uint8Array} pdfBytes
 * @param {number} expectedPageCount
 */
function assertPdfBinaryIntegrity(pdfBytes, expectedPageCount) {
  assert.ok(pdfBytes instanceof Uint8Array, 'PDF output must be a Uint8Array');
  const raw = bytesToLatin1(pdfBytes);

  // Header + binary marker
  assert.ok(raw.startsWith('%PDF-1.4\n'), 'Must start with %PDF-1.4\\n');
  assert.deepEqual(
    [...pdfBytes.subarray(9, 15)],
    [0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a],
    'Must include PDF 1.4 high-bit binary comment line immediately after header'
  );
  assert.ok(raw.endsWith('%%EOF\n'), 'Must terminate with %%EOF\\n');

  // Verify page count in Pages root object
  assert.ok(
    raw.includes(`/Count ${expectedPageCount}`),
    `Expected /Count ${expectedPageCount} in /Pages object`
  );

  // Locate startxref and verify exact byte offset of 'xref\n'
  const startXrefMatch = /startxref\n(\d+)\n%%EOF\n$/.exec(raw);
  assert.ok(startXrefMatch, 'Must end with startxref offset and %%EOF');
  const xrefByteOffset = Number(startXrefMatch[1]);
  assert.equal(
    raw.slice(xrefByteOffset, xrefByteOffset + 5),
    'xref\n',
    'startxref must point to exact byte offset of xref table'
  );

  const trailerPos = raw.indexOf('trailer\n', xrefByteOffset);
  assert.ok(trailerPos > xrefByteOffset, 'trailer must follow xref table');

  const xrefBlock = raw.slice(xrefByteOffset, trailerPos);
  const lines = xrefBlock.split('\n').filter((line) => line.length > 0);
  const expectedTotalObjects = 4 + expectedPageCount * 3;
  assert.equal(lines[0], `xref`);
  assert.equal(lines[1], `0 ${expectedTotalObjects + 1}`);

  const entries = lines.slice(2);
  assert.equal(entries.length, expectedTotalObjects + 1);
  assert.equal(entries[0] + '\n', '0000000000 65535 f \n');
  assert.equal((entries[0] + '\n').length, 20, 'Free xref entry must be strictly 20 bytes');

  for (let objId = 1; objId <= expectedTotalObjects; objId += 1) {
    const entryWithLf = entries[objId] + '\n';
    assert.equal(entryWithLf.length, 20, `xref entry ${objId} must be strictly 20 bytes`);
    assert.match(entryWithLf, /^\d{10} 00000 n \n$/);

    const objOffset = Number(entryWithLf.slice(0, 10));
    const expectedHeader = `${objId} 0 obj\n`;
    const actualAtOffset = bytesToLatin1(
      pdfBytes.subarray(objOffset, objOffset + expectedHeader.length)
    );
    assert.equal(
      actualAtOffset,
      expectedHeader,
      `xref byte offset ${objOffset} for object ${objId} must match exact "${objId} 0 obj" position in Uint8Array`
    );
  }
}

test('1. buildPdfFromJpegs writes valid %PDF-1.4 header, /DCTDecode streams, exact xref offsets, and %%EOF', () => {
  const jpeg1 = makeSyntheticJpeg(1200, 1600);
  const jpeg2 = makeSyntheticJpeg(1200, 950);

  const pdfBytes = buildPdfFromJpegs([jpeg1, jpeg2], {
    paper: 'a4',
    orientation: 'portrait',
    marginPt: 24,
    headerFooter: true,
    title: 'Production Audit Report',
    url: 'https://domscrub.com/docs/',
    createdAt: Date.UTC(2026, 11, 16, 12, 30, 0)
  });

  assertPdfBinaryIntegrity(pdfBytes, 2);

  const raw = bytesToLatin1(pdfBytes);
  assert.ok(raw.includes('/Filter /DCTDecode'));
  assert.ok(raw.includes('/ColorSpace /DeviceRGB'));
  assert.ok(raw.includes('/BaseFont /Helvetica /Encoding /WinAnsiEncoding'));
  assert.ok(raw.includes('(Page 1 of 2  |  2026-12-16 12:30 UTC) Tj'));
  assert.ok(raw.includes('(Page 2 of 2  |  2026-12-16 12:30 UTC) Tj'));
});

test('2. computeSmartPageSlices finds synthetic white gaps between dark text bands instead of slicing mid-band', () => {
  const width = 160;
  const height = 1400;
  const rgba = new Uint8Array(width * height * 4);
  rgba.fill(255);

  // Paint dense horizontal dark text bands every 36px: 22px dark glyphs + 14px clean white line gap.
  // Verify where nominal 500 lands: 500 % 36 = 32 -> Wait: let us place explicit bands straddling y=500 and y=1000!
  const paintTextBand = (yStart, yEnd) => {
    for (let y = yStart; y <= yEnd; y += 1) {
      for (let x = 12; x < width - 12; x += 1) {
        const idx = (y * width + x) * 4;
        const ink = x % 5 < 3 ? 18 : 245;
        rgba[idx] = ink;
        rgba[idx + 1] = ink;
        rgba[idx + 2] = ink;
        rgba[idx + 3] = 255;
      }
    }
  };

  // Populate realistic paragraphs with bands explicitly straddling nominal break 500 and second break ~970..1000
  const textBands = [
    [40, 65],
    [80, 105],
    [435, 462], // Band A above break 1
    // Clean white gap at 463..479!
    [480, 518], // Band B straddling nominal y=500! Fixed pagination would slice right through Band B.
    [532, 560],
    [910, 938], // Band C above break 2
    // Clean white gap at 939..954!
    [955, 995], // Band D straddling nominal break 2 (~471 + 500 = 971)!
    [1010, 1040]
  ];

  for (const [y0, y1] of textBands) {
    paintTextBand(y0, y1);
  }

  const slices = computeSmartPageSlices({
    width,
    height,
    targetSliceHeight: 500,
    searchWindowRatio: 0.14,
    orphanThresholdRatio: 0.04,
    getRgbaRow: (y) => rgba.subarray(y * width * 4, (y + 1) * width * 4)
  });

  assert.equal(slices.length, 3);
  assert.ok(
    slices[0].endY >= 464 && slices[0].endY <= 478,
    `Break 1 must land inside white gap [463..479], got ${slices[0].endY}`
  );
  assert.ok(
    slices[1].endY >= 940 && slices[1].endY <= 953,
    `Break 2 must land inside white gap [939..954], got ${slices[1].endY}`
  );
  assert.equal(slices[0].startY, 0);
  assert.equal(slices[1].startY, slices[0].endY);
  assert.equal(slices[2].startY, slices[1].endY);
  assert.equal(slices[2].endY, height);
});

test('3. computeSmartPageSlices avoids slicing on a 1px horizontal table border and prefers adjacent whitespace padding', () => {
  const width = 120;
  const height = 1000;
  const rgba = new Uint8Array(width * height * 4);
  rgba.fill(255);

  // Put dark text straddling 492..510 so 500 is blocked
  for (let y = 492; y <= 510; y += 1) {
    for (let x = 8; x < width - 8; x += 1) {
      const idx = (y * width + x) * 4;
      const v = x % 4 < 2 ? 25 : 240;
      rgba[idx] = v;
      rgba[idx + 1] = v;
      rgba[idx + 2] = v;
    }
  }

  // Put a solid full-width 1px dark horizontal border at y = 488 (0 horizontal variance, high vertical edge!)
  // while clean white table cell padding exists at y = 476..486.
  for (let x = 0; x < width; x += 1) {
    const idx = (488 * width + x) * 4;
    rgba[idx] = 30;
    rgba[idx + 1] = 30;
    rgba[idx + 2] = 30;
  }

  const slices = computeSmartPageSlices({
    width,
    height,
    targetSliceHeight: 500,
    searchWindowRatio: 0.1,
    getRgbaRow: (y) => rgba.subarray(y * width * 4, (y + 1) * width * 4)
  });

  assert.equal(slices.length, 2);
  assert.notEqual(slices[0].endY, 488, 'Must not cut directly on the 1px dark table border');
  assert.ok(
    slices[0].endY >= 476 && slices[0].endY <= 486,
    `Expected break in clean padding [476..486], got ${slices[0].endY}`
  );
});

test('4. computeSmartPageSlices distance penalty selects the clean gap closest to targetSliceHeight', () => {
  const width = 100;
  const height = 1000;
  const rgba = new Uint8Array(width * height * 4);

  // Fill everything with alternating pattern first
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (y * width + x) * 4;
      const v = x % 2 === 0 ? 15 : 235;
      rgba[idx] = v;
      rgba[idx + 1] = v;
      rgba[idx + 2] = v;
      rgba[idx + 3] = 255;
    }
  }

  // Carve two equally clean 8px white gaps inside the 15% search window [425..500]:
  // Earlier gap at 432..439 and closer gap at 482..489.
  for (const [g0, g1] of [
    [432, 439],
    [482, 489]
  ]) {
    for (let y = g0; y <= g1; y += 1) {
      rgba.fill(255, y * width * 4, (y + 1) * width * 4);
    }
  }

  const slices = computeSmartPageSlices({
    width,
    height,
    targetSliceHeight: 500,
    searchWindowRatio: 0.15,
    getRgbaRow: (y) => rgba.subarray(y * width * 4, (y + 1) * width * 4)
  });

  assert.equal(slices.length, 2);
  assert.ok(
    slices[0].endY >= 482 && slices[0].endY <= 489,
    `Distance penalty should choose closer gap [482..489] over [432..439], got ${slices[0].endY}`
  );
});

test('5. Orphan-tail absorption merges <= 4% trailing remainders and splits > 4% remainders', () => {
  const width = 64;
  const makeWhiteGetter = () => () => new Uint8Array(width * 4).fill(255);

  // 1038px with target 1000px (3.8% tail <= 4%) -> absorbed into 1 single page
  const singleAbsorbed = computeSmartPageSlices({
    width,
    height: 1038,
    targetSliceHeight: 1000,
    orphanThresholdRatio: 0.04,
    getRgbaRow: makeWhiteGetter()
  });
  assert.equal(singleAbsorbed.length, 1);
  assert.equal(singleAbsorbed[0].height, 1038);

  // 2035px with target 1000px (2 pages + 3.5% tail <= 4%) -> absorbed into 2 pages, never 3
  const twoPageAbsorbed = computeSmartPageSlices({
    width,
    height: 2035,
    targetSliceHeight: 1000,
    orphanThresholdRatio: 0.04,
    getRgbaRow: makeWhiteGetter()
  });
  assert.equal(twoPageAbsorbed.length, 2);
  assert.equal(twoPageAbsorbed[1].endY, 2035);

  // 1120px with target 1000px (12% tail > 4%) -> properly paginated into 2 pages
  const twoPageNormal = computeSmartPageSlices({
    width,
    height: 1120,
    targetSliceHeight: 1000,
    orphanThresholdRatio: 0.04,
    getRgbaRow: makeWhiteGetter()
  });
  assert.equal(twoPageNormal.length, 2);
  assert.equal(twoPageNormal[0].endY, 1000);
  assert.equal(twoPageNormal[1].startY, 1000);
  assert.equal(twoPageNormal[1].endY, 1120);
});

test('6. PAPER_SIZES and buildPdfFromJpegs support A4, Letter, Legal in Portrait & Landscape', () => {
  assert.equal(PAPER_SIZES.a4.width, 595.28);
  assert.equal(PAPER_SIZES.a4.height, 841.89);
  assert.equal(PAPER_SIZES.letter.width, 612);
  assert.equal(PAPER_SIZES.letter.height, 792);
  assert.equal(PAPER_SIZES.legal.width, 612);
  assert.equal(PAPER_SIZES.legal.height, 1008);
  assert.equal(PAPER_SIZES.single.continuous, true);
  assert.equal(MAX_PDF_PAGE_PT, 14000);

  const jpeg = makeSyntheticJpeg(1000, 800);

  const a4Portrait = bytesToLatin1(buildPdfFromJpegs([jpeg], { paper: 'a4', orientation: 'portrait' }));
  assert.ok(a4Portrait.includes('/MediaBox [0 0 595.28 841.89]'));

  const a4Landscape = bytesToLatin1(buildPdfFromJpegs([jpeg], { paper: 'a4', orientation: 'landscape' }));
  assert.ok(a4Landscape.includes('/MediaBox [0 0 841.89 595.28]'));

  const letterPortrait = bytesToLatin1(buildPdfFromJpegs([jpeg], { paper: 'letter', orientation: 'portrait' }));
  assert.ok(letterPortrait.includes('/MediaBox [0 0 612.00 792.00]'));

  const letterLandscape = bytesToLatin1(buildPdfFromJpegs([jpeg], { paper: 'letter', orientation: 'landscape' }));
  assert.ok(letterLandscape.includes('/MediaBox [0 0 792.00 612.00]'));

  const legalLandscape = bytesToLatin1(buildPdfFromJpegs([jpeg], { paper: 'legal', orientation: 'landscape' }));
  assert.ok(legalLandscape.includes('/MediaBox [0 0 1008.00 612.00]'));

  assert.throws(() => resolvePaperSize(/** @type {any} */ ('tabloid')), RangeError);
  assert.throws(() => resolvePaperSize('a4', /** @type {any} */ ('diagonal')), RangeError);
});

test('7. Single continuous page mode scales tall captures cleanly and enforces 14,000pt PDF spec ceiling', () => {
  // Moderate tall image: 1000x3000 on 595.28pt width with 0 margin -> height = 1785.84pt
  const normalTallJpeg = makeSyntheticJpeg(1000, 3000);
  const normalPdf = buildPdfFromJpegs([normalTallJpeg], { paper: 'single', marginPt: 0 });
  assertPdfBinaryIntegrity(normalPdf, 1);
  const normalRaw = bytesToLatin1(normalPdf);
  assert.ok(normalRaw.includes('/MediaBox [0 0 595.28 1785.84]'));

  // Extreme tall image: 1000x40000 -> unscaled would be 23,811pt (> 14,000pt limit), must clamp to 14,000.00pt
  const ultraTallJpeg = makeSyntheticJpeg(1000, 40000);
  const clampedPdf = buildPdfFromJpegs([ultraTallJpeg], {
    paper: 'single',
    marginPt: 16,
    headerFooter: true,
    title: 'Ultra Tall Capture'
  });
  assertPdfBinaryIntegrity(clampedPdf, 1);

  const clampedRaw = bytesToLatin1(clampedPdf);
  const mediaMatch = /\/MediaBox \[0 0 ([\d.]+) ([\d.]+)\]/.exec(clampedRaw);
  assert.ok(mediaMatch, 'Must contain MediaBox');
  const pageW = Number(mediaMatch[1]);
  const pageH = Number(mediaMatch[2]);
  assert.ok(pageH <= MAX_PDF_PAGE_PT, `Expected pageHeightPt <= 14000, got ${pageH}`);
  assert.equal(pageH, 14000);
  assert.ok(pageW > 300 && pageW < 595.28, `Expected proportional width shrink, got ${pageW}`);
});

test('8. WinAnsi escaping handles parentheses, backslashes, Nordic Latin-1, Euro/TM, and Unicode safely without xref drift', () => {
  const escaped = escapePdfString('Invoice (2026)\\Q4\nTöölö €95™ 🚀');
  assert.equal(escaped, 'Invoice \\(2026\\)\\\\Q4 T\\366\\366l\\366 \\20095\\231 ?');

  const jpeg = makeSyntheticJpeg(800, 600);
  const pdfBytes = buildPdfFromJpegs(
    [
      {
        jpegBytes: jpeg,
        headerText: 'Helsinki (Töölö) \\ Receipt €120™',
        footerLeft: 'https://domscrub.com/?q=(a\\b)',
        footerRight: 'Åland • Page 1 🚀'
      }
    ],
    {
      title: 'Ääkköset & (Parentheses) \\ Euro €',
      creator: 'Gurseet Singh (smart-canvas-pdf)'
    }
  );

  // Critical: even with non-ASCII WinAnsi & emojis in metadata and content streams,
  // every single xref byte offset must remain 100% exact!
  assertPdfBinaryIntegrity(pdfBytes, 1);
  const raw = bytesToLatin1(pdfBytes);
  assert.ok(raw.includes('\\366\\366'), 'Must contain WinAnsi octal escapes for ö');
  assert.ok(raw.includes('\\200120\\231'), 'Must contain WinAnsi octal escapes for € and ™');
});

test('9. parseJpegDimensions parses Baseline SOF0, Progressive SOF2, Grayscale, RGB, and CMYK accurately', () => {
  const rgbSof0 = parseJpegDimensions(makeSyntheticJpeg(1920, 1080, { components: 3, progressive: false }));
  assert.equal(rgbSof0.width, 1920);
  assert.equal(rgbSof0.height, 1080);
  assert.equal(rgbSof0.components, 3);
  assert.equal(rgbSof0.colorSpace, 'DeviceRGB');
  assert.equal(rgbSof0.progressive, false);
  assert.equal(rgbSof0.sofMarker, 0xc0);

  const graySof2 = parseJpegDimensions(
    makeSyntheticJpeg(640, 480, { components: 1, progressive: true, padFillBytes: true })
  );
  assert.equal(graySof2.width, 640);
  assert.equal(graySof2.height, 480);
  assert.equal(graySof2.components, 1);
  assert.equal(graySof2.colorSpace, 'DeviceGray');
  assert.equal(graySof2.progressive, true);
  assert.equal(graySof2.sofMarker, 0xc2);

  const cmyk = parseJpegDimensions(makeSyntheticJpeg(400, 300, { components: 4 }).buffer);
  assert.equal(cmyk.components, 4);
  assert.equal(cmyk.colorSpace, 'DeviceCMYK');
});

test('10. parseJpegDimensions and buildPdfFromJpegs reject malformed or non-JPEG byte streams cleanly', () => {
  // PNG signature bytes instead of JPEG
  const pngHeader = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.throws(() => parseJpegDimensions(pngHeader), /missing SOI/i);
  assert.throws(() => buildPdfFromJpegs([pngHeader]), /missing SOI/i);

  // SOI followed directly by EOI without any SOF header
  const noSof = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
  assert.throws(() => parseJpegDimensions(noSof), /without an SOF/i);

  // SOI followed by SOS before SOF
  const sosBeforeSof = new Uint8Array([0xff, 0xd8, 0xff, 0xda, 0x00, 0x04, 0x00, 0x00]);
  assert.throws(() => parseJpegDimensions(sosBeforeSof), /SOS.*before an SOF/i);

  // Truncated segment length exceeding buffer bounds
  const truncatedSeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0xff, 0x01, 0x02]);
  assert.throws(() => parseJpegDimensions(truncatedSeg), /exceeds buffer bounds/i);

  // Zero width in SOF0 header
  const zeroWidthSof = new Uint8Array([
    0xff, 0xd8,
    0xff, 0xc0, 0x00, 0x11, 0x08, 0x01, 0x00, 0x00, 0x00, 0x03,
    0x01, 0x11, 0x00, 0x02, 0x11, 0x00, 0x03, 0x11, 0x00,
    0xff, 0xd9
  ]);
  assert.throws(() => parseJpegDimensions(zeroWidthSof), /non-positive dimensions/i);

  // Invalid component count (2 components)
  const invalidCompSof = new Uint8Array([
    0xff, 0xd8,
    0xff, 0xc0, 0x00, 0x0e, 0x08, 0x00, 0x64, 0x00, 0x64, 0x02,
    0x01, 0x11, 0x00, 0x02, 0x11, 0x00,
    0xff, 0xd9
  ]);
  assert.throws(() => parseJpegDimensions(invalidCompSof), /unsupported color component count/i);

  // Empty pages array
  assert.throws(() => buildPdfFromJpegs([]), /non-empty array/i);
});

test('11. canvasToSmartPdf paginates a mock canvas via strip-cached getImageData and returns valid PDF Uint8Array', async () => {
  const width = 400;
  const height = 1600;
  const backingRgba = new Uint8ClampedArray(width * height * 4);
  backingRgba.fill(255);

  // For A4 portrait (595.28 x 841.89) with marginPt=24:
  // contentW = 547.28, contentH = 793.89, pxPerPt = 400 / 547.28 = 0.730887
  // targetSliceHeight = floor(793.89 * 0.730887) = 580px.
  // Place a dark text band straddling y=580 (rows 570..595) and clean whitespace at 550..569!
  for (let y = 570; y <= 595; y += 1) {
    for (let x = 20; x < width - 20; x += 1) {
      const idx = (y * width + x) * 4;
      const ink = x % 4 < 2 ? 10 : 240;
      backingRgba[idx] = ink;
      backingRgba[idx + 1] = ink;
      backingRgba[idx + 2] = ink;
    }
  }

  let rowsReadViaGetImageData = 0;
  const drawnSlices = [];

  const mockSourceCanvas = {
    width,
    height,
    getContext(type) {
      assert.equal(type, '2d');
      return {
        getImageData(sx, sy, sw, sh) {
          assert.equal(sx, 0);
          assert.equal(sw, width);
          rowsReadViaGetImageData += sh;
          const sub = backingRgba.slice(sy * width * 4, (sy + sh) * width * 4);
          return { data: sub, width: sw, height: sh };
        }
      };
    }
  };

  const createMockScratchCanvas = (w, h) => ({
    width: w,
    height: h,
    getContext() {
      return {
        fillStyle: '#ffffff',
        fillRect() {},
        drawImage(_src, _sx, sy, _sw, sh) {
          drawnSlices.push({ startY: sy, height: sh });
        }
      };
    },
    async convertToBlob() {
      const jpeg = makeSyntheticJpeg(w, h);
      return new Blob([jpeg], { type: 'image/jpeg' });
    }
  });

  const pdfBytes = await canvasToSmartPdf(mockSourceCanvas, {
    paper: 'a4',
    orientation: 'portrait',
    marginPt: 24,
    smartBreaks: true,
    headerFooter: true,
    title: 'Mock Canvas Smart Break Test',
    url: 'https://domscrub.com/playground/',
    createCanvas: createMockScratchCanvas
  });

  assertPdfBinaryIntegrity(pdfBytes, drawnSlices.length);
  assert.equal(drawnSlices.length, 3);
  // First slice must have broken inside the clean gap <= 569 instead of slicing 570..595
  assert.ok(
    drawnSlices[0].height >= 540 && drawnSlices[0].height <= 569,
    `Expected first canvas slice to break before dark band at 570, got ${drawnSlices[0].height}`
  );
  // Strip cache must only inspect candidate break neighborhoods rather than reading all 1600 rows
  assert.ok(
    rowsReadViaGetImageData < height * 0.5,
    `Expected strip-cached getImageData to read < 50% of canvas rows, read ${rowsReadViaGetImageData}/${height}`
  );
});

test('12. estimatePdfPageCount and computeFixedPageSlices match expected single and multi-page counts', () => {
  assert.equal(estimatePdfPageCount(1200, 5000, { paper: 'single' }), 1);
  assert.equal(estimatePdfPageCount(1200, 5000, { layout: 'continuous' }), 1);
  assert.ok(estimatePdfPageCount(1200, 4000, { paper: 'a4', orientation: 'portrait' }) >= 2);
  assert.ok(
    estimatePdfPageCount(1200, 4000, { paper: 'a4', orientation: 'landscape' }) >
      estimatePdfPageCount(1200, 4000, { paper: 'a4', orientation: 'portrait' }),
    'Landscape pages have shorter vertical height per page and therefore produce more slices for the same width-fitted image'
  );

  const fixed = computeFixedPageSlices(1500, 500, 0.04);
  assert.equal(fixed.length, 3);
  assert.deepEqual(
    fixed.map((s) => [s.startY, s.endY]),
    [
      [0, 500],
      [500, 1000],
      [1000, 1500]
    ]
  );
});

test('13. Package manifest is GitHub Dependency Graph compliant and all package prose contains zero forbidden dashes', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'smart-canvas-pdf');
  assert.equal(pkg.private, undefined, 'package.json MUST omit "private": true for GitHub Dependency Graph');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.dependencies, undefined, 'Must have zero runtime dependencies');
  assert.deepEqual(pkg.repository, {
    type: 'git',
    url: 'git+https://github.com/gurseetsinghahuja/domscrub.git',
    directory: 'packages/smart-canvas-pdf'
  });

  const filesToAudit = ['README.md', 'LICENSE', 'package.json', 'src/index.mjs', 'src/index.d.ts'];
  for (const rel of filesToAudit) {
    const content = fs.readFileSync(path.join(PKG_ROOT, rel), 'utf8');
    assert.equal(
      content.includes('\u2014'),
      false,
      `Forbidden em dash (U+2014) found in ${rel}`
    );
    assert.equal(
      content.includes('\u2013'),
      false,
      `Forbidden en dash (U+2013) found in ${rel}`
    );
    assert.equal(
      / -- /.test(content),
      false,
      `Forbidden double-hyphen sentence punctuation (" -- ") found in ${rel}`
    );
  }
});

test('14. computeSmartPageSlices supports positional RGBA buffer signature and transparent alpha compositing', () => {
  const width = 80;
  const height = 900;
  // Transparent pixels (0,0,0,0) composite onto white (255,255,255) seamlessly
  const rgba = new Uint8ClampedArray(width * height * 4);

  // Paint opaque black text band across rows 440..470 so nominal 450 is blocked
  for (let y = 440; y <= 470; y += 1) {
    for (let x = 4; x < width - 4; x += 1) {
      const idx = (y * width + x) * 4;
      const opaque = x % 3 === 0 ? 255 : 0;
      rgba[idx + 3] = opaque;
    }
  }

  const slices = computeSmartPageSlices(rgba, width, height, 450, { searchWindowRatio: 0.12 });
  assert.equal(slices.length, 2);
  assert.ok(
    slices[0].endY < 440,
    `Expected break in transparent/white gap above opaque band 440..470, got ${slices[0].endY}`
  );
});

test('15. canvasToSmartPdf supports single continuous mode and HTMLCanvasElement toBlob fallback', async () => {
  const mockDomCanvas = {
    width: 600,
    height: 1800,
    ownerDocument: {
      createElement(tag) {
        assert.equal(tag, 'canvas');
        return {
          width: 0,
          height: 0,
          getContext() {
            return {
              fillStyle: '#ffffff',
              fillRect() {},
              drawImage() {}
            };
          },
          toBlob(cb, mime) {
            assert.equal(mime, 'image/jpeg');
            const jpeg = makeSyntheticJpeg(this.width, this.height);
            cb(new Blob([jpeg], { type: 'image/jpeg' }));
          }
        };
      }
    },
    getContext() {
      return {
        getImageData() {
          throw new Error('Single-page mode should not call getImageData');
        }
      };
    }
  };

  const pdfBytes = await canvasToSmartPdf(mockDomCanvas, {
    paper: 'single',
    marginPt: 12,
    headerFooter: true,
    title: 'Continuous Design Review'
  });

  assertPdfBinaryIntegrity(pdfBytes, 1);
});

test('16. buildPdfFromJpegs preserves explicit custom drawX, drawY, drawW, drawH transformation matrices', () => {
  const jpeg = makeSyntheticJpeg(800, 400);
  const pdfBytes = buildPdfFromJpegs([
    {
      jpegBytes: jpeg,
      imgWidth: 800,
      imgHeight: 400,
      pageWidthPt: 595.28,
      pageHeightPt: 841.89,
      drawX: 36.5,
      drawY: 420.25,
      drawW: 522.28,
      drawH: 261.14,
      headerText: 'Explicit Geometry Check'
    }
  ]);

  assertPdfBinaryIntegrity(pdfBytes, 1);
  const raw = bytesToLatin1(pdfBytes);
  assert.ok(
    raw.includes('522.28 0 0 261.14 36.50 420.25 cm'),
    'Content stream must contain exact cm transformation matrix'
  );
});

test('17. Invalid createdAt timestamps fall back cleanly to valid PDF 1.4 D:YYYYMMDDHHmmSSZ dates without NaN', () => {
  const jpeg = makeSyntheticJpeg(400, 300);

  for (const badCreatedAt of [Number.NaN, Number.POSITIVE_INFINITY, new Date('invalid-date'), /** @type {any} */ ('not-a-date')]) {
    const pdfBytes = buildPdfFromJpegs([jpeg], {
      paper: 'a4',
      headerFooter: true,
      title: 'Fallback Date Audit',
      createdAt: badCreatedAt
    });
    assertPdfBinaryIntegrity(pdfBytes, 1);
    const raw = bytesToLatin1(pdfBytes);
    assert.equal(raw.includes('NaN'), false, 'PDF binary must never contain NaN');
    assert.match(
      raw,
      /\/CreationDate \(D:\d{14}Z\)/,
      'PDF Info dictionary must emit a spec-valid 14-digit UTC CreationDate'
    );
    assert.match(
      raw,
      /\(\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\) Tj/,
      'Page footer must emit a valid UTC date label'
    );
  }
});

test('18. Non-finite or non-positive explicit page geometry and marginPt throw RangeError', () => {
  const jpeg = makeSyntheticJpeg(400, 300);
  const validBox = {
    jpegBytes: jpeg,
    pageWidthPt: 595.28,
    pageHeightPt: 841.89,
    drawX: 24,
    drawY: 24,
    drawW: 500,
    drawH: 375
  };

  assert.throws(() => buildPdfFromJpegs([{ ...validBox, pageWidthPt: Number.NaN }]), RangeError);
  assert.throws(() => buildPdfFromJpegs([{ ...validBox, pageHeightPt: Number.POSITIVE_INFINITY }]), RangeError);
  assert.throws(() => buildPdfFromJpegs([{ ...validBox, drawW: 0 }]), RangeError);
  assert.throws(() => buildPdfFromJpegs([{ ...validBox, drawH: -12 }]), RangeError);
  assert.throws(() => buildPdfFromJpegs([{ ...validBox, drawX: Number.NaN }]), RangeError);
  assert.throws(() => buildPdfFromJpegs([{ ...validBox, drawY: Number.NEGATIVE_INFINITY }]), RangeError);
  assert.throws(() => buildPdfFromJpegs([jpeg], { marginPt: Number.NaN }), RangeError);
  assert.throws(() => buildPdfFromJpegs([jpeg], { marginPt: -5 }), RangeError);
  assert.throws(() => estimatePdfPageCount(800, 1200, { marginPt: Number.NaN }), RangeError);
});

test('19. Adversarial PDF object-breakout payloads stay strictly trapped inside balanced literal strings', () => {
  const jpeg = makeSyntheticJpeg(600, 400);
  const injectionPayload =
    ')) /AA << /O << /S /JavaScript /JS (app.alert(1)) >> >> ((\r\n\\trailing\\\x00\x1f€99 äöå 🚀';

  const pdfBytes = buildPdfFromJpegs(
    [
      {
        jpegBytes: jpeg,
        headerText: injectionPayload,
        footerLeft: injectionPayload,
        footerRight: injectionPayload
      }
    ],
    {
      title: injectionPayload,
      url: injectionPayload,
      creator: injectionPayload,
      producer: injectionPayload
    }
  );

  assertPdfBinaryIntegrity(pdfBytes, 1);
  const raw = bytesToLatin1(pdfBytes);

  // Verify every literal string "(...)" in Object 4 and Page Content Stream has zero unescaped parentheses inside!
  const assertBalancedPdfStrings = (snippet) => {
    let depth = 0;
    for (let i = 0; i < snippet.length; i += 1) {
      const ch = snippet[i];
      if (ch === '\\' && depth > 0) {
        // Skip escaped character inside PDF literal string
        i += 1;
        continue;
      }
      if (ch === '(') {
        assert.equal(depth, 0, 'Must never have unescaped nested "(" inside a literal string');
        depth += 1;
      } else if (ch === ')') {
        assert.equal(depth, 1, 'Must never have unescaped ")" outside a literal string');
        depth -= 1;
      }
    }
    assert.equal(depth, 0, 'All PDF literal strings must close cleanly');
  };

  const obj4Start = raw.indexOf('4 0 obj\n');
  const obj4End = raw.indexOf('endobj\n', obj4Start);
  const obj4Body = raw.slice(obj4Start, obj4End);
  assertBalancedPdfStrings(obj4Body);

  // Outside of (...) literal strings in Object 4, no "/AA" or "/JavaScript" dictionary keys may exist!
  const obj4StrippedLiterals = obj4Body.replace(/\((?:\\.|[^\\()])*\)/g, '()');
  assert.equal(obj4StrippedLiterals.includes('/AA'), false, 'Object 4 must have zero /AA breakout');
  assert.equal(
    obj4StrippedLiterals.includes('/JavaScript'),
    false,
    'Object 4 must have zero /JavaScript breakout'
  );

  const obj6Start = raw.indexOf('6 0 obj\n');
  const obj6End = raw.indexOf('endobj\n', obj6Start);
  const obj6Body = raw.slice(obj6Start, obj6End);
  assertBalancedPdfStrings(obj6Body);
  const obj6StrippedLiterals = obj6Body.replace(/\((?:\\.|[^\\()])*\)/g, '()');
  assert.equal(
    obj6StrippedLiterals.includes('/JavaScript'),
    false,
    'Content stream must have zero /JavaScript breakout'
  );
});

test('20. Forensic PDF metadata & header/footer scrubbing strips 100% of PII, secrets, userinfo, and URL tokens by default', () => {
  const jpeg1 = makeSyntheticJpeg(1200, 1600);
  const jpeg2 = makeSyntheticJpeg(1200, 900);

  // Assemble synthetic test tokens at runtime so static repo secret scanners and GitHub Push Protection stay clean
  const fakeStripe = ['sk', 'live', '51N9xYzAbCdEfGhIjKlMnOpQr'].join('_');
  const fakeAnthropic = ['sk', 'ant', 'api03-SecretAnthropicToken998877'].join('-');
  const fakeGhPat = ['ghp', '1234567890abcdefghijklmnopqrstuvWX'].join('_');
  const fakeAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
  const fakeJwt = [
    'eyJhbGciOiJIUzI1NiJ9',
    'eyJzdWIiOiIxMjM0NTYifQ',
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
  ].join('.');
  const fakeHetu = ['131052', '308T'].join('-');
  const fakeIbanSpaced = ['FI49', '5000', '9420', '0287', '30'].join(' ');
  const fakeIbanCompact = ['FI49', '50009420028730'].join('');

  const secretTokens = [
    fakeHetu,
    fakeIbanSpaced,
    fakeIbanCompact,
    'alice@company.fi',
    fakeStripe,
    fakeAnthropic,
    fakeGhPat,
    fakeAwsKey,
    '8691 2345 8008',
    '4532 0151 1283 0366',
    '811218-9876',
    '86095742719',
    '123-45-6789',
    'UrlBasicSecret99',
    fakeJwt
  ];

  // Include padding prefix > 80 chars before an IBAN to prove sanitization runs BEFORE header truncation!
  const longPrefix = 'Quarterly Billing Summary Report for Northern Region Operations Unit 2026: ';
  const dirtyTitle =
    `${longPrefix}${fakeHetu} | ${fakeIbanSpaced} | alice@company.fi | ` +
    `${fakeStripe} | ${fakeAnthropic} | ` +
    `${fakeGhPat} | ${fakeAwsKey} | ` +
    `8691 2345 8008 | 4532 0151 1283 0366 | 811218-9876 | 86095742719 | 123-45-6789`;

  const dirtyUrl =
    `https://admin:UrlBasicSecret99@app.internal/users/${fakeHetu}/reset` +
    `?token=${fakeStripe}&user=alice%40company.fi` +
    `&iban=FI49+5000+9420+0287+30` +
    `#access_token=${fakeJwt}`;

  const pdfBytes = buildPdfFromJpegs([jpeg1, jpeg2], {
    paper: 'a4',
    headerFooter: true,
    title: dirtyTitle,
    url: dirtyUrl
  });

  assertPdfBinaryIntegrity(pdfBytes, 2);
  const rawPdf = bytesToLatin1(pdfBytes);

  for (const secret of secretTokens) {
    assert.equal(
      rawPdf.includes(secret),
      false,
      `Forensic leak: "${secret}" survived in cleartext inside PDF Uint8Array!`
    );
  }
  assert.equal(rawPdf.includes('admin:'), false, 'URL userinfo username must be stripped');
  assert.ok(rawPdf.includes('[REDACTED]'), 'PDF metadata and header/footer must emit [REDACTED]');

  // Also test explicit item.headerText and item.footerLeft scrubbing + sanitizeMetadata: false opt-out
  const explicitPdf = buildPdfFromJpegs([
    {
      jpegBytes: jpeg1,
      headerText: 'Customer: alice@company.fi | Bearer SecretBearerToken99887766',
      footerLeft: `https://user:UrlBasicSecret99@portal.example/pay?api_key=${fakeStripe}`
    }
  ]);
  assertPdfBinaryIntegrity(explicitPdf, 1);
  const explicitRaw = bytesToLatin1(explicitPdf);
  assert.equal(explicitRaw.includes('alice@company.fi'), false);
  assert.equal(explicitRaw.includes('SecretBearerToken99887766'), false);
  assert.equal(explicitRaw.includes('UrlBasicSecret99'), false);
  assert.equal(explicitRaw.includes(fakeStripe), false);

  const optOutPdf = buildPdfFromJpegs([jpeg1], {
    title: 'alice@company.fi',
    sanitizeMetadata: false
  });
  assert.ok(bytesToLatin1(optOutPdf).includes('alice@company.fi'));
});

test('21. sanitizePdfMetadataText and sanitizePdfUrl preserve clean URLs, reject checksum near-misses, and resist 200 KB ReDoS', () => {
  // Clean URLs and non-PII business identifiers remain 100% untouched
  assert.equal(sanitizePdfUrl('https://domscrub.com/docs/'), 'https://domscrub.com/docs/');
  assert.equal(sanitizePdfUrl('https://domscrub.com/?q=(a\\b)'), 'https://domscrub.com/?q=(a\\b)');
  assert.equal(
    sanitizePdfMetadataText('Order INV-2026-884120 | Asset hero@2x.png | Bad IBAN FI48 5000 9420 0287 30 | Bad HETU 131052-308K'),
    'Order INV-2026-884120 | Asset hero@2x.png | Bad IBAN FI48 5000 9420 0287 30 | Bad HETU 131052-308K'
  );

  // Nested redirect URL inside query parameter is scrubbed cleanly
  const nestedRedirect =
    'https://auth.example.com/login?redirect=https%3A%2F%2Fapp.example.com%2Fcallback%3Fcode%3DoauthSecretCode123%26email%3Dalice%2540company.fi';
  const sanitizedNested = sanitizePdfUrl(nestedRedirect);
  assert.equal(sanitizedNested.includes('oauthSecretCode123'), false);
  assert.equal(sanitizedNested.includes('alice'), false);

  // 200 KB adversarial near-miss ReDoS benchmark (< 120ms budget)
  const adversarial =
    '4'.repeat(50000) +
    ' ' +
    'FI49 '.repeat(12000) +
    ' ' +
    'a@b.'.repeat(15000) +
    ' ' +
    'eyJ'.repeat(15000);
  const t0 = performance.now();
  const res = sanitizePdfMetadataText(adversarial);
  const elapsedMs = performance.now() - t0;
  assert.equal(res.length, adversarial.length);
  assert.ok(elapsedMs < 150, `Expected 200 KB ReDoS scan in < 150ms, took ${elapsedMs.toFixed(1)}ms`);
});

test('22. encodeRgbaToFlateRgb and buildPdfFromImages round-trip lossless RGB pixels bit-for-bit with PNG Up Predictor 12', async () => {
  const width = 48;
  const height = 36;
  const rgba = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (y * width + x) * 4;
      rgba[idx] = (x * 13 + y * 7) & 0xff;
      rgba[idx + 1] = (x * 5 + y * 19 + 40) & 0xff;
      rgba[idx + 2] = (220 - ((x * 3 + y * 11) & 0xcf)) & 0xff;
      rgba[idx + 3] = 255;
    }
  }

  const flateBytes = await encodeRgbaToFlateRgb(rgba, width, height);
  const inflated = zlib.inflateSync(flateBytes);
  const stride = width * 3 + 1;
  assert.equal(inflated.length, height * stride);

  const reconPrev = new Uint8Array(width * 3);
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * stride;
    assert.equal(inflated[rowStart], 2, 'Every scanline must carry PNG Up filter byte 2');
    for (let i = 0; i < width * 3; i += 1) {
      const cur = (inflated[rowStart + 1 + i] + (y === 0 ? 0 : reconPrev[i])) & 0xff;
      reconPrev[i] = cur;
      const px = Math.floor(i / 3);
      const ch = i % 3;
      assert.equal(cur, rgba[(y * width + px) * 4 + ch]);
    }
  }

  const pdfBytes = buildPdfFromImages(
    [
      {
        imageBytes: flateBytes,
        filter: 'FlateDecode',
        predictor: 12,
        imgWidth: width,
        imgHeight: height
      }
    ],
    { paper: 'a4', title: 'Lossless Flate Verification' }
  );
  assertPdfBinaryIntegrity(pdfBytes, 1);
  const raw = bytesToLatin1(pdfBytes);
  assert.ok(raw.includes('/Filter /FlateDecode'));
  assert.ok(raw.includes(`/DecodeParms << /Predictor 12 /Colors 3 /BitsPerComponent 8 /Columns ${width} >>`));
});

test('23. computeSmartPageSlices finds paragraph gaps on 3-pane dark-mode layouts with vertical sidebar borders and scrubs 12-validator IDs', async () => {
  const width = 320;
  const height = 1100;
  const rgba = new Uint8Array(width * height * 4);

  // Paint 3-pane dark-mode workspace (left sidebar rgb(17,22,33), 1px border, center dark editor rgb(11,15,25), 1px border, right inspector rgb(28,35,49))
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = (y * width + x) * 4;
      let r = 11;
      let g = 15;
      let b = 25;
      if (x < 64) {
        r = 17; g = 22; b = 33;
      } else if (x === 64 || x === 250) {
        r = 75; g = 88; b = 112;
      } else if (x > 250) {
        r = 28; g = 35; b = 49;
      }
      rgba[idx] = r;
      rgba[idx + 1] = g;
      rgba[idx + 2] = b;
      rgba[idx + 3] = 255;
    }
  }

  // Paint bright syntax-highlighted text bands in the center pane straddling y=500 (rows 488..515), leaving clean 3-pane dark gap at 468..486!
  const paintCenterText = (y0, y1) => {
    for (let y = y0; y <= y1; y += 1) {
      for (let x = 80; x < 210; x += 1) {
        const idx = (y * width + x) * 4;
        if (x % 4 < 2) {
          rgba[idx] = 232;
          rgba[idx + 1] = 240;
          rgba[idx + 2] = 252;
        }
      }
    }
  };
  paintCenterText(435, 466);
  paintCenterText(488, 520);

  const slices = computeSmartPageSlices({
    width,
    height,
    targetSliceHeight: 500,
    searchWindowRatio: 0.12,
    rgba
  });

  assert.equal(slices.length, 3);
  assert.ok(
    slices[0].endY >= 467 && slices[0].endY <= 487,
    `Expected 3-pane dark-mode smart break inside clean gap [467..487], got ${slices[0].endY}`
  );

  // Also verify canvasToSmartPdf with { compression: 'lossless' } and 12-validator metadata scrubbing (FR NIR, BR CPF, JP MyNumber, GB NHS)
  const frNir = ['1', '85', '12', '75', '123', '456', '88'].join(' ');
  const brCpf = ['529', '982', '247'].join('.') + '-25';
  const jpMyNum = ['1234', '5678', '9018'].join('-');
  const gbNhs = ['999', '000', '0018'].join(' ');
  const gcpKey = ['AIza', 'SyDemoKeyForTesting1234567890abcdef'].join('');
  const scrubbedMeta = sanitizePdfMetadataText(
    `NIR ${frNir} | CPF ${brCpf} | MyNumber ${jpMyNum} | NHS ${gbNhs} | GCP ${gcpKey} | Order Ref: 202612169901 | MyNumber: 123456789018`
  );
  assert.equal(scrubbedMeta.includes('456'), false);
  assert.equal(scrubbedMeta.includes('529.982'), false);
  assert.equal(scrubbedMeta.includes('9018'), false);
  assert.equal(scrubbedMeta.includes('0018'), false);
  assert.equal(scrubbedMeta.includes('AIzaSyDemoKeyForTesting'), false);
  assert.equal(scrubbedMeta.includes('123456789018'), false);
  assert.equal(scrubbedMeta.includes('202612169901'), true, 'Ungrouped 12-digit order ref must stay intact');

  const mockLosslessCanvas = {
    width: 120,
    height: 180,
    getContext() {
      return {
        getImageData(_sx, _sy, sw, sh) {
          return { data: new Uint8ClampedArray(sw * sh * 4).fill(255), width: sw, height: sh };
        }
      };
    }
  };
  const createLosslessScratch = (w, h) => ({
    width: w,
    height: h,
    getContext() {
      return {
        fillStyle: '#ffffff',
        fillRect() {},
        drawImage() {},
        getImageData(_sx, _sy, sw, sh) {
          return { data: new Uint8ClampedArray(sw * sh * 4).fill(240), width: sw, height: sh };
        }
      };
    }
  });

  const losslessPdf = await canvasToSmartPdf(mockLosslessCanvas, {
    paper: 'a4',
    compression: 'lossless',
    createCanvas: createLosslessScratch,
    title: `Audit ${frNir}`
  });
  assertPdfBinaryIntegrity(losslessPdf, 1);
  const rawLossless = bytesToLatin1(losslessPdf);
  assert.ok(rawLossless.includes('/Filter /FlateDecode'));
  assert.equal(rawLossless.includes('456'), false);
});




