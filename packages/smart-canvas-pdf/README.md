# smart-canvas-pdf

Standalone, zero-dependency binary PDF 1.4 generator with pixel-row variance whitespace pagination for browsers (`HTMLCanvasElement` and `OffscreenCanvas`), Web Workers, Playwright, and Node.js 20+.

Part of the MIT-licensed [DOMScrub](https://github.com/gurseetsinghahuja/domscrub) offline privacy ecosystem ([domscrub.tech](https://domscrub.tech)).

## Why smart-canvas-pdf Exists

When developers export a tall full-page screenshot, invoice, dashboard, or HTML canvas to a multi-page A4 or US Letter PDF using `jsPDF` or `html2pdf.js`, two recurring failures show up immediately:

1. **Horizontal text slicing:** Fixed-interval pagination cuts blindly at `y = N * pageHeight`, slicing lines of text, table cells, and charts straight through the middle.
2. **Heavy bundle bloat:** Pulling in `jsPDF` plus `html2canvas` adds 300 KB to 550 KB of transitive client JavaScript along with font-parser and optional dependency weight.

`smart-canvas-pdf` solves both problems in ~15 KB of readable, zero-dependency ESM:

1. **Pixel-row variance whitespace pagination:** Around every candidate page break, `computeSmartPageSlices` evaluates horizontal luminance standard deviation, RGB channel deviation, vertical neighbor edge stability (so 1px table borders are avoided), and a gentle distance penalty. Cuts land cleanly inside whitespace gaps between lines of text or table rows.
2. **Orphan-tail absorption:** Trailing remainders of 4% or less (`orphanThresholdRatio = 0.04`) are absorbed into the final page so users never get an awkward sliver page at the end of a document.
3. **Strip-cached pixel scanning:** `canvasToSmartPdf` reads 64-row `getImageData` strips only inside candidate break windows instead of allocating hundreds of megabytes for full-page retina captures.
4. **Spec-compliant binary PDF 1.4:** `buildPdfFromJpegs` embeds raw JPEG slices directly as `/DCTDecode` Image XObjects with vector Type1 Helvetica (`/WinAnsiEncoding`) headers and footers, exact 20-byte `xref` offsets, and zero runtime network calls.

## Comparison

| Metric | `smart-canvas-pdf` | `jsPDF` | `html2pdf.js` |
| :--- | :--- | :--- | :--- |
| Runtime dependencies | **0** | 3+ optional / polyfills | `jsPDF` + `html2canvas` |
| Source / bundle footprint | **~15 KB** | ~300 KB+ | ~520 KB+ |
| Multi-page text line safety | **Pixel-row variance whitespace search** | Fixed coordinate cut (slices text) | Fixed pixel cut unless CSS hacks fit |
| Orphan sliver prevention | **Built-in `<= 4%` tail absorption** | Manual calculation required | None |
| `OffscreenCanvas` / MV3 Worker | **Native support** | Partial DOM assumptions | Requires live Window / DOM |
| Pure Node.js JPEG assembly | **Native (`parseJpegDimensions` + `buildPdfFromJpegs`)** | Heavy Node polyfill paths | Browser-only |

## Installation

```bash
npm install smart-canvas-pdf
```

## Quick Start: Browser & OffscreenCanvas

Pass any `HTMLCanvasElement` or `OffscreenCanvas` to `canvasToSmartPdf` to generate a ready-to-save `Uint8Array` PDF 1.4 binary:

```js
import { canvasToSmartPdf } from 'smart-canvas-pdf';

const canvas = document.querySelector('#report-canvas');

const pdfBytes = await canvasToSmartPdf(canvas, {
  paper: 'a4',
  orientation: 'portrait',
  marginPt: 24,
  smartBreaks: true,
  headerFooter: true,
  title: 'Q4 Production Metrics',
  url: window.location.href
});

const blob = new Blob([pdfBytes], { type: 'application/pdf' });
const downloadUrl = URL.createObjectURL(blob);
```

For full-page design reviews where you want one continuous tall PDF page without pagination (automatically clamped within the 14,000 pt PDF 1.4 coordinate ceiling), set `paper: 'single'`:

```js
const singlePagePdf = await canvasToSmartPdf(canvas, {
  paper: 'single',
  marginPt: 16
});
```

## Quick Start: Playwright & Node.js 20+

In Node.js or CI pipelines, combine `buildPdfFromJpegs`, `parseJpegDimensions`, and `computeSmartPageSlices` without any DOM or browser globals:

```js
import fs from 'node:fs/promises';
import { chromium } from 'playwright';
import { buildPdfFromJpegs, parseJpegDimensions } from 'smart-canvas-pdf';

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
await page.goto('https://example.com', { waitUntil: 'networkidle' });

// Capture one or more JPEG buffers directly from Playwright
const jpegBuffer = await page.screenshot({ type: 'jpeg', quality: 90, fullPage: true });
const info = parseJpegDimensions(jpegBuffer);
console.log(`Captured ${info.width}x${info.height} (${info.colorSpace})`);

// Package into a binary PDF 1.4 file (A4, Letter, Legal, or Single continuous page)
const pdfBytes = buildPdfFromJpegs([jpegBuffer], {
  paper: 'single',
  headerFooter: true,
  title: await page.title(),
  url: page.url()
});

await fs.writeFile('capture.pdf', pdfBytes);
await browser.close();
```

### Custom Pixel-Buffer Pagination in Node.js

If you decode raw RGBA buffers in Node.js (for example with `pngjs` or `sharp`), pass a `getRgbaRow(y)` reader directly to `computeSmartPageSlices`:

```js
import { computeSmartPageSlices } from 'smart-canvas-pdf';

const slices = computeSmartPageSlices({
  width: 1600,
  height: 4800,
  targetSliceHeight: 2100,
  searchWindowRatio: 0.14,
  orphanThresholdRatio: 0.04,
  getRgbaRow: (y) => rawRgbaBuffer.subarray(y * 1600 * 4, (y + 1) * 1600 * 4)
});

for (const slice of slices) {
  console.log(`Page ${slice.index + 1}: rows ${slice.startY}..${slice.endY} (${slice.height}px)`);
}
```

## API Reference

| Export | Description |
| :--- | :--- |
| `PAPER_SIZES` | Frozen presets in PostScript points (`72 pt = 1 in`) for `a4` (`595.28 x 841.89`), `letter` (`612 x 792`), `legal` (`612 x 1008`), and `single` (continuous tall page up to `14,000 pt`). |
| `MAX_PDF_PAGE_PT` | Constant `14000`, keeping continuous single-page MediaBox coordinates safely inside the PDF 1.4 / Acrobat `14,400 pt` ceiling. |
| `resolvePaperSize(paper, orientation)` | Resolves `{ paper, orientation, widthPt, heightPt, continuous }` for `'a4'`, `'letter'`, `'legal'`, or `'single'` in `'portrait'` or `'landscape'`. |
| `computeSmartPageSlices(options)` | Scans horizontal pixel-row luminance variance around candidate breaks (`{ width, height, targetSliceHeight, searchWindowRatio, getRgbaRow, orphanThresholdRatio }`) and returns `{ index, startY, endY, height }[]`. |
| `computeFixedPageSlices(height, targetSliceHeight, orphanThresholdRatio)` | Computes uniform fixed-height slices with `<= 4%` orphan-tail absorption when smart breaks are disabled. |
| `parseJpegDimensions(jpegBytes)` | Pure binary `SOF0` / `SOF1` / `SOF2` JPEG parser returning `{ width, height, components, bitsPerComponent, colorSpace, progressive, sofMarker }` without Canvas or DOM APIs. |
| `buildPdfFromJpegs(pages, options)` | Writes a spec-compliant `%PDF-1.4` `Uint8Array` with `/DCTDecode` XObjects, WinAnsi vector Helvetica headers/footers, and exact 20-byte `xref` byte offsets. |
| `canvasToSmartPdf(canvas, options)` | Browser and worker helper accepting an `HTMLCanvasElement` or `OffscreenCanvas`, running strip-cached `getImageData` smart pagination, encoding JPEG slices, and returning `Promise<Uint8Array>`. |
| `estimatePdfPageCount(width, height, options)` | Synchronous page count estimator for live export dialogs. |
| `escapePdfString(text)` | Encodes strings safely into 7-bit ASCII with WinAnsi octal escapes (`\ddd`) and escaped parentheses/backslashes so `xref` byte offsets never drift. |
| `sanitizePdfMetadataText(text)` | Zero-dependency scrubber redacting live API keys, JWTs, emails, and mathematically valid IDs/cards/IBANs from PDF `/Title` and header/footer text (enabled by default unless `sanitizeMetadata: false`). |
| `sanitizePdfUrl(rawUrl)` | Strips `username:password@` userinfo, redacts sensitive query and `#fragment` token parameters, and scrubs percent-decoded PII/secrets in URLs before PDF footer embedding. |

## Strict Privacy & Offline Guarantee

`smart-canvas-pdf` performs zero network requests, loads zero remote fonts, collects zero telemetry, and runs cleanly inside strict Content Security Policy environments (`connect-src 'none'`), including Chromium Manifest V3 extensions and air-gapped CI runners.

## Author & License

Created by **Gurseet Singh** ([domscrub.tech](https://domscrub.tech), BSc in Industrial Engineering and Management student at LUT University, Finland).

Released under the [MIT License](./LICENSE).
