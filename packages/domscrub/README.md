# domscrub

Zero-dependency, offline PII and secret redaction toolkit for browsers, Node.js (>= 20), Playwright, and CI pipelines.

`domscrub` locates sensitive identifiers directly in live Light and Shadow DOM trees before rasterization (`Range.getClientRects()`), validates international national IDs and financial numbers using real mathematical checksums, scrubs `.har` network captures, and strips binary EXIF GPS metadata from JPEG and PNG images without re-encoding pixels.

## Features

- **Pre-raster DOM coordinate scanner (`<5ms`):** Walks Light DOM, open Shadow DOM roots, `<input>`, and `<textarea>` controls without OCR, skipping hidden nodes and `[data-domscrub-ignore]` regions.
- **Mathematical checksum validators:** Eliminates regex false positives on ordinary numbers using ISO 13616 MOD-97 (IBAN), Luhn + IIN prefixes (payment cards), mod-31 lookup (Finnish HETU), MOD-97 control keys including Corsica `2A`/`2B` (French NIR / INSEE), Verhoeff dihedral D5 tables (Indian Aadhaar), 10-digit Luhn + calendar checks (Swedish Personnummer), ISO 7064 Mod 11, 10 + digit frequency rules (German Steuer-ID), double MOD-11 check digits (Brazilian CPF), Cabinet Office weighted MOD-11 (Japanese MyNumber), NHS Digital `10..2` weighted MOD-11 (UK NHS Number), US SSN rules, and structural JWT / API token detectors (OpenAI, Anthropic, AWS, Google Cloud `AIza`, Stripe, GitHub, Slack).
- **Irreversible RGBA pixelation and blackout:** Pure `Uint8Array` buffer redactor (`pixelateRgbaBuffer`) and 2D Canvas helper (`applyCanvasRedactions`).
- **Offline `.har` sanitizer:** Redacts cookies, authorization headers, HTTP/2 `:path` and proxy URI tokens, URL query and fragment tokens, multiline `.env` / YAML secret assignments, WebSocket frames, base64-encoded JSON bodies, and residual duplicate tokens across the archive.
- **Lossless binary EXIF and GPS stripper:** Parses JPEG (`APP1` Exif `0x8825` GPSInfo, XMP, `APP13` IPTC, `COM`) and PNG (`eXIf`, `tEXt`, `iTXt`, `zTXt`, `tIME`) binary segments while keeping `APP0` JFIF, `APP2` ICC color profiles, and raw compressed image data untouched.
- **Playwright `safeScreenshot(page)` helper:** Masks sensitive DOM coordinates prior to capture and restores the live page cleanly in `finally`.

## Installation

```bash
npm install domscrub
```

Run directly from the command line with `npx`:

```bash
npx domscrub har trace.har trace.scrubbed.har
npx domscrub exif photo.jpg --out photo.clean.jpg
npx domscrub scan app.log --fail-on-match --json
```

## Quick Start

### 1. Text Scanning and Redaction

```js
import { scanText, redactText } from 'domscrub';

const sample = 'Transfer to FI49 5000 9420 0287 30 for HETU 131052-308T';
const matches = scanText(sample);
// [{ id: 'iban', category: 'financial', ... }, { id: 'fi-hetu', category: 'national-id', ... }]

const safeText = redactText(sample);
// 'Transfer to [REDACTED:IBAN] for HETU [REDACTED:FI-HETU]'
```

### 2. Live Browser DOM Coordinate Scanning and Canvas Redaction

```js
import { scanDomCoordinates, applyCanvasRedactions } from 'domscrub';

const boxes = scanDomCoordinates(document, { coordinateSpace: 'document' });
applyCanvasRedactions(screenshotCanvas, boxes, {
  mode: 'pixelate',
  blockSize: 10,
  dpr: window.devicePixelRatio
});
```

### 3. Playwright Safe Screenshots

```js
import { safeScreenshot } from 'domscrub/playwright';

const imageBuffer = await safeScreenshot(page, {
  path: 'artifacts/checkout.png',
  fullPage: true
});
```

### 4. Offline HAR Sanitization and Binary EXIF GPS Stripping

```js
import { scrubHarString } from 'domscrub/har';
import { inspectImageMetadata, stripImageMetadata } from 'domscrub/exif';

const { har, stats } = scrubHarString(rawHarJson);

const meta = inspectImageMetadata(jpegBytes);
if (meta.hasGps || meta.hasExif) {
  const { bytes } = stripImageMetadata(jpegBytes);
}
```

## Adding a Country Validator

Each country validator in `src/validators/` is a standalone 30 to 70 line module. You can also register custom validators at runtime:

```js
import { registerValidator } from 'domscrub/validators';

registerValidator(Object.freeze({
  id: 'no-fodselsnummer',
  label: 'Norwegian National ID',
  category: 'national-id',
  country: 'NO',
  detect(text) {
    return [];
  }
}));
```

## Author and License

Built by **Gurseet Singh** (indie founder and BSc in Industrial Engineering and Management student at LUT University, Finland). Released under the [MIT License](./LICENSE). Visit [https://domscrub.com](https://domscrub.com) and [https://github.com/gurseetsinghahuja/domscrub](https://github.com/gurseetsinghahuja/domscrub) for documentation and contributor guides.
