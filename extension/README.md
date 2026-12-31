# DOMScrub Browser Extension: Offline PII Redactor, Full-Page Capture & Smart PDF

The 100% offline Manifest V3 browser extension surface of the MIT-licensed **DOMScrub** project (`https://domscrub.com`), created by **Gurseet Singh** (BSc in Industrial Engineering and Management at LUT University).

Works identically across **Google Chrome, Pure Chromium, Ungoogled-Chromium, Brave, Microsoft Edge, Vivaldi, and Mozilla Firefox** with zero Google-account API dependencies.

- **Chrome Web Store:** https://chromewebstore.google.com/detail/ilgbdeeccnhphhoecbmahgcfliopmjfa
- **Mozilla Firefox Add-ons:** https://addons.mozilla.org/en-US/firefox/addon/domscrub/
- **Microsoft Edge Add-ons:** https://microsoftedge.microsoft.com/addons/detail/lfaamhomnjclnplipifbnfglhbhlhjcl

## Privacy & Security Architecture

- **Zero outbound network access:** Locked via Manifest V3 Content Security Policy (`connect-src 'none'`). Zero analytics, zero telemetry, zero remote fonts, and zero external CDN scripts.
- **Pure Chromium & Firefox compatible:** Uses only standard `chrome.storage.local` and local `IndexedDB`. Never touches `chrome.identity` or `chrome.storage.sync`.
- **Minimal permissions:** Requests only `activeTab`, `scripting`, `storage`, `unlimitedStorage`, and `downloads`. Never requests `<all_urls>` or `host_permissions`.
- **Irreversible redaction:** Pixelate and Blackout boxes permanently overwrite pixels when copying to clipboard or exporting PNG, JPEG, WebP, or PDF.

## Core Capabilities

1. **Pre-Capture `<5ms` Live DOM Auto-PII Scanner (`lib/pii-engine.js`):**
   - Walks Light DOM, open Shadow DOM, and `<svg><text>` nodes via `Range.getClientRects()` plus `<input type="password">` and sensitive form inputs before rasterizing.
   - Mathematical checksum validation across 12 suites: ISO 13616 MOD-97 IBANs, Luhn payment cards, Finnish HETU, French NIR / INSEE (MOD-97 + Corsica), Indian Aadhaar (Verhoeff D5), Swedish Personnummer, German Steuer-ID (ISO 7064), Brazilian CPF, Japanese MyNumber, UK NHS Number, US SSN, email addresses, and live API keys / JWTs (`sk_live_`, `sk-ant-`, `sk-`, `ghp_`, `AKIA`, `AIza`, `eyJ...`).
   - Pre-places non-destructive, reviewable redaction boxes inside DOMScrub Studio with a 1-click **Toggle Auto-Scrub** and per-item **Add/Remove PII Boxes** panel before pasting into ChatGPT, Claude, Gemini, or GitHub Issues.
2. **4 Capture Modes (`Ctrl+Shift+9` / `Ctrl+Shift+8`):**
   - **Full Page** (scroll-and-stitch with sticky header deduplication and inner-scroll SPA dashboard detection), **Visible Viewport**, **Custom Area**, and **DOM Element** (including tall multi-viewport elements).
3. **Built-In Offline `.har` & Image EXIF GPS Sanitizer (`lib/file-scrubber.js`):**
   - Drop any `.har` network capture to download a sanitized `.scrubbed.har` with `Cookie`, `Set-Cookie`, `Authorization`, `X-API-Key`, HTTP/2 `:path` tokens, `.env` secret assignments, Bearer JWTs, query tokens, WebSocket frames, and body PII stripped locally.
   - Drop any `.jpg` / `.jpeg` / `.png` photo or screenshot to strip binary EXIF GPS (`0x8825` `GPSInfo`), XMP, IPTC, and text chunks without re-encoding image pixels.
4. **Offline Smart Page-Break PDF 1.4 Engine (`lib/pdf-writer.js`):**
   - Export single continuous tall PDFs or paginated A4 / US Letter / US Legal sheets that scan nearby pixel-row variance so page breaks avoid slicing lines of text horizontally.

## Local Installation

### Chrome, Pure Chromium, Ungoogled-Chromium, Brave, Edge & Vivaldi
1. Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select this `extension/` directory (or `extension/dist/chromium` after running `node extension/scripts/package-extension.mjs`).

### Firefox (MV3)
1. Run `node extension/scripts/package-extension.mjs` to generate `extension/dist/firefox/` (with `browser_specific_settings.gecko`).
2. Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and select `extension/dist/firefox/manifest.json`.

## Chrome Web Store Review & Single-Purpose Justification

| CWS Review Field | DOMScrub Declaration & Justification |
| :--- | :--- |
| **Single Purpose** | Capture full-page, viewport, area, or element screenshots and sanitize sensitive PII, API keys, `.har` logs, and image EXIF GPS metadata 100% offline before exporting PNG, JPEG, WebP, or smart PDFs. |
| **`activeTab`** | Grants temporary access exclusively to the currently active tab after an explicit user click or shortcut (`Ctrl+Shift+9` / `Ctrl+Shift+8`) without requesting `<all_urls>` or persistent `host_permissions`. |
| **`scripting`** | Injects the on-demand pre-raster PII coordinate scanner (`lib/pii-core.js`) and scroll-stitch controller (`content/capture.js`) into the active tab only during an explicit capture. |
| **`storage`** | Saves user preferences (Auto-PII categories, image format, PDF layout, and Studio theme) strictly inside local `chrome.storage.local` with zero cloud sync. |
| **`unlimitedStorage`** | Allows full-resolution Retina screenshots and non-destructive redaction layers to be stored locally inside the browser's `IndexedDB` capture history without hitting the 5 MB quota cap. |
| **`downloads`** | Saves redacted PNG, JPEG, WebP, smart PDF, `.scrubbed.har`, and EXIF-stripped image files directly to the user's local Downloads folder. |
| **Remote Code** | **None.** Every script, icon, and PDF/redaction routine is bundled inside the extension package (`script-src 'self'`). |
| **Data Collection** | **Zero.** Enforced by Manifest V3 Content Security Policy (`connect-src 'none'`). Zero network requests, zero telemetry, and zero third-party servers. |

## Verification & Packaging Commands

```bash
node extension/tests/run-tests.mjs
node extension/scripts/package-extension.mjs
```
