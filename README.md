# DOMScrub

**Zero-OCR offline PII and secret DOM redactor, smart whitespace-paginated PDF 1.4 engine, CI `.har` and EXIF GPS leak guard, and `connect-src 'none'` Manifest V3 extension for Chrome, Pure Chromium, Brave, Edge, and Firefox.**

Website & Offline Browser Tools: **[domscrub.com](https://domscrub.com)** | Chrome Web Store: **[Add to Chrome](https://chromewebstore.google.com/detail/ilgbdeeccnhphhoecbmahgcfliopmjfa)** | License: **[MIT](./LICENSE)** | Runtime Dependencies: **0**

Every day, developers, students, and support engineers paste screenshots, `.har` network recordings, and camera photos into ChatGPT, Claude, Gemini, Slack, and public GitHub Issues. Standard screenshot tools rasterize national IDs, IBANs, session cookies, and API keys directly into pixels, while standard HTML-to-PDF libraries slice lines of text horizontally across page breaks.

DOMScrub solves this before pixels leave your machine. Instead of running slow, error-prone OCR after a screenshot is taken, DOMScrub walks live Light and open Shadow DOM text nodes in under 5 milliseconds using mathematical check-digit validators and `Range.getClientRects()`, placing irreversible pixelation or blackout masks over sensitive coordinates prior to export.

## Four-Surface Open-Source Ecosystem

| Surface | Package / Target | Directory | Runtime Deps | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **1. Core SDK & CLI** | [`domscrub`](https://www.npmjs.com/package/domscrub) | `packages/domscrub` | `0` | Sub-5ms DOM PII coordinate scanner, mathematical country ID validators, RGBA pixelate/blackout engine, `.har` scrubber, lossless EXIF GPS stripper, and Playwright `safeScreenshot()`. |
| **2. Smart PDF Engine** | [`smart-canvas-pdf`](https://www.npmjs.com/package/smart-canvas-pdf) | `packages/smart-canvas-pdf` | `0` | Spec-compliant binary `%PDF-1.4` generator with horizontal pixel-row luminance variance whitespace pagination so A4 and Letter breaks never cut text lines in half. |
| **3. GitHub Action** | `gurseetsinghahuja/domscrub@v1` | `action.yml` + `action/` | `0` | Node 20 pull-request scanner blocking unsanitized `.har` cookies/tokens, embedded binary EXIF `GPSInfo` (`0x8825`) image tags, and leaked live API keys. |
| **4. Browser Extension & Web Suite** | [Chrome Web Store](https://chromewebstore.google.com/detail/ilgbdeeccnhphhoecbmahgcfliopmjfa) + [`domscrub.com`](https://domscrub.com) | `extension/` + `website/` | `0` | 100% offline full-page capture, auto-PII redaction studio, smart PDF export, and in-browser [`/har-scrubber/`](https://domscrub.com/har-scrubber/), [`/exif-stripper/`](https://domscrub.com/exif-stripper/), and [`/playground/`](https://domscrub.com/playground/) tools. |

## Quick Start

### 1. JavaScript SDK, CLI & Playwright (`domscrub`)

Install the zero-dependency package from npm:

```bash
npm install domscrub
```

**Pre-raster live DOM coordinate scanning and irreversible canvas redaction:**

```js
import { scanDomCoordinates, applyCanvasRedactions } from 'domscrub';

// Scans Light DOM + open Shadow DOM in <5ms using mathematical checksums
const rects = scanDomCoordinates(document.documentElement);

// Permanently replaces sensitive RGBA pixels before PNG, WebP, or PDF export
applyCanvasRedactions(captureCanvas, rects, {
  mode: 'pixelate',
  blockSize: 10,
  dpr: window.devicePixelRatio
});
```

**Automated Playwright failure screenshots without leaking customer PII or tokens:**

```js
import { test } from '@playwright/test';
import { safeScreenshot } from 'domscrub/playwright';

test('checkout summary renders cleanly', async ({ page }) => {
  await page.goto('https://app.example.com/billing');
  await safeScreenshot(page, { path: 'artifacts/billing-safe.png', fullPage: true });
});
```

**Command-line `.har` sanitization and lossless binary EXIF GPS stripping:**

```bash
# Strip Cookie, Set-Cookie, Authorization, query tokens, JWTs, and body PII from HAR traces
npx domscrub har network-trace.har network-trace.scrubbed.har

# Strip JPEG APP1 Exif GPS (0x8825) and PNG eXIf/tEXt chunks without re-encoding pixels
npx domscrub exif bug-photo.jpg --out bug-photo.clean.jpg

# Scan log or fixture files for mathematical PII and live credentials
npx domscrub scan ./fixtures/sample.json --json
```

### 2. Smart Whitespace-Paginated PDFs (`smart-canvas-pdf`)

Standard browser PDF helpers slice tall canvases at fixed millimeter multiples, cutting sentences and table rows horizontally. `smart-canvas-pdf` measures horizontal pixel-row luminance variance across a search window around each candidate page break and snaps cleanly into whitespace gutters while absorbing tiny orphan tails (`<= 4%`).

```bash
npm install smart-canvas-pdf
```

```js
import { canvasToSmartPdf } from 'smart-canvas-pdf';

const pdfBytes = await canvasToSmartPdf(fullPageCanvas, {
  paper: 'a4',
  orientation: 'portrait',
  title: 'Quarterly Invoice Summary',
  url: 'https://app.example.com/invoices'
});
```

### 3. GitHub Action Leak Guard (`gurseetsinghahuja/domscrub@v1`)

Add a zero-dependency CI check to any repository to prevent contributors from accidentally committing unsanitized `.har` recordings, geotagged mobile photos containing binary EXIF `0x8825` GPS coordinates, or live API keys:

```yaml
name: Privacy & Artifact Leak Guard
on: [pull_request]

permissions:
  contents: read

jobs:
  domscrub:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false

      - name: Scan PR for unsanitized HARs, EXIF GPS tags, and secrets
        uses: gurseetsinghahuja/domscrub@v1
        with:
          paths: '.'
          fail_on_leak: 'true'
          check_har: 'true'
          check_exif: 'true'
          check_secrets: 'true'
          check_pii: 'false'
```

### 4. Offline MV3 Browser Extension (Chrome, Pure Chromium, Brave, Edge & Firefox)

Many Chromium extensions fail silently in **Pure Chromium** and **Ungoogled-Chromium** because they depend on proprietary Google account sync (`chrome.identity` and `chrome.storage.sync`) or request broad `<all_urls>` host permissions.

DOMScrub is engineered for universal, zero-telemetry compatibility:

* **Strict Content Security Policy**: `connect-src 'none'; object-src 'none'` prevents outbound network requests at the browser engine level.
* **Narrow Permissions**: Uses only `activeTab`, `scripting`, `storage`, `unlimitedStorage`, and `downloads`.
* **Auto-Scrub Studio**: Captures full pages (`Ctrl+Shift+9`, or customize to `Ctrl+Shift+S` at `chrome://extensions/shortcuts`), visible viewports (`Ctrl+Shift+8`), custom regions, or specific DOM elements and opens the local Studio Editor with detected IBANs, national IDs, emails, password inputs, and API keys pre-masked for 1-click review before copying to ChatGPT, Claude, or GitHub.

**1-click install (Chrome, Brave, Edge, Vivaldi, Opera, Arc):**

* Install directly from the **[Chrome Web Store](https://chromewebstore.google.com/detail/ilgbdeeccnhphhoecbmahgcfliopmjfa)**.

**Load locally from source (Pure Chromium & Ungoogled-Chromium):**

1. Open `chrome://extensions` (works identically in Chrome, Pure Chromium, Ungoogled-Chromium, Brave, Edge, and Vivaldi).
2. Enable **Developer mode** and click **Load unpacked**.
3. Select the `extension/` folder in this repository (or read the dedicated Pure Chromium guide at [`domscrub.com/chromium/`](https://domscrub.com/chromium/)).

## Mathematical Validators & Open Contributor PRs

Unlike naive regular expressions that blur every 10-digit order number or CSS timestamp, DOMScrub validates real check digits. We are expanding toward **30+ country validators**, and each country module is a self-contained ~25-line file in `packages/domscrub/src/validators/`.

### Built-In Mathematical Validators

| Identifier | Module | Mathematical Checksum / Verification Rule |
| :--- | :--- | :--- |
| International IBAN | `iban.mjs` | ISO 13616 country length table + Modulo-97 (`% 97 === 1`) arithmetic |
| Payment Cards | `payment-card.mjs` | 13 to 19 digit Luhn Modulo-10 checksum with boundary validation |
| Finnish Personal ID (HETU) | `fi-hetu.mjs` | Calendar date + century marker + Modulo-31 (`0123456789ABCDEFHJKLMNPRSTUVWXY`) |
| Indian Aadhaar | `in-aadhaar.mjs` | Full 12-digit Verhoeff dihedral $D_5$ group multiplication and permutation |
| Swedish Personnummer | `se-personnummer.mjs` | Calendar birth date + 10-digit Luhn check digit |
| German Steuer-ID | `de-steuerid.mjs` | 11-digit ISO 7064 Mod 11, 10 check digit + digit-frequency constraint |
| French NIR / INSEE | `fr-nir.mjs` | 15 characters (including Corsica `2A`/`2B`) + Modulo-97 (`97 - (NIR % 97)`) two-digit control key |
| Brazilian CPF | `br-cpf.mjs` | 11 digits, double MOD-11 check digits, repeated-digit sequences rejected |
| US Social Security Number | `us-ssn.mjs` | SSA area, group, and serial allocation exclusion rules |
| Japanese MyNumber | `jp-mynumber.mjs` | 12-digit weighted Modulo-11 check digit |
| Live Secrets & Tokens | `secrets.mjs` | JWT structures, OpenAI, Anthropic, Stripe, GitHub PAT, AWS, Slack, and PEM keys |

### Open Country Validator PR Opportunities (Good First Issues)

Want to contribute to open-source privacy tooling? Pick any country below and follow our 20-line guide in **[CONTRIBUTING.md](./CONTRIBUTING.md)**:

| Country | ISO | Target Identifier | Checksum Algorithm | Status |
| :--- | :--- | :--- | :--- | :--- |
| Norway | `NO` | Fodselsnummer (11 digits) | Dual weighted Modulo-11 (`k1`, `k2`) | Open for PR |
| Denmark | `DK` | CPR-nummer (10 digits) | Valid calendar date + century rule | Open for PR |
| Estonia | `EE` | Isikukood (11 digits) | Two-pass weighted Modulo-11 | Open for PR |
| Netherlands | `NL` | Burgerservicenummer (BSN) | 9-digit `11-proef` weighted Modulo-11 | Open for PR |
| France | `FR` | Numero INSEE (NIR, 15 digits) | `97 - (NIR % 97)` two-digit control key | Shipped in v1.0.2 (#16) |
| Spain | `ES` | DNI / NIE | Modulo-23 control letter table (`TRWAGMYFPDXBNJZSQVHLCKE`) | Open for PR |
| Italy | `IT` | Codice Fiscale (16 chars) | Odd/even alphanumeric weight table Modulo-26 | Open for PR |
| Poland | `PL` | PESEL (11 digits) | Weights `[1, 3, 7, 9]` Modulo-10 + century-encoded month | Open for PR |
| United Kingdom | `GB` | NHS Number (10 digits) | Weights `10..2` Modulo-11 check digit | Open for PR |
| Canada | `CA` | Social Insurance Number (SIN) | 9-digit Luhn Modulo-10 | Open for PR |
| Brazil | `BR` | CPF (11 digits) | Dual cascading Modulo-11 check digits | Shipped in v1.0.2 (#17) |
| Australia | `AU` | Tax File Number (TFN) | 8/9-digit weighted Modulo-11 (`[1,4,3,7,5,8,6,9,10]`) | Open for PR |
| Singapore | `SG` | NRIC / FIN | Prefix-offset weighted Modulo-11 letter table | Open for PR |

## Local Development & Verification

Requires **Node.js >= 20.0.0**. All core libraries, the GitHub Action, and the browser extension run their unit suites directly with Node's built-in test runner and zero external installs:

```bash
# Run full monorepo verification suite (supply-chain guard, action, packages, extension)
npm test

# Run Supply-Chain, Trojan-Source BiDi, and 50KB Validator ReDoS PR Guard
node --test action/supply-chain-guard.test.mjs

# Run GitHub Action Leak Guard tests (HAR, binary JPEG/PNG EXIF 0x8825, secrets, exit codes)
node --test action/action.test.mjs

# Run smart-canvas-pdf binary PDF 1.4 and whitespace pagination tests
node --test packages/smart-canvas-pdf/tests/pdf.test.mjs

# Run domscrub validators, RGBA redactor, HAR, EXIF, and CLI tests
node --test packages/domscrub/tests/domscrub.test.mjs

# Run Manifest V3 browser extension CSP, Pure Chromium, and privacy audit tests
node extension/tests/run-tests.mjs
```

## Governance, Security & Author

* **Security Policy**: Responsible vulnerability disclosure (`security@domscrub.com`) and offline threat model are documented in **[SECURITY.md](./SECURITY.md)**.
* **Code of Conduct**: Contributor Covenant v2.1 in **[CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)**.
* **Author**: Created and maintained by **Gurseet Singh** ([domscrub.com/about/](https://domscrub.com/about/), [GitHub](https://github.com/gurseetsinghahuja), [LinkedIn](https://www.linkedin.com/in/gurseet-singh/)), indie founder and international student pursuing a BSc in Industrial Engineering and Management at LUT University in Finland.
* **License & Brand Rights**: Source code is 100% free and open-source software under the **[MIT License](./LICENSE)** (attribution notice in **[NOTICE](./NOTICE)**). The **DOMScrub** name, `domscrub.com` / `domscrub.tech` domains, and official shield icons are reserved trademarks of **Gurseet Singh** as detailed in **[TRADEMARK.md](./TRADEMARK.md)**.
