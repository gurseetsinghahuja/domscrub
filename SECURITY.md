# Security Policy

DOMScrub is built to prevent accidental exposure of national identifiers, financial numbers, live API credentials, session cookies, and image GPS coordinates before screenshots or diagnostic archives leave a device or pull request. Because users rely on DOMScrub as a local privacy boundary, security flaws are treated as top-priority defects.

## Supported Versions

| Surface | Package or Target | Supported Version | Security Updates |
| :--- | :--- | :--- | :--- |
| Core SDK & CLI | `domscrub` (npm) | `1.x` | Active |
| Smart PDF Engine | `smart-canvas-pdf` (npm) | `1.x` | Active |
| GitHub Action | `gurseetsinghahuja/domscrub@v1` | `v1` (`1.x`) | Active |
| Browser Extension | DOMScrub MV3 (Chrome, Pure Chromium, Brave, Edge, Firefox) | `1.x` | Active |
| Companion Web Tools | `https://domscrub.tech` | Latest production build | Active |

## Offline-First Threat Model & Privacy Architecture

1. **Zero Network Exfiltration (`connect-src 'none'`)**: The DOMScrub Manifest V3 browser extension enforces `connect-src 'none'` and `object-src 'none'` in its Content Security Policy. The extension cannot perform `fetch`, `XMLHttpRequest`, `WebSocket`, or `navigator.sendBeacon` calls to external servers.
2. **Zero Google Account Lock-In**: DOMScrub never invokes `chrome.identity` or `chrome.storage.sync`. All preferences and temporary capture buffers stay strictly in local device memory or `chrome.storage.local` / `IndexedDB`, ensuring identical privacy guarantees in Ungoogled-Chromium, Pure Chromium, Brave, Firefox, Edge, and Google Chrome.
3. **Zero Runtime Supply-Chain Dependencies**: `domscrub`, `smart-canvas-pdf`, and `action/index.mjs` have zero third-party runtime npm dependencies, eliminating transitive dependency hijacking across CI pipelines and developer machines.
4. **Irreversible Redaction Over Reversible Filters**: Canvas redaction replaces raw RGBA pixel values directly using solid blackout fills or coarse block-averaged pixelation prior to image or PDF encoding. Original character glyphs and underlying text layers are never embedded in exported PNG, JPEG, WebP, or PDF streams.
5. **Lossless Metadata Removal**: Binary EXIF and PNG metadata stripping deletes `APP1` Exif/XMP, `APP13` IPTC, `COM`, `eXIf`, `tEXt`, `iTXt`, and `zTXt` segments at the byte level without uploading files to remote APIs.

## Scope Considerations

* **In Scope**: Checksum bypasses on documented validators, redaction bounding-box misalignment allowing visible glyph leakage, incomplete `.har` header/cookie/body sanitization, incomplete EXIF GPS `0x8825` removal, CSP regressions, prototype pollution or ReDoS in parsers, and CI command injection in GitHub Actions annotations.
* **Out of Scope**: OCR attacks against unredacted free-form prose that does not match an enabled identifier or custom pattern, physical screen photography, or compromised host operating systems.

## Reporting a Vulnerability

Please **do not open a public GitHub Issue** for undisclosed security vulnerabilities or checksum bypasses.

Send a private disclosure report to: **`security@domscrub.tech`** (or via GitHub Private Vulnerability Reporting on `https://github.com/gurseetsinghahuja/domscrub/security/advisories/new`).

Include the following details when possible:

* Surface and version affected (`domscrub`, `smart-canvas-pdf`, `action.yml`, Browser Extension, or `domscrub.tech`).
* Minimal synthetic reproduction input (never include real citizen IDs, live banking credentials, or active production API keys).
* Expected behavior versus observed behavior and security impact.

### Response Timeline

* **Initial Acknowledgement**: Within 48 hours of receipt.
* **Triage & Reproduction Assessment**: Within 5 business days.
* **Patch Release & Coordinated Advisory**: Within 7 to 14 days for confirmed high-severity issues, with full reporter credit in the GitHub Security Advisory unless anonymity is requested.
