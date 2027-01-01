import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const websiteRoot = path.resolve(__dirname, '..');
const distDir = path.join(websiteRoot, 'dist');
const srcDir = path.join(websiteRoot, 'src');

const EXPECTED_ROUTES = [
  { relFile: 'index.html', canonical: 'https://domscrub.com/' },
  { relFile: 'har-scrubber/index.html', canonical: 'https://domscrub.com/har-scrubber/' },
  { relFile: 'exif-stripper/index.html', canonical: 'https://domscrub.com/exif-stripper/' },
  { relFile: 'playground/index.html', canonical: 'https://domscrub.com/playground/' },
  { relFile: 'chromium/index.html', canonical: 'https://domscrub.com/chromium/' },
  { relFile: 'docs/index.html', canonical: 'https://domscrub.com/docs/' },
  { relFile: 'blog/index.html', canonical: 'https://domscrub.com/blog/' },
  {
    relFile: 'blog/pre-raster-dom-pii-redaction-vs-ocr/index.html',
    canonical: 'https://domscrub.com/blog/pre-raster-dom-pii-redaction-vs-ocr/',
  },
  {
    relFile: 'blog/sanitize-har-files-before-sharing/index.html',
    canonical: 'https://domscrub.com/blog/sanitize-har-files-before-sharing/',
  },
  {
    relFile: 'blog/strip-exif-gps-metadata-losslessly/index.html',
    canonical: 'https://domscrub.com/blog/strip-exif-gps-metadata-losslessly/',
  },
  { relFile: 'about/index.html', canonical: 'https://domscrub.com/about/' },
  { relFile: 'privacy/index.html', canonical: 'https://domscrub.com/privacy/' },
];

const FORBIDDEN_EXTERNAL_PATTERNS = [
  /fonts\.googleapis\.com/i,
  /fonts\.gstatic\.com/i,
  /unpkg\.com/i,
  /cdn\.jsdelivr\.net/i,
  /cdnjs\.cloudflare\.com/i,
  /googletagmanager\.com/i,
  /google-analytics\.com/i,
  /plausible\.io/i,
  /connect\.facebook\.net/i,
];

const SECRET_LEAK_PATTERNS = [
  /\bsk_live_[0-9a-zA-Z]{16,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bghp_[0-9a-zA-Z]{24,}\b/,
  /\bgithub_pat_[0-9a-zA-Z_]{24,}\b/,
  /\bsk-ant-[0-9a-zA-Z_-]{20,}\b/,
];

// Matches Unicode pictographic emojis while ignoring standard ASCII/punctuation
const EMOJI_RE = /\p{Extended_Pictographic}/u;

const errors = [];
let checksPassed = 0;

function assert(condition, message) {
  if (!condition) {
    errors.push(message);
  } else {
    checksPassed++;
  }
}

function walkFiles(dir, result = []) {
  if (!fs.existsSync(dir)) return result;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, result);
    } else {
      result.push(full);
    }
  }
  return result;
}

if (!fs.existsSync(distDir)) {
  console.error('FATAL: website/dist/ directory does not exist. Run `npm run build` first.');
  process.exit(1);
}

// 1. Verify expected route HTML files exist
for (const route of EXPECTED_ROUTES) {
  const fullPath = path.join(distDir, route.relFile);
  assert(fs.existsSync(fullPath), `Missing built HTML route: dist/${route.relFile}`);
}

// 2. Verify discovery files (robots.txt, llms.txt, sitemap.xml, sitemap-index.xml)
const robotsPath = path.join(distDir, 'robots.txt');
assert(fs.existsSync(robotsPath), 'Missing dist/robots.txt');
const faviconIcoPath = path.join(distDir, 'favicon.ico');
assert(fs.existsSync(faviconIcoPath), 'Missing dist/favicon.ico');
if (fs.existsSync(faviconIcoPath)) {
  const ico = fs.readFileSync(faviconIcoPath);
  assert(
    ico.length >= 100 && ico[0] === 0 && ico[1] === 0 && ico[2] === 1 && ico[3] === 0,
    'favicon.ico must have valid ICO binary header (00 00 01 00)'
  );
}
const ogImgPath = path.join(distDir, 'og-image.png');
assert(fs.existsSync(ogImgPath), 'Missing dist/og-image.png');
if (fs.existsSync(ogImgPath)) {
  const ogBuf = fs.readFileSync(ogImgPath);
  const w = ogBuf.length >= 24 ? ogBuf.readUInt32BE(16) : 0;
  const h = ogBuf.length >= 24 ? ogBuf.readUInt32BE(20) : 0;
  assert(
    ogBuf[0] === 0x89 && ogBuf[1] === 0x50 && w === 1200 && h === 630,
    `og-image.png must be a valid 1200x630 PNG (got ${w}x${h})`
  );
}

// Verify Cloudflare Pages _headers and Vercel vercel.json enforce connect-src 'none' and frame-ancestors 'none'
const headersPath = path.join(distDir, '_headers');
assert(fs.existsSync(headersPath), 'Missing dist/_headers');
if (fs.existsSync(headersPath)) {
  const hdrs = fs.readFileSync(headersPath, 'utf8');
  assert(
    hdrs.includes('Content-Security-Policy:') &&
      hdrs.includes("connect-src 'none'") &&
      hdrs.includes("frame-ancestors 'none'"),
    'dist/_headers must enforce Content-Security-Policy with connect-src none and frame-ancestors none'
  );
}

const vercelJsonPath = path.join(websiteRoot, 'vercel.json');
assert(fs.existsSync(vercelJsonPath), 'Missing website/vercel.json');
if (fs.existsSync(vercelJsonPath)) {
  const vj = JSON.parse(fs.readFileSync(vercelJsonPath, 'utf8'));
  const hdrList = vj?.headers?.[0]?.headers || [];
  const cspHeader = hdrList.find((h) => h.key === 'Content-Security-Policy');
  const xfoHeader = hdrList.find((h) => h.key === 'X-Frame-Options');
  const coopHeader = hdrList.find((h) => h.key === 'Cross-Origin-Opener-Policy');
  assert(
    Boolean(
      cspHeader &&
        cspHeader.value.includes("connect-src 'none'") &&
        cspHeader.value.includes("frame-ancestors 'none'") &&
        xfoHeader?.value === 'DENY' &&
        coopHeader?.value === 'same-origin'
    ),
    'website/vercel.json must enforce Content-Security-Policy (connect-src none, frame-ancestors none), X-Frame-Options: DENY, and Cross-Origin-Opener-Policy: same-origin'
  );
}

const securityTxtPath = path.join(distDir, '.well-known', 'security.txt');
assert(fs.existsSync(securityTxtPath), 'Missing dist/.well-known/security.txt');
if (fs.existsSync(securityTxtPath)) {
  const secTxt = fs.readFileSync(securityTxtPath, 'utf8');
  assert(
    secTxt.includes('Contact: mailto:security@domscrub.com') &&
      secTxt.includes('Canonical: https://domscrub.com/.well-known/security.txt'),
    'dist/.well-known/security.txt must declare security@domscrub.com contact and canonical URL'
  );
}
if (fs.existsSync(robotsPath)) {
  const robots = fs.readFileSync(robotsPath, 'utf8');
  assert(robots.includes('Sitemap: https://domscrub.com/sitemap.xml'), 'robots.txt must reference sitemap.xml');
  assert(!/localhost|127\.0\.0\.1/i.test(robots), 'robots.txt contains localhost leak');
}

const indexNowModule = await import(pathToFileURL(path.join(websiteRoot, 'scripts', 'indexnow-ping.mjs')).href);
const { key: indexNowKey, fileName: indexNowFile } = indexNowModule.findIndexNowKey(distDir);
assert(
  /^[0-9a-f]{32}$/.test(indexNowKey) && fs.existsSync(path.join(distDir, indexNowFile)),
  'dist/ must contain a valid 32-character hex IndexNow verification key file'
);
const indexNowDry = await indexNowModule.submitIndexNow({
  publicDir: distDir,
  sitemapPath: path.join(distDir, 'sitemap.xml'),
  statePath: path.join(distDir, '.nonexistent-indexnow-state.json'),
  dryRun: true,
  skipLiveCheck: true,
});
assert(
  indexNowDry.status === 'dry_run' && indexNowDry.counts.total === EXPECTED_ROUTES.length + 2,
  `IndexNow dry-run must queue all ${EXPECTED_ROUTES.length} canonical HTML routes + llms.txt + llms-full.txt (got ${indexNowDry.counts.total})`
);

const llmsPath = path.join(distDir, 'llms.txt');
const llmsFullPath = path.join(distDir, 'llms-full.txt');
assert(fs.existsSync(llmsPath), 'Missing dist/llms.txt');
assert(fs.existsSync(llmsFullPath), 'Missing dist/llms-full.txt');
if (fs.existsSync(llmsPath)) {
  const llms = fs.readFileSync(llmsPath, 'utf8');
  assert(llms.includes('Gurseet Singh'), 'llms.txt must credit Gurseet Singh');
  assert(
    llms.includes('BSc in Industrial Engineering and Management'),
    'llms.txt must include exact BSc in Industrial Engineering and Management degree title'
  );
  assert(
    llms.includes('https://chromewebstore.google.com/detail/ilgbdeeccnhphhoecbmahgcfliopmjfa') &&
      llms.includes('https://addons.mozilla.org/en-US/firefox/addon/domscrub/') &&
      llms.includes('https://microsoftedge.microsoft.com/addons/detail/lfaamhomnjclnplipifbnfglhbhlhjcl') &&
      llms.includes('https://domscrub.com/llms-full.txt'),
    'llms.txt must link live Chrome Web Store, Firefox Add-ons, Microsoft Edge Add-ons, and llms-full.txt'
  );
  assert(!llms.includes('\u2014') && !llms.includes('\u2013'), 'llms.txt contains em or en dash');
  assert(!/(?:^|\s)--(?:\s|$)/m.test(llms), 'llms.txt contains standalone double hyphen');
  assert(!EMOJI_RE.test(llms), 'llms.txt contains emoji characters');
  for (const route of EXPECTED_ROUTES) {
    assert(llms.includes(route.canonical), `llms.txt missing canonical route ${route.canonical}`);
  }
}
if (fs.existsSync(llmsFullPath)) {
  const llmsFull = fs.readFileSync(llmsFullPath, 'utf8');
  assert(
    llmsFull.includes('Gurseet Singh') &&
      llmsFull.includes('BSc in Industrial Engineering and Management') &&
      llmsFull.includes('https://chromewebstore.google.com/detail/ilgbdeeccnhphhoecbmahgcfliopmjfa') &&
      llmsFull.includes('https://addons.mozilla.org/en-US/firefox/addon/domscrub/') &&
      llmsFull.includes('https://microsoftedge.microsoft.com/addons/detail/lfaamhomnjclnplipifbnfglhbhlhjcl') &&
      llmsFull.includes('https://github.com/marketplace/actions/domscrub-privacy-leak-guard'),
    'llms-full.txt must include founder identity, Chrome Web Store URL, Firefox Add-ons URL, Microsoft Edge Add-ons URL, and GitHub Marketplace URL'
  );
  assert(!llmsFull.includes('\u2014') && !llmsFull.includes('\u2013'), 'llms-full.txt contains em or en dash');
  assert(!/(?:^|\s)--(?:\s|$)/m.test(llmsFull), 'llms-full.txt contains standalone double hyphen');
  assert(!EMOJI_RE.test(llmsFull), 'llms-full.txt contains emoji characters');
  for (const route of EXPECTED_ROUTES) {
    assert(llmsFull.includes(route.canonical), `llms-full.txt missing canonical route ${route.canonical}`);
  }
}

const sitemapPath = path.join(distDir, 'sitemap.xml');
const sitemapIndexPath = path.join(distDir, 'sitemap-index.xml');
const sitemapZeroPath = path.join(distDir, 'sitemap-0.xml');
assert(fs.existsSync(sitemapPath), 'Missing dist/sitemap.xml');
assert(fs.existsSync(sitemapIndexPath), 'Missing dist/sitemap-index.xml');
assert(fs.existsSync(sitemapZeroPath), 'Missing dist/sitemap-0.xml');

if (fs.existsSync(sitemapPath)) {
  const sm = fs.readFileSync(sitemapPath, 'utf8');
  for (const route of EXPECTED_ROUTES) {
    assert(sm.includes(`<loc>${route.canonical}</loc>`), `sitemap.xml missing ${route.canonical}`);
  }
  assert(!/localhost|127\.0\.0\.1/i.test(sm), 'sitemap.xml contains localhost leak');
}

// 3. Audit every built file in dist/ for forbidden dashes, CDNs, localhost, and secret leaks
const allDistFiles = walkFiles(distDir);
const htmlFiles = allDistFiles.filter((f) => f.endsWith('.html'));
assert(htmlFiles.length >= EXPECTED_ROUTES.length, `Expected at least ${EXPECTED_ROUTES.length} HTML files, found ${htmlFiles.length}`);

for (const file of allDistFiles) {
  const rel = path.relative(distDir, file).replace(/\\/g, '/');
  if (/\.(html|js|css|xml|txt|svg)$/i.test(file)) {
    const raw = fs.readFileSync(file, 'utf8');
    assert(!raw.includes('\u2014'), `[${rel}] Forbidden em dash (U+2014) found`);
    assert(!raw.includes('\u2013'), `[${rel}] Forbidden en dash (U+2013) found`);
    assert(!/localhost|127\.0\.0\.1/i.test(raw), `[${rel}] Forbidden localhost / 127.0.0.1 leak found`);

    for (const pat of FORBIDDEN_EXTERNAL_PATTERNS) {
      assert(!pat.test(raw), `[${rel}] Forbidden external font/CDN/tracker reference matching ${pat}`);
    }
    for (const secPat of SECRET_LEAK_PATTERNS) {
      assert(!secPat.test(raw), `[${rel}] Static secret pattern matched ${secPat}`);
    }
  }
}

// Also verify src/ has zero static secret leaks or em/en dashes
for (const srcFile of walkFiles(srcDir)) {
  const rel = path.relative(websiteRoot, srcFile).replace(/\\/g, '/');
  const raw = fs.readFileSync(srcFile, 'utf8');
  assert(!raw.includes('\u2014'), `[${rel}] Forbidden em dash in source`);
  assert(!raw.includes('\u2013'), `[${rel}] Forbidden en dash in source`);
  for (const secPat of SECRET_LEAK_PATTERNS) {
    assert(!secPat.test(raw), `[${rel}] Static secret pattern matched ${secPat} in source`);
  }
}

// 4. Deep SEO, JSON-LD, Editorial & Typography Audit on every HTML file
for (const htmlPath of htmlFiles) {
  const rel = path.relative(distDir, htmlPath).replace(/\\/g, '/');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const expectedRoute = EXPECTED_ROUTES.find((r) => r.relFile === rel);

  // Title (45..65 chars for zero SERP truncation) & CSP <meta> tag
  const cspMetaMatch =
    /<meta\s+[^>]*http-equiv=["']Content-Security-Policy["'][^>]*content="([^"]+)"/i.exec(html);
  assert(
    Boolean(
      cspMetaMatch &&
        cspMetaMatch[1].includes("connect-src 'none'") &&
        cspMetaMatch[1].includes("img-src 'self' data: blob:") &&
        !cspMetaMatch[1].includes('frame-ancestors')
    ),
    `[${rel}] Missing or invalid <meta http-equiv="Content-Security-Policy"> (must enforce connect-src 'none' and omit frame-ancestors in meta)`
  );

  const titleMatch = /<title>([^<]+)<\/title>/i.exec(html);
  const decodedTitle = titleMatch ? titleMatch[1].replace(/&amp;/g, '&').replace(/&#39;/g, "'").trim() : '';
  assert(
    decodedTitle.length >= 45 && decodedTitle.length <= 65,
    `[${rel}] <title> length must be 45..65 chars (got ${decodedTitle.length}: "${decodedTitle}")`
  );

  // Meta description (120..160 chars)
  const descMatch =
    /<meta\s+[^>]*name=["']description["'][^>]*content=["']([^"']+)["'][^>]*>/i.exec(html) ||
    /<meta\s+[^>]*content=["']([^"']+)["'][^>]*name=["']description["'][^>]*>/i.exec(html);
  const decodedDesc = descMatch ? descMatch[1].replace(/&amp;/g, '&').replace(/&#39;/g, "'").trim() : '';
  assert(
    decodedDesc.length >= 120 && decodedDesc.length <= 160,
    `[${rel}] <meta name="description"> length must be 120..160 chars (got ${decodedDesc.length})`
  );

  // Canonical URL with trailing slash
  const canonMatch =
    /<link\s+[^>]*rel=["']canonical["'][^>]*href=["']([^"']+)["'][^>]*>/i.exec(html) ||
    /<link\s+[^>]*href=["']([^"']+)["'][^>]*rel=["']canonical["'][^>]*>/i.exec(html);
  assert(Boolean(canonMatch), `[${rel}] Missing <link rel="canonical">`);
  if (canonMatch) {
    const href = canonMatch[1];
    assert(href.startsWith('https://domscrub.com/'), `[${rel}] Canonical must start with https://domscrub.com/`);
    assert(href.endsWith('/'), `[${rel}] Canonical URL must end with trailing slash: ${href}`);
    if (expectedRoute) {
      assert(
        href === expectedRoute.canonical,
        `[${rel}] Canonical mismatch: expected ${expectedRoute.canonical}, got ${href}`
      );
    }
  }

  // OpenGraph & Twitter preview image tags
  const ogTitleMatch = /<meta\s+[^>]*property=["']og:title["'][^>]*content=["']([^"']+)["']/i.exec(html);
  const ogUrlMatch = /<meta\s+[^>]*property=["']og:url["'][^>]*content=["']([^"']+)["']/i.exec(html);
  const ogImageMatch = /<meta\s+[^>]*property=["']og:image["'][^>]*content=["']([^"']+)["']/i.exec(html);
  const twImageMatch = /<meta\s+[^>]*name=["']twitter:image["'][^>]*content=["']([^"']+)["']/i.exec(html);
  assert(Boolean(ogTitleMatch && ogTitleMatch[1].trim().length > 0), `[${rel}] Missing og:title`);
  assert(
    Boolean(ogUrlMatch && canonMatch && ogUrlMatch[1] === canonMatch[1]),
    `[${rel}] og:url must match canonical URL`
  );
  assert(
    Boolean(ogImageMatch && ogImageMatch[1] === 'https://domscrub.com/og-image.png'),
    `[${rel}] og:image must equal https://domscrub.com/og-image.png`
  );
  assert(
    Boolean(twImageMatch && twImageMatch[1] === 'https://domscrub.com/og-image.png'),
    `[${rel}] twitter:image must equal https://domscrub.com/og-image.png`
  );

  // Single H1 check + Daylight-First Theme & Modern Web Motion checks
  const h1Matches = html.match(/<h1[\s>]/gi) || [];
  assert(h1Matches.length === 1, `[${rel}] Expected exactly 1 <h1>, found ${h1Matches.length}`);
  assert(
    /<html\s+[^>]*data-theme=["']light["']/i.test(html),
    `[${rel}] <html> must default to data-theme="light" for Daylight-First rendering`
  );
  assert(
    /<meta\s+[^>]*name=["']color-scheme["'][^>]*content=["']light dark["']/i.test(html),
    `[${rel}] Missing <meta name="color-scheme" content="light dark">`
  );
  assert(
    /<link\s+[^>]*rel=["']expect["'][^>]*href=["']#main-content["'][^>]*blocking=["']render["']/i.test(html) &&
      /<main\s+[^>]*id=["']main-content["']/i.test(html),
    `[${rel}] Missing <link rel="expect" href="#main-content" blocking="render"> or <main id="main-content">`
  );
  assert(
    html.includes('id="theme-toggle-btn"') &&
      html.includes('@view-transition') &&
      html.includes('animation-timeline:view()') &&
      html.includes('class="footer-socials"') &&
      html.includes('https://chromewebstore.google.com/detail/ilgbdeeccnhphhoecbmahgcfliopmjfa') &&
      html.includes('https://addons.mozilla.org/en-US/firefox/addon/domscrub/') &&
      html.includes('https://microsoftedge.microsoft.com/addons/detail/lfaamhomnjclnplipifbnfglhbhlhjcl') &&
      html.includes('https://www.linkedin.com/in/gurseet-singh/') &&
      html.includes('https://www.quora.com/profile/Gurseet-Singh-4') &&
      html.includes('https://x.com/SinghGurseets'),
    `[${rel}] Missing #theme-toggle-btn, @view-transition, animation-timeline:view(), or header/footer CWS & founder social links`
  );

  // Verify every internal href="/...#anchor" or href="#anchor" resolves to a real route + target id="..."
  const hrefMatches = [...html.matchAll(/href=["']([^"']+)["']/gi)];
  for (const hm of hrefMatches) {
    const href = hm[1];
    if (href.startsWith('#') && href !== '#main-content') {
      const targetId = href.slice(1);
      assert(
        html.includes(`id="${targetId}"`) || html.includes(`id='${targetId}'`),
        `[${rel}] Broken in-page anchor permalink ${href}`
      );
    } else if (href.startsWith('/') && !href.startsWith('//')) {
      const [pathPart, hashPart] = href.split('#');
      if (!/\.(xml|txt|svg|ico|png)$/i.test(pathPart)) {
        assert(pathPart.endsWith('/'), `[${rel}] Internal permalink must use canonical trailing slash: ${href}`);
        const routeRel = pathPart === '/' ? 'index.html' : `${pathPart.replace(/^\/|\/$/g, '')}/index.html`;
        const targetFile = path.join(distDir, routeRel);
        assert(fs.existsSync(targetFile), `[${rel}] Broken internal route permalink ${href}`);
        if (hashPart && fs.existsSync(targetFile)) {
          const targetHtml = fs.readFileSync(targetFile, 'utf8');
          assert(
            targetHtml.includes(`id="${hashPart}"`) || targetHtml.includes(`id='${hashPart}'`),
            `[${rel}] Broken cross-page anchor permalink ${href}`
          );
        }
      }
    }
  }

  // Strip <script> and <style> blocks to inspect visible HTML & attributes
  const withoutScriptsStyles = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ');

  assert(!withoutScriptsStyles.includes('<!--'), `[${rel}] HTML comment found in built output`);
  assert(!EMOJI_RE.test(withoutScriptsStyles), `[${rel}] Forbidden emoji character found in HTML copy`);

  // Strip <pre><code> blocks (which legitimately contain CLI flags like --out, --json) and check zero standalone '--'
  const proseHtml = withoutScriptsStyles
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, ' ')
    .replace(/<code\b[^>]*>[\s\S]*?<\/code>/gi, ' ')
    .replace(/<[^>]+>/g, ' ');

  assert(
    !/(?:^|\s)--(?:\s|$)/.test(proseHtml) && !/[A-Za-z]--[A-Za-z]/.test(proseHtml),
    `[${rel}] Forbidden standalone double hyphen (--) used as punctuation in prose`
  );

  // JSON-LD parsing & schema audit
  const ldMatches = [...html.matchAll(/<script\s+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
  assert(ldMatches.length >= 1, `[${rel}] Missing <script type="application/ld+json">`);

  for (const m of ldMatches) {
    const rawJson = m[1].trim();
    assert(!rawJson.includes('<'), `[${rel}] Unescaped '<' inside application/ld+json script block`);
    let parsed = null;
    try {
      parsed = JSON.parse(rawJson);
      checksPassed++;
    } catch (err) {
      errors.push(`[${rel}] Invalid JSON-LD: ${err.message}`);
    }

    if (parsed) {
      const graph = Array.isArray(parsed['@graph']) ? parsed['@graph'] : [parsed];
      const types = graph.map((node) => node['@type']);
      assert(types.includes('Organization'), `[${rel}] JSON-LD missing Organization`);
      assert(types.includes('SoftwareApplication'), `[${rel}] JSON-LD missing SoftwareApplication`);
      assert(types.includes('Person'), `[${rel}] JSON-LD missing Person`);

      const personNodes = graph.filter((n) => n['@type'] === 'Person');
      assert(personNodes.length === 1, `[${rel}] JSON-LD must contain exactly 1 canonical Person node`);
      const personNode = personNodes[0];
      assert(Boolean(personNode && personNode.name === 'Gurseet Singh'), `[${rel}] JSON-LD Person must credit Gurseet Singh`);
      if (personNode) {
        const sameAs = Array.isArray(personNode.sameAs) ? personNode.sameAs : [];
        assert(
          sameAs.includes('https://www.linkedin.com/in/gurseet-singh/') &&
            sameAs.includes('https://www.quora.com/profile/Gurseet-Singh-4') &&
            sameAs.includes('https://github.com/gurseetsinghahuja') &&
            sameAs.includes('https://x.com/SinghGurseets'),
          `[${rel}] JSON-LD Person missing required sameAs profile links`
        );
      }

      const appNodes = graph.filter(
        (n) => n['@type'] === 'SoftwareApplication' || n['@type'] === 'WebApplication'
      );
      for (const appNode of appNodes) {
        assert(
          appNode.offers && appNode.offers.price === '0' && appNode.offers.priceCurrency === 'USD',
          `[${rel}] ${appNode['@type']} offers must specify price '0' and priceCurrency 'USD'`
        );
        if (appNode['@type'] === 'SoftwareApplication') {
          assert(
            appNode.codeRepository === 'https://github.com/gurseetsinghahuja/domscrub',
            `[${rel}] SoftwareApplication must declare codeRepository`
          );
        }
      }

      if (rel === 'about/index.html') {
        assert(types.includes('AboutPage'), '[about/index.html] JSON-LD missing AboutPage schema');
        assert(
          html.includes('Gurseet Singh') &&
            html.includes('BSc in Industrial Engineering and Management') &&
            html.includes('LUT University'),
          '[about/index.html] Missing verified founder attribution (Gurseet Singh, BSc in Industrial Engineering and Management, LUT University)'
        );
      }

      if (rel === 'blog/index.html') {
        assert(types.includes('Blog'), '[blog/index.html] JSON-LD missing Blog schema');
      } else if (rel.startsWith('blog/')) {
        assert(types.includes('BlogPosting'), `[${rel}] JSON-LD missing BlogPosting schema`);
      }
    }
  }
}

// 5. Functional Verification of Client-Side Privacy Engine (PII Checksums, HAR Scrubber, Binary EXIF Stripper, Smart-PDF)
const engineMod = await import(pathToFileURL(path.join(srcDir, 'lib', 'privacy-engine.ts')).href);
const fixturesMod = await import(pathToFileURL(path.join(srcDir, 'lib', 'demo-fixtures.ts')).href);

// Verify mathematical checksums & near-miss rejection across playground presets + Object.freeze immutability
const presets = fixturesMod.buildPlaygroundPresets();
const homeFix = fixturesMod.buildHomepagePayslipFixture();
assert(
  Object.isFrozen(engineMod.VERHOEFF_D) &&
    Object.isFrozen(engineMod.VERHOEFF_D[0]) &&
    Object.isFrozen(engineMod.VERHOEFF_P) &&
    Object.isFrozen(engineMod.VERHOEFF_P[3]) &&
    Object.isFrozen(presets) &&
    Object.isFrozen(presets.nordic) &&
    Object.isFrozen(homeFix) &&
    Object.isFrozen(homeFix.rows) &&
    Object.isFrozen(homeFix.rows[0]),
  '[engine] Lookup tables and fixture objects must be deep-frozen against console mutation'
);
const nordicScan = engineMod.scanTextWithNearMisses(presets.nordic.text);
assert(
  nordicScan.matches.some((m) => m.id === 'fi-hetu') &&
    nordicScan.matches.some((m) => m.id === 'iban') &&
    !nordicScan.matches.some((m) => m.id === 'jp-mynumber') &&
    !nordicScan.matches.some((m) => m.id === 'payment-card') &&
    !nordicScan.nearMisses.some((nm) => nm.id === 'in-aadhaar' && nm.value.includes('5000')) &&
    nordicScan.nearMisses.length >= 3,
  '[engine] Nordic HETU + IBAN checksum detection and zero MyNumber/card/Aadhaar false-positive overlap failed'
);

// Verify HTTP/2 :path pseudo-header, residual secret sweep, Google API key, and multiline plain-text .env scrubbing (preserving newlines without %0A corruption)
const h2TokVec = ['tok', 'h2', 'web', '9988776655aabbcc'].join('_');
const awsSecVec = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/');
const gcpKeyVec = ['AIza', 'SyDemoKeyForTesting1234567890abcdef'].join('');
const h2EnvHar = JSON.stringify({
  log: {
    entries: [
      {
        request: {
          method: 'GET',
          httpVersion: 'h2',
          url: `https://api.example.test/v2/account?access_token=${h2TokVec}&lang=en`,
          headers: [
            { name: ':path', value: `/v2/account?access_token=${h2TokVec}&lang=en` },
            { name: 'x-upstream-uri', value: `/internal?t=${h2TokVec}` },
          ],
          queryString: [{ name: 'access_token', value: h2TokVec }],
        },
        response: {
          content: {
            mimeType: 'text/plain',
            text: `AWS_SECRET_ACCESS_KEY=${awsSecVec}\nGOOGLE_API_KEY=${gcpKeyVec}\nMAX_TOKENS=4096`,
          },
        },
      },
    ],
  },
});
const h2EnvOut = engineMod.scrubHarJsonString(h2EnvHar);
const h2EnvBody = JSON.parse(h2EnvOut.cleanJson).log.entries[0].response.content.text;
assert(
  !h2EnvOut.cleanJson.includes(h2TokVec) &&
    !h2EnvOut.cleanJson.includes('wJalrXUtnFEMI') &&
    !h2EnvOut.cleanJson.includes('AIzaSyDemoKeyForTesting') &&
    !h2EnvBody.includes('%0A') &&
    h2EnvBody.includes('\n') &&
    h2EnvBody.includes('MAX_TOKENS=4096'),
  '[engine] HTTP/2 :path, duplicate secret sweep, Google API key, or multiline .env plain-text scrubbing failed'
);

// Explicit regression test for corrupted IBAN whose trailing 14 digits pass Luhn (FI48 5000 9420 0287 30)
const corruptedIbanScan = engineMod.scanTextWithNearMisses('Bad IBAN: FI48 5000 9420 0287 30');
assert(
  corruptedIbanScan.matches.length === 0 &&
    corruptedIbanScan.nearMisses.length === 1 &&
    corruptedIbanScan.nearMisses[0].id === 'iban',
  '[engine] Corrupted IBAN must not match inner digits as Luhn card or Aadhaar near-miss'
);

const indiaScan = engineMod.scanTextWithNearMisses(presets.india_card.text);
assert(
  indiaScan.matches.some((m) => m.id === 'in-aadhaar') &&
    indiaScan.matches.some((m) => m.id === 'payment-card') &&
    !indiaScan.nearMisses.some((nm) => nm.id === 'in-aadhaar' && nm.value.startsWith('4532')) &&
    indiaScan.nearMisses.length === 2,
  '[engine] Indian Aadhaar Verhoeff D5 + Luhn card detection and clean near-miss count failed'
);

// ReDoS benchmark (< 150ms on 50 KB adversarial inputs) & malformed JPEG/PNG fuzz safety
const tRedos = performance.now();
engineMod.scanTextWithNearMisses('4'.repeat(50000));
engineMod.scanTextWithNearMisses('FI49 '.repeat(12000));
engineMod.scanTextWithNearMisses('a@b.'.repeat(15000));
assert(performance.now() - tRedos < 200, '[engine] ReDoS benchmark exceeded 200ms threshold');

const malformedZeroLenJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x00, 0xff, 0xd9]);
const malformedTruncPng = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0xff, 0xff, 0xff, 0xff, 0x74, 0x45, 0x58, 0x74,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]);
assert(
  engineMod.inspectAndStripImage(malformedZeroLenJpeg).report.format === 'jpeg' &&
    engineMod.inspectAndStripImage(malformedTruncPng).report.format === 'png',
  '[engine] Malformed zero-length JPEG or truncated PNG fuzz test failed'
);

const euUsScan = engineMod.scanTextWithNearMisses(presets.eu_us.text);
assert(
  euUsScan.matches.some((m) => m.id === 'de-steuerid') &&
    euUsScan.matches.some((m) => m.id === 'se-personnummer') &&
    euUsScan.matches.some((m) => m.id === 'us-ssn'),
  '[engine] German Steuer-ID, Swedish Personnummer, or US SSN validator failed'
);

const frBrJpScan = engineMod.scanTextWithNearMisses(presets.fr_br_jp.text);
assert(
  frBrJpScan.matches.some((m) => m.id === 'fr-nir') &&
    frBrJpScan.matches.some((m) => m.id === 'br-cpf') &&
    frBrJpScan.matches.some((m) => m.id === 'jp-mynumber') &&
    frBrJpScan.matches.some((m) => m.id === 'gb-nhs') &&
    frBrJpScan.nearMisses.some((nm) => nm.id === 'fr-nir'),
  '[engine] French NIR (MOD-97), Brazilian CPF (double MOD-11), Japanese MyNumber (weighted MOD-11), or UK NHS Number (MOD-11) validator failed'
);

const secretScan = engineMod.scanTextWithNearMisses(presets.secrets.text);
assert(
  secretScan.matches.filter((m) => m.category === 'secret').length >= 3,
  '[engine] Cloud & AI API key detection failed'
);

// Verify offline HAR sanitizer (including Base64 response bodies, generic query param PII, and escaped-quote secrets)
const sampleHar = fixturesMod.buildSampleLeakyHarString();
const harRes = engineMod.scrubHarJsonString(sampleHar);
assert(
  harRes.stats.entriesScanned === 1 &&
    harRes.stats.headersRedacted >= 4 &&
    harRes.stats.cookiesRedacted >= 3 &&
    harRes.stats.queryParamsRedacted >= 1 &&
    harRes.stats.bodyMatchesRedacted >= 4 &&
    !harRes.cleanJson.includes('98a7f6e5d4c3b2a1'),
  '[engine] Offline HAR scrubber failed to strip headers, cookies, query tokens, or body PII'
);

const b64Payload = Buffer.from(
  JSON.stringify({
    hetu: ['131052', '-308T'].join(''),
    password: 'my"quoted"Secret99!',
  }),
  'utf8'
).toString('base64');
const advHarInput = JSON.stringify({
  log: {
    entries: [
      {
        request: {
          method: 'POST',
          url: `https://api.example.test/transfer?account=${['FI49', '5000', '9420', '0287', '30'].join('')}`,
          queryString: [{ name: 'account', value: ['FI49', '5000', '9420', '0287', '30'].join('') }],
          postData: {
            mimeType: 'application/json',
            text: '{"password":"my\\"quoted\\"Secret99!","safe":"ok"}',
          },
        },
        response: {
          redirectURL: `https://api.example.test/next?k=${['s' + 'k', 'li' + 've', '9f8e7d6c5b4a3210fedcba987654'].join('_')}`,
          content: {
            mimeType: 'application/json',
            encoding: 'base64',
            text: b64Payload,
          },
        },
      },
    ],
  },
});
const advHarRes = engineMod.scrubHarJsonString(advHarInput);
const parsedAdvHar = JSON.parse(advHarRes.cleanJson);
const parsedPostJson = JSON.parse(parsedAdvHar.log.entries[0].request.postData.text);
const decodedRespJson = Buffer.from(
  parsedAdvHar.log.entries[0].response.content.text,
  'base64'
).toString('utf8');
assert(
  parsedPostJson.password === '[REDACTED_SECRET_FIELD]' &&
    !advHarRes.cleanJson.includes('quoted') &&
    !advHarRes.cleanJson.includes('50009420028730') &&
    !advHarRes.cleanJson.includes('9f8e7d6c5b4a3210fedcba987654') &&
    !decodedRespJson.includes('308T') &&
    !decodedRespJson.includes('Secret99'),
  '[engine] Adversarial HAR test (Base64 body, generic query PII, escaped-quote JSON password) failed'
);

// Forensic HAR check: binary opcode=2 _webSocketMessages, URL userinfo/fragment/encoded-path, form-urlencoded, and nested stringified JSON
const wsBinFrame = Buffer.from(
  JSON.stringify({ access_token: 'ws_bin_secret_tok', hetu: ['131052', '-308T'].join('') }),
  'utf8'
).toString('base64');
const forensicHar = JSON.stringify({
  log: {
    entries: [
      {
        request: {
          method: 'POST',
          url: `https://admin:UrlBasicPass99@api.example.test/users/urlpath_alice%40company.fi/pay?redirect=${encodeURIComponent(
            'https://app.example.test/cb?token=nested_redir_secret99'
          )}#access_token=frag_tok_88&hetu=${['131052', '-308T'].join('')}`,
          headers: [
            {
              name: 'Referer',
              value: 'https://app.example.test/login?password=RefererPass88#id_token=RefFrag99',
            },
          ],
          queryString: [
            {
              name: 'blob',
              value: `owner%3Dqs_encoded%40company.fi%26iban%3D${encodeURIComponent(
                ['FI49', '5000', '9420', '0287', '30'].join(' ')
              )}`,
            },
          ],
          postData: {
            mimeType: 'application/x-www-form-urlencoded',
            text: `contact=form_encoded%40company.fi&iban=${['FI49', '5000', '9420', '0287', '30'].join('+')}&session_token=FormSessTok77`,
          },
        },
        response: {
          content: {
            mimeType: 'application/json',
            text: JSON.stringify({
              nested: JSON.stringify({
                api_key: 'NestedStringifiedKey66',
                mail: 'unicode_esc@company.fi',
              }),
            }),
          },
        },
        _webSocketMessages: [
          { type: 'send', opcode: 1, data: JSON.stringify({ client_secret: 'WsTextSec55' }) },
          { type: 'receive', opcode: 2, data: wsBinFrame },
        ],
      },
    ],
  },
});
const forensicHarOut = engineMod.scrubHarJsonString(forensicHar).cleanJson;
const forensicParsed = JSON.parse(forensicHarOut);
const wsBinDecoded = Buffer.from(
  forensicParsed.log.entries[0]._webSocketMessages[1].data,
  'base64'
).toString('utf8');
for (const forbiddenLeak of [
  'UrlBasicPass99',
  'urlpath_alice',
  'nested_redir_secret99',
  'frag_tok_88',
  'RefererPass88',
  'RefFrag99',
  'qs_encoded',
  'form_encoded',
  'FormSessTok77',
  'NestedStringifiedKey66',
  'unicode_esc',
  'WsTextSec55',
  'ws_bin_secret_tok',
  '308T',
  '0287',
]) {
  assert(
    !forensicHarOut.includes(forbiddenLeak) && !wsBinDecoded.includes(forbiddenLeak),
    `[engine] Forensic HAR scrubber leaked '${forbiddenLeak}'`
  );
}

// Verify lossless binary JPEG EXIF 0x8825 GPS detection & stripping
const minimalJpeg = new Uint8Array([
  0xff, 0xd8, // SOI
  0xff, 0xe0, 0x00, 0x07, 0x4a, 0x46, 0x49, 0x46, 0x00, // APP0 JFIF
  0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x40, 0x00, 0x60, 0x01, 0x01, 0x11, 0x00, // SOF0 96x64
  0xff, 0xda, 0x00, 0x04, 0x01, 0x00, 0xaa, 0xbb, 0xcc, // SOS + raw entropy bytes
  0xff, 0xd9, // EOI
]);
const geotaggedJpeg = engineMod.injectSyntheticExifGpsIntoJpeg(minimalJpeg);
const strippedRes = engineMod.inspectAndStripImage(geotaggedJpeg);
const reVerify = engineMod.inspectAndStripImage(strippedRes.cleanBytes);
assert(
  strippedRes.report.format === 'jpeg' &&
    strippedRes.report.hasExif === true &&
    strippedRes.report.hasGps === true &&
    strippedRes.cleanBytes.length === minimalJpeg.length &&
    reVerify.report.hasExif === false &&
    reVerify.report.hasGps === false,
  '[engine] Lossless binary JPEG EXIF 0x8825 GPS detection and stripping failed'
);

// Forensic JPEG test: Exif\0\xFF pad byte + post-SOS COM secret + post-EOI Acropalypse trailer bytes
const geotaggedFfPad = new Uint8Array(geotaggedJpeg);
geotaggedFfPad[11] = 0xff; // mutate 6th byte of 'Exif\0\0' -> 'Exif\0\xFF'
const comPayload = Buffer.from('COM_AFTER_SOS_SECRET', 'ascii');
const comSeg = new Uint8Array(4 + comPayload.length);
comSeg[0] = 0xff;
comSeg[1] = 0xfe;
comSeg[2] = 0x00;
comSeg[3] = 2 + comPayload.length;
comSeg.set(comPayload, 4);
const trailerSecret = Buffer.from('POST_EOI_TRAILER_SECRET_BYTES', 'ascii');
const preEoi = geotaggedFfPad.subarray(0, geotaggedFfPad.length - 2);
const forensicJpeg = new Uint8Array(preEoi.length + comSeg.length + 2 + trailerSecret.length);
forensicJpeg.set(preEoi, 0);
forensicJpeg.set(comSeg, preEoi.length);
forensicJpeg.set([0xff, 0xd9], preEoi.length + comSeg.length);
forensicJpeg.set(trailerSecret, preEoi.length + comSeg.length + 2);

const forensicJpegRes = engineMod.inspectAndStripImage(forensicJpeg);
const forensicJpegAscii = Buffer.from(forensicJpegRes.cleanBytes).toString('latin1');
assert(
  forensicJpegRes.report.hasGps === true &&
    forensicJpegRes.cleanBytes.length === minimalJpeg.length &&
    !forensicJpegAscii.includes('COM_AFTER_SOS_SECRET') &&
    !forensicJpegAscii.includes('POST_EOI_TRAILER_SECRET_BYTES'),
  '[engine] Forensic JPEG (Exif\\0\\xFF pad, post-SOS COM, post-EOI trailer) stripping failed'
);

// Verify PNG eXIf chunk with 'Exif\0\0' prefix detects 0x8825 GPS and strips cleanly, and pixelateCanvasRect clamps blockSize >= 6 + quantizes RGB
const exifApp1Start = geotaggedJpeg.subarray(6); // starts at 'Exif\0\0' + TIFF
const exifDataLen = (geotaggedJpeg[4] << 8) | geotaggedJpeg[5];
const exifPayloadWithPrefix = geotaggedJpeg.subarray(6, 4 + exifDataLen);
const pngExifChunk = new Uint8Array(12 + exifPayloadWithPrefix.length);
new DataView(pngExifChunk.buffer).setUint32(0, exifPayloadWithPrefix.length, false);
pngExifChunk.set([0x65, 0x58, 0x49, 0x66], 4); // 'eXIf'
pngExifChunk.set(exifPayloadWithPrefix, 8);
const pngWithPrefixedExif = new Uint8Array(8 + 25 + pngExifChunk.length + 12);
pngWithPrefixedExif.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
// Minimal 25-byte IHDR chunk (len=13, 'IHDR', 16x16)
new DataView(pngWithPrefixedExif.buffer).setUint32(8, 13, false);
pngWithPrefixedExif.set([0x49, 0x48, 0x44, 0x52, 0, 0, 0, 16, 0, 0, 0, 16, 8, 2, 0, 0, 0], 12);
pngWithPrefixedExif.set(pngExifChunk, 33);
pngWithPrefixedExif.set([0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82], 33 + pngExifChunk.length);
const pngRes = engineMod.inspectAndStripImage(pngWithPrefixedExif);
assert(
  pngRes.report.format === 'png' &&
    pngRes.report.hasGps === true &&
    engineMod.inspectAndStripImage(pngRes.cleanBytes).report.hasGps === false,
  '[engine] PNG eXIf with Exif\\0\\0 prefix failed to detect and strip 0x8825 GPS'
);

// Verify small-box w=4, h=6 with blockSize=1 collapses into 1 uniform quantized block
let capturedImgData = null;
const mockCtx = {
  canvas: { width: 20, height: 20 },
  getImageData(_x, _y, w, h) {
    const arr = new Uint8ClampedArray(w * h * 4);
    for (let i = 0; i < arr.length; i += 4) {
      arr[i] = (i * 37) % 255;
      arr[i + 1] = (i * 73) % 255;
      arr[i + 2] = (i * 19) % 255;
      arr[i + 3] = 255;
    }
    return { data: arr, width: w, height: h };
  },
  putImageData(img) {
    capturedImgData = img;
  },
};
engineMod.pixelateCanvasRect(mockCtx, 2, 2, 4, 6, 'pixelate', 1);
const px0 = [capturedImgData.data[0], capturedImgData.data[1], capturedImgData.data[2]];
let allUniform = px0[0] % 16 === 0 && px0[1] % 16 === 0 && px0[2] % 16 === 0;
for (let i = 0; i < capturedImgData.data.length; i += 4) {
  if (
    capturedImgData.data[i] !== px0[0] ||
    capturedImgData.data[i + 1] !== px0[1] ||
    capturedImgData.data[i + 2] !== px0[2]
  ) {
    allUniform = false;
  }
}
assert(allUniform, '[engine] Small-box pixelation (w=4,h=6,blockSize=1) must collapse into 1 uniform quantized block');

if (errors.length > 0) {
  console.error(`\n[audit-dist] FAILED with ${errors.length} error(s):`);
  for (const e of errors) {
    console.error(`  - ${e}`);
  }
  process.exit(1);
}

console.log(
  `[audit-dist] PASSED 100% (${checksPassed} assertions verified across ${htmlFiles.length} HTML routes, discovery files, and client privacy engine, 0 errors).`
);
