import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '..', 'dist');

const routes = [
  { path: '/', priority: '1.0', changefreq: 'weekly' },
  { path: '/har-scrubber/', priority: '0.9', changefreq: 'weekly' },
  { path: '/exif-stripper/', priority: '0.9', changefreq: 'weekly' },
  { path: '/playground/', priority: '0.9', changefreq: 'weekly' },
  { path: '/chromium/', priority: '0.8', changefreq: 'monthly' },
  { path: '/docs/', priority: '0.9', changefreq: 'weekly' },
  { path: '/blog/', priority: '0.8', changefreq: 'weekly' },
  { path: '/blog/pre-raster-dom-pii-redaction-vs-ocr/', priority: '0.8', changefreq: 'monthly' },
  { path: '/blog/sanitize-har-files-before-sharing/', priority: '0.8', changefreq: 'monthly' },
  { path: '/blog/strip-exif-gps-metadata-losslessly/', priority: '0.8', changefreq: 'monthly' },
  { path: '/about/', priority: '0.7', changefreq: 'monthly' },
  { path: '/privacy/', priority: '0.7', changefreq: 'monthly' },
];

const lastmod = new Date().toISOString().split('T')[0];

const urlEntries = routes
  .map(
    (r) => `  <url>
    <loc>https://domscrub.com${r.path}</loc>
    <lastmod>${lastmod}</lastmod>
    <changefreq>${r.changefreq}</changefreq>
    <priority>${r.priority}</priority>
  </url>`
  )
  .join('\n');

const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urlEntries}
</urlset>
`;

fs.writeFileSync(path.join(distDir, 'sitemap.xml'), sitemapXml, 'utf8');
console.log(`[postbuild] Emitted dist/sitemap.xml with ${routes.length} canonical trailing-slash URLs.`);
