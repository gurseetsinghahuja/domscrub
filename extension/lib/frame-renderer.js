/**
 * Optional clean browser-window presentation frame renderer for DOMScrub.
 * Off by default so raw screenshots remain pixel-accurate; toggleable in Studio export.
 */

import { formatSafeDisplayUrl } from './pii-engine.js';

const PRESETS = {
  slate: {
    bgStart: '#0f172a',
    bgEnd: '#1e293b',
    chromeBg: '#1e293b',
    chromeBorder: 'rgba(148, 163, 184, 0.22)',
    pillBg: 'rgba(15, 23, 42, 0.65)',
    pillText: '#cbd5e1'
  },
  ocean: {
    bgStart: '#0c4a6e',
    bgEnd: '#312e81',
    chromeBg: '#111827',
    chromeBorder: 'rgba(255, 255, 255, 0.16)',
    pillBg: 'rgba(30, 41, 59, 0.78)',
    pillText: '#e2e8f0'
  },
  light: {
    bgStart: '#e2e8f0',
    bgEnd: '#f8fafc',
    chromeBg: '#f1f5f9',
    chromeBorder: 'rgba(15, 23, 42, 0.12)',
    pillBg: '#ffffff',
    pillText: '#475569'
  }
};

/**
 * Render an input canvas inside a polished browser window frame with soft shadow.
 * @param {HTMLCanvasElement} sourceCanvas
 * @param {{ preset?: 'slate' | 'ocean' | 'light', url?: string, padding?: number }} [opts]
 * @returns {HTMLCanvasElement}
 */
export function renderWithBrowserFrame(sourceCanvas, opts = {}) {
  const preset = PRESETS[opts.preset || 'slate'] || PRESETS.slate;
  const imgW = sourceCanvas.width;
  const imgH = sourceCanvas.height;

  const uiScale = Math.max(1, Math.min(2.5, imgW / 1200));
  const pad = Math.round((opts.padding ?? 48) * uiScale);
  const titleBarH = Math.round(38 * uiScale);
  const radius = Math.round(14 * uiScale);

  const out = document.createElement('canvas');
  out.width = imgW + pad * 2;
  out.height = imgH + titleBarH + pad * 2;

  const ctx = out.getContext('2d');
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = 'high';

  const grad = ctx.createLinearGradient(0, 0, out.width, out.height);
  grad.addColorStop(0, preset.bgStart);
  grad.addColorStop(1, preset.bgEnd);
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, out.width, out.height);

  const winX = pad;
  const winY = pad;
  const winW = imgW;
  const winH = imgH + titleBarH;

  ctx.save();
  ctx.shadowColor = 'rgba(2, 6, 23, 0.42)';
  ctx.shadowBlur = Math.round(36 * uiScale);
  ctx.shadowOffsetY = Math.round(14 * uiScale);
  roundRectPath(ctx, winX, winY, winW, winH, radius);
  ctx.fillStyle = preset.chromeBg;
  ctx.fill();
  ctx.restore();

  ctx.save();
  roundRectPath(ctx, winX, winY, winW, winH, radius);
  ctx.clip();

  ctx.fillStyle = preset.chromeBg;
  ctx.fillRect(winX, winY, winW, titleBarH);

  const dotY = winY + titleBarH / 2;
  const dotR = Math.round(5.5 * uiScale);
  const dotGap = Math.round(18 * uiScale);
  const dotStartX = winX + Math.round(18 * uiScale);
  const dotColors = ['#ef4444', '#f59e0b', '#10b981'];
  for (let i = 0; i < 3; i++) {
    ctx.beginPath();
    ctx.arc(dotStartX + i * dotGap, dotY, dotR, 0, Math.PI * 2);
    ctx.fillStyle = dotColors[i];
    ctx.fill();
  }

  if (opts.url) {
    let displayUrl = formatSafeDisplayUrl(opts.url);
    if (displayUrl.length > 56) {
      displayUrl = displayUrl.slice(0, 53) + '...';
    }
    const pillW = Math.min(winW * 0.56, Math.round(420 * uiScale));
    const pillH = Math.round(22 * uiScale);
    const pillX = winX + (winW - pillW) / 2;
    const pillY = winY + (titleBarH - pillH) / 2;

    roundRectPath(ctx, pillX, pillY, pillW, pillH, Math.round(6 * uiScale));
    ctx.fillStyle = preset.pillBg;
    ctx.fill();

    ctx.fillStyle = preset.pillText;
    ctx.font = `${Math.round(11.5 * uiScale)}px system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(displayUrl, winX + winW / 2, dotY + 0.5);
  }

  ctx.fillStyle = preset.chromeBorder;
  ctx.fillRect(winX, winY + titleBarH - 1, winW, 1);

  ctx.drawImage(sourceCanvas, winX, winY + titleBarH);
  ctx.restore();

  ctx.save();
  roundRectPath(ctx, winX + 0.5, winY + 0.5, winW - 1, winH - 1, radius);
  ctx.strokeStyle = preset.chromeBorder;
  ctx.lineWidth = Math.max(1, Math.round(uiScale));
  ctx.stroke();
  ctx.restore();

  return out;
}

function roundRectPath(ctx, x, y, w, h, r) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}
