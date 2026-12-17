function parseHexColor(color) {
  if (Array.isArray(color) && color.length >= 3) {
    return [color[0] & 255, color[1] & 255, color[2] & 255, color.length >= 4 ? (color[3] & 255) : 255];
  }
  if (typeof color === 'string' && color.startsWith('#')) {
    const hex = color.slice(1);
    if (hex.length === 3) {
      return [
        parseInt(hex[0] + hex[0], 16),
        parseInt(hex[1] + hex[1], 16),
        parseInt(hex[2] + hex[2], 16),
        255
      ];
    }
    if (hex.length === 6) {
      return [
        parseInt(hex.slice(0, 2), 16),
        parseInt(hex.slice(2, 4), 16),
        parseInt(hex.slice(4, 6), 16),
        255
      ];
    }
  }
  return [0, 0, 0, 255];
}

function quantizeChannel(value) {
  return Math.min(255, Math.round(value / 16) * 16);
}

export function pixelateRgbaBuffer(rgbaUint8, width, height, rects, blockSize = 10, options = {}) {
  if (!(rgbaUint8 instanceof Uint8Array) && !(rgbaUint8 instanceof Uint8ClampedArray)) {
    throw new TypeError('rgbaUint8 must be a Uint8Array or Uint8ClampedArray.');
  }
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw new RangeError('width and height must be positive integers.');
  }
  if (rgbaUint8.length < width * height * 4) {
    throw new RangeError('rgbaUint8 length is smaller than width * height * 4.');
  }
  if (!Array.isArray(rects) || rects.length === 0) {
    return rgbaUint8;
  }

  const mode = options.mode === 'blackout' ? 'blackout' : 'pixelate';
  const hasExplicitDpr = typeof options.dpr === 'number' && options.dpr > 0;
  const dpr = hasExplicitDpr ? options.dpr : 1;
  const hasExplicitPadding = typeof options.padding === 'number';
  const padding = hasExplicitPadding ? options.padding : 0;
  const rawBlock = hasExplicitDpr
    ? Math.round((Number(blockSize) || 10) * dpr)
    : Math.floor(Number(blockSize) || 10);
  const step = Math.max(6, rawBlock);
  const fill = parseHexColor(options.fillColor || '#000000');

  for (let i = 0; i < rects.length; i++) {
    const r = rects[i];
    if (!r) continue;
    const rw = r.width ?? r.w ?? 0;
    const rh = r.height ?? r.h ?? 0;
    if (rw <= 0 || rh <= 0) continue;

    const padX = hasExplicitPadding ? padding : (hasExplicitDpr ? Math.max(2, Math.ceil(rh * 0.12)) : 0);
    const padY = hasExplicitPadding ? padding : (hasExplicitDpr ? Math.max(2, Math.ceil(rh * 0.08)) : 0);
    const deviceSnap = (!hasExplicitPadding && hasExplicitDpr) ? 1 : 0;

    const x0 = Math.max(0, Math.floor((r.x - padX) * dpr) - deviceSnap);
    const y0 = Math.max(0, Math.floor((r.y - padY) * dpr) - deviceSnap);
    const x1 = Math.min(width, Math.ceil((r.x + rw + padX) * dpr) + deviceSnap);
    const y1 = Math.min(height, Math.ceil((r.y + rh + padY) * dpr) + deviceSnap);
    if (x1 <= x0 || y1 <= y0) continue;

    if (mode === 'blackout') {
      for (let y = y0; y < y1; y++) {
        let idx = (y * width + x0) * 4;
        for (let x = x0; x < x1; x++) {
          rgbaUint8[idx] = fill[0];
          rgbaUint8[idx + 1] = fill[1];
          rgbaUint8[idx + 2] = fill[2];
          rgbaUint8[idx + 3] = fill[3];
          idx += 4;
        }
      }
      continue;
    }

    for (let by = y0; by < y1; by += step) {
      const byEnd = Math.min(y1, by + step);
      for (let bx = x0; bx < x1; bx += step) {
        const bxEnd = Math.min(x1, bx + step);
        let sumR = 0;
        let sumG = 0;
        let sumB = 0;
        let sumA = 0;
        let count = 0;

        for (let y = by; y < byEnd; y++) {
          let idx = (y * width + bx) * 4;
          for (let x = bx; x < bxEnd; x++) {
            sumR += rgbaUint8[idx];
            sumG += rgbaUint8[idx + 1];
            sumB += rgbaUint8[idx + 2];
            sumA += rgbaUint8[idx + 3];
            count++;
            idx += 4;
          }
        }

        const avgR = quantizeChannel(sumR / count);
        const avgG = quantizeChannel(sumG / count);
        const avgB = quantizeChannel(sumB / count);
        const avgA = Math.round(sumA / count);

        for (let y = by; y < byEnd; y++) {
          let idx = (y * width + bx) * 4;
          for (let x = bx; x < bxEnd; x++) {
            rgbaUint8[idx] = avgR;
            rgbaUint8[idx + 1] = avgG;
            rgbaUint8[idx + 2] = avgB;
            rgbaUint8[idx + 3] = avgA;
            idx += 4;
          }
        }
      }
    }
  }

  return rgbaUint8;
}

export function applyCanvasRedactions(ctxOrCanvas, rects, options = {}) {
  if (!ctxOrCanvas) {
    throw new TypeError('ctxOrCanvas is required.');
  }
  const ctx = typeof ctxOrCanvas.getContext === 'function'
    ? ctxOrCanvas.getContext('2d')
    : ctxOrCanvas;
  if (!ctx) {
    throw new TypeError('Unable to acquire a 2D rendering context.');
  }
  if (!Array.isArray(rects) || rects.length === 0) {
    return { redactedCount: 0 };
  }

  const mode = options.mode === 'blackout' ? 'blackout' : 'pixelate';
  const dpr = typeof options.dpr === 'number' && options.dpr > 0 ? options.dpr : 1;
  const hasExplicitPadding = typeof options.padding === 'number';
  const fixedPadding = hasExplicitPadding ? options.padding : 2;
  const blockSize = Math.max(6, Math.round((options.blockSize || 10) * dpr));
  const fillColor = options.fillColor || options.fillStyle || '#000000';

  const maxW = ctx.canvas?.width ?? ctxOrCanvas.width ?? Infinity;
  const maxH = ctx.canvas?.height ?? ctxOrCanvas.height ?? Infinity;

  function computeDeviceBounds(r, rw, rh) {
    if (hasExplicitPadding) {
      return {
        x0: Math.max(0, Math.floor((r.x - fixedPadding) * dpr)),
        y0: Math.max(0, Math.floor((r.y - fixedPadding) * dpr)),
        x1: Math.min(maxW, Math.ceil((r.x + rw + fixedPadding) * dpr)),
        y1: Math.min(maxH, Math.ceil((r.y + rh + fixedPadding) * dpr))
      };
    }
    const padX = Math.max(3, Math.ceil(rh * 0.22));
    const padY = Math.max(3, Math.ceil(rh * 0.10));
    return {
      x0: Math.max(0, Math.floor((r.x - padX) * dpr) - 1),
      y0: Math.max(0, Math.floor((r.y - padY) * dpr) - 1),
      x1: Math.min(maxW, Math.ceil((r.x + rw + padX) * dpr) + 1),
      y1: Math.min(maxH, Math.ceil((r.y + rh + padY) * dpr) + 1)
    };
  }

  let redactedCount = 0;

  if (mode === 'blackout' && typeof ctx.fillRect === 'function') {
    if (typeof ctx.save === 'function') ctx.save();
    ctx.fillStyle = fillColor;
    for (let i = 0; i < rects.length; i++) {
      const r = rects[i];
      if (!r) continue;
      const rw = r.width ?? r.w ?? 0;
      const rh = r.height ?? r.h ?? 0;
      if (rw <= 0 || rh <= 0) continue;

      const { x0, y0, x1, y1 } = computeDeviceBounds(r, rw, rh);
      if (x1 <= x0 || y1 <= y0) continue;

      ctx.fillRect(x0, y0, x1 - x0, y1 - y0);
      redactedCount++;
    }
    if (typeof ctx.restore === 'function') ctx.restore();
    return { redactedCount };
  }

  if (typeof ctx.getImageData !== 'function' || typeof ctx.putImageData !== 'function') {
    throw new TypeError('2D context must support getImageData and putImageData for pixelation.');
  }

  for (let i = 0; i < rects.length; i++) {
    const r = rects[i];
    if (!r) continue;
    const rw = r.width ?? r.w ?? 0;
    const rh = r.height ?? r.h ?? 0;
    if (rw <= 0 || rh <= 0) continue;

    const { x0, y0, x1, y1 } = computeDeviceBounds(r, rw, rh);
    const patchW = x1 - x0;
    const patchH = y1 - y0;
    if (patchW <= 0 || patchH <= 0) continue;

    const imageData = ctx.getImageData(x0, y0, patchW, patchH);
    pixelateRgbaBuffer(
      imageData.data,
      patchW,
      patchH,
      [{ x: 0, y: 0, width: patchW, height: patchH }],
      blockSize,
      { mode, fillColor }
    );
    ctx.putImageData(imageData, x0, y0);
    redactedCount++;
  }

  return { redactedCount };
}

export default applyCanvasRedactions;
