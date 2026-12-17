/**
 * High-precision full-page, inner-scroll, and area/element canvas stitcher.
 * Works inside both MV3 Service Worker (OffscreenCanvas) and extension pages.
 * Pure geometry logic is exported separately for deterministic unit testing.
 */

export const MAX_CANVAS_DIM = 30000;
export const MAX_CANVAS_AREA = 180_000_000;

/**
 * Compute pixel-accurate stitch coordinates and safe output dimensions.
 * Pure function (no DOM/OffscreenCanvas required).
 */
export function computeStitchPlan(framesMeta, metrics) {
  if (!framesMeta || framesMeta.length === 0) {
    throw new Error('No captured frames to stitch');
  }

  const first = framesMeta[0];
  const scaleX = first.bitmapWidth / Math.max(1, first.innerWidth);
  const scaleY = first.bitmapHeight / Math.max(1, first.innerHeight);
  const nativeScale = (scaleX + scaleY) / 2;

  if (metrics.innerScroll && metrics.innerScroll.rect) {
    const { rect, scrollHeight } = metrics.innerScroll;
    const extraH = Math.max(0, scrollHeight - rect.height);
    const cssWidth = first.clientWidth;
    const cssHeight = first.clientHeight + extraH;
    const { outputScale, outputScaleX, outputScaleY, outWidth, outHeight, wasScaled } = computeSafeOutputSize(
      cssWidth,
      cssHeight,
      scaleX,
      scaleY
    );

    const ops = [];
    ops.push({
      kind: 'inner-base',
      frameIndex: 0,
      sx: 0,
      sy: 0,
      sw: first.clientWidth * scaleX,
      sh: first.clientHeight * scaleY,
      dx: 0,
      dy: 0,
      dw: first.clientWidth * outputScaleX,
      dh: first.clientHeight * outputScaleY
    });

    if (extraH > 0) {
      const sampleRowCssY = Math.max(0, Math.min(first.clientHeight - 2, rect.y + rect.height - 2));
      if (rect.x > 0) {
        ops.push({
          kind: 'inner-side-left',
          frameIndex: 0,
          sx: 0,
          sy: sampleRowCssY * scaleY,
          sw: rect.x * scaleX,
          sh: Math.max(1, scaleY),
          dx: 0,
          dy: (rect.y + rect.height) * outputScaleY,
          dw: rect.x * outputScaleX,
          dh: extraH * outputScaleY
        });
      }
      const rightStart = rect.x + rect.width;
      const rightW = first.clientWidth - rightStart;
      if (rightW > 0) {
        ops.push({
          kind: 'inner-side-right',
          frameIndex: 0,
          sx: rightStart * scaleX,
          sy: sampleRowCssY * scaleY,
          sw: rightW * scaleX,
          sh: Math.max(1, scaleY),
          dx: rightStart * outputScaleX,
          dy: (rect.y + rect.height) * outputScaleY,
          dw: rightW * outputScaleX,
          dh: extraH * outputScaleY
        });
      }
    }

    let coveredInnerY = 0;
    for (let i = 0; i < framesMeta.length; i++) {
      const f = framesMeta[i];
      const fScaleX = f.bitmapWidth / Math.max(1, f.innerWidth);
      const fScaleY = f.bitmapHeight / Math.max(1, f.innerHeight);
      const sliceStart = Math.max(f.scrollY, coveredInnerY);
      const sliceEnd = Math.min(f.scrollY + rect.height, scrollHeight);
      if (sliceEnd <= sliceStart) continue;

      const offsetInContainer = sliceStart - f.scrollY;
      const sliceH = sliceEnd - sliceStart;

      ops.push({
        kind: 'inner-slice',
        frameIndex: i,
        sx: rect.x * fScaleX,
        sy: (rect.y + offsetInContainer) * fScaleY,
        sw: rect.width * fScaleX,
        sh: sliceH * fScaleY,
        dx: rect.x * outputScaleX,
        dy: (rect.y + sliceStart) * outputScaleY,
        dw: rect.width * outputScaleX,
        dh: sliceH * outputScaleY
      });

      coveredInnerY = Math.max(coveredInnerY, sliceEnd);
    }

    const bottomChromeStart = rect.y + rect.height;
    const bottomChromeH = first.clientHeight - bottomChromeStart;
    if (bottomChromeH > 0) {
      const lastIdx = framesMeta.length - 1;
      const last = framesMeta[lastIdx];
      const lScaleX = last.bitmapWidth / Math.max(1, last.innerWidth);
      const lScaleY = last.bitmapHeight / Math.max(1, last.innerHeight);
      ops.push({
        kind: 'inner-bottom',
        frameIndex: lastIdx,
        sx: 0,
        sy: bottomChromeStart * lScaleY,
        sw: last.clientWidth * lScaleX,
        sh: bottomChromeH * lScaleY,
        dx: 0,
        dy: (rect.y + scrollHeight) * outputScaleY,
        dw: last.clientWidth * outputScaleX,
        dh: bottomChromeH * outputScaleY
      });
    }

    return {
      outWidth,
      outHeight,
      cssWidth,
      cssHeight,
      regionX: 0,
      regionY: 0,
      outputScale,
      outputScaleX,
      outputScaleY,
      nativeScale,
      wasScaled,
      ops
    };
  }

  const crop = metrics.cropDocRect || null;
  const rawCssWidth =
    metrics.totalWidth <= first.innerWidth + 2
      ? first.clientWidth
      : Math.max(metrics.totalWidth, first.clientWidth);
  const rawCssHeight = Math.max(metrics.totalHeight, first.clientHeight);

  const regionX = crop ? Math.max(0, crop.x) : 0;
  const regionY = crop ? Math.max(0, crop.y) : 0;
  const cssWidth = crop
    ? Math.max(1, Math.min(crop.width, rawCssWidth - regionX))
    : rawCssWidth;
  const cssHeight = crop
    ? Math.max(1, Math.min(crop.height, rawCssHeight - regionY))
    : rawCssHeight;

  const { outputScale, outputScaleX, outputScaleY, outWidth, outHeight, wasScaled } = computeSafeOutputSize(
    cssWidth,
    cssHeight,
    scaleX,
    scaleY
  );

  const colValues = [...new Set(framesMeta.map((f) => f.scrollX))].sort((a, b) => a - b);
  const ops = [];
  let coveredRightX = regionX;

  for (const colX of colValues) {
    const colFrames = framesMeta
      .map((f, idx) => ({ f, idx }))
      .filter(({ f }) => f.scrollX === colX)
      .sort((a, b) => a.f.scrollY - b.f.scrollY);

    let coveredBottomY = regionY;
    let colMaxRightX = coveredRightX;

    for (const { f, idx } of colFrames) {
      const fScaleX = f.bitmapWidth / Math.max(1, f.innerWidth);
      const fScaleY = f.bitmapHeight / Math.max(1, f.innerHeight);

      const frameLeft = f.scrollX;
      const frameRight = f.scrollX + f.clientWidth;
      const frameTop = f.scrollY;
      const frameBottom = f.scrollY + f.clientHeight;

      const sliceLeft = Math.max(frameLeft, coveredRightX, regionX);
      const sliceRight = Math.min(frameRight, regionX + cssWidth);
      const sliceTop = Math.max(frameTop, coveredBottomY, regionY);
      const sliceBottom = Math.min(frameBottom, regionY + cssHeight);

      if (sliceRight <= sliceLeft || sliceBottom <= sliceTop) {
        continue;
      }

      const sliceW = sliceRight - sliceLeft;
      const sliceH = sliceBottom - sliceTop;

      ops.push({
        kind: 'tile',
        frameIndex: idx,
        sx: (sliceLeft - frameLeft) * fScaleX,
        sy: (sliceTop - frameTop) * fScaleY,
        sw: sliceW * fScaleX,
        sh: sliceH * fScaleY,
        dx: (sliceLeft - regionX) * outputScaleX,
        dy: (sliceTop - regionY) * outputScaleY,
        dw: sliceW * outputScaleX,
        dh: sliceH * outputScaleY
      });

      coveredBottomY = Math.max(coveredBottomY, sliceBottom);
      colMaxRightX = Math.max(colMaxRightX, sliceRight);
    }

    coveredRightX = Math.max(coveredRightX, colMaxRightX);
  }

  return {
    outWidth,
    outHeight,
    cssWidth,
    cssHeight,
    regionX,
    regionY,
    outputScale,
    outputScaleX,
    outputScaleY,
    nativeScale,
    wasScaled,
    ops
  };
}

/**
 * Clamp output canvas dimensions safely below Chromium GPU/canvas hard limits
 * while preserving exact horizontal and vertical pixel aspect scales when unscaled.
 */
export function computeSafeOutputSize(cssWidth, cssHeight, scaleX, scaleY = scaleX) {
  let factor = 1;
  let wasScaled = false;

  if (cssWidth * scaleX * factor > MAX_CANVAS_DIM) {
    factor = Math.min(factor, MAX_CANVAS_DIM / (cssWidth * scaleX));
    wasScaled = true;
  }
  if (cssHeight * scaleY * factor > MAX_CANVAS_DIM) {
    factor = Math.min(factor, MAX_CANVAS_DIM / (cssHeight * scaleY));
    wasScaled = true;
  }
  const area = (cssWidth * scaleX * factor) * (cssHeight * scaleY * factor);
  if (area > MAX_CANVAS_AREA) {
    factor *= Math.sqrt(MAX_CANVAS_AREA / area);
    wasScaled = true;
  }

  const outputScaleX = scaleX * factor;
  const outputScaleY = scaleY * factor;
  const outputScale = (outputScaleX + outputScaleY) / 2;
  const outWidth = Math.max(1, Math.round(cssWidth * outputScaleX));
  const outHeight = Math.max(1, Math.round(cssHeight * outputScaleY));
  return { outputScale, outputScaleX, outputScaleY, outWidth, outHeight, wasScaled };
}

/**
 * Stitch captured Blob frames into a single full-resolution PNG Blob + thumbnail Blob
 * using OffscreenCanvas (safe inside MV3 Service Workers and extension pages).
 */
export async function stitchFrames(frames, metrics) {
  const bitmaps = [];
  try {
    for (const frame of frames) {
      const bmp = await createImageBitmap(frame.blob);
      bitmaps.push(bmp);
    }

    const framesMeta = frames.map((f, i) => ({
      scrollX: f.scrollX,
      scrollY: f.scrollY,
      innerWidth: f.innerWidth,
      innerHeight: f.innerHeight,
      clientWidth: f.clientWidth,
      clientHeight: f.clientHeight,
      bitmapWidth: bitmaps[i].width,
      bitmapHeight: bitmaps[i].height
    }));

    const plan = computeStitchPlan(framesMeta, metrics);
    const canvas = new OffscreenCanvas(plan.outWidth, plan.outHeight);
    const ctx = canvas.getContext('2d', { alpha: false });
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, plan.outWidth, plan.outHeight);

    for (const op of plan.ops) {
      const bmp = bitmaps[op.frameIndex];
      ctx.drawImage(
        bmp,
        op.sx,
        op.sy,
        op.sw,
        op.sh,
        Math.round(op.dx),
        Math.round(op.dy),
        Math.ceil(op.dw),
        Math.ceil(op.dh)
      );
    }

    const blob = await canvas.convertToBlob({ type: 'image/png' });
    const thumbnailBlob = await generateThumbnail(canvas);

    return {
      blob,
      thumbnailBlob,
      width: plan.outWidth,
      height: plan.outHeight,
      cssWidth: Math.round(plan.cssWidth),
      cssHeight: Math.round(plan.cssHeight),
      regionX: plan.regionX,
      regionY: plan.regionY,
      outputScale: plan.outputScale,
      outputScaleX: plan.outputScaleX,
      outputScaleY: plan.outputScaleY,
      wasScaled: plan.wasScaled
    };
  } finally {
    for (const bmp of bitmaps) {
      if (bmp && typeof bmp.close === 'function') {
        bmp.close();
      }
    }
  }
}

/**
 * Irreversibly pixelate an RGBA Uint8ClampedArray / Uint8Array buffer in place using
 * full-pixel block averaging (min 6px floor so small boxes collapse to uniform blocks)
 * and 16-level RGB channel quantization against linear Depix lookup attacks.
 *
 * @param {Uint8ClampedArray | Uint8Array} rgba
 * @param {number} width
 * @param {number} height
 * @param {number} [requestedBlockSize]
 * @returns {Uint8ClampedArray | Uint8Array}
 */
export function pixelateRgbaBuffer(rgba, width, height, requestedBlockSize) {
  if (!rgba || width <= 0 || height <= 0) return rgba;
  const autoSize = Math.round(Math.min(width, height) / 3);
  const rawStep = requestedBlockSize != null ? Math.round(Number(requestedBlockSize) || 6) : autoSize;
  const step = Math.max(6, Math.min(22, rawStep));

  for (let by = 0; by < height; by += step) {
    const endY = Math.min(height, by + step);
    for (let bx = 0; bx < width; bx += step) {
      const endX = Math.min(width, bx + step);
      let sumR = 0;
      let sumG = 0;
      let sumB = 0;
      let count = 0;

      for (let y = by; y < endY; y++) {
        const rowOff = y * width * 4;
        for (let x = bx; x < endX; x++) {
          const idx = rowOff + x * 4;
          const a = rgba[idx + 3] / 255;
          // Composite against white so translucent pixels never bleed dark halos
          sumR += rgba[idx] * a + 255 * (1 - a);
          sumG += rgba[idx + 1] * a + 255 * (1 - a);
          sumB += rgba[idx + 2] * a + 255 * (1 - a);
          count++;
        }
      }

      if (count === 0) continue;
      const qR = Math.min(255, Math.round(sumR / count / 16) * 16);
      const qG = Math.min(255, Math.round(sumG / count / 16) * 16);
      const qB = Math.min(255, Math.round(sumB / count / 16) * 16);

      for (let y = by; y < endY; y++) {
        const rowOff = y * width * 4;
        for (let x = bx; x < endX; x++) {
          const idx = rowOff + x * 4;
          rgba[idx] = qR;
          rgba[idx + 1] = qG;
          rgba[idx + 2] = qB;
          rgba[idx + 3] = 255;
        }
      }
    }
  }
  return rgba;
}

/**
 * Bake irreversible pixelate/blackout redactions directly onto a PNG blob inside a Service Worker
 * (used when Auto-Download + Auto-Scrub PII are both enabled so unredacted files never hit disk).
 */
export async function bakeRedactionsIntoBlob(pngBlob, annotations) {
  if (!annotations || annotations.length === 0) return pngBlob;
  const bmp = await createImageBitmap(pngBlob);
  try {
    const w = bmp.width;
    const h = bmp.height;
    const canvas = new OffscreenCanvas(w, h);
    const ctx = canvas.getContext('2d', { alpha: false, willReadFrequently: true });
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(bmp, 0, 0);

    for (const item of annotations) {
      if (item.type !== 'redact') continue;
      const rx = Math.max(0, Math.min(w - 1, Math.floor(item.x)));
      const ry = Math.max(0, Math.min(h - 1, Math.floor(item.y)));
      const rx2 = Math.max(rx + 1, Math.min(w, Math.ceil(item.x + item.w)));
      const ry2 = Math.max(ry + 1, Math.min(h, Math.ceil(item.y + item.h)));
      const rw = rx2 - rx;
      const rh = ry2 - ry;
      if (rw < 2 || rh < 2) continue;

      if (item.mode === 'blackout') {
        ctx.fillStyle = '#090d16';
        ctx.fillRect(rx, ry, rw, rh);
      } else {
        const imgData = ctx.getImageData(rx, ry, rw, rh);
        pixelateRgbaBuffer(imgData.data, rw, rh);
        ctx.putImageData(imgData, rx, ry);
      }
    }
    return await canvas.convertToBlob({ type: 'image/png' });
  } finally {
    bmp.close();
  }
}

async function generateThumbnail(sourceCanvas) {
  const maxW = 320;
  const maxH = 220;
  const scale = Math.min(1, maxW / sourceCanvas.width);
  const thumbW = Math.max(1, Math.round(sourceCanvas.width * scale));
  const fullScaledH = Math.max(1, Math.round(sourceCanvas.height * scale));
  const thumbH = Math.min(maxH, fullScaledH);
  const srcH = Math.min(sourceCanvas.height, Math.round(thumbH / scale));

  const thumb = new OffscreenCanvas(thumbW, thumbH);
  const tctx = thumb.getContext('2d', { alpha: false });
  tctx.imageSmoothingEnabled = true;
  tctx.imageSmoothingQuality = 'high';
  tctx.fillStyle = '#ffffff';
  tctx.fillRect(0, 0, thumbW, thumbH);
  tctx.drawImage(sourceCanvas, 0, 0, sourceCanvas.width, srcH, 0, 0, thumbW, thumbH);

  try {
    return await thumb.convertToBlob({ type: 'image/webp', quality: 0.78 });
  } catch {
    return await thumb.convertToBlob({ type: 'image/jpeg', quality: 0.78 });
  }
}
