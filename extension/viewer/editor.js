/**
 * Non-destructive vector, crop, and irreversible redaction editor for DOMScrub.
 * Coordinates are stored in original full-resolution image pixel space so exports
 * always render razor-sharp regardless of viewport zoom.
 */

import { clamp, createId } from '../lib/utils.js';
import { renderWithBrowserFrame } from '../lib/frame-renderer.js';
import { pixelateRgbaBuffer } from '../lib/stitcher.js';

const STROKE_SIZES = {
  sm: 3,
  md: 5,
  lg: 9
};

export class ScreenshotEditor {
  constructor({ canvas, stageWrap, textOverlay, onChange }) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d', { alpha: false });
    this.stageWrap = stageWrap;
    this.textOverlay = textOverlay;
    this.onChange = onChange || (() => {});

    /** @type {HTMLImageElement | null} */
    this.sourceImage = null;
    this.imgW = 0;
    this.imgH = 0;
    this.dpr = 1;

    this.tool = 'select'; // select | crop | arrow | rect | highlight | pen | text | step | redact
    this.color = '#ef4444';
    this.sizeKey = 'md';
    this.redactMode = 'pixelate'; // pixelate | blackout
    this.zoom = 1;

    /** @type {{ x: number, y: number, width: number, height: number } | null} */
    this.crop = null;
    /** @type {{ x: number, y: number, width: number, height: number } | null} */
    this.draftCrop = null;

    /** @type {Array<object>} */
    this.annotations = [];
    this.selectedId = null;

    this.undoStack = [];
    this.redoStack = [];

    this.interaction = null;
    this.pendingTextPos = null;
    this.editingTextId = null;
    this.spacePanning = false;

    this._bindEvents();
  }

  loadImage(img, { dpr = 1, annotations = [], crop = null } = {}) {
    this.sourceImage = img;
    this.imgW = img.naturalWidth || img.width;
    this.imgH = img.naturalHeight || img.height;
    this.dpr = Math.max(1, dpr || 1);
    this.crop = crop ? { ...crop } : null;
    this.draftCrop = null;
    this.annotations = Array.isArray(annotations) ? structuredClone(annotations) : [];
    this.selectedId = null;
    this.undoStack = [];
    this.redoStack = [];
    this.tool = 'select';
    this._hideTextInput(false);
    this.render();
    this._emitChange();
  }

  getActiveRegion() {
    if (this.tool === 'crop' || !this.crop) {
      return { x: 0, y: 0, width: this.imgW, height: this.imgH };
    }
    return this.crop;
  }

  getExportDimensions() {
    if (this.crop) {
      return { width: Math.round(this.crop.width), height: Math.round(this.crop.height) };
    }
    return { width: this.imgW, height: this.imgH };
  }

  /* ======================== Auto-PII Box Controls ======================== */

  getActiveAutoPiiIds() {
    const ids = new Set();
    for (const a of this.annotations) {
      if (a.autoPii && a.id) ids.add(a.id);
    }
    return ids;
  }

  setAutoPiiEnabled(detectedBoxes, enabled, style = null) {
    if (!Array.isArray(detectedBoxes) || detectedBoxes.length === 0) return;
    this._pushHistory();
    const useMode = style || this.redactMode || 'pixelate';

    if (!enabled) {
      this.annotations = this.annotations.filter((a) => !a.autoPii);
      if (this.selectedId && !this.annotations.some((a) => a.id === this.selectedId)) {
        this.selectedId = null;
      }
    } else {
      const existingIds = this.getActiveAutoPiiIds();
      for (const box of detectedBoxes) {
        if (!existingIds.has(box.id)) {
          this.annotations.push({
            ...structuredClone(box),
            mode: useMode
          });
        }
      }
    }
    this.render();
    this._emitChange();
  }

  toggleSingleAutoPiiBox(box, enabled, style = null) {
    if (!box || !box.id) return;
    this._pushHistory();
    const idx = this.annotations.findIndex((a) => a.id === box.id);
    if (!enabled && idx !== -1) {
      this.annotations.splice(idx, 1);
      if (this.selectedId === box.id) this.selectedId = null;
    } else if (enabled && idx === -1) {
      const copy = {
        ...structuredClone(box),
        mode: style || box.mode || this.redactMode || 'pixelate'
      };
      this.annotations.push(copy);
      this.selectedId = copy.id;
    }
    this.render();
    this._emitChange();
  }

  setAllAutoPiiStyle(mode) {
    const hasAny = this.annotations.some((a) => a.autoPii && a.mode !== mode);
    if (!hasAny) return;
    this._pushHistory();
    for (const a of this.annotations) {
      if (a.autoPii && a.type === 'redact') {
        a.mode = mode;
      }
    }
    this.redactMode = mode;
    this.render();
    this._emitChange();
  }

  selectAnnotationById(id) {
    const item = this.annotations.find((a) => a.id === id);
    if (!item) return null;
    this.tool = 'select';
    this.selectedId = id;
    this._updateCursor();
    this.render();
    this._emitChange();
    return this._getBounds(item);
  }

  /* ======================== Standard Tool & Edit Controls ======================== */

  setTool(tool) {
    if (this.pendingTextPos) this._commitTextInput();
    const prevTool = this.tool;
    this.tool = tool;
    if (tool !== 'select') {
      this.selectedId = null;
    }
    if (tool === 'crop') {
      this.draftCrop = this.crop
        ? { ...this.crop }
        : { x: 0, y: 0, width: this.imgW, height: this.imgH };
    } else if (prevTool === 'crop') {
      this.draftCrop = null;
    }
    this._updateCursor();
    this.render();
    this._emitChange();
  }

  setColor(color) {
    this.color = color;
    if (this.selectedId) {
      const item = this.annotations.find((a) => a.id === this.selectedId);
      if (item && 'color' in item) {
        this._pushHistory();
        item.color = color;
        this.render();
        this._emitChange();
      }
    }
  }

  setSize(sizeKey) {
    this.sizeKey = sizeKey;
    if (this.selectedId) {
      const item = this.annotations.find((a) => a.id === this.selectedId);
      if (item && 'strokeWidth' in item) {
        this._pushHistory();
        item.strokeWidth = this._scaledStroke();
        this.render();
        this._emitChange();
      }
    }
  }

  setRedactMode(mode) {
    this.redactMode = mode;
    if (this.selectedId) {
      const item = this.annotations.find((a) => a.id === this.selectedId);
      if (item && item.type === 'redact') {
        this._pushHistory();
        item.mode = mode;
        this.render();
        this._emitChange();
      }
    }
  }

  setZoom(zoom) {
    this.zoom = clamp(zoom, 0.08, 4);
    this._applyCanvasDisplaySize();
    this._emitChange();
  }

  applyDraftCrop() {
    if (!this.draftCrop) return;
    const c = this._normalizeRect(this.draftCrop);
    if (c.width < 12 || c.height < 12) return;
    this._pushHistory();
    const isFull =
      c.x <= 1 && c.y <= 1 && c.width >= this.imgW - 2 && c.height >= this.imgH - 2;
    this.crop = isFull ? null : c;
    this.draftCrop = null;
    this.tool = 'select';
    this._updateCursor();
    this.render();
    this._emitChange();
  }

  cancelDraftCrop() {
    this.draftCrop = null;
    this.tool = 'select';
    this._updateCursor();
    this.render();
    this._emitChange();
  }

  resetCrop() {
    if (!this.crop) return;
    this._pushHistory();
    this.crop = null;
    this.draftCrop = null;
    this.render();
    this._emitChange();
  }

  deleteSelected() {
    if (!this.selectedId) return;
    const idx = this.annotations.findIndex((a) => a.id === this.selectedId);
    if (idx === -1) return;
    this._pushHistory();
    this.annotations.splice(idx, 1);
    this.selectedId = null;
    this.render();
    this._emitChange();
  }

  clearAnnotations() {
    if (this.annotations.length === 0) return;
    this._pushHistory();
    this.annotations = [];
    this.selectedId = null;
    this.render();
    this._emitChange();
  }

  undo() {
    if (this.undoStack.length === 0) return;
    this.redoStack.push(this._snapshot());
    const prev = this.undoStack.pop();
    this.crop = prev.crop;
    this.annotations = prev.annotations;
    this.selectedId = null;
    if (this.tool === 'crop') {
      this.draftCrop = this.crop
        ? { ...this.crop }
        : { x: 0, y: 0, width: this.imgW, height: this.imgH };
    }
    this.render();
    this._emitChange();
  }

  redo() {
    if (this.redoStack.length === 0) return;
    this.undoStack.push(this._snapshot());
    const next = this.redoStack.pop();
    this.crop = next.crop;
    this.annotations = next.annotations;
    this.selectedId = null;
    this.render();
    this._emitChange();
  }

  getSerializableState() {
    return {
      crop: this.crop ? { ...this.crop } : null,
      annotations: structuredClone(this.annotations)
    };
  }

  /**
   * Render a crisp full-resolution export canvas (crop + irreversible redactions + annotations + optional frame).
   */
  buildExportCanvas({ withFrame = false, framePreset = 'slate', url = '' } = {}) {
    if (!this.sourceImage) {
      throw new Error('No screenshot loaded');
    }
    const region = this.crop || { x: 0, y: 0, width: this.imgW, height: this.imgH };
    const out = document.createElement('canvas');
    out.width = Math.max(1, Math.round(region.width));
    out.height = Math.max(1, Math.round(region.height));
    const ctx = out.getContext('2d', { alpha: false });
    this._drawComposite(ctx, region, false);

    if (withFrame) {
      return renderWithBrowserFrame(out, { preset: framePreset, url });
    }
    return out;
  }

  render() {
    if (!this.sourceImage) return;
    const region = this.getActiveRegion();
    const w = Math.max(1, Math.round(region.width));
    const h = Math.max(1, Math.round(region.height));

    if (this.canvas.width !== w || this.canvas.height !== h) {
      this.canvas.width = w;
      this.canvas.height = h;
    }

    this._applyCanvasDisplaySize();
    this._drawComposite(this.ctx, region, true);
  }

  /* ======================== Internal Rendering ======================== */

  _applyCanvasDisplaySize() {
    if (!this.canvas.width || !this.canvas.height) return;
    this.canvas.style.width = `${Math.round(this.canvas.width * this.zoom)}px`;
    this.canvas.style.height = `${Math.round(this.canvas.height * this.zoom)}px`;
  }

  _drawComposite(ctx, region, includeEditorChrome) {
    ctx.save();
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, region.width, region.height);

    ctx.drawImage(
      this.sourceImage,
      region.x,
      region.y,
      region.width,
      region.height,
      0,
      0,
      region.width,
      region.height
    );

    ctx.translate(-region.x, -region.y);

    // Pass 1: Redactions first (irreversible mosaic/blackout)
    for (const item of this.annotations) {
      if (item.type === 'redact') {
        this._drawRedact(ctx, item, region, includeEditorChrome);
      }
    }

    // Pass 2: Highlights
    for (const item of this.annotations) {
      if (item.type === 'highlight') {
        this._drawHighlight(ctx, item);
      }
    }

    // Pass 3: Vector shapes, arrows, pen, text, step badges
    for (const item of this.annotations) {
      if (item.type === 'redact' || item.type === 'highlight') continue;
      this._drawAnnotation(ctx, item);
    }

    if (includeEditorChrome) {
      if (this.selectedId && this.tool === 'select') {
        const sel = this.annotations.find((a) => a.id === this.selectedId);
        if (sel) this._drawSelectionOutline(ctx, sel);
      }
      if (this.tool === 'crop' && this.draftCrop) {
        this._drawCropOverlay(ctx, this.draftCrop);
      }
    }

    ctx.restore();
  }

  _drawRedact(ctx, item, region, includeEditorChrome = false) {
    const r = this._normalizeRect({ x: item.x, y: item.y, width: item.w, height: item.h });
    if (r.width < 2 || r.height < 2) return;

    // Snap both blackout and pixelate to integer backing-canvas device coordinates (zero sub-pixel edge anti-aliasing)
    const canvasW = ctx.canvas.width;
    const canvasH = ctx.canvas.height;
    const bx1 = clamp(Math.floor(r.x - region.x), 0, canvasW);
    const by1 = clamp(Math.floor(r.y - region.y), 0, canvasH);
    const bx2 = clamp(Math.ceil(r.x + r.width - region.x), 0, canvasW);
    const by2 = clamp(Math.ceil(r.y + r.height - region.y), 0, canvasH);
    const bw = bx2 - bx1;
    const bh = by2 - by1;

    if (bw >= 1 && bh >= 1) {
      if (item.mode === 'blackout') {
        ctx.save();
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.fillStyle = '#090d16';
        ctx.fillRect(bx1, by1, bw, bh);
        ctx.restore();
      } else {
        const imgData = ctx.getImageData(bx1, by1, bw, bh);
        pixelateRgbaBuffer(imgData.data, bw, bh);
        ctx.putImageData(imgData, bx1, by1);
      }
    }

    // Subtle editor-only Royal Cobalt indicator around Auto-PII boxes (never rendered into exported files)
    if (includeEditorChrome && item.autoPii && item.id !== this.selectedId) {
      const invZoom = 1 / Math.max(0.15, this.zoom);
      ctx.save();
      ctx.strokeStyle = 'rgba(37, 99, 235, 0.72)';
      ctx.lineWidth = Math.max(1, 1.3 * invZoom);
      ctx.strokeRect(r.x, r.y, r.width, r.height);
      ctx.restore();
    }
  }

  _drawHighlight(ctx, item) {
    const r = this._normalizeRect({ x: item.x, y: item.y, width: item.w, height: item.h });
    if (r.width < 2 || r.height < 2) return;
    ctx.save();
    ctx.globalAlpha = 0.34;
    ctx.fillStyle = item.color || '#facc15';
    ctx.fillRect(r.x, r.y, r.width, r.height);
    ctx.restore();
  }

  _drawAnnotation(ctx, item) {
    ctx.save();
    ctx.strokeStyle = item.color;
    ctx.fillStyle = item.color;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';

    if (item.type === 'rect') {
      const r = this._normalizeRect({ x: item.x, y: item.y, width: item.w, height: item.h });
      ctx.lineWidth = item.strokeWidth;
      const rad = Math.min(8 * this.dpr, r.width / 4, r.height / 4);
      this._roundRect(ctx, r.x, r.y, r.width, r.height, rad);
      ctx.stroke();
    } else if (item.type === 'arrow') {
      const { x1, y1, x2, y2, strokeWidth } = item;
      const angle = Math.atan2(y2 - y1, x2 - x1);
      const headLen = Math.max(14, strokeWidth * 3.8);
      const shaftEndX = x2 - Math.cos(angle) * (headLen * 0.65);
      const shaftEndY = y2 - Math.sin(angle) * (headLen * 0.65);

      ctx.lineWidth = strokeWidth;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(shaftEndX, shaftEndY);
      ctx.stroke();

      ctx.beginPath();
      ctx.moveTo(x2, y2);
      ctx.lineTo(
        x2 - headLen * Math.cos(angle - Math.PI / 6.5),
        y2 - headLen * Math.sin(angle - Math.PI / 6.5)
      );
      ctx.lineTo(
        x2 - headLen * Math.cos(angle + Math.PI / 6.5),
        y2 - headLen * Math.sin(angle + Math.PI / 6.5)
      );
      ctx.closePath();
      ctx.fill();
    } else if (item.type === 'pen') {
      if (!item.points || item.points.length < 2) {
        ctx.restore();
        return;
      }
      ctx.lineWidth = item.strokeWidth;
      ctx.beginPath();
      ctx.moveTo(item.points[0].x, item.points[0].y);
      for (let i = 1; i < item.points.length - 1; i++) {
        const midX = (item.points[i].x + item.points[i + 1].x) / 2;
        const midY = (item.points[i].y + item.points[i + 1].y) / 2;
        ctx.quadraticCurveTo(item.points[i].x, item.points[i].y, midX, midY);
      }
      const last = item.points[item.points.length - 1];
      ctx.lineTo(last.x, last.y);
      ctx.stroke();
    } else if (item.type === 'text') {
      const fontSize = item.fontSize || Math.round(20 * this.dpr);
      const lines = String(item.text || '').split('\n');
      ctx.font = `700 ${fontSize}px system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`;
      ctx.textBaseline = 'top';

      const lineH = Math.round(fontSize * 1.28);
      const padX = Math.round(fontSize * 0.42);
      const padY = Math.round(fontSize * 0.28);
      let maxW = 0;
      for (const line of lines) {
        maxW = Math.max(maxW, ctx.measureText(line).width);
      }
      const boxW = maxW + padX * 2;
      const boxH = lines.length * lineH + padY * 2;

      ctx.fillStyle = item.color === '#ffffff' ? 'rgba(15, 23, 42, 0.88)' : 'rgba(255, 255, 255, 0.92)';
      this._roundRect(ctx, item.x - padX, item.y - padY, boxW, boxH, Math.round(fontSize * 0.3));
      ctx.fill();
      ctx.lineWidth = Math.max(1.5, this.dpr * 1.2);
      ctx.strokeStyle = item.color;
      ctx.stroke();

      ctx.fillStyle = item.color;
      for (let i = 0; i < lines.length; i++) {
        ctx.fillText(lines[i], item.x, item.y + i * lineH);
      }
    } else if (item.type === 'step') {
      const r = item.radius || Math.round(16 * this.dpr);
      ctx.shadowColor = 'rgba(2, 6, 23, 0.35)';
      ctx.shadowBlur = Math.round(8 * this.dpr);
      ctx.shadowOffsetY = Math.round(2 * this.dpr);

      ctx.beginPath();
      ctx.arc(item.x, item.y, r, 0, Math.PI * 2);
      ctx.fillStyle = item.color;
      ctx.fill();

      ctx.shadowColor = 'transparent';
      ctx.lineWidth = Math.max(2, Math.round(2 * this.dpr));
      ctx.strokeStyle = '#ffffff';
      ctx.stroke();

      ctx.fillStyle = item.color === '#ffffff' ? '#0f172a' : '#ffffff';
      ctx.font = `700 ${Math.round(r * 1.15)}px system-ui, -apple-system, sans-serif`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(String(item.num), item.x, item.y + Math.round(this.dpr * 0.5));
    }

    ctx.restore();
  }

  _drawSelectionOutline(ctx, item) {
    const b = this._getBounds(item);
    const invZoom = 1 / Math.max(0.15, this.zoom);
    const pad = 6 * invZoom;

    ctx.save();
    ctx.strokeStyle = '#2563eb';
    ctx.lineWidth = 1.6 * invZoom;
    ctx.setLineDash([5 * invZoom, 4 * invZoom]);
    ctx.strokeRect(b.x - pad, b.y - pad, b.w + pad * 2, b.h + pad * 2);
    ctx.setLineDash([]);

    const handleSize = 8 * invZoom;
    const drawHandle = (hx, hy) => {
      ctx.fillStyle = '#ffffff';
      ctx.strokeStyle = '#1d4ed8';
      ctx.lineWidth = 1.6 * invZoom;
      ctx.fillRect(hx - handleSize / 2, hy - handleSize / 2, handleSize, handleSize);
      ctx.strokeRect(hx - handleSize / 2, hy - handleSize / 2, handleSize, handleSize);
    };

    if (item.type === 'arrow') {
      drawHandle(item.x1, item.y1);
      drawHandle(item.x2, item.y2);
    } else if (item.type === 'rect' || item.type === 'highlight' || item.type === 'redact') {
      drawHandle(b.x, b.y);
      drawHandle(b.x + b.w, b.y);
      drawHandle(b.x, b.y + b.h);
      drawHandle(b.x + b.w, b.y + b.h);
    }
    ctx.restore();
  }

  _drawCropOverlay(ctx, cropRect) {
    const r = this._normalizeRect(cropRect);
    const invZoom = 1 / Math.max(0.15, this.zoom);

    ctx.save();
    ctx.fillStyle = 'rgba(2, 6, 23, 0.58)';
    ctx.fillRect(0, 0, this.imgW, r.y);
    ctx.fillRect(0, r.y + r.height, this.imgW, this.imgH - (r.y + r.height));
    ctx.fillRect(0, r.y, r.x, r.height);
    ctx.fillRect(r.x + r.width, r.y, this.imgW - (r.x + r.width), r.height);

    ctx.strokeStyle = '#2563eb';
    ctx.lineWidth = 2 * invZoom;
    ctx.strokeRect(r.x, r.y, r.width, r.height);

    ctx.strokeStyle = 'rgba(255, 255, 255, 0.3)';
    ctx.lineWidth = 1 * invZoom;
    ctx.beginPath();
    ctx.moveTo(r.x + r.width / 3, r.y);
    ctx.lineTo(r.x + r.width / 3, r.y + r.height);
    ctx.moveTo(r.x + (r.width * 2) / 3, r.y);
    ctx.lineTo(r.x + (r.width * 2) / 3, r.y + r.height);
    ctx.moveTo(r.x, r.y + r.height / 3);
    ctx.lineTo(r.x + r.width, r.y + r.height / 3);
    ctx.moveTo(r.x, r.y + (r.height * 2) / 3);
    ctx.lineTo(r.x + r.width, r.y + (r.height * 2) / 3);
    ctx.stroke();

    const hs = 10 * invZoom;
    const pts = this._getCropHandles(r);
    ctx.fillStyle = '#ffffff';
    ctx.strokeStyle = '#1d4ed8';
    ctx.lineWidth = 2 * invZoom;
    for (const p of Object.values(pts)) {
      ctx.fillRect(p.x - hs / 2, p.y - hs / 2, hs, hs);
      ctx.strokeRect(p.x - hs / 2, p.y - hs / 2, hs, hs);
    }

    const badgeFont = Math.round(12 * invZoom);
    const label = `${Math.round(r.width)} x ${Math.round(r.height)} px`;
    ctx.font = `600 ${badgeFont}px ui-monospace, SFMono-Regular, Menlo, monospace`;
    const tw = ctx.measureText(label).width;
    const padX = 8 * invZoom;
    const padY = 4 * invZoom;
    const bx = r.x + 8 * invZoom;
    const by = r.y + 8 * invZoom;
    ctx.fillStyle = 'rgba(15, 23, 42, 0.88)';
    this._roundRect(ctx, bx, by, tw + padX * 2, badgeFont + padY * 2, 5 * invZoom);
    ctx.fill();
    ctx.fillStyle = '#f8fafc';
    ctx.textBaseline = 'top';
    ctx.fillText(label, bx + padX, by + padY);
    ctx.restore();
  }

  /* ======================== Pointer & Keyboard Events ======================== */

  _bindEvents() {
    this.canvas.addEventListener('pointerdown', (e) => this._onPointerDown(e));
    window.addEventListener('pointermove', (e) => this._onPointerMove(e));
    window.addEventListener('pointerup', (e) => this._onPointerUp(e));
    this.canvas.addEventListener('dblclick', (e) => this._onDoubleClick(e));

    this.textOverlay.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        this._hideTextInput(false);
      } else if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        this._commitTextInput();
      }
    });
    this.textOverlay.addEventListener('blur', () => {
      if (this.pendingTextPos) {
        this._commitTextInput();
      }
    });
  }

  _eventToImageCoords(e) {
    const rect = this.canvas.getBoundingClientRect();
    const region = this.getActiveRegion();
    const scaleX = this.canvas.width / Math.max(1, rect.width);
    const scaleY = this.canvas.height / Math.max(1, rect.height);
    return {
      x: region.x + (e.clientX - rect.left) * scaleX,
      y: region.y + (e.clientY - rect.top) * scaleY
    };
  }

  _onPointerDown(e) {
    if (e.button !== 0 || !this.sourceImage || this.spacePanning) return;
    if (this.pendingTextPos) {
      this._commitTextInput();
      return;
    }

    const pt = this._eventToImageCoords(e);

    if (this.tool === 'crop') {
      this._startCropInteraction(pt, e);
      return;
    }

    if (this.tool === 'select') {
      this._startSelectInteraction(pt, e);
      return;
    }

    if (this.tool === 'text') {
      this._openTextInput(pt, e);
      return;
    }

    if (this.tool === 'step') {
      this._pushHistory();
      const nextNum =
        this.annotations.reduce((max, a) => (a.type === 'step' ? Math.max(max, a.num || 0) : max), 0) + 1;
      const badge = {
        id: createId(),
        type: 'step',
        x: pt.x,
        y: pt.y,
        num: nextNum,
        color: this.color,
        radius: Math.round(15 * this.dpr)
      };
      this.annotations.push(badge);
      this.selectedId = badge.id;
      this.render();
      this._emitChange();
      return;
    }

    this._pushHistory();
    const strokeWidth = this._scaledStroke();
    let item = null;

    if (this.tool === 'arrow') {
      item = { id: createId(), type: 'arrow', x1: pt.x, y1: pt.y, x2: pt.x, y2: pt.y, color: this.color, strokeWidth };
    } else if (this.tool === 'rect') {
      item = { id: createId(), type: 'rect', x: pt.x, y: pt.y, w: 0, h: 0, color: this.color, strokeWidth };
    } else if (this.tool === 'highlight') {
      item = { id: createId(), type: 'highlight', x: pt.x, y: pt.y, w: 0, h: 0, color: this.color === '#ef4444' ? '#facc15' : this.color };
    } else if (this.tool === 'redact') {
      item = { id: createId(), type: 'redact', x: pt.x, y: pt.y, w: 0, h: 0, mode: this.redactMode };
    } else if (this.tool === 'pen') {
      item = { id: createId(), type: 'pen', points: [{ x: pt.x, y: pt.y }], color: this.color, strokeWidth };
    }

    if (!item) return;
    this.annotations.push(item);
    this.selectedId = item.id;
    this.interaction = { kind: 'create', item, startPt: pt };
    this._safeSetPointerCapture(e.pointerId);
    this.render();
  }

  _safeSetPointerCapture(pointerId) {
    if (pointerId == null || typeof this.canvas.setPointerCapture !== 'function') return;
    try {
      this.canvas.setPointerCapture(pointerId);
    } catch {
      // Ignore NotFoundError on assistive or programmatic PointerEvent dispatches
    }
  }

  _startCropInteraction(pt, e) {
    if (!this.draftCrop) {
      this.draftCrop = { x: 0, y: 0, width: this.imgW, height: this.imgH };
    }
    const r = this._normalizeRect(this.draftCrop);
    const tol = 14 / Math.max(0.15, this.zoom);
    const handles = this._getCropHandles(r);

    for (const [name, hp] of Object.entries(handles)) {
      if (Math.hypot(pt.x - hp.x, pt.y - hp.y) <= tol) {
        this.interaction = { kind: 'crop-resize', handle: name, orig: { ...r }, startPt: pt };
        this._safeSetPointerCapture(e.pointerId);
        return;
      }
    }

    if (pt.x >= r.x && pt.x <= r.x + r.width && pt.y >= r.y && pt.y <= r.y + r.height) {
      this.interaction = { kind: 'crop-move', orig: { ...r }, startPt: pt };
      this._safeSetPointerCapture(e.pointerId);
      return;
    }

    this.draftCrop = { x: pt.x, y: pt.y, width: 1, height: 1 };
    this.interaction = { kind: 'crop-new', startPt: pt };
    this._safeSetPointerCapture(e.pointerId);
    this.render();
  }

  _startSelectInteraction(pt, e) {
    const tol = 12 / Math.max(0.15, this.zoom);

    if (this.selectedId) {
      const sel = this.annotations.find((a) => a.id === this.selectedId);
      if (sel) {
        if (sel.type === 'arrow') {
          if (Math.hypot(pt.x - sel.x1, pt.y - sel.y1) <= tol) {
            this._pushHistory();
            this.interaction = { kind: 'arrow-end', item: sel, end: '1' };
            this._safeSetPointerCapture(e.pointerId);
            return;
          }
          if (Math.hypot(pt.x - sel.x2, pt.y - sel.y2) <= tol) {
            this._pushHistory();
            this.interaction = { kind: 'arrow-end', item: sel, end: '2' };
            this._safeSetPointerCapture(e.pointerId);
            return;
          }
        } else if (sel.type === 'rect' || sel.type === 'highlight' || sel.type === 'redact') {
          const b = this._getBounds(sel);
          const corners = {
            nw: { x: b.x, y: b.y },
            ne: { x: b.x + b.w, y: b.y },
            sw: { x: b.x, y: b.y + b.h },
            se: { x: b.x + b.w, y: b.y + b.h }
          };
          for (const [corner, cp] of Object.entries(corners)) {
            if (Math.hypot(pt.x - cp.x, pt.y - cp.y) <= tol) {
              this._pushHistory();
              this.interaction = { kind: 'box-resize', item: sel, corner, orig: { ...b }, startPt: pt };
              this._safeSetPointerCapture(e.pointerId);
              return;
            }
          }
        }
      }
    }

    let hit = null;
    for (let i = this.annotations.length - 1; i >= 0; i--) {
      if (this._hitTest(this.annotations[i], pt, tol)) {
        hit = this.annotations[i];
        break;
      }
    }

    this.selectedId = hit ? hit.id : null;
    if (hit) {
      this._pushHistory();
      this.interaction = {
        kind: 'move',
        item: hit,
        startPt: pt,
        orig: structuredClone(hit)
      };
      this._safeSetPointerCapture(e.pointerId);
    }

    this.render();
    this._emitChange();
  }

  _onPointerMove(e) {
    if (!this.interaction) return;
    const pt = this._eventToImageCoords(e);
    const inter = this.interaction;

    if (inter.kind === 'create') {
      const item = inter.item;
      if (item.type === 'arrow') {
        item.x2 = pt.x;
        item.y2 = pt.y;
      } else if (item.type === 'rect' || item.type === 'highlight' || item.type === 'redact') {
        item.w = pt.x - inter.startPt.x;
        item.h = pt.y - inter.startPt.y;
      } else if (item.type === 'pen') {
        const last = item.points[item.points.length - 1];
        if (Math.hypot(pt.x - last.x, pt.y - last.y) >= 2.5) {
          item.points.push({ x: pt.x, y: pt.y });
        }
      }
      this.render();
    } else if (inter.kind === 'move') {
      const dx = pt.x - inter.startPt.x;
      const dy = pt.y - inter.startPt.y;
      const item = inter.item;
      const orig = inter.orig;

      if (item.type === 'arrow') {
        item.x1 = orig.x1 + dx;
        item.y1 = orig.y1 + dy;
        item.x2 = orig.x2 + dx;
        item.y2 = orig.y2 + dy;
      } else if (item.type === 'pen') {
        item.points = orig.points.map((p) => ({ x: p.x + dx, y: p.y + dy }));
      } else {
        item.x = orig.x + dx;
        item.y = orig.y + dy;
      }
      this.render();
    } else if (inter.kind === 'arrow-end') {
      if (inter.end === '1') {
        inter.item.x1 = pt.x;
        inter.item.y1 = pt.y;
      } else {
        inter.item.x2 = pt.x;
        inter.item.y2 = pt.y;
      }
      this.render();
    } else if (inter.kind === 'box-resize') {
      const { orig, corner, item } = inter;
      let left = orig.x;
      let top = orig.y;
      let right = orig.x + orig.w;
      let bottom = orig.y + orig.h;
      if (corner.includes('w')) left = Math.min(pt.x, right - 8);
      if (corner.includes('e')) right = Math.max(pt.x, left + 8);
      if (corner.includes('n')) top = Math.min(pt.y, bottom - 8);
      if (corner.includes('s')) bottom = Math.max(pt.y, top + 8);
      item.x = left;
      item.y = top;
      item.w = right - left;
      item.h = bottom - top;
      this.render();
    } else if (inter.kind === 'crop-new') {
      const x = clamp(Math.min(inter.startPt.x, pt.x), 0, this.imgW);
      const y = clamp(Math.min(inter.startPt.y, pt.y), 0, this.imgH);
      const x2 = clamp(Math.max(inter.startPt.x, pt.x), 0, this.imgW);
      const y2 = clamp(Math.max(inter.startPt.y, pt.y), 0, this.imgH);
      this.draftCrop = { x, y, width: Math.max(8, x2 - x), height: Math.max(8, y2 - y) };
      this.render();
    } else if (inter.kind === 'crop-move') {
      const dx = pt.x - inter.startPt.x;
      const dy = pt.y - inter.startPt.y;
      const nx = clamp(inter.orig.x + dx, 0, this.imgW - inter.orig.width);
      const ny = clamp(inter.orig.y + dy, 0, this.imgH - inter.orig.height);
      this.draftCrop = { x: nx, y: ny, width: inter.orig.width, height: inter.orig.height };
      this.render();
    } else if (inter.kind === 'crop-resize') {
      const { orig, handle } = inter;
      let left = orig.x;
      let top = orig.y;
      let right = orig.x + orig.width;
      let bottom = orig.y + orig.height;
      const cx = clamp(pt.x, 0, this.imgW);
      const cy = clamp(pt.y, 0, this.imgH);
      if (handle.includes('w')) left = Math.min(cx, right - 24);
      if (handle.includes('e')) right = Math.max(cx, left + 24);
      if (handle.includes('n')) top = Math.min(cy, bottom - 24);
      if (handle.includes('s')) bottom = Math.max(cy, top + 24);
      this.draftCrop = { x: left, y: top, width: right - left, height: bottom - top };
      this.render();
    }
  }

  _onPointerUp() {
    if (!this.interaction) return;
    const inter = this.interaction;
    this.interaction = null;

    if (inter.kind === 'create') {
      const item = inter.item;
      if (item.type === 'rect' || item.type === 'highlight' || item.type === 'redact') {
        const n = this._normalizeRect({ x: item.x, y: item.y, width: item.w, height: item.h });
        if (n.width < 5 || n.height < 5) {
          this.annotations.pop();
          this.undoStack.pop();
          this.selectedId = null;
        } else {
          item.x = n.x;
          item.y = n.y;
          item.w = n.width;
          item.h = n.height;
        }
      } else if (item.type === 'arrow') {
        if (Math.hypot(item.x2 - item.x1, item.y2 - item.y1) < 8) {
          this.annotations.pop();
          this.undoStack.pop();
          this.selectedId = null;
        }
      } else if (item.type === 'pen' && item.points.length < 2) {
        this.annotations.pop();
        this.undoStack.pop();
        this.selectedId = null;
      }
      this.render();
      this._emitChange();
    } else if (inter.kind === 'move' || inter.kind === 'box-resize' || inter.kind === 'arrow-end') {
      this._emitChange();
    }
  }

  _onDoubleClick(e) {
    if (this.tool !== 'select') return;
    const pt = this._eventToImageCoords(e);
    const tol = 10 / Math.max(0.15, this.zoom);
    for (let i = this.annotations.length - 1; i >= 0; i--) {
      const a = this.annotations[i];
      if (a.type === 'text' && this._hitTest(a, pt, tol)) {
        this.editingTextId = a.id;
        this._openTextInput({ x: a.x, y: a.y }, e, a.text, a.color);
        return;
      }
    }
  }

  _openTextInput(imgPt, _e, initialText = '', color = null) {
    const canvasRect = this.canvas.getBoundingClientRect();
    const wrapRect = this.stageWrap.getBoundingClientRect();
    const region = this.getActiveRegion();
    const screenX = canvasRect.left - wrapRect.left + (imgPt.x - region.x) * this.zoom;
    const screenY = canvasRect.top - wrapRect.top + (imgPt.y - region.y) * this.zoom;

    this.pendingTextPos = imgPt;
    this.textOverlay.value = initialText;
    this.textOverlay.style.left = `${Math.max(8, screenX)}px`;
    this.textOverlay.style.top = `${Math.max(8, screenY)}px`;
    this.textOverlay.style.color = color || this.color;
    this.textOverlay.style.fontSize = `${Math.max(13, Math.round(18 * this.dpr * this.zoom))}px`;
    this.textOverlay.classList.remove('hidden');
    requestAnimationFrame(() => {
      this.textOverlay.focus();
      this.textOverlay.select();
    });
  }

  _commitTextInput() {
    if (!this.pendingTextPos) return;
    const val = this.textOverlay.value.trim();
    const pos = this.pendingTextPos;
    const editId = this.editingTextId;
    this._hideTextInput(false);

    if (editId) {
      const idx = this.annotations.findIndex((a) => a.id === editId);
      if (idx !== -1) {
        this._pushHistory();
        if (!val) {
          this.annotations.splice(idx, 1);
          this.selectedId = null;
        } else {
          this.annotations[idx].text = val;
        }
      }
    } else if (val) {
      this._pushHistory();
      const sizeScale = this.sizeKey === 'sm' ? 15 : this.sizeKey === 'lg' ? 26 : 20;
      const item = {
        id: createId(),
        type: 'text',
        x: pos.x,
        y: pos.y,
        text: val,
        color: this.color,
        fontSize: Math.round(sizeScale * this.dpr)
      };
      this.annotations.push(item);
      this.selectedId = item.id;
    }

    this.render();
    this._emitChange();
  }

  _hideTextInput(rerender = false) {
    this.pendingTextPos = null;
    this.editingTextId = null;
    this.textOverlay.classList.add('hidden');
    this.textOverlay.value = '';
    if (rerender) this.render();
  }

  /* ======================== Geometry & Hit-Testing ======================== */

  _scaledStroke() {
    return Math.round((STROKE_SIZES[this.sizeKey] || 5) * this.dpr);
  }

  _normalizeRect(r) {
    const x = r.width < 0 ? r.x + r.width : r.x;
    const y = r.height < 0 ? r.y + r.height : r.y;
    const width = Math.abs(r.width);
    const height = Math.abs(r.height);
    return { x, y, width, height };
  }

  _getCropHandles(r) {
    const mx = r.x + r.width / 2;
    const my = r.y + r.height / 2;
    return {
      nw: { x: r.x, y: r.y },
      n: { x: mx, y: r.y },
      ne: { x: r.x + r.width, y: r.y },
      e: { x: r.x + r.width, y: my },
      se: { x: r.x + r.width, y: r.y + r.height },
      s: { x: mx, y: r.y + r.height },
      sw: { x: r.x, y: r.y + r.height },
      w: { x: r.x, y: my }
    };
  }

  _getBounds(item) {
    if (item.type === 'rect' || item.type === 'highlight' || item.type === 'redact') {
      const n = this._normalizeRect({ x: item.x, y: item.y, width: item.w, height: item.h });
      return { x: n.x, y: n.y, w: n.width, h: n.height };
    }
    if (item.type === 'arrow') {
      const x = Math.min(item.x1, item.x2);
      const y = Math.min(item.y1, item.y2);
      return { x, y, w: Math.abs(item.x2 - item.x1), h: Math.abs(item.y2 - item.y1) };
    }
    if (item.type === 'step') {
      const r = item.radius || 16 * this.dpr;
      return { x: item.x - r, y: item.y - r, w: r * 2, h: r * 2 };
    }
    if (item.type === 'pen' && item.points?.length) {
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      for (const p of item.points) {
        if (p.x < minX) minX = p.x;
        if (p.y < minY) minY = p.y;
        if (p.x > maxX) maxX = p.x;
        if (p.y > maxY) maxY = p.y;
      }
      return { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
    }
    if (item.type === 'text') {
      const fontSize = item.fontSize || 20 * this.dpr;
      const lines = String(item.text || '').split('\n');
      this.ctx.save();
      this.ctx.font = `700 ${fontSize}px system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`;
      let maxW = 40;
      for (const line of lines) {
        maxW = Math.max(maxW, this.ctx.measureText(line).width);
      }
      this.ctx.restore();
      const padX = fontSize * 0.42;
      const padY = fontSize * 0.28;
      return {
        x: item.x - padX,
        y: item.y - padY,
        w: maxW + padX * 2,
        h: lines.length * fontSize * 1.28 + padY * 2
      };
    }
    return { x: 0, y: 0, w: 0, h: 0 };
  }

  _hitTest(item, pt, tol) {
    if (item.type === 'arrow') {
      return this._distToSeg(pt.x, pt.y, item.x1, item.y1, item.x2, item.y2) <= Math.max(tol, item.strokeWidth);
    }
    if (item.type === 'step') {
      return Math.hypot(pt.x - item.x, pt.y - item.y) <= (item.radius || 16 * this.dpr) + tol * 0.5;
    }
    if (item.type === 'pen' && item.points?.length >= 2) {
      for (let i = 1; i < item.points.length; i++) {
        const d = this._distToSeg(pt.x, pt.y, item.points[i - 1].x, item.points[i - 1].y, item.points[i].x, item.points[i].y);
        if (d <= Math.max(tol, item.strokeWidth)) return true;
      }
      return false;
    }
    const b = this._getBounds(item);
    return pt.x >= b.x - tol && pt.x <= b.x + b.w + tol && pt.y >= b.y - tol && pt.y <= b.y + b.h + tol;
  }

  _distToSeg(px, py, x1, y1, x2, y2) {
    const dx = x2 - x1;
    const dy = y2 - y1;
    const lenSq = dx * dx + dy * dy;
    if (lenSq === 0) return Math.hypot(px - x1, py - y1);
    const t = clamp(((px - x1) * dx + (py - y1) * dy) / lenSq, 0, 1);
    return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
  }

  _roundRect(ctx, x, y, w, h, r) {
    const rad = Math.max(0, Math.min(r, w / 2, h / 2));
    ctx.beginPath();
    ctx.moveTo(x + rad, y);
    ctx.arcTo(x + w, y, x + w, y + h, rad);
    ctx.arcTo(x + w, y + h, x, y + h, rad);
    ctx.arcTo(x, y + h, x, y, rad);
    ctx.arcTo(x, y, x + w, y, rad);
    ctx.closePath();
  }

  _updateCursor() {
    if (this.tool === 'select') this.canvas.style.cursor = 'default';
    else if (this.tool === 'text') this.canvas.style.cursor = 'text';
    else this.canvas.style.cursor = 'crosshair';
  }

  _snapshot() {
    return {
      crop: this.crop ? { ...this.crop } : null,
      annotations: structuredClone(this.annotations)
    };
  }

  _pushHistory() {
    this.undoStack.push(this._snapshot());
    if (this.undoStack.length > 60) this.undoStack.shift();
    this.redoStack = [];
  }

  _emitChange() {
    let autoPiiActiveCount = 0;
    for (const a of this.annotations) {
      if (a.autoPii) autoPiiActiveCount++;
    }
    this.onChange({
      tool: this.tool,
      canUndo: this.undoStack.length > 0,
      canRedo: this.redoStack.length > 0,
      hasSelection: Boolean(this.selectedId),
      hasCrop: Boolean(this.crop),
      isCropping: this.tool === 'crop',
      annotationCount: this.annotations.length,
      autoPiiActiveCount,
      zoom: this.zoom,
      exportDims: this.getExportDimensions()
    });
  }
}
