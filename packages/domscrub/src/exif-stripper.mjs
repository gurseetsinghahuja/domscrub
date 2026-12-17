const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
const PNG_STRIP_CHUNKS = new Set(['eXIf', 'tEXt', 'iTXt', 'zTXt', 'tIME']);

const TAG_GPS_IFD = 0x8825;
const TAG_EXIF_IFD = 0x8769;

function toUint8Array(input) {
  if (input instanceof Uint8Array) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError('Expected Uint8Array, Buffer, or ArrayBuffer.');
}

function startsWithAscii(bytes, offset, str) {
  if (offset + str.length > bytes.length) return false;
  for (let i = 0; i < str.length; i++) {
    if (bytes[offset + i] !== str.charCodeAt(i)) return false;
  }
  return true;
}

function asciiIncludes(bytes, needle) {
  if (bytes.length < needle.length) return false;
  const first = needle.charCodeAt(0);
  const limit = bytes.length - needle.length;
  for (let i = 0; i <= limit; i++) {
    if (bytes[i] !== first) continue;
    let match = true;
    for (let j = 1; j < needle.length; j++) {
      if (bytes[i + j] !== needle.charCodeAt(j)) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

function parseTiffExif(tiffBytes) {
  const info = { validTiff: false, hasGps: false, gpsTags: [] };
  if (!tiffBytes || tiffBytes.length < 8) return info;

  let tiff = tiffBytes;
  if (tiff.length >= 6 && startsWithAscii(tiff, 0, 'Exif\0')) {
    tiff = tiff.subarray(6);
  }
  if (tiff.length < 8) return info;

  let littleEndian = false;
  if (tiff[0] === 0x49 && tiff[1] === 0x49) {
    littleEndian = true;
  } else if (tiff[0] === 0x4D && tiff[1] === 0x4D) {
    littleEndian = false;
  } else {
    return info;
  }

  const readU16 = (pos) => {
    if (pos < 0 || pos + 2 > tiff.length) return -1;
    return littleEndian
      ? (tiff[pos] | (tiff[pos + 1] << 8))
      : ((tiff[pos] << 8) | tiff[pos + 1]);
  };

  const readU32 = (pos) => {
    if (pos < 0 || pos + 4 > tiff.length) return -1;
    return littleEndian
      ? ((tiff[pos] | (tiff[pos + 1] << 8) | (tiff[pos + 2] << 16) | (tiff[pos + 3] << 24)) >>> 0)
      : ((((tiff[pos] << 24) >>> 0) + ((tiff[pos + 1] << 16) | (tiff[pos + 2] << 8) | tiff[pos + 3])) >>> 0);
  };

  if (readU16(2) !== 0x002A) return info;
  info.validTiff = true;

  const visited = new Set();
  const queue = [readU32(4)];

  while (queue.length > 0 && visited.size < 12) {
    const ifdOffset = queue.shift();
    if (ifdOffset <= 0 || ifdOffset + 2 > tiff.length || visited.has(ifdOffset)) continue;
    visited.add(ifdOffset);

    const count = readU16(ifdOffset);
    if (count < 0 || count > 4096) continue;

    for (let i = 0; i < count; i++) {
      const entryOffset = ifdOffset + 2 + i * 12;
      if (entryOffset + 12 > tiff.length) break;
      const tag = readU16(entryOffset);

      if (tag === TAG_GPS_IFD) {
        info.hasGps = true;
        const gpsIfdOffset = readU32(entryOffset + 8);
        if (gpsIfdOffset > 0 && gpsIfdOffset + 2 <= tiff.length) {
          const gpsCount = readU16(gpsIfdOffset);
          if (gpsCount > 0 && gpsCount <= 256) {
            for (let g = 0; g < gpsCount; g++) {
              const gEntry = gpsIfdOffset + 2 + g * 12;
              if (gEntry + 12 > tiff.length) break;
              const gTag = readU16(gEntry);
              if (gTag >= 0 && !info.gpsTags.includes(gTag)) {
                info.gpsTags.push(gTag);
              }
            }
          }
        }
      } else if (tag === TAG_EXIF_IFD) {
        const subOffset = readU32(entryOffset + 8);
        if (subOffset > 0 && !visited.has(subOffset)) {
          queue.push(subOffset);
        }
      }
    }

    const nextIfdPtrPos = ifdOffset + 2 + count * 12;
    if (nextIfdPtrPos + 4 <= tiff.length) {
      const nextIfd = readU32(nextIfdPtrPos);
      if (nextIfd > 0 && !visited.has(nextIfd)) {
        queue.push(nextIfd);
      }
    }
  }

  return info;
}

function isPng(bytes) {
  if (bytes.length < 8) return false;
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_SIGNATURE[i]) return false;
  }
  return true;
}

function isJpeg(bytes) {
  return bytes.length >= 4 && bytes[0] === 0xFF && bytes[1] === 0xD8;
}

function parseJpeg(bytes, collectChunks) {
  const keptSlices = collectChunks ? [bytes.subarray(0, 2)] : null;
  const segments = [];
  const gpsTagSet = new Set();
  let hasExif = false;
  let hasGps = false;
  let hasXmp = false;
  let hasIptc = false;
  let hasComments = false;
  let removableBytes = 0;

  let offset = 2;
  while (offset < bytes.length) {
    if (bytes[offset] !== 0xFF) {
      if (keptSlices) keptSlices.push(bytes.subarray(offset));
      break;
    }

    let markerPos = offset;
    while (markerPos < bytes.length && bytes[markerPos] === 0xFF) {
      markerPos++;
    }
    if (markerPos >= bytes.length) {
      if (keptSlices) keptSlices.push(bytes.subarray(offset));
      break;
    }

    const marker = bytes[markerPos];

    if (marker === 0xD9) {
      if (keptSlices) keptSlices.push(bytes.subarray(offset, markerPos + 1));
      const afterEoi = markerPos + 1;
      if (afterEoi < bytes.length) {
        segments.push('TRAILING');
        removableBytes += (bytes.length - afterEoi);
      }
      break;
    }

    if (marker === 0xD8 || marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
      if (keptSlices) keptSlices.push(bytes.subarray(offset, markerPos + 1));
      offset = markerPos + 1;
      continue;
    }

    if (markerPos + 2 >= bytes.length) {
      if (keptSlices) keptSlices.push(bytes.subarray(offset));
      break;
    }

    const segLen = (bytes[markerPos + 1] << 8) | bytes[markerPos + 2];
    const segEnd = markerPos + 1 + segLen;
    if (segLen < 2 || segEnd > bytes.length) {
      if (keptSlices) keptSlices.push(bytes.subarray(offset));
      break;
    }

    if (marker === 0xDA) {
      let cur = segEnd;
      while (cur < bytes.length) {
        if (bytes[cur] !== 0xFF) {
          cur++;
          continue;
        }
        const ffStart = cur;
        while (cur < bytes.length && bytes[cur] === 0xFF) cur++;
        if (cur >= bytes.length) break;
        const nextByte = bytes[cur];
        if (nextByte === 0x00 || (nextByte >= 0xD0 && nextByte <= 0xD7)) {
          cur++;
          continue;
        }
        cur = ffStart;
        break;
      }
      if (keptSlices) keptSlices.push(bytes.subarray(offset, cur));
      offset = cur;
      continue;
    }

    const payload = bytes.subarray(markerPos + 3, segEnd);
    const totalSegBytes = segEnd - offset;
    let shouldStrip = false;

    if (marker === 0xE1) {
      if (payload.length >= 6 && startsWithAscii(payload, 0, 'Exif\0')) {
        hasExif = true;
        shouldStrip = true;
        segments.push('APP1:Exif');
        const tiffInfo = parseTiffExif(payload.subarray(6));
        if (tiffInfo.hasGps) {
          hasGps = true;
          for (const t of tiffInfo.gpsTags) gpsTagSet.add(t);
        }
      } else if (
        startsWithAscii(payload, 0, 'http://ns.adobe.com/xap/1.0/\0') ||
        startsWithAscii(payload, 0, 'http://ns.adobe.com/xmp/extension/\0')
      ) {
        hasXmp = true;
        shouldStrip = true;
        segments.push('APP1:XMP');
        if (asciiIncludes(payload, 'GPSLatitude') || asciiIncludes(payload, 'GPSLongitude')) {
          hasGps = true;
        }
      } else {
        shouldStrip = true;
        segments.push('APP1');
      }
    } else if (marker === 0xEC) {
      hasComments = true;
      shouldStrip = true;
      segments.push('APP12');
    } else if (marker === 0xED) {
      hasIptc = true;
      shouldStrip = true;
      segments.push('APP13:IPTC');
    } else if (marker === 0xFE) {
      hasComments = true;
      shouldStrip = true;
      segments.push('COM');
    }

    if (shouldStrip) {
      removableBytes += totalSegBytes;
    } else if (keptSlices) {
      keptSlices.push(bytes.subarray(offset, segEnd));
    }

    offset = segEnd;
  }

  return {
    format: 'jpeg',
    hasMetadata: segments.length > 0,
    hasExif,
    hasGps,
    hasXmp,
    hasIptc,
    hasComments,
    gpsTags: Array.from(gpsTagSet),
    segments,
    byteLength: bytes.length,
    removableBytes,
    keptSlices
  };
}

function parsePng(bytes, collectChunks) {
  const keptSlices = collectChunks ? [bytes.subarray(0, 8)] : null;
  const segments = [];
  const gpsTagSet = new Set();
  let hasExif = false;
  let hasGps = false;
  let hasXmp = false;
  let hasComments = false;
  let removableBytes = 0;

  let offset = 8;
  while (offset + 12 <= bytes.length) {
    const len = (((bytes[offset] << 24) >>> 0) +
      ((bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3])) >>> 0;
    const chunkEnd = offset + 12 + len;
    if (chunkEnd > bytes.length) {
      if (keptSlices) keptSlices.push(bytes.subarray(offset));
      break;
    }

    const type = String.fromCharCode(
      bytes[offset + 4],
      bytes[offset + 5],
      bytes[offset + 6],
      bytes[offset + 7]
    );
    const payload = bytes.subarray(offset + 8, offset + 8 + len);

    if (PNG_STRIP_CHUNKS.has(type)) {
      segments.push(type);
      removableBytes += (chunkEnd - offset);

      if (type === 'eXIf') {
        hasExif = true;
        const tiffInfo = parseTiffExif(payload);
        if (tiffInfo.hasGps) {
          hasGps = true;
          for (const t of tiffInfo.gpsTags) gpsTagSet.add(t);
        }
      } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
        hasComments = true;
        if (asciiIncludes(payload, 'com.adobe.xmp') || asciiIncludes(payload, '<x:xmpmeta')) {
          hasXmp = true;
        }
        if (asciiIncludes(payload, 'GPSLatitude') || asciiIncludes(payload, 'GPSLongitude')) {
          hasGps = true;
        }
      }
    } else if (keptSlices) {
      keptSlices.push(bytes.subarray(offset, chunkEnd));
    }

    offset = chunkEnd;
    if (type === 'IEND') {
      if (offset < bytes.length) {
        segments.push('TRAILING');
        removableBytes += (bytes.length - offset);
      }
      break;
    }
  }

  return {
    format: 'png',
    hasMetadata: segments.length > 0,
    hasExif,
    hasGps,
    hasXmp,
    hasIptc: false,
    hasComments,
    gpsTags: Array.from(gpsTagSet),
    segments,
    byteLength: bytes.length,
    removableBytes,
    keptSlices
  };
}

function concatSlices(slices) {
  let total = 0;
  for (const s of slices) total += s.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const s of slices) {
    out.set(s, pos);
    pos += s.length;
  }
  return out;
}

export function inspectImageMetadata(input) {
  const bytes = toUint8Array(input);
  let parsed;
  if (isJpeg(bytes)) {
    parsed = parseJpeg(bytes, false);
  } else if (isPng(bytes)) {
    parsed = parsePng(bytes, false);
  } else {
    return {
      format: 'unknown',
      hasMetadata: false,
      hasExif: false,
      hasGps: false,
      hasXmp: false,
      hasIptc: false,
      hasComments: false,
      gpsTags: [],
      segments: [],
      byteLength: bytes.length,
      removableBytes: 0
    };
  }

  return {
    format: parsed.format,
    hasMetadata: parsed.hasMetadata,
    hasExif: parsed.hasExif,
    hasGps: parsed.hasGps,
    hasXmp: parsed.hasXmp,
    hasIptc: parsed.hasIptc,
    hasComments: parsed.hasComments,
    gpsTags: parsed.gpsTags,
    segments: parsed.segments,
    byteLength: parsed.byteLength,
    removableBytes: parsed.removableBytes
  };
}

export function stripImageMetadata(input) {
  const bytes = toUint8Array(input);
  let parsed;
  if (isJpeg(bytes)) {
    parsed = parseJpeg(bytes, true);
  } else if (isPng(bytes)) {
    parsed = parsePng(bytes, true);
  } else {
    const copy = new Uint8Array(bytes.length);
    copy.set(bytes);
    return {
      bytes: copy,
      format: 'unknown',
      modified: false,
      removedSegments: [],
      removedBytes: 0,
      hadExif: false,
      hadGps: false
    };
  }

  if (!parsed.hasMetadata) {
    const copy = new Uint8Array(bytes.length);
    copy.set(bytes);
    return {
      bytes: copy,
      format: parsed.format,
      modified: false,
      removedSegments: [],
      removedBytes: 0,
      hadExif: false,
      hadGps: false
    };
  }

  const cleanBytes = concatSlices(parsed.keptSlices);
  return {
    bytes: cleanBytes,
    format: parsed.format,
    modified: true,
    removedSegments: parsed.segments,
    removedBytes: bytes.length - cleanBytes.length,
    hadExif: parsed.hasExif,
    hadGps: parsed.hasGps
  };
}

export default stripImageMetadata;
