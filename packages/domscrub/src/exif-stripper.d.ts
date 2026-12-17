export type ImageFormat = 'jpeg' | 'png' | 'unknown';

export interface ImageMetadataInspection {
  format: ImageFormat;
  hasMetadata: boolean;
  hasExif: boolean;
  hasGps: boolean;
  hasXmp: boolean;
  hasIptc: boolean;
  hasComments: boolean;
  gpsTags: number[];
  segments: string[];
  byteLength: number;
  removableBytes: number;
}

export interface ImageMetadataStripResult {
  bytes: Uint8Array;
  format: ImageFormat;
  modified: boolean;
  removedSegments: string[];
  removedBytes: number;
  hadExif: boolean;
  hadGps: boolean;
}

export declare function inspectImageMetadata(
  bytes: Uint8Array | ArrayBuffer | ArrayBufferView
): ImageMetadataInspection;

export declare function stripImageMetadata(
  bytes: Uint8Array | ArrayBuffer | ArrayBufferView
): ImageMetadataStripResult;

export default stripImageMetadata;
