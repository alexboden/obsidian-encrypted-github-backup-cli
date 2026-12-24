import { Inflate, zipSync, type Zippable } from "fflate";
import { shouldCompressPath } from "./format.js";

export interface VaultZipFile {
  path: string;
  data: Uint8Array;
  mtime?: number;
}

const MIN_ZIP_MTIME = Date.UTC(1980, 0, 2);
const MAX_ZIP_MTIME = Date.UTC(2099, 11, 30);

function clampZipDate(mtime?: number): Date | undefined {
  if (mtime === undefined || !Number.isFinite(mtime)) return undefined;
  const clamped = Math.min(MAX_ZIP_MTIME, Math.max(MIN_ZIP_MTIME, mtime));
  return new Date(clamped);
}

export function createVaultZip(files: readonly VaultZipFile[]): Uint8Array {
  const zippable = Object.create(null) as Zippable;
  for (const file of files) {
    Object.defineProperty(zippable, file.path, {
      value: [
        file.data,
        {
          level: shouldCompressPath(file.path) ? 6 : 0,
          mtime: clampZipDate(file.mtime)
        }
      ],
      enumerable: true,
      configurable: true,
      writable: true
    });
  }
  return zipSync(zippable);
}

const DEFAULT_MAX_ZIP_BYTES = 1024 * 1024 * 1024; // 1 GiB
const DEFAULT_MAX_ZIP_ENTRIES = 100_000;
const INFLATE_SLICE_BYTES = 4096;

const textDecoder = new TextDecoder();

function readU16(view: DataView, offset: number): number {
  return view.getUint16(offset, true);
}

function readU32(view: DataView, offset: number): number {
  return view.getUint32(offset, true);
}

function findEocdOffset(bytes: Uint8Array, view: DataView): number {
  const minOffset = Math.max(0, bytes.byteLength - 65557);
  for (let i = bytes.byteLength - 22; i >= minOffset; i--) {
    if (readU32(view, i) === 0x06054b50) {
      const commentLen = readU16(view, i + 20);
      if (i + 22 + commentLen === bytes.byteLength) {
        return i;
      }
    }
  }
  throw new Error("Invalid ZIP archive: End of Central Directory not found");
}

function inflateBounded(
  compressed: Uint8Array,
  expectedSize: number,
  remainingGlobalBytes: number
): Uint8Array {
  const hardLimit = Math.min(expectedSize, remainingGlobalBytes);
  const chunks: Uint8Array[] = [];
  let produced = 0;

  const inflater = new Inflate();
  inflater.ondata = (chunk: Uint8Array) => {
    produced += chunk.byteLength;
    if (produced > hardLimit) {
      throw new Error(
        produced > remainingGlobalBytes
          ? "Archive decompressed size exceeds safety limit"
          : "ZIP entry decompressed size exceeds declared originalSize"
      );
    }
    chunks.push(chunk);
  };

  for (let pos = 0; pos < compressed.byteLength; pos += INFLATE_SLICE_BYTES) {
    const end = Math.min(pos + INFLATE_SLICE_BYTES, compressed.byteLength);
    inflater.push(compressed.subarray(pos, end), end === compressed.byteLength);
  }
  if (compressed.byteLength === 0) {
    inflater.push(new Uint8Array(0), true);
  }

  if (produced !== expectedSize) {
    throw new Error(
      `ZIP entry decompressed size mismatch: expected ${expectedSize}, got ${produced}`
    );
  }

  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(produced);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * Extracts a ZIP archive (such as GitHub's "Download ZIP") into a map of relative paths.
 * Automatically strips a single common root folder prefix (e.g. `repo-main/`).
 * Inflates DEFLATE entries incrementally with strict entry-count, duplicate-name, and byte limits
 * so forged headers or overlapping Central Directory entries cannot cause CPU or memory bombs.
 */
export function readRepoZip(
  zipBytes: Uint8Array,
  maxTotalBytes = DEFAULT_MAX_ZIP_BYTES,
  maxEntries = DEFAULT_MAX_ZIP_ENTRIES
): Map<string, Uint8Array> {
  if (zipBytes.byteLength < 22) {
    throw new Error("Invalid ZIP archive: file too small");
  }
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  const eocdOffset = findEocdOffset(zipBytes, view);

  const totalEntries = readU16(view, eocdOffset + 10);
  const cdSize = readU32(view, eocdOffset + 12);
  const cdOffset = readU32(view, eocdOffset + 16);

  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error("ZIP64 archives are not supported");
  }
  if (totalEntries > maxEntries) {
    throw new Error(`Archive entry count exceeds safety limit (${maxEntries})`);
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error("Invalid ZIP archive: Central Directory out of bounds");
  }

  const rawEntries = new Map<string, Uint8Array>();
  const seenNames = new Set<string>();
  let cumulativeBytes = 0;
  let entryCount = 0;
  let cdPos = cdOffset;
  const cdEnd = cdOffset + cdSize;

  while (cdPos < cdEnd) {
    if (cdPos + 46 > cdEnd || readU32(view, cdPos) !== 0x02014b50) {
      throw new Error("Invalid ZIP archive: corrupted Central Directory header");
    }

    entryCount += 1;
    if (entryCount > maxEntries) {
      throw new Error(`Archive entry count exceeds safety limit (${maxEntries})`);
    }

    const compression = readU16(view, cdPos + 10);
    const compressedSize = readU32(view, cdPos + 20);
    const uncompressedSize = readU32(view, cdPos + 24);
    const nameLen = readU16(view, cdPos + 28);
    const extraLen = readU16(view, cdPos + 30);
    const commentLen = readU16(view, cdPos + 32);
    const localHeaderOffset = readU32(view, cdPos + 42);

    const headerEnd = cdPos + 46 + nameLen + extraLen + commentLen;
    if (headerEnd > cdEnd) {
      throw new Error("Invalid ZIP archive: Central Directory entry truncated");
    }

    const name = textDecoder.decode(zipBytes.subarray(cdPos + 46, cdPos + 46 + nameLen));
    cdPos = headerEnd;

    if (seenNames.has(name)) {
      throw new Error(`Duplicate entry in ZIP archive: ${name}`);
    }
    seenNames.add(name);

    if (name.endsWith("/")) {
      continue;
    }

    if (localHeaderOffset + 30 > zipBytes.byteLength || readU32(view, localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Invalid ZIP archive: bad local header for ${name}`);
    }
    const localNameLen = readU16(view, localHeaderOffset + 26);
    const localExtraLen = readU16(view, localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > zipBytes.byteLength) {
      throw new Error(`Invalid ZIP archive: entry data out of bounds for ${name}`);
    }

    const remaining = maxTotalBytes - cumulativeBytes;
    if (uncompressedSize > remaining) {
      throw new Error(`Archive decompressed size exceeds safety limit (${maxTotalBytes} bytes)`);
    }

    const compressedSlice = zipBytes.subarray(dataStart, dataEnd);
    let data: Uint8Array;

    if (compression === 0) {
      if (compressedSize !== uncompressedSize) {
        throw new Error(`Archive contains inconsistent STORED entry sizes for ${name}`);
      }
      data = new Uint8Array(compressedSlice);
    } else if (compression === 8) {
      data = inflateBounded(compressedSlice, uncompressedSize, remaining);
    } else {
      throw new Error(`Unsupported ZIP compression method ${compression} for ${name}`);
    }

    cumulativeBytes += data.byteLength;
    rawEntries.set(name, data);
  }

  const paths = [...rawEntries.keys()];
  let commonPrefix = "";
  if (paths.length > 0) {
    const firstSlash = paths[0]!.indexOf("/");
    if (firstSlash !== -1) {
      const candidate = paths[0]!.slice(0, firstSlash + 1);
      if (paths.every((p) => p.startsWith(candidate))) {
        commonPrefix = candidate;
      }
    }
  }

  const out = new Map<string, Uint8Array>();
  for (const [p, bytes] of rawEntries) {
    const rel = commonPrefix ? p.slice(commonPrefix.length) : p;
    if (rel.length > 0) {
      out.set(rel, bytes);
    }
  }
  return out;
}
