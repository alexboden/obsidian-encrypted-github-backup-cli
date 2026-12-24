export const FORMAT_VERSION = 1 as const;
export const DEFAULT_CHUNK_SIZE_BYTES = 20 * 1024 * 1024; // 20 MiB (safe margin under GitHub 50/100 MiB limits)

export const ENVELOPE_MAGIC = new Uint8Array([0x56, 0x42, 0x43, 0x31]); // "VBC1"
export const ENVELOPE_FLAG_GZIP = 0x01;
export const AES_GCM_IV_BYTES = 12;
export const AES_GCM_TAG_BYTES = 16;
export const ENVELOPE_HEADER_BYTES = ENVELOPE_MAGIC.length + 1 + AES_GCM_IV_BYTES;

export const BLOB_ID_REGEX = /^[0-9a-f]{64}(?:\.p[0-9]{1,6})?$/;

export interface KdfParams {
  algorithm: "argon2id";
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  salt: string; // base64
}

export interface WrappedRootKey {
  cipher: "aes-256-gcm";
  iv: string; // base64
  ciphertext: string; // base64
}

export interface VaultFormat {
  version: 1;
  kdf: KdfParams;
  wrappedRootKey: WrappedRootKey;
  chunkSizeBytes: number;
}

export interface ManifestFileEntry {
  path: string;
  blobs: string[];
  size: number;
  mtime: number;
  sha256: string;
}

export interface VaultManifest {
  version: 1;
  createdAt: string;
  vaultName: string;
  files: ManifestFileEntry[];
}

export const DEFAULT_KDF_CONFIG = {
  memoryKiB: 65536, // 64 MiB
  iterations: 3,
  parallelism: 1
} as const;

const INCOMPRESSIBLE_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".gif",
  ".avif",
  ".heic",
  ".mp3",
  ".m4a",
  ".ogg",
  ".opus",
  ".flac",
  ".mp4",
  ".mov",
  ".webm",
  ".mkv",
  ".pdf",
  ".zip",
  ".gz",
  ".bz2",
  ".xz",
  ".7z",
  ".rar",
  ".woff",
  ".woff2"
]);

export function isValidBlobId(blobId: string): boolean {
  return BLOB_ID_REGEX.test(blobId);
}

export function blobRepoPath(blobId: string): string {
  if (!isValidBlobId(blobId)) {
    throw new Error(`Invalid blobId: ${blobId}`);
  }
  return `blobs/${blobId.slice(0, 2)}/${blobId}.enc`;
}

function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

export function normalizeVaultPath(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, "/").replace(/^\/+/, "");
  if (normalized.length === 0) {
    throw new Error("Vault path cannot be empty");
  }
  if (hasControlChars(normalized)) {
    throw new Error("Vault path cannot contain control characters");
  }
  const segments = normalized.split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      throw new Error(`Unsafe vault path: ${rawPath}`);
    }
  }
  return segments.join("/");
}

export function shouldCompressPath(vaultPath: string): boolean {
  const dot = vaultPath.lastIndexOf(".");
  if (dot === -1) return true;
  const ext = vaultPath.slice(dot).toLowerCase();
  return !INCOMPRESSIBLE_EXTENSIONS.has(ext);
}

export function canonicalizeManifestForTag(manifest: VaultManifest): string {
  const sorted = [...manifest.files]
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
    .map((f) => ({
      path: f.path,
      blobs: f.blobs,
      size: f.size,
      sha256: f.sha256
    }));
  return JSON.stringify({
    version: manifest.version,
    vaultName: manifest.vaultName,
    files: sorted
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export const MAX_KDF_MEMORY_KIB = 524288; // 512 MiB
export const MAX_KDF_ITERATIONS = 20;
export const MAX_KDF_PARALLELISM = 8;
export const MIN_CHUNK_SIZE_BYTES = 1024;
export const MAX_CHUNK_SIZE_BYTES = 50 * 1024 * 1024; // 50 MiB

function base64DecodedByteLength(b64: string): number {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    return -1;
  }
  const padding = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
  return (b64.length / 4) * 3 - padding;
}

export function parseVaultFormat(input: unknown): VaultFormat {
  if (!isRecord(input)) {
    throw new Error("Invalid format.json: expected object");
  }
  if (input.version !== FORMAT_VERSION) {
    throw new Error(`Unsupported format version: ${String(input.version)}`);
  }
  if (!isRecord(input.kdf)) {
    throw new Error("Invalid format.json: missing kdf");
  }
  const { algorithm, memoryKiB, iterations, parallelism, salt } = input.kdf;
  if (algorithm !== "argon2id") {
    throw new Error(`Unsupported KDF algorithm: ${String(algorithm)}`);
  }
  if (
    typeof memoryKiB !== "number" ||
    !Number.isInteger(memoryKiB) ||
    memoryKiB < 8 ||
    memoryKiB > MAX_KDF_MEMORY_KIB ||
    typeof iterations !== "number" ||
    !Number.isInteger(iterations) ||
    iterations < 1 ||
    iterations > MAX_KDF_ITERATIONS ||
    typeof parallelism !== "number" ||
    !Number.isInteger(parallelism) ||
    parallelism < 1 ||
    parallelism > MAX_KDF_PARALLELISM ||
    memoryKiB < 8 * parallelism ||
    typeof salt !== "string"
  ) {
    throw new Error("Invalid format.json: invalid KDF parameters");
  }
  const saltLen = base64DecodedByteLength(salt);
  if (saltLen < 16 || saltLen > 64) {
    throw new Error("Invalid format.json: invalid KDF salt length");
  }

  if (!isRecord(input.wrappedRootKey)) {
    throw new Error("Invalid format.json: missing wrappedRootKey");
  }
  const { cipher, iv, ciphertext } = input.wrappedRootKey;
  if (cipher !== "aes-256-gcm" || typeof iv !== "string" || typeof ciphertext !== "string") {
    throw new Error("Invalid format.json: invalid wrappedRootKey");
  }
  if (base64DecodedByteLength(iv) !== AES_GCM_IV_BYTES) {
    throw new Error("Invalid format.json: invalid wrappedRootKey IV length");
  }
  if (base64DecodedByteLength(ciphertext) !== 32 + AES_GCM_TAG_BYTES) {
    throw new Error("Invalid format.json: invalid wrappedRootKey ciphertext length");
  }

  const chunkSizeBytes = input.chunkSizeBytes;
  if (
    typeof chunkSizeBytes !== "number" ||
    !Number.isInteger(chunkSizeBytes) ||
    chunkSizeBytes < MIN_CHUNK_SIZE_BYTES ||
    chunkSizeBytes > MAX_CHUNK_SIZE_BYTES
  ) {
    throw new Error("Invalid format.json: invalid chunkSizeBytes");
  }

  return {
    version: 1,
    kdf: { algorithm: "argon2id", memoryKiB, iterations, parallelism, salt },
    wrappedRootKey: { cipher: "aes-256-gcm", iv, ciphertext },
    chunkSizeBytes
  };
}

export function parseVaultManifest(input: unknown): VaultManifest {
  if (!isRecord(input)) {
    throw new Error("Invalid manifest: expected object");
  }
  if (input.version !== FORMAT_VERSION) {
    throw new Error(`Unsupported manifest version: ${String(input.version)}`);
  }
  if (typeof input.createdAt !== "string" || typeof input.vaultName !== "string") {
    throw new Error("Invalid manifest: missing createdAt or vaultName");
  }
  if (!Array.isArray(input.files)) {
    throw new Error("Invalid manifest: files must be an array");
  }

  const files: ManifestFileEntry[] = [];
  const seenPaths = new Set<string>();

  for (const item of input.files) {
    if (!isRecord(item)) {
      throw new Error("Invalid manifest file entry");
    }
    if (
      typeof item.path !== "string" ||
      !Array.isArray(item.blobs) ||
      item.blobs.length === 0 ||
      typeof item.size !== "number" ||
      !Number.isInteger(item.size) ||
      item.size < 0 ||
      typeof item.mtime !== "number" ||
      !Number.isFinite(item.mtime) ||
      typeof item.sha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(item.sha256)
    ) {
      throw new Error("Invalid manifest file entry fields");
    }

    const safePath = normalizeVaultPath(item.path);
    if (seenPaths.has(safePath)) {
      throw new Error(`Duplicate path in manifest: ${safePath}`);
    }
    seenPaths.add(safePath);

    const blobs: string[] = [];
    for (const b of item.blobs) {
      if (typeof b !== "string" || !isValidBlobId(b)) {
        throw new Error(`Invalid blob ID in manifest: ${String(b)}`);
      }
      blobs.push(b);
    }

    files.push({
      path: safePath,
      blobs,
      size: item.size,
      mtime: item.mtime,
      sha256: item.sha256
    });
  }

  return {
    version: 1,
    createdAt: input.createdAt,
    vaultName: input.vaultName,
    files
  };
}
