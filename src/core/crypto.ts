import { argon2idAsync } from "@noble/hashes/argon2";
import { Gunzip, gzipSync } from "fflate";
import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  DEFAULT_CHUNK_SIZE_BYTES,
  DEFAULT_KDF_CONFIG,
  ENVELOPE_FLAG_GZIP,
  ENVELOPE_HEADER_BYTES,
  ENVELOPE_MAGIC,
  FORMAT_VERSION,
  MAX_CHUNK_SIZE_BYTES,
  canonicalizeManifestForTag,
  isValidBlobId,
  normalizeVaultPath,
  parseVaultFormat,
  parseVaultManifest,
  shouldCompressPath,
  type KdfParams,
  type ManifestFileEntry,
  type VaultFormat,
  type VaultManifest
} from "./format.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ROOT_KEY_AAD = encoder.encode("root-key:v1");
const MANIFEST_AAD = encoder.encode("manifest:v1");
const HKDF_INFO_INDEX = encoder.encode("vault-backup-v1-index");
const HKDF_INFO_MANIFEST = encoder.encode("vault-backup-v1-manifest");
const HKDF_INFO_BLOB = encoder.encode("vault-backup-v1-blob");
const HKDF_EMPTY_SALT = new Uint8Array(32);
const MAX_CHUNKS_PER_FILE = 1_000_000;
const MAX_ENVELOPE_DECOMPRESSED_BYTES = MAX_CHUNK_SIZE_BYTES + 2 * 1024 * 1024;

function gunzipBounded(
  compressed: Uint8Array,
  maxBytes = MAX_ENVELOPE_DECOMPRESSED_BYTES
): Uint8Array {
  const chunks: Uint8Array[] = [];
  let total = 0;
  const gunzip = new Gunzip((chunk: Uint8Array) => {
    total += chunk.byteLength;
    if (total > maxBytes) {
      throw new IntegrityError("Decompressed envelope exceeds maximum allowed size");
    }
    chunks.push(chunk);
  });

  try {
    const sliceLen = 8192;
    for (let pos = 0; pos < compressed.byteLength; pos += sliceLen) {
      const end = Math.min(pos + sliceLen, compressed.byteLength);
      gunzip.push(compressed.subarray(pos, end), end === compressed.byteLength);
    }
    if (compressed.byteLength === 0) {
      gunzip.push(new Uint8Array(0), true);
    }
  } catch (err) {
    if (err instanceof IntegrityError) throw err;
    throw new IntegrityError("Decompression failed: corrupted or mismatched envelope flags");
  }

  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
    c.fill(0);
  }
  return out;
}

export class InvalidPassphraseError extends Error {
  constructor(message = "Invalid passphrase or corrupted vault format") {
    super(message);
    this.name = "InvalidPassphraseError";
  }
}

export class IntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IntegrityError";
  }
}

export interface VaultKeys {
  readonly format: VaultFormat;
  /** Only populated when explicitly requested (e.g. for passphrase rotation); empty otherwise. */
  readonly rootKeyRaw: Uint8Array;
  readonly indexKey: CryptoKey;
  readonly manifestKey: CryptoKey;
  readonly hkdfBaseKey: CryptoKey;
}

function getSubtle(): SubtleCrypto {
  const subtle = crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is not available in this environment");
  }
  return subtle;
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(buf);
  return buf;
}

function toArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x4000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const clean = b64.replace(/\s+/g, "");
  const binary = atob(clean);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await getSubtle().digest("SHA-256", toArrayBufferView(data));
  return bytesToHex(new Uint8Array(digest));
}

async function deriveKek(passphrase: string, kdf: KdfParams): Promise<CryptoKey> {
  if (passphrase.length === 0) {
    throw new InvalidPassphraseError("Passphrase cannot be empty");
  }
  const saltBytes = base64ToBytes(kdf.salt);
  const passBytes = encoder.encode(passphrase);
  let derived: Uint8Array | undefined;
  try {
    derived = await argon2idAsync(passBytes, saltBytes, {
      t: kdf.iterations,
      m: kdf.memoryKiB,
      p: kdf.parallelism,
      dkLen: 32
    });
    return await getSubtle().importKey(
      "raw",
      toArrayBufferView(derived),
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    passBytes.fill(0);
    derived?.fill(0);
  }
}

async function deriveSubkeys(
  rootKeyRaw: Uint8Array,
  format: VaultFormat,
  retainRootKey = false
): Promise<VaultKeys> {
  const subtle = getSubtle();
  const rootCopy = new Uint8Array(new ArrayBuffer(rootKeyRaw.length));
  rootCopy.set(rootKeyRaw);

  try {
    const hkdfBaseKey = await subtle.importKey("raw", rootCopy, { name: "HKDF" }, false, [
      "deriveKey"
    ]);

    const indexKey = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: HKDF_EMPTY_SALT,
        info: HKDF_INFO_INDEX
      },
      hkdfBaseKey,
      { name: "HMAC", hash: "SHA-256", length: 256 },
      false,
      ["sign"]
    );

    const manifestKey = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: HKDF_EMPTY_SALT,
        info: HKDF_INFO_MANIFEST
      },
      hkdfBaseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );

    const retained = retainRootKey ? new Uint8Array(rootCopy) : new Uint8Array(0);
    return {
      format,
      rootKeyRaw: retained,
      indexKey,
      manifestKey,
      hkdfBaseKey
    };
  } finally {
    rootCopy.fill(0);
  }
}

async function deriveBlobKey(keys: VaultKeys, blobId: string): Promise<CryptoKey> {
  return getSubtle().deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: encoder.encode(blobId),
      info: HKDF_INFO_BLOB
    },
    keys.hkdfBaseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export interface CreateVaultOptions {
  kdf?: {
    memoryKiB?: number;
    iterations?: number;
    parallelism?: number;
  };
  chunkSizeBytes?: number;
}

export async function createNewVault(
  passphrase: string,
  options?: CreateVaultOptions
): Promise<{ format: VaultFormat; keys: VaultKeys }> {
  const salt = randomBytes(32);
  const kdf: KdfParams = {
    algorithm: "argon2id",
    memoryKiB: options?.kdf?.memoryKiB ?? DEFAULT_KDF_CONFIG.memoryKiB,
    iterations: options?.kdf?.iterations ?? DEFAULT_KDF_CONFIG.iterations,
    parallelism: options?.kdf?.parallelism ?? DEFAULT_KDF_CONFIG.parallelism,
    salt: bytesToBase64(salt)
  };

  const rootKeyRaw = randomBytes(32);
  try {
    const kek = await deriveKek(passphrase, kdf);
    const iv = randomBytes(AES_GCM_IV_BYTES);
    const wrapped = await getSubtle().encrypt(
      { name: "AES-GCM", iv, additionalData: ROOT_KEY_AAD },
      kek,
      rootKeyRaw
    );

    const format = parseVaultFormat({
      version: FORMAT_VERSION,
      kdf,
      wrappedRootKey: {
        cipher: "aes-256-gcm",
        iv: bytesToBase64(iv),
        ciphertext: bytesToBase64(new Uint8Array(wrapped))
      },
      chunkSizeBytes: options?.chunkSizeBytes ?? DEFAULT_CHUNK_SIZE_BYTES
    });

    const keys = await deriveSubkeys(rootKeyRaw, format);
    return { format, keys };
  } finally {
    rootKeyRaw.fill(0);
  }
}

export interface UnlockVaultOptions {
  /** Retain raw rootKey bytes in memory (only needed when calling rotatePassphrase). */
  retainRootKey?: boolean;
}

export async function unlockVault(
  passphrase: string,
  format: VaultFormat,
  options?: UnlockVaultOptions
): Promise<VaultKeys> {
  const kek = await deriveKek(passphrase, format.kdf);
  const iv = base64ToBytes(format.wrappedRootKey.iv);
  const ciphertext = base64ToBytes(format.wrappedRootKey.ciphertext);

  let unwrapped: ArrayBuffer;
  try {
    unwrapped = await getSubtle().decrypt(
      { name: "AES-GCM", iv, additionalData: ROOT_KEY_AAD },
      kek,
      ciphertext
    );
  } catch {
    throw new InvalidPassphraseError();
  }

  const rootKeyRaw = new Uint8Array(unwrapped);
  if (rootKeyRaw.length !== 32) {
    rootKeyRaw.fill(0);
    throw new InvalidPassphraseError("Unwrapped root key has unexpected length");
  }

  try {
    return await deriveSubkeys(rootKeyRaw, format, options?.retainRootKey ?? false);
  } finally {
    rootKeyRaw.fill(0);
  }
}

/**
 * Re-wraps the existing rootKey under a new passphrase.
 *
 * SECURITY WARNING: Because Git preserves historical commits' format.json, this does NOT
 * provide post-compromise secrecy if the previous passphrase was leaked. After a passphrase
 * compromise, initialize a new vault (createNewVault) with a fresh rootKey and push to a new
 * repository or rewritten orphan history.
 */
export async function rotatePassphrase(
  currentKeys: VaultKeys,
  newPassphrase: string
): Promise<VaultFormat> {
  if (
    currentKeys.rootKeyRaw.byteLength !== 32 ||
    currentKeys.rootKeyRaw.every((b) => b === 0)
  ) {
    throw new Error(
      "VaultKeys must be unlocked with { retainRootKey: true } and not zeroized to rotate passphrase"
    );
  }
  const salt = randomBytes(32);
  const kdf: KdfParams = {
    ...currentKeys.format.kdf,
    salt: bytesToBase64(salt)
  };
  const kek = await deriveKek(newPassphrase, kdf);
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const wrapped = await getSubtle().encrypt(
    { name: "AES-GCM", iv, additionalData: ROOT_KEY_AAD },
    kek,
    toArrayBufferView(currentKeys.rootKeyRaw)
  );
  return {
    ...currentKeys.format,
    kdf,
    wrappedRootKey: {
      cipher: "aes-256-gcm",
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(wrapped))
    }
  };
}

export function zeroizeKeys(keys: VaultKeys): void {
  keys.rootKeyRaw.fill(0);
}

export async function computeBaseBlobId(
  keys: VaultKeys,
  vaultPath: string,
  plaintextSha256Hex: string
): Promise<string> {
  const normalized = normalizeVaultPath(vaultPath);
  const message = encoder.encode(`${normalized}\0${plaintextSha256Hex}`);
  const sig = await getSubtle().sign("HMAC", keys.indexKey, message);
  return bytesToHex(new Uint8Array(sig));
}

export async function computeSnapshotTag(
  keys: VaultKeys,
  manifest: VaultManifest
): Promise<string> {
  const canonical = canonicalizeManifestForTag(manifest);
  const sig = await getSubtle().sign("HMAC", keys.indexKey, encoder.encode(canonical));
  return bytesToHex(new Uint8Array(sig));
}

async function packEnvelope(
  key: CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array,
  tryGzip: boolean
): Promise<Uint8Array> {
  let payload = plaintext;
  let flags = 0;

  if (tryGzip && plaintext.byteLength > 0) {
    const compressed = gzipSync(plaintext, { level: 6 });
    if (compressed.byteLength < plaintext.byteLength) {
      payload = compressed;
      flags |= ENVELOPE_FLAG_GZIP;
    }
  }

  const iv = randomBytes(AES_GCM_IV_BYTES);
  const ciphertext = new Uint8Array(
    await getSubtle().encrypt(
      { name: "AES-GCM", iv, additionalData: toArrayBufferView(aad) },
      key,
      toArrayBufferView(payload)
    )
  );

  const out = new Uint8Array(ENVELOPE_HEADER_BYTES + ciphertext.byteLength);
  out.set(ENVELOPE_MAGIC, 0);
  out[ENVELOPE_MAGIC.length] = flags;
  out.set(iv, ENVELOPE_MAGIC.length + 1);
  out.set(ciphertext, ENVELOPE_HEADER_BYTES);
  return out;
}

async function unpackEnvelope(
  key: CryptoKey,
  envelope: Uint8Array,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (envelope.byteLength < ENVELOPE_HEADER_BYTES + AES_GCM_TAG_BYTES) {
    throw new IntegrityError("Encrypted envelope is truncated");
  }
  for (let i = 0; i < ENVELOPE_MAGIC.length; i++) {
    if (envelope[i] !== ENVELOPE_MAGIC[i]) {
      throw new IntegrityError("Invalid encrypted envelope magic header");
    }
  }
  const flags = envelope[ENVELOPE_MAGIC.length]!;
  if ((flags & ~ENVELOPE_FLAG_GZIP) !== 0) {
    throw new IntegrityError(`Unsupported encrypted envelope flags: 0x${flags.toString(16)}`);
  }
  const iv = envelope.subarray(ENVELOPE_MAGIC.length + 1, ENVELOPE_HEADER_BYTES);
  const ciphertext = envelope.subarray(ENVELOPE_HEADER_BYTES);

  let decrypted: Uint8Array;
  try {
    const plainBuf = await getSubtle().decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBufferView(iv),
        additionalData: toArrayBufferView(aad)
      },
      key,
      toArrayBufferView(ciphertext)
    );
    decrypted = new Uint8Array(plainBuf);
  } catch {
    throw new IntegrityError("Decryption failed: authentication tag mismatch");
  }

  if ((flags & ENVELOPE_FLAG_GZIP) !== 0) {
    try {
      return gunzipBounded(decrypted);
    } finally {
      decrypted.fill(0);
    }
  }
  return decrypted;
}

export async function encryptBlob(
  keys: VaultKeys,
  blobId: string,
  plaintext: Uint8Array,
  options?: { compress?: boolean }
): Promise<Uint8Array> {
  if (!isValidBlobId(blobId)) {
    throw new Error(`Invalid blobId: ${blobId}`);
  }
  const blobKey = await deriveBlobKey(keys, blobId);
  const aad = encoder.encode(`blob:v1:${blobId}`);
  return packEnvelope(blobKey, plaintext, aad, options?.compress ?? true);
}

export async function decryptBlob(
  keys: VaultKeys,
  blobId: string,
  encrypted: Uint8Array
): Promise<Uint8Array> {
  if (!isValidBlobId(blobId)) {
    throw new Error(`Invalid blobId: ${blobId}`);
  }
  const blobKey = await deriveBlobKey(keys, blobId);
  const aad = encoder.encode(`blob:v1:${blobId}`);
  return unpackEnvelope(blobKey, encrypted, aad);
}

export async function planFileEntry(
  keys: VaultKeys,
  vaultPath: string,
  plaintext: Uint8Array,
  mtime: number
): Promise<ManifestFileEntry> {
  const safePath = normalizeVaultPath(vaultPath);
  const sha256 = await sha256Hex(plaintext);
  const baseBlobId = await computeBaseBlobId(keys, safePath, sha256);
  const chunkSize = keys.format.chunkSizeBytes;

  let blobs: string[];
  if (plaintext.byteLength <= chunkSize) {
    blobs = [baseBlobId];
  } else {
    const chunkCount = Math.ceil(plaintext.byteLength / chunkSize);
    if (chunkCount > MAX_CHUNKS_PER_FILE) {
      throw new Error(
        `File "${safePath}" requires ${chunkCount} chunks, exceeding maximum ${MAX_CHUNKS_PER_FILE}`
      );
    }
    blobs = Array.from({ length: chunkCount }, (_, idx) => `${baseBlobId}.p${idx}`);
  }

  return {
    path: safePath,
    blobs,
    size: plaintext.byteLength,
    mtime,
    sha256
  };
}

export async function encryptFileBlobs(
  keys: VaultKeys,
  entry: ManifestFileEntry,
  plaintext: Uint8Array,
  onlyBlobIds?: ReadonlySet<string>
): Promise<Array<{ blobId: string; bytes: Uint8Array }>> {
  const chunkSize = keys.format.chunkSizeBytes;
  const compress = shouldCompressPath(entry.path);
  const results: Array<{ blobId: string; bytes: Uint8Array }> = [];

  for (let i = 0; i < entry.blobs.length; i++) {
    const blobId = entry.blobs[i]!;
    if (onlyBlobIds && !onlyBlobIds.has(blobId)) {
      continue;
    }
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, plaintext.byteLength);
    const chunk = plaintext.subarray(start, end);
    const encrypted = await encryptBlob(keys, blobId, chunk, { compress });
    results.push({ blobId, bytes: encrypted });
  }

  return results;
}

export async function decryptFileBlobs(
  keys: VaultKeys,
  entry: ManifestFileEntry,
  encryptedChunks: readonly Uint8Array[]
): Promise<Uint8Array> {
  if (encryptedChunks.length !== entry.blobs.length) {
    throw new IntegrityError(
      `Expected ${entry.blobs.length} chunks for ${entry.path}, got ${encryptedChunks.length}`
    );
  }

  const decryptedParts: Uint8Array[] = [];
  let totalLength = 0;

  try {
    for (let i = 0; i < entry.blobs.length; i++) {
      const blobId = entry.blobs[i]!;
      const part = await decryptBlob(keys, blobId, encryptedChunks[i]!);
      decryptedParts.push(part);
      totalLength += part.byteLength;
    }

    if (totalLength !== entry.size) {
      throw new IntegrityError(
        `Size mismatch for ${entry.path}: expected ${entry.size}, got ${totalLength}`
      );
    }

    let full: Uint8Array;
    if (decryptedParts.length === 1) {
      full = decryptedParts[0]!;
    } else {
      full = new Uint8Array(totalLength);
      let offset = 0;
      for (const part of decryptedParts) {
        full.set(part, offset);
        offset += part.byteLength;
        part.fill(0);
      }
    }

    const actualSha = await sha256Hex(full);
    if (actualSha !== entry.sha256) {
      full.fill(0);
      throw new IntegrityError(
        `SHA-256 mismatch for ${entry.path}: expected ${entry.sha256}, got ${actualSha}`
      );
    }

    return full;
  } catch (err) {
    for (const part of decryptedParts) {
      part.fill(0);
    }
    throw err;
  }
}

export async function encryptManifest(
  keys: VaultKeys,
  manifest: VaultManifest
): Promise<Uint8Array> {
  const validated = parseVaultManifest(manifest);
  const jsonBytes = encoder.encode(JSON.stringify(validated));
  return packEnvelope(keys.manifestKey, jsonBytes, MANIFEST_AAD, true);
}

export async function decryptManifest(
  keys: VaultKeys,
  encrypted: Uint8Array
): Promise<VaultManifest> {
  const plainBytes = await unpackEnvelope(keys.manifestKey, encrypted, MANIFEST_AAD);
  try {
    let parsed: unknown;
    try {
      parsed = JSON.parse(decoder.decode(plainBytes));
    } catch {
      throw new IntegrityError("Manifest decryption failed: invalid JSON payload");
    }
    return parseVaultManifest(parsed);
  } finally {
    plainBytes.fill(0);
  }
}
