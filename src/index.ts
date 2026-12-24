#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import path from "node:path";
import readline from "node:readline/promises";
import { Writable } from "node:stream";
import {
  blobRepoPath,
  createVaultZip,
  decryptFileBlobs,
  decryptManifest,
  normalizeVaultPath,
  parseVaultFormat,
  unlockVault,
  zeroizeKeys,
  type VaultManifest
} from "./core/index.js";

const WINDOWS_RESERVED_NAME_REGEX = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;

export async function promptMasked(promptText: string): Promise<string> {
  if (!process.stdin.isTTY) {
    const MAX_STDIN_BYTES = 16 * 1024;
    const chunks: Buffer[] = [];
    let total = 0;
    try {
      for await (const raw of process.stdin) {
        const buf = Buffer.isBuffer(raw)
          ? raw
          : raw instanceof Uint8Array
            ? Buffer.from(raw)
            : Buffer.from(String(raw), "utf8");
        total += buf.length;
        if (total > MAX_STDIN_BYTES) {
          throw new Error("Passphrase input exceeds maximum length");
        }
        chunks.push(buf);
      }
      const joined = Buffer.concat(chunks);
      try {
        return joined.toString("utf8").split(/\r?\n/, 1)[0] ?? "";
      } finally {
        joined.fill(0);
      }
    } finally {
      for (const c of chunks) c.fill(0);
    }
  }

  let muted = false;
  const mutedOutput = new Writable({
    write(chunk: unknown, encoding: BufferEncoding, callback: (error?: Error | null) => void) {
      if (!muted) {
        if (Buffer.isBuffer(chunk) || chunk instanceof Uint8Array) {
          process.stderr.write(chunk);
        } else {
          process.stderr.write(String(chunk), encoding);
        }
      }
      callback();
    }
  });

  const rl = readline.createInterface({
    input: process.stdin,
    output: mutedOutput,
    terminal: true,
    historySize: 0
  });

  const onSignal = (sig: NodeJS.Signals) => {
    rl.close();
    process.stderr.write("\n");
    process.kill(process.pid, sig);
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  try {
    process.stderr.write(promptText);
    muted = true;
    return await rl.question("");
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    rl.close();
    process.stderr.write("\n");
  }
}

function assertSafeRestoreSegment(relPath: string): void {
  if (process.platform !== "win32") return;
  for (const seg of relPath.split("/")) {
    if (seg.includes(":") || seg.endsWith(".") || seg.endsWith(" ")) {
      throw new Error(`Unsafe Windows path segment in manifest: ${relPath}`);
    }
    if (WINDOWS_RESERVED_NAME_REGEX.test(seg)) {
      throw new Error(`Reserved Windows device name in manifest: ${relPath}`);
    }
  }
}

function precheckManifestPaths(manifest: VaultManifest): void {
  const seenFiles = new Set<string>();
  const seenDirs = new Set<string>();

  for (const entry of manifest.files) {
    const safeRel = normalizeVaultPath(entry.path);
    assertSafeRestoreSegment(safeRel);
    const folded = safeRel.normalize("NFC").toLowerCase();
    if (seenFiles.has(folded)) {
      throw new Error(`Case/Unicode path collision in manifest: ${safeRel}`);
    }
    seenFiles.add(folded);

    const parts = folded.split("/");
    for (let i = 1; i < parts.length; i++) {
      seenDirs.add(parts.slice(0, i).join("/"));
    }
  }

  for (const filePath of seenFiles) {
    if (seenDirs.has(filePath)) {
      throw new Error(`File/directory path collision in manifest: ${filePath}`);
    }
  }
}

export async function verifyLocalRepo(
  repoDir: string,
  passphrase: string
): Promise<{ manifest: VaultManifest; verifiedFiles: number; totalBytes: number }> {
  const formatRaw = await fs.readFile(path.join(repoDir, "format.json"), "utf8");
  const format = parseVaultFormat(JSON.parse(formatRaw));
  const keys = await unlockVault(passphrase, format);

  try {
    const manifestEnc = await fs.readFile(path.join(repoDir, "manifest.enc"));
    const manifest = await decryptManifest(keys, manifestEnc);
    let totalBytes = 0;

    for (const entry of manifest.files) {
      const chunks = await Promise.all(
        entry.blobs.map((b) => fs.readFile(path.join(repoDir, blobRepoPath(b))))
      );
      const plain = await decryptFileBlobs(keys, entry, chunks);
      totalBytes += plain.byteLength;
      plain.fill(0);
    }

    return { manifest, verifiedFiles: manifest.files.length, totalBytes };
  } finally {
    zeroizeKeys(keys);
  }
}

async function ensureSafeParentDirs(realOutRoot: string, relDir: string): Promise<void> {
  if (!relDir || relDir === ".") return;
  const parts = relDir.split("/").filter(Boolean);
  let current = realOutRoot;
  for (const part of parts) {
    current = path.join(current, part);
    try {
      const stat = await fs.lstat(current);
      if (stat.isSymbolicLink() || !stat.isDirectory()) {
        throw new Error(`Refusing to traverse symlink or non-directory in output path: ${current}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        await fs.mkdir(current, { mode: 0o700 });
      } else {
        throw err;
      }
    }
  }
  const resolvedParent = await fs.realpath(current);
  const rootPrefix = realOutRoot.endsWith(path.sep) ? realOutRoot : `${realOutRoot}${path.sep}`;
  if (resolvedParent !== realOutRoot && !resolvedParent.startsWith(rootPrefix)) {
    throw new Error(`Refusing to write outside output directory: ${relDir}`);
  }
}

export async function restoreLocalRepo(
  repoDir: string,
  outDir: string,
  passphrase: string
): Promise<{ restoredFiles: number; vaultName: string }> {
  const formatRaw = await fs.readFile(path.join(repoDir, "format.json"), "utf8");
  const format = parseVaultFormat(JSON.parse(formatRaw));
  const keys = await unlockVault(passphrase, format);
  const absOut = path.resolve(outDir);

  try {
    try {
      const existingOut = await fs.lstat(absOut);
      if (existingOut.isSymbolicLink() || !existingOut.isDirectory()) {
        throw new Error(`Output directory must not be a symlink or file: ${absOut}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        await fs.mkdir(absOut, { recursive: true, mode: 0o700 });
      } else {
        throw err;
      }
    }

    if (typeof process.getuid === "function") {
      const outStat = await fs.lstat(absOut);
      if (outStat.uid !== process.getuid()) {
        throw new Error(`Refusing to restore into directory not owned by current user: ${absOut}`);
      }
      if ((outStat.mode & 0o022) !== 0) {
        await fs.chmod(absOut, 0o700);
      }
    }

    const realOutRoot = await fs.realpath(absOut);
    const rootPrefix = realOutRoot.endsWith(path.sep) ? realOutRoot : `${realOutRoot}${path.sep}`;

    const manifestEnc = await fs.readFile(path.join(repoDir, "manifest.enc"));
    const manifest = await decryptManifest(keys, manifestEnc);
    precheckManifestPaths(manifest);

    for (const entry of manifest.files) {
      const safeRel = normalizeVaultPath(entry.path);
      const destPath = path.resolve(realOutRoot, safeRel);
      if (!destPath.startsWith(rootPrefix)) {
        throw new Error(`Refusing to write outside output directory: ${entry.path}`);
      }

      const chunks = await Promise.all(
        entry.blobs.map((b) => fs.readFile(path.join(repoDir, blobRepoPath(b))))
      );
      const plain = await decryptFileBlobs(keys, entry, chunks);

      try {
        const relParent = path.posix.dirname(safeRel);
        await ensureSafeParentDirs(realOutRoot, relParent);

        try {
          const existingStat = await fs.lstat(destPath);
          if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
            throw new Error(`Refusing to overwrite symlink or non-regular file at: ${entry.path}`);
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw err;
          }
        }

        const flags =
          fsConstants.O_WRONLY |
          fsConstants.O_CREAT |
          fsConstants.O_TRUNC |
          (fsConstants.O_NOFOLLOW ?? 0);
        const fh = await fs.open(destPath, flags, 0o600);
        try {
          await fh.chmod(0o600).catch(() => {});
          await fh.writeFile(plain);
          if (Number.isFinite(entry.mtime) && entry.mtime > 0) {
            const dt = new Date(entry.mtime);
            await fh.utimes(dt, dt).catch(() => {});
          }
        } finally {
          await fh.close();
        }
      } finally {
        plain.fill(0);
      }
    }

    return { restoredFiles: manifest.files.length, vaultName: manifest.vaultName };
  } finally {
    zeroizeKeys(keys);
  }
}

export async function restoreLocalRepoToZip(
  repoDir: string,
  zipPath: string,
  passphrase: string
): Promise<{ restoredFiles: number }> {
  const formatRaw = await fs.readFile(path.join(repoDir, "format.json"), "utf8");
  const format = parseVaultFormat(JSON.parse(formatRaw));
  const keys = await unlockVault(passphrase, format);
  const decryptedBuffers: Uint8Array[] = [];
  let zipBytes: Uint8Array | null = null;

  try {
    const absZip = path.resolve(zipPath);
    try {
      const targetStat = await fs.lstat(absZip);
      if (targetStat.isDirectory() || targetStat.isSymbolicLink()) {
        throw new Error(`Refusing to overwrite directory or symlink at: ${absZip}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }

    const manifestEnc = await fs.readFile(path.join(repoDir, "manifest.enc"));
    const manifest = await decryptManifest(keys, manifestEnc);
    precheckManifestPaths(manifest);

    const files: Array<{ path: string; data: Uint8Array; mtime: number }> = [];

    for (const entry of manifest.files) {
      const chunks = await Promise.all(
        entry.blobs.map((b) => fs.readFile(path.join(repoDir, blobRepoPath(b))))
      );
      const data = await decryptFileBlobs(keys, entry, chunks);
      decryptedBuffers.push(data);
      files.push({ path: entry.path, data, mtime: entry.mtime });
    }

    zipBytes = createVaultZip(files);
    await fs.mkdir(path.dirname(absZip), { recursive: true });
    const tmpZip = `${absZip}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    const flags =
      fsConstants.O_WRONLY |
      fsConstants.O_CREAT |
      fsConstants.O_EXCL |
      (fsConstants.O_NOFOLLOW ?? 0);
    try {
      const fh = await fs.open(tmpZip, flags, 0o600);
      try {
        await fh.chmod(0o600).catch(() => {});
        await fh.writeFile(zipBytes);
      } finally {
        await fh.close();
      }
      await fs.rename(tmpZip, absZip);
    } catch (err) {
      await fs.rm(tmpZip, { force: true }).catch(() => {});
      throw err;
    }
    return { restoredFiles: files.length };
  } finally {
    zeroizeKeys(keys);
    if (zipBytes) zipBytes.fill(0);
    for (const buf of decryptedBuffers) {
      buf.fill(0);
    }
  }
}

function parseFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  const val = args[idx + 1];
  if (!val || val.startsWith("--")) return undefined;
  return val;
}

async function resolvePassphrase(args: string[]): Promise<string> {
  const passFile = parseFlag(args, "--passphrase-file");
  if (passFile) {
    return (await fs.readFile(passFile, "utf8")).replace(/\r?\n$/, "");
  }
  const envPass = process.env.VAULT_PASSPHRASE;
  if (envPass && envPass.length > 0) {
    return envPass;
  }
  return promptMasked("Vault passphrase (hidden): ");
}

function writeLine(message: string): void {
  process.stdout.write(`${message}\n`);
}

function usage(): void {
  writeLine(`Usage:
  oegb verify --repo <path-to-cloned-repo> [--passphrase-file <path>]
  oegb restore --repo <path-to-cloned-repo> --out <output-dir> [--passphrase-file <path>]
  oegb restore-zip --repo <path-to-cloned-repo> --out <output.zip> [--passphrase-file <path>]

Environment:
  VAULT_PASSPHRASE   Passphrase to avoid interactive prompt`);
}

async function main(): Promise<void> {
  const [, , cmd, ...args] = process.argv;
  if (!cmd || cmd === "-h" || cmd === "--help") {
    usage();
    return;
  }

  const repoDir = parseFlag(args, "--repo");
  if (!repoDir) {
    console.error("Missing required --repo <dir>");
    process.exit(1);
  }

  const passphrase = await resolvePassphrase(args);

  if (cmd === "verify") {
    const res = await verifyLocalRepo(repoDir, passphrase);
    writeLine(
      `OK: verified ${res.verifiedFiles} files (${res.totalBytes} bytes) in vault "${res.manifest.vaultName}" (${res.manifest.createdAt})`
    );
    return;
  }

  if (cmd === "restore") {
    const outDir = parseFlag(args, "--out");
    if (!outDir) {
      console.error("Missing required --out <dir>");
      process.exit(1);
    }
    const res = await restoreLocalRepo(repoDir, outDir, passphrase);
    writeLine(`Restored ${res.restoredFiles} files from "${res.vaultName}" into ${outDir}`);
    return;
  }

  if (cmd === "restore-zip") {
    const outZip = parseFlag(args, "--out");
    if (!outZip) {
      console.error("Missing required --out <file.zip>");
      process.exit(1);
    }
    const res = await restoreLocalRepoToZip(repoDir, outZip, passphrase);
    writeLine(`Wrote ${res.restoredFiles} decrypted files to ${outZip}`);
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  usage();
  process.exit(1);
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("/dist/index.js") ||
    process.argv[1].endsWith("\\dist\\index.js") ||
    process.argv[1].endsWith("/oegb") ||
    process.argv[1].endsWith("\\oegb"));

if (isEntrypoint) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exit(1);
  });
}
