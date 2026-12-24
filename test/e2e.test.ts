import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import {
  blobRepoPath,
  createNewVault,
  encryptFileBlobs,
  encryptManifest,
  planFileEntry,
  readRepoZip,
  zeroizeKeys,
  type VaultManifest
} from "../src/core/index.js";
import { restoreLocalRepo, restoreLocalRepoToZip, verifyLocalRepo } from "../src/index.js";

const execFileAsync = promisify(execFile);
const FAST_KDF = { memoryKiB: 1024, iterations: 1, parallelism: 1 };
const enc = new TextEncoder();
const dec = new TextDecoder();

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await fs.rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("End-to-end encrypted Git repo clone, verify, and restore", () => {
  it("encrypts plaintext files into a Git repository and restores byte-for-byte via CLI", async () => {
    const bareRemote = await makeTempDir("oegb-e2e-remote-");
    await execFileAsync("git", ["init", "--bare", "-b", "main", bareRemote]);

    const workDir = await makeTempDir("oegb-e2e-work-");
    await execFileAsync("git", ["init", "-b", "main", workDir]);
    await execFileAsync("git", ["-C", workDir, "config", "user.name", "Vault Backup"]);
    await execFileAsync("git", ["-C", workDir, "config", "user.email", "backup@localhost"]);
    await execFileAsync("git", ["-C", workDir, "remote", "add", "origin", bareRemote]);

    const passphrase = "e2e-strong-passphrase";
    const vaultFiles = new Map<string, Uint8Array>([
      ["Welcome.md", enc.encode("# Welcome\nLink to [[Projects/Plan]]")],
      ["Projects/Plan.md", enc.encode("Step 1: Encrypt\nStep 2: Push to GitHub")],
      ["Assets/pixel.bin", new Uint8Array([0, 1, 2, 3, 250, 251, 252, 253, 254, 255])]
    ]);

    const { format, keys } = await createNewVault(passphrase, { kdf: FAST_KDF });
    try {
      const entries = [];
      for (const [p, data] of vaultFiles) {
        entries.push(await planFileEntry(keys, p, data, 1700000000000));
      }

      const manifest: VaultManifest = {
        version: 1,
        createdAt: "2026-12-13T15:00:00.000Z",
        vaultName: "E2EVault",
        files: entries
      };

      await fs.writeFile(
        path.join(workDir, "format.json"),
        `${JSON.stringify(format, null, 2)}\n`,
        "utf8"
      );

      for (const entry of entries) {
        const blobs = await encryptFileBlobs(keys, entry, vaultFiles.get(entry.path)!);
        for (const blob of blobs) {
          const outPath = path.join(workDir, blobRepoPath(blob.blobId));
          await fs.mkdir(path.dirname(outPath), { recursive: true });
          await fs.writeFile(outPath, blob.bytes);
        }
      }

      const manifestEnc = await encryptManifest(keys, manifest);
      await fs.writeFile(path.join(workDir, "manifest.enc"), manifestEnc);
    } finally {
      zeroizeKeys(keys);
    }

    await execFileAsync("git", ["-C", workDir, "add", "."]);
    await execFileAsync("git", ["-C", workDir, "commit", "-m", "Backup snapshot"]);
    await execFileAsync("git", ["-C", workDir, "push", "-u", "origin", "main"]);

    // Independently clone bare remote as a disaster-recovery simulation
    const clonedDir = await makeTempDir("oegb-e2e-clone-");
    await execFileAsync("git", ["clone", bareRemote, clonedDir]);

    // Verify with CLI
    const verified = await verifyLocalRepo(clonedDir, passphrase);
    expect(verified.verifiedFiles).toBe(3);

    // Restore to directory with CLI and compare byte-for-byte
    const restoredDir = await makeTempDir("oegb-e2e-restored-");
    const restored = await restoreLocalRepo(clonedDir, restoredDir, passphrase);
    expect(restored.restoredFiles).toBe(3);

    for (const [relPath, expectedBytes] of vaultFiles) {
      const actual = await fs.readFile(path.join(restoredDir, relPath));
      expect(new Uint8Array(actual)).toEqual(expectedBytes);
    }

    // Restore to ZIP with CLI and verify contents
    const zipOut = path.join(await makeTempDir("oegb-e2e-zip-"), "vault.zip");
    await restoreLocalRepoToZip(clonedDir, zipOut, passphrase);
    const zipFiles = readRepoZip(new Uint8Array(await fs.readFile(zipOut)));
    expect(dec.decode(zipFiles.get("Welcome.md")!)).toBe("# Welcome\nLink to [[Projects/Plan]]");
    expect(zipFiles.get("Assets/pixel.bin")).toEqual(vaultFiles.get("Assets/pixel.bin"));

    // Symlink escape protection: refuse to overwrite through a symlinked directory
    const outsideDir = await makeTempDir("oegb-outside-");
    const symlinkTargetDir = await makeTempDir("oegb-symlink-out-");
    await fs.symlink(outsideDir, path.join(symlinkTargetDir, "Projects"));
    await expect(restoreLocalRepo(clonedDir, symlinkTargetDir, passphrase)).rejects.toThrow(
      /symlink/i
    );
  });
});
