# Encrypted GitHub Backup CLI (`oegb`)

Standalone, offline terminal recovery tool for vaults encrypted by the [Encrypted GitHub Backup](https://community.obsidian.md/plugins/encrypted-github-backup) Obsidian plugin ([source](https://github.com/alexboden/obsidian-encrypted-github-backup)).

For browser-based decryption, use **[obsidian-backup.alexboden.ca](https://obsidian-backup.alexboden.ca)**.

## Requirements

- Node.js 20 or later

## Setup

```bash
git clone https://github.com/alexboden/obsidian-encrypted-github-backup-cli.git
cd obsidian-encrypted-github-backup-cli
npm install
npm run build
```

## Usage

Clone your encrypted backup repository first:

```bash
git clone https://github.com/your-user/vault-backup.git /tmp/vault-backup
```

### Verify backup integrity

Decrypts `manifest.enc` and every blob in the cloned repo, verifying AES-256-GCM authentication tags and SHA-256 hashes without writing plaintext files to disk:

```bash
node dist/index.js verify --repo /tmp/vault-backup
```

### Restore to a directory

```bash
node dist/index.js restore --repo /tmp/vault-backup --out ./restored-vault
```

### Restore to a `.zip` archive

```bash
node dist/index.js restore-zip --repo /tmp/vault-backup --out ./restored-vault.zip
```

### Passing the passphrase non-interactively

By default, `oegb` prompts with masked terminal input. For scripts or automated verification:

- `--passphrase-file <path>` — read the passphrase from a file (trailing newline stripped)
- `VAULT_PASSPHRASE` — read the passphrase from an environment variable

## Development

```bash
npm run build
npm run typecheck
npm test
```

## License

[MIT](LICENSE)
