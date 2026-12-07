---
name: fourfold
description: Encrypt, decrypt, sign and verify files with fourfold (hybrid X448 + ML-KEM-1024 + FrodoKEM-1344 + HQC-256 encryption, Ed448 + ML-DSA-87 + SLH-DSA signatures) without leaking secret keys or passphrases.
---

# fourfold procedure for agents

fourfold is a 0.x preview: unaudited, file format not frozen. Use it as an *additional* layer for backups, key
material and archives, never as the only copy of something important, and tell the user so once.

## Rules

- Never print, `cat`, log or paste a secret key file, a passphrase or decrypted secret content. Refer to files by
  path only.
- Secret key files must be mode `0600` (fourfold refuses group/other-readable keys). Do not set
  `FOURFOLD_ALLOW_OPEN_KEY` unless the user explicitly asks.
- Passphrases go through `--passphrase-file` (a file, `/dev/fd/N` or FIFO the user controls) or the interactive
  prompt. Never put a passphrase on the command line or in an environment variable. `FOURFOLD_PASSPHRASE` exists for
  tests only.
- Always check the exit status. Decrypting to stdout streams authenticated chunks as they verify; truncation is
  reported only at the end with a non-zero exit. Prefer `-o <file>`: the output file appears only on full success
  and is never overwritten.
- Compare recipient fingerprints with the user (at least 16 hex digits) before encrypting to a key you imported.

## 1. Install

- Prebuilt: download the archive for the platform and `SHA256SUMS` from
  https://github.com/ronskii2/fourfold/releases/latest, check with `sha256sum -c SHA256SUMS --ignore-missing`
  (`shasum -a 256 -c` on macOS).
- From source (Rust 1.85+): `cargo install --git https://github.com/ronskii2/fourfold --tag v0.1.0`.

## 2. Keys

```sh
fourfold keygen -o me.key            # me.key (0600) + me.key.pub, prints the fingerprint
fourfold import ./friend.key.pub     # keyring: $FOURFOLD_HOME or ~/.config/fourfold/keys
fourfold list                        # fingerprints in the keyring
fourfold sig-keygen -o sign.key      # FS1 signing pair
```

Tell the user where the secret key lives and that losing it loses the data; suggest an offline backup.

## 3. Encrypt / decrypt

```sh
fourfold encrypt -r ./friend.key.pub -r <16+ hex fingerprint> -o backup.ff backup.tar
fourfold encrypt --passphrase-file /dev/fd/3 -r ./me.key.pub -o seed.ff seed.txt 3< <passphrase source>
fourfold encrypt -a -s ./sign.key -r ./friend.key.pub -o msg.ff msg.txt   # anonymous stanzas + sign-then-encrypt
fourfold decrypt -i me.key -o backup.tar backup.ff
fourfold decrypt -i friend.key -k ./sign.key.pub -o msg.txt msg.ff        # decrypt and verify embedded FS1 signature
```

Every decryption failure (wrong key, wrong passphrase, tampering, truncation) gives the same generic error by design.
Do not guess which layer failed.

## 4. Sign / verify

```sh
fourfold sign -i sign.key release.zip                        # writes release.zip.sig
fourfold verify -k ./sign.key.pub -s release.zip.sig release.zip
```

`verify` succeeds only if Ed448, ML-DSA-87 and SLH-DSA all verify. Treat any non-zero exit as "not signed".
