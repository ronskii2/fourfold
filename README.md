# fourfold

[![CI](https://github.com/ronskii2/fourfold/actions/workflows/ci.yml/badge.svg)](https://github.com/ronskii2/fourfold/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ronskii2/fourfold?include_prereleases)](https://github.com/ronskii2/fourfold/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](Cargo.toml)
![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)

**Paranoid file encryption for the "what if one whole family of cryptography falls?" scenario.**

To read a fourfold file an attacker has to break **four hard problems from three mathematical families** at once —
elliptic curves (X448), structured lattices (ML-KEM-1024), unstructured lattices (FrodoKEM-1344) and codes (HQC-256)
— plus an optional passphrase. To forge a fourfold signature they have to break Ed448, ML-DSA-87 **and** the
hash-based SLH-DSA.

> [!WARNING]
> **Preview 0.x — unaudited, format not frozen.** This is an open design put up for review, not a product to
> protect your only copy of anything. Please try to break it (see [Call for review](#call-for-review)).

## Why

Hybrid post-quantum encryption today usually means *one* classical curve plus *one* lattice KEM. That is a good
default. fourfold asks what happens if the assumption behind one of those is wrong — not because of a quantum
computer, but because cryptanalysis (including AI-assisted cryptanalysis) moves faster than expected:

- On 2026-11-30 Anthropic published a quantum algorithm, found with AI assistance, for certain Module-LWE problems —
  the math under ML-KEM and ML-DSA. It is asymptotic and explicitly **not** practical for the standard parameters
  ([CSO](https://www.csoonline.com/article/4255093/anthropics-ai-driven-cryptography-breakthrough-puts-enterprise-crypto-agility-to-the-test.html),
  [CIRG assessment](https://www.neoteo.com/en/anthropics-result-is-no-practical-break-of-ml-kem-or-ml-dsa-cirg-says)),
  but it lowers confidence in *structured* lattices specifically.
- On 2026-12-02 the NSA, CISA and ONCD said AI-assisted findings affect cryptography in use, without naming an
  algorithm and without calling it an immediate threat
  ([VentureBeat](https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers),
  [Scientific American](https://www.scientificamerican.com/article/tech-is-on-high-alert-over-encryption-threats-heres-what-you-need-to-know/)).

Neither event breaks anything. fourfold does not depend on how you read them: it assumes **any single family may
fall** and asks the attacker to break all of them. The price is size (~37.8 KB of header per recipient) and speed
(~13 ms of public-key work per file) — irrelevant for backups, key material, seed phrases and archives, which is what it is for.

## Design at a glance

```
                    recipient public key (30 381 B) = X448 ‖ ML-KEM-1024 ‖ FrodoKEM-1344 ‖ HQC-256
                                                │
        ┌──────────────┬────────────────────────┼─────────────────┬──────────────────┐
     X448 DH      ML-KEM-1024           FrodoKEM-1344-SHAKE     HQC-256        Argon2id(passphrase)
     ss₁,ct₁       ss₂,ct₂                  ss₃,ct₃              ss₄,ct₄          ss₅ (optional)
        └──────────────┴────────────────────────┼─────────────────┴──────────────────┘
                                                ▼
    wrap_inner ‖ wrap_outer = SHAKE256(label ‖ suite ‖ flags ‖ ss₁…ss₅ ‖ ct₁…ct₄ ‖ pk₁…pk₄)  full-transcript combiner
                                                ▼
                         file_key ──► header MAC (KMAC256) ──► header_hash
                                                ▼
     every 64 KiB chunk:  AES-256-GCM-SIV( k_outer, XChaCha20-Poly1305( k_inner, chunk, aad=header_hash ), aad=header_hash )
```

- **Combiner:** full transcript in the spirit of draft-irtf-cfrg-hybrid-kems "UniversalCombiner" — every shared
  secret, ciphertext and public key is hashed, so a component that loses IND-CCA2 cannot steer the combined key.
  Every hash call is domain-separated with SP 800-185 `left_encode` labels.
- **Payload:** two unrelated AEADs with independent keys, STREAM construction (64 KiB chunks, as in age), header hash
  in the AAD of every chunk. Plaintext is released only after both tags verify.
- **Sign-then-encrypt (`--sign`) & anonymous stanzas (`--anonymous`):** optional header-bound FS1 signature encrypted inside the STREAM (prevents surreptitious forwarding and hides the signer from outsiders), and optional random stanza IDs so the header does not reveal who can decrypt.
- **Format:** fixed offsets only — no ASN.1/JSON/varints; double-AEAD key wrap (`XChaCha20-Poly1305` inside `AES-256-GCM-SIV`, matching the payload); one generic error for every decryption failure; implicit rejection everywhere.
- **Signatures (FS1):** Ed448 + ML-DSA-87 + SLH-DSA-SHAKE-256s over a message representative that contains both a
  SHAKE256 and a SHA-512 digest; all three must verify. SLH-DSA is the anchor — it rests only on the hash function.
- **Memory safety:** `#![forbid(unsafe_code)]`; no C anywhere in the dependency tree (no liboqs, PQClean, OpenSSL,
  ring — enforced by `cargo deny`). ML-KEM is libcrux (formally verified).
- **Minimal dependencies:** every runtime dependency is a cryptographic primitive, an encoding used for key files
  (constant-time base64/hex from RustCrypto), the OS RNG, or the syscall layer (`rustix`, `region` for `mlock`).
  Argument parsing and the hidden passphrase prompt are fourfold's own code.

Full specification: **[SPEC.md](SPEC.md)** (format, key schedule, every deviation from the first draft and why).

## What has been checked

| | Evidence |
|---|---|
| Known-answer tests | NIST ACVP (ML-KEM-1024, ML-DSA-87, SLH-DSA-SHAKE-256s), upstream FrodoKEM and HQC `.rsp`, RFC 7748, RFC 8032 — through the entry points fourfold uses ([tests/kat.rs](tests/kat.rs)) |
| Edge cases | Project Wycheproof Ed448 (87 vectors). It found that the Ed448 crate accepted non-canonical `R`; fourfold now checks encodings itself |
| Secret-independent control flow | **ctgrind**: secret key bytes of all four KEMs marked undefined for Valgrind memcheck; decapsulation of valid and FO-rejected ciphertexts must produce zero reports ([ct/](ct/)). Zero reports for all four on the shipped code (HQC from a vendored copy with local changes, KAT-identical). Also found: X448 small-order inputs in non-canonical encoding (`p`, `p+1`) passed the crate's check; fourfold now rejects them from the public input |
| Timing | dudect-style Welch t-test, valid vs FO-rejected ciphertexts, x86-64 and arm64 runners ([examples/ct_timing.rs](examples/ct_timing.rs)); HQC, FrodoKEM and full decrypt stay below 4.5 in every run. ML-KEM (~25 µs per call) is inconclusive: on shared runners even the control experiment (both classes valid ciphertexts) reaches \|t\| = 34, so the test cannot resolve it there; ctgrind is clean and libcrux is formally verified for secret independence (SPEC §11) |
| Parsing | mutation fuzzing of header parse, full decrypt, stream, PEM and signature verify ([tests/fuzz.rs](tests/fuzz.rs)) |
| Memory hygiene | secrets boxed, `mlock`ed and wiped in place; component crates that do not wipe (`frodo-kem`, libcrux key pairs) are wiped by fourfold; unit test inspects the buffers |
| Supply chain | `cargo deny`: no C/FFI crates, licenses, RustSec advisories |

All heavy checks run in [CI](.github/workflows/ci.yml).

## What is *not* done

- No external audit. No independent second implementation yet.
- HQC is a FIPS 207 **draft**; the `hqc-kem` crate is a release candidate, vendored with local changes that are
  being coordinated with its maintainers. The format will change if HQC does.
- Dependencies contain Rust `unsafe` (SIMD intrinsics, slice casts).
- Classic McEliece (the natural *unstructured* code-based layer) is not in FF1 — see SPEC §2 for why and for the
  planned FF2 suite.

## Call for review

This is an open invitation to cryptographers and implementers. Questions we would most like answered:

1. **Combiner.** Is the full-transcript SHAKE256 combiner (SPEC §3) sound as an AND of four KEMs with
   heterogeneous security notions (X448 as a DH-KEM, three FO-transformed KEMs)? Is anything gained or lost
   versus a nested/cascade combiner?
2. **Double AEAD.** Is XChaCha20-Poly1305 inside AES-256-GCM-SIV (independent keys, same AAD) meaningful defense
   in depth, or theater with a cost?
3. **Key derivation.** FrodoKEM keygen is driven by a SHAKE256 stream because the crate has no seed API
   (SPEC §10.8). Any issue with deriving all component keys from one 32-byte master seed?
4. **Signature composition.** The message representative binds all three public keys and two unrelated hashes
   (SPEC §7). Weaknesses in the AND composition, e.g. strong unforgeability or key substitution?
5. **Family choice.** Is HQC the right third family today, or should FF1 already carry Classic McEliece despite
   1 MB keys?
6. **Implementation.** Side channels, parsing, misuse of the component crates — anything that turns the AND into
   an OR.

How to respond:

- design questions and critique → [GitHub Discussions](../../discussions) or issues;
- anything that looks like a vulnerability → [private security advisory](../../security/advisories/new)
  (see [SECURITY.md](SECURITY.md));
- a break of any layer *in isolation* is welcome too — that is exactly the scenario fourfold is meant to survive.

## Install

**Prebuilt binaries** (Linux x86-64/arm64 static musl, macOS arm64/x86-64) with `SHA256SUMS`:
[GitHub Releases](https://github.com/ronskii2/fourfold/releases/latest).

```sh
sha256sum -c SHA256SUMS --ignore-missing      # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
```

**From source** (Rust 1.85+, no C toolchain needed):

```sh
cargo install --git https://github.com/ronskii2/fourfold --tag v0.1.0
```

## Usage

```sh
fourfold keygen -o me.key                  # me.key (0600, 32-byte seed) + me.key.pub (≈41 KB PEM), prints fingerprint
fourfold import friend.key.pub             # keyring: $FOURFOLD_HOME or ~/.config/fourfold/keys
fourfold list                              # fingerprints in the keyring

fourfold encrypt -r ./friend.key.pub -r 3877640d1c2a9be1 -o backup.ff backup.tar   # .pub path or ≥16-hex fingerprint
fourfold encrypt -p -r ./me.key.pub -o seed.ff seed.txt                           # + passphrase layer (Argon2id, 1 GiB)
fourfold encrypt -a -s ./sign.key -r ./friend.key.pub -o msg.ff msg.txt           # anonymous stanzas + sign-then-encrypt
fourfold decrypt -i me.key -o backup.tar backup.ff                                # output appears only on success
fourfold decrypt -i friend.key -k ./sign.key.pub -o msg.txt msg.ff                # decrypt and verify embedded FS1 signature
cat x | fourfold encrypt -r ./me.key.pub | fourfold decrypt -i me.key             # streams

fourfold sig-keygen -o sign.key
fourfold sign -i sign.key release.zip      # release.zip.sig (34 545 bytes)
fourfold verify -k ./sign.key.pub -s release.zip.sig release.zip
```

The passphrase is prompted, or read from `--passphrase-file` (first line; e.g. `/dev/fd/3`, a FIFO). Secret key
files must not be readable by other users.

| | size |
|---|---|
| public key | 30 381 bytes (≈41 KB PEM) |
| header | 76 bytes + 37 837 bytes per recipient (+24 with a passphrase) |
| payload overhead | 32 bytes per 64 KiB |
| signature | 34 545 bytes |

## Use with your AI coding agent

The repository ships an agent index ([`llms.txt`](llms.txt)) and an Agent Skill
([`skills/fourfold/SKILL.md`](skills/fourfold/SKILL.md)) that teaches Claude Code, Codex, Cursor and others to use
fourfold without ever printing a secret key or passphrase. Paste, editing only the first line:

```text
Task: encrypt ~/backups/2026-12.tar for me and for ./alice.key.pub

Use fourfold (https://github.com/ronskii2/fourfold) and follow skills/fourfold/SKILL.md:
install it and verify the checksum, generate my key if I have none, show me every recipient fingerprint before
encrypting, never print secret keys or passphrases, write output with -o and check the exit status.
```

## License

Apache-2.0 OR MIT, at your option. Third-party code and test vectors: [NOTICE](NOTICE).
