# fourfold — specification v1 (draft)

Status: **draft, unaudited, format not frozen** (release 0.x). Implementation: this repository (Rust). The format
is frozen only after external review and a final FIPS 207 (HQC).

## 1. Goal and threat model

fourfold encrypts files to one or more recipients and signs data so that an attacker must break **every** layer
to read anything, and every layer of the signature to forge one. Encryption alone does **not** authenticate the
sender (anyone with your public key can create a file for you); use sign-then-encrypt (`--sign` / `FLAG_SIGNED`, §7)
to authenticate the sender and bind the signature to the exact encrypted header. It is meant for long-lived secrets:
backups, key material, seed phrases, archives.

Assumed adversary (December 2026):

- records all ciphertext today and keeps it indefinitely ("harvest now, decrypt later");
- may obtain a cryptographically relevant quantum computer;
- may obtain AI-assisted cryptanalysis that weakens one whole family of hard problems at once. Two public signals
  from late 2026: a quantum algorithm for certain Module-LWE problems found with AI assistance (Anthropic,
  2026-11-30 — asymptotic, explicitly not practical for ML-KEM/ML-DSA parameters, but it lowers confidence in
  *structured* lattices); and the NSA/CISA/ONCD joint statement of 2026-12-02 that AI-assisted findings affect
  cryptography in use, without naming an algorithm (NSA inventory guidance flags elliptic curves other than
  P-384/P-521; some cryptographers read it as pointing at 256-bit curves). fourfold does not depend on either
  reading: it assumes any single family may fall;
- may feed the decryptor malicious files (parsing and side channels are in scope).

Out of scope: compromise of the machine that holds the secret key, rubber-hose, traffic analysis of file sizes.

## 2. "Three families, four problems"

| Layer | Primitive | Hard problem | Family | Level |
|---|---|---|---|---|
| K1 | X448 (RFC 7748) | ECDLP on Curve448 | elliptic curves | ~224-bit classical |
| K2 | ML-KEM-1024 (FIPS 203) | Module-LWE | structured lattices | NIST category 5 |
| K3 | FrodoKEM-1344-SHAKE | plain LWE (no ring/module structure) | unstructured lattices | category 5 |
| K4 | HQC-256 (FIPS 207 *draft*; crate `0.1.0-rc.0`) | quasi-cyclic syndrome decoding | codes | category 5 |
| K5 (optional) | passphrase → Argon2id | none (secret guessing only) | symmetric | user-dependent |

Why both K2 and K3: an attack that exploits the algebraic ring/module structure of Module-LWE does not apply to
FrodoKEM's plain matrices. An attack that speeds up generic lattice basis reduction would weaken both at once —
then K4 (codes) and K1 (curves) still stand. HQC itself uses quasi-cyclic polynomial rings for compactness (unlike
Classic McEliece with its ~1 MB public keys), so it is not an unstructured anchor. Classic McEliece is the natural
unstructured fourth problem: its *ciphertext* is small (~200 B per stanza) and only the ~1 MB public key sits in the
keyring. It is not in FF1 because of conflicting agency guidance in 2026 (reported BSI caution after recent
cryptanalysis vs. earlier BSI recommendation) and the lack of a vetted pure-Rust implementation; a suite
**FF2 = FF1 + Classic McEliece-6688128** is planned for the most valuable data.

Why X448 and not X25519: every post-quantum layer is category 5 (~256-bit classical); X25519 is ~128-bit and uses
exactly the 256-bit curve size questioned in December 2026. X448 costs 24 extra bytes per key and ciphertext.

Symmetric layer: 256-bit keys everywhere (Grover reduces 256 to 128 bits; CNSA 2.0 requires AES-256).

## 3. Combiner (logical AND)

Conservative full-transcript combiner in the spirit of draft-irtf-cfrg-chempat / draft-irtf-cfrg-hybrid-kems
"UniversalCombiner". **No X-Wing-style shortcuts**: every public key and every ciphertext is hashed in full, so a
component that loses IND-CCA2 (ciphertext malleable without changing its shared secret) cannot be used to steer
the combined key.

```
wrap_inner || wrap_outer = SHAKE256(
    "fourfold/v1/combiner" || suite_id || flags ||
    ss_1 || ss_2 || ss_3 || ss_4 || ss_5 ||
    ct_1 || ct_2 || ct_3 || ct_4 ||
    pk_1 || pk_2 || pk_3 || pk_4 ,
    64 bytes)
```

- For a given `suite_id` every `ss_i`, `ct_i`, `pk_i` has a fixed length, so plain concatenation is unambiguous.
  `flags` (1 byte, §5) is bound into the combiner so header mode bits cannot be toggled.
- `ss_5` is the 32-byte Argon2id output when a passphrase is set, otherwise absent (the suite id differs: `FF1` /
  `FF1P`).
- For X448, `ss_1` is the raw X448 output, `ct_1` the ephemeral public key; the transcript binds both public keys.
  Small-order ephemeral keys (u ≡ 0, ±1 mod p in any 56-byte encoding — `x448` rejects only the canonical
  three) are rejected from the public ciphertext before the DH, so decapsulation never branches on secret data.
- ML-KEM, FrodoKEM and HQC use their own implicit rejection; the combiner never branches on decapsulation
  failure (a bad component yields a pseudorandom `ss_i`, so the file MAC fails later in constant control flow).

## 4. Keys

- Secret key = 32-byte master seed from the OS CSPRNG. Each component key pair is derived deterministically:
  `seed_i = SHAKE256("fourfold/v1/keygen/" || name_i || master, len_i)` with names `x448` (56 B → X448 scalar),
  `mlkem1024` (64 B → `d‖z`), `frodokem1344shake` (32 B), `hqc256` (32 B). FrodoKEM's crate has no seed API, so its
  32-byte seed keys a SHAKE256 output stream (`"fourfold/v1/keygen/frodokem1344shake/rng" || seed`) used as the
  key-generation RNG.
- Public key = fixed-length concatenation `pk_X448 || pk_ML-KEM || pk_Frodo || pk_HQC` (30 381 bytes).
- **Files, not command-line strings** (a key is ≈30 KB): PEM, standard base64 at 64 columns.
  `-----BEGIN FOURFOLD FF1 PUBLIC KEY-----` (`.pub`) and `-----BEGIN FOURFOLD FF1 SECRET KEY-----` (the 32-byte
  master seed, written with mode 0600, never overwritten).
- **Fingerprint** = `SHAKE256("fourfold/v1/fpr" || public key, 32)`, shown as hex in groups of four. It is also the
  recipient id in every header stanza. The CLI accepts `-r <file.pub>` or a unique fingerprint prefix (≥ 16 hex)
  looked up in the keyring (`$FOURFOLD_HOME` or `~/.config/fourfold/keys`; `fourfold import`, `fourfold list`).
- Encapsulation randomness: 64 fresh bytes from the OS CSPRNG **per stanza**, split per component through
  SHAKE256 with distinct labels (`"fourfold/v1/encaps/" || name`): `x448` (56 B ephemeral scalar), `mlkem1024`
  (32 B), `frodokem1344shake/mu` (32 B) + `/salt` (64 B), `hqc256/m` (32 B) + `/salt` (16 B). One raw buffer is
  never shared between components; the derandomized component APIs make test vectors reproducible.
- Every seed, shared secret and the Argon2 output is wiped right after its last use (ss_1…ss_5 immediately after
  `wrap_key` is computed), not at the end of the scope.

## 5. File format (binary, fixed offsets)

No ASN.1, JSON, Protobuf or any variable-length parsing; every offset is computed from (suite, n) only.

```
offset size  field
0      8     magic "FOURFLD\x02"
8      2     suite id (u16 BE): 0x0001 = FF1, 0x0002 = FF1P (with passphrase)
10     1     recipient count n (1..=16)
11     1     flags bitmask: 0x01 = anonymous stanzas, 0x02 = sign-then-encrypt; upper bits must be 0
12     32    file nonce (random)
[FF1P] 16    Argon2id salt
       4     m_cost in KiB (u32 BE)    1 t_cost    1 p_cost    2 reserved (0)
then n × stanza (37 837 bytes each):
       32    recipient id = fingerprint of the recipient public key (or SHAKE256("fourfold/v1/anon-rid" || stanza_rand, 32) when 0x01 is set)
       37741 ct_X448 (56) || ct_ML-KEM (1568) || ct_Frodo (21696) || ct_HQC (14421)
       64    wrapped file key = AES-256-GCM-SIV(wrap_outer, 0^12, XChaCha20-Poly1305(wrap_inner, 0^24, file_key 32 B, aad = file_nonce), aad = file_nonce)
then   32    header MAC = KMAC256(K = mac_key, X = all preceding header bytes, L = 256, S = "fourfold/v1/header")
then   payload (STREAM, §6; when flag 0x02 is set, plaintext is followed inside STREAM by signer_fpr (32) || FS1 sig)
```

Key schedule:

```
mac_key     = SHAKE256("fourfold/v1/mac"     || file_nonce || file_key, 32)
header_hash = SHAKE256("fourfold/v1/hdr"     || whole header including the MAC, 32)
k_inner || k_outer = SHAKE256("fourfold/v1/payload" || file_nonce || file_key || header_hash, 64)
```

Decryption: read the 12-byte prefix, check magic/suite/n/flags, read exactly `header_len(suite, n)` bytes;
check Argon2 bounds (m ≤ 2 GiB, t ≤ 8, p ≤ 4, m ≥ 8p) **before** running Argon2. In normal mode (`flags & 0x01 == 0`),
locate the matching stanza by fingerprint before running Argon2 (no match → generic error, no trial decryption). In
anonymous mode (`flags & 0x01 != 0`), run Argon2 once (if FF1P) and trial-decrypt every stanza `0..n` without early
exit so the matching slot index is not leaked by timing. Decapsulate K1–K4, combine, double-AEAD unwrap the file key;
verify the header MAC; only then touch the payload. Any decryption failure → one generic error. Argon2 defaults:
m = 1 GiB, t = 4, p = 1.

## 6. Payload: double encryption, header-bound

Chunked STREAM (as in age): 64 KiB plaintext chunks, chunk nonce = 11-byte big-endian counter || last flag
(0x01 on the final chunk). Each chunk:
`chunk_ct = AES-256-GCM-SIV(k_outer, nonce, XChaCha20-Poly1305(k_inner, 0^12 || nonce, plaintext, aad = header_hash),
aad = header_hash)` — 32 bytes of tags per chunk.

- Two unrelated ciphers with independent keys: a break of one does not expose plaintext.
- `header_hash` is the AAD of **every** chunk in both layers and is mixed into the payload keys, so the suite id or
  any other header byte cannot be swapped even if header-MAC handling had a bug.
- A chunk's plaintext is released only after both tags verify; gigabyte files decrypt as a stream and never emit
  unauthenticated plaintext. Truncation (missing final flag), reordering (counter), appended data and an empty
  final chunk after data are rejected. The CLI writes file output to a temporary file and renames on success.
- AES uses the RustCrypto constant-time fixsliced software path when AES-NI is absent (no table lookups).

## 7. Signatures (suite FS1, logical AND)

Ed448 (RFC 8032) + ML-DSA-87 (FIPS 204) + SLH-DSA-SHAKE-256s (FIPS 205). FS1 is available both as detached
signatures (`fourfold sign` / `verify`) and as streaming **sign-then-encrypt** (`fourfold encrypt --sign`, `FLAG_SIGNED = 0x02`).

- Keys: 32-byte master seed; `SHAKE256("fourfold/v1/sigkeygen/" || name || master, len)` → Ed448 secret (57 B),
  ML-DSA-87 seed ξ (32 B), SLH-DSA `SK.seed || SK.prf || PK.seed` (96 B). PEM files
  `FOURFOLD FS1 PUBLIC KEY` / `FOURFOLD FS1 SECRET KEY`; fingerprint `SHAKE256("fourfold/v1/fpr/fs1" || pk, 32)`.
- Message representative: `M' = "fourfold/v1/sig" || suite || SHAKE256(L || pk_Ed448 || pk_ML-DSA || pk_SLH, 64) ||
  SHAKE256(message, 64) || SHA-512(message)`; each algorithm signs `M'`; ML-DSA and SLH-DSA with context
  `"fourfold/v1/FS1"`. Two unrelated hash constructions (Keccak sponge, SHA-2 Merkle–Damgård): one SHAKE256
  collision no longer forges all three signatures (review B5). ML-DSA and SLH-DSA are hedged with fresh OS
  randomness.
- Signature file (binary, 34 545 bytes): `"FOURSIG\x01" || suite (u16 BE) || 0x0000 || sig_Ed448 (114) ||
  sig_ML-DSA-87 (4627) || sig_SLH-DSA (29792)`. Verification always checks all three and returns their AND.
- **Sign-then-encrypt (`FLAG_SIGNED = 0x02`):** during single-pass encryption, plaintext is hashed with the same
  dual hasher (`SHAKE256(plaintext, 64) || SHA-512(plaintext)`). At EOF, the sender signs the header-bound
  representative `M'_enc = "fourfold/v1/sig-enc" || suite || SHAKE256(L || pk_all, 64) || header_hash ||
  SHAKE256(plaintext, 64) || SHA-512(plaintext)` with ML-DSA/SLH-DSA context `"fourfold/v1/FS1-ENC"` (distinct domain
  from detached signatures), and appends `signer_fpr (32 B) || sig (34 545 B)` inside the encrypted STREAM. Binding
  `header_hash` defeats surreptitious forwarding (a recipient cannot re-encrypt the plaintext + signature under a new
  header to another recipient), works identically with anonymous stanzas, and keeps the signer's identity and
  signature confidential from outsiders. On decrypt, if the caller specifies a signer public key (`--verify-key`),
  unsigned files are rejected (`Error::BadSignature`, no downgrade); if the file is signed and no signer key is
  provided, decryption fails with `Error::NeedSigner`. The CLI writes to a `.partial` file and publishes only after
  all three signatures verify.
- **SLH-DSA is the anchor:** its security rests only on the hash function (SHAKE256), so it survives any algebraic
  break of curves or lattices. Keccak (SHAKE256) remains a single point of failure for the combiner, KDF, MAC and
for SLH-DSA/ML-DSA/Ed448 internals; the message digest additionally uses SHA-512.
- Stateful LMS/XMSS (CNSA 2.0 software signing) are not used: state reuse is catastrophic for a general CLI.

## 8. Engineering rules (the combiner must stay an AND, not become an OR)

1. **Memory safety:** the fourfold crate is `#![forbid(unsafe_code)]`. No cryptography in C anywhere in the dependency tree
   (no liboqs, PQClean, OpenSSL, ring); system calls (mlock, terminal prompt) go through libc; `deny.toml` bans such crates. Components: `libcrux-ml-kem` (formally
   verified), `frodo-kem`, `hqc-kem` (vendored with local changes, §10.16), `x448` / `ed448-goldilocks`, `ml-dsa`, `slh-dsa`, RustCrypto AEADs, `argon2`,
   `shake`/`cshake`. Dependencies do contain Rust `unsafe` (SIMD intrinsics, slice casts) — see Open issues.
2. **Constant time:** HQC decoding must not branch or index on secret data; timing attacks on HQC implementations
   were published in 2024–2025 (static-key recovery through the Fujisaki–Okamoto re-encryption check).
3. **Implicit rejection** everywhere; one generic error for every decryption failure. A tampered ML-KEM, Frodo or
   HQC ciphertext yields a pseudorandom component secret (tested), so the failure surfaces only at the AEAD/MAC.
4. **RNG isolation:** per-component seeds via SHAKE256 with distinct labels (§4).
5. **Memory hygiene (`src/mem.rs`):**
   - every long-lived secret (master seeds, the four component secret keys) sits in its own heap box, is locked in
     RAM with `mlock` (`region` crate, fail-open: the CLI warns if `RLIMIT_MEMLOCK` refuses) and is wiped *in
     place* on drop — wiping is verified by a unit test that inspects the buffers after `wipe()`;
   - component crates are not trusted to wipe themselves: `frodo-kem 0.1.0` declares `ZeroizeOnDrop` on
     `DecryptionKey`/`SharedSecret` but has no `Drop`, so fourfold wraps/zeroizes them explicitly; libcrux ML-KEM
     key pairs have no `Zeroize`, so the boxed pair is overwritten in place with the public zero-seed pair;
   - shared secrets, seeds, Argon2 output are `Zeroizing` and wiped right after `wrap_key`; SHAKE/cSHAKE states
     are built with the crates' `zeroize` feature;
   - after key expansion, encapsulation, decapsulation and signing, 64 KiB of stack below the caller is
     overwritten (`scrub_stack`, best effort: it cannot be proven to cover every callee frame);
   - the CLI sets `RLIMIT_CORE = 0` and `PR_SET_DUMPABLE = 0` (no core dumps, no same-user ptrace);
   - no secret in `Debug`/`Display`.
   ML-KEM implementation choice: libcrux-ml-kem is kept over RustCrypto `ml-kem` (which has `zeroize`) because
   libcrux is formally verified (functional correctness, panic freedom, secret independence via hax/F\*); its only
   gap — no `Zeroize` — is closed by the in-place overwrite above. Residual: heap/stack temporaries *inside*
   component crates (e.g. FrodoKEM matrices in short-lived `Vec`s) are only covered by the stack scrub and mlock-free
   allocator reuse; the CLI process is short-lived and not dumpable.
6. **Fixed-size parsing:** all header fields are sliced at offsets computed from (suite, n) only.
7. **Tests:** NIST SP 800-185 KMAC256 samples; each KEM roundtrip and implicit-rejection independence; format
   roundtrips; tampering of every header region and the payload; signature AND semantics; a pinned test vector
   (`tests/vectors/ff1.txt`, `ff1-1.bin`).

## 9. Sizes

| | public key | ciphertext / signature |
|---|---|---|
| X448 | 56 | 56 |
| ML-KEM-1024 | 1 568 | 1 568 |
| FrodoKEM-1344-SHAKE | 21 520 | 21 696 |
| HQC-256 | 7 237 | 14 421 |
| **FF1 per recipient** | **30 381** | **37 837** stanza (32 id + 37 741 ct + 64 double-wrapped key) |
| FF1 fixed header | | 76 bytes (FF1) / 100 bytes (FF1P) + 32 bytes per 64 KiB chunk |
| **FS1** | **2 713** (57 + 2 592 + 64) | **34 545** signature file |

Fine for files and archives; not intended for per-packet network use.

## 10. Deviations from the first draft (implementation decisions)

1. Bech32m text keys dropped: Bech32m's checksum is specified only up to 1023 characters and keys are ≈30 KB.
   Keys are PEM files; fingerprints replace them on the command line.
2. Recipient id is the 32-byte fingerprint (was a 16-byte id); decryption matches by fingerprint only, no trial
   decryption of non-matching stanzas.
3. `mac_key` is derived separately (`"fourfold/v1/mac"`); payload keys additionally bind `header_hash`; every chunk
   has `header_hash` as AAD in both layers.
4. FrodoKEM key generation uses a SHAKE256-stream RNG (crate has no seed API); vectors depend on the crate's RNG
   consumption order (pinned crate version).
5. X448 and Ed448 come from RustCrypto pre-releases (`x448 =0.14.0-pre.12`, `ed448-goldilocks =0.14.0-pre.15`,
   pinned): the only stable line (0.9) is older and unmaintained.
6. Test/CI knobs: `FOURFOLD_PASSPHRASE`, `FOURFOLD_ARGON2_M_KIB`, `FOURFOLD_ARGON2_T` (still bounded by §5). The
   CLI refuses Argon2 memory below 64 MiB unless `FOURFOLD_INSECURE_KDF=1`; an empty passphrase is rejected.
7. **Domain separation (review B4, format change):** every SHAKE256 call absorbs `left_encode(8·|label|) ‖ label`
   (SP 800-185 encoding) before its inputs, so no label is an ambiguous prefix of another.
8. **FrodoKEM key derivation, exactly:** `rng = SHAKE256(left_encode(8·|L|) ‖ L ‖ f_seed)` with
   `L = "fourfold/v1/keygen/frodokem1344shake/rng"`; the first 112 bytes of its output are `s (32) ‖ seedSE (64) ‖
   z (16)` of FrodoKEM-1344 KeyGen (ISO proposal Alg. 8.1); `frodo-kem` is pinned `=0.1.0`.
9. **Decryption order (review B3):** the own stanza is located by fingerprint before Argon2 runs; decryption bounds
   are m ≤ 2 GiB, t ≤ 8, p ≤ 4.
10. **CLI output:** 0600 temporary `<name>.<random>.partial`, fsync, publish with `link` (never overwrites), fsync of
   the directory. A killed process may leave the `.partial` file (authenticated plaintext chunks); with stdout,
   chunks are emitted as they verify and truncation is reported only by the exit status.
11. Recipient arguments: a path must contain `/` or end in `.pub`; otherwise it is a fingerprint prefix of at least
   16 hex digits; full recipient fingerprints are printed before encryption.
12. **Strict Ed448 encodings:** bits 448..454 of R (and of the public key) must be zero and the top byte of S must
   be zero; `ed448-goldilocks` accepted the non-canonical R of Wycheproof tcId 63-65 (signature malleability).
13. **X448 small-order inputs** are checked on the public input (see §3): `p` and `p+1` (≡ 0, 1) passed
   `x448::PublicKey::from_bytes`; the former all-zero check on the secret DH output was a secret-dependent branch.
14. Passphrase input: prompt, or `--passphrase-file` (first line; e.g. `/dev/fd/3`). `FOURFOLD_PASSPHRASE` remains
   for tests only. Secret key files readable by group/other are refused (`chmod 600`); `keygen` never leaves a
   secret key without its public file.
15. Any recipient learns `file_key` and could re-encrypt the payload to the other recipients under a new header;
   multi-recipient files therefore do not authenticate *which* recipient set the sender chose. Sign the plaintext
   if that matters.
16. **Vendored `hqc-kem`** (`vendor/hqc-kem`, crates.io `0.1.0-rc.0` with local changes, `PATCHES.md`): the
   changes are being coordinated with the upstream maintainers and will be described after coordinated disclosure.
   Output is unchanged: all 100 official HQC-256 KAT vectors match.
17. **Draft v2 format (`FOURFLD\x02`):** `file_key` is now wrapped with the same double-AEAD cascade as the payload
   (`XChaCha20-Poly1305` inside `AES-256-GCM-SIV`, independent keys from a 64-byte combiner output, `aad = file_nonce`)
   so a break of ChaCha20 alone cannot recover `file_key` and bypass the outer AES-256-GCM-SIV layer. Byte 11 became
   the header `flags` bitmask (`0x01` anonymous stanzas, `0x02` header-bound sign-then-encrypt), mixed into the
   combiner. `KemSecret::wipe` uses `core::hint::black_box` after overwriting the libcrux ML-KEM pair to prevent
   dead-store elimination on drop. `SigSecret::sign` expands keys once instead of twice.

## 11. Open issues and evidence (2026-12-05)

Resolved / evidence:
- **KATs:** official NIST ACVP vectors (ML-KEM-1024 keygen/encap/decap, ML-DSA-87 keygen/sign, SLH-DSA-SHAKE-256s
  keygen/sign), upstream FrodoKEM-1344-SHAKE and HQC-256 `.rsp` vectors, RFC 7748 (X448) and RFC 8032 (Ed448) — run
  through the same entry points fourfold uses (`tests/kat.rs`).
- **Memory hygiene:** FrodoKEM keys are really wiped (the crate's `ZeroizeOnDrop` had no `Drop`), libcrux ML-KEM key
  pair overwritten in place, secrets boxed and `mlock`ed (fail-open), stack scrub, CLI disables core dumps and
  ptrace (`src/mem.rs`), wipe test.
- **Constant time, ctgrind** (`ct/`, CI): the secret bytes of all four KEM secret keys are marked undefined for
  Valgrind memcheck while decapsulating a valid ciphertext and FO-rejected ciphertexts for ML-KEM, FrodoKEM and HQC.
  Zero reports for X448, ML-KEM-1024, FrodoKEM-1344 and HQC-256 (vendored copy, §10.16); the only suppressed
  conditions are the loop bound and accept/reject test of HQC's keygen rejection sampler, which depend on rejected
  candidates only (`ct/valgrind.supp`). Covers the x86-64 build (arm64 job runs once public);
  says nothing about variable-time instructions.
- **Constant time, timing** (dudect-style Welch t-test, `examples/ct_timing.rs`, valid vs FO-rejected, threshold
  4.5): local x86-64 HQC-256 n=127 190 max|t|=0.95, FrodoKEM-1344 n=19 249 max|t|=1.49
  (`docs/evidence/ct-timing-raw.log`); CI x86-64: FrodoKEM, HQC and full `decrypt` below 4.5 in every run (worst
  2.40). ML-KEM is inconclusive on shared runners: 18 runs of 120 s on four CPU models gave max|t| between 0.7
  and 31.5 for valid vs rejected ciphertexts and between 1.0 and 34.2 for the control (two pools of valid
  ciphertexts, no secret difference) — the noise floor of percentile-cropped t on ~25 µs calls exceeds the
  threshold. ctgrind (above) and libcrux's formal secret-independence proof are the evidence for ML-KEM; a quiet
  dedicated machine is still wanted. Timing tests can only find leaks, not prove their absence.
- **Fuzzing:** stable-Rust mutation fuzzer for header parse, full decrypt, stream, PEM, signature verify
  (`tests/fuzz.rs`, 1e5 iterations per target) — runs in CI only (never on the production server).

Still open:
- Dependencies contain Rust `unsafe` (libcrux SIMD, `hqc-kem` PCLMULQDQ, `frodo-kem` slice casts); no C.
- `hqc-kem` is `0.1.0-rc.0` (FIPS 207 draft), vendored with local changes (§10.16).
- Copies made inside libcrux during by-value calls are not guaranteed wiped.
- Non-anonymous headers still reveal recipient fingerprints (use `--anonymous` when recipient privacy matters).
- External cryptographic review before any "1.0" or public recommendation.
