//! Stable-Rust mutation fuzzing (SPEC §11). Ignored by default; run:
//!
//! `FOURFOLD_FUZZ_ITERS=100000 cargo test --release --test fuzz -- --ignored --nocapture`
//!
//! Each target starts from valid inputs and applies random structural mutations (bit flips, byte overwrites,
//! truncation, extension, splicing, length-field edits, pure garbage). A panic anywhere fails the test; every
//! mutated input must be rejected with an error (or, for mutations that leave the input unchanged, accepted).

use std::io::Cursor;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fourfold::format::{self, Argon2Params};
use fourfold::keys::{PublicKey, SecretKey};
use fourfold::sig::{SigPublic, SigSecret};
use fourfold::stream::{self, PayloadKeys};
use fourfold::xof::ShakeRng;
use rand_core::Rng;
use zeroize::Zeroizing;

fn iters(default: u64) -> u64 {
    std::env::var("FOURFOLD_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn mutate(src: &[u8], rng: &mut ShakeRng, hot: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut v = src.to_vec();
    let rounds = 1 + rng.next_u32() % 4;
    for _ in 0..rounds {
        let len = v.len().max(1);
        // Prefer "hot" regions (headers, length fields) half of the time.
        let pos = if !hot.is_empty() && rng.next_u32() & 1 == 0 {
            let r = &hot[rng.next_u32() as usize % hot.len()];
            r.start + rng.next_u32() as usize % (r.end - r.start).max(1)
        } else {
            rng.next_u32() as usize % len
        };
        match rng.next_u32() % 8 {
            0 | 1 if !v.is_empty() && pos < v.len() => v[pos] ^= 1 << (rng.next_u32() % 8),
            2 if !v.is_empty() && pos < v.len() => v[pos] = rng.next_u32() as u8,
            3 => v.truncate(pos.min(v.len())),
            4 => {
                let extra = rng.next_u32() as usize % 4096;
                let mut e = vec![0u8; extra];
                rng.fill_bytes(&mut e);
                v.extend_from_slice(&e);
            }
            5 if v.len() > 2 => {
                // splice: copy a random slice over another position
                let a = rng.next_u32() as usize % v.len();
                let b = rng.next_u32() as usize % v.len();
                let n = (rng.next_u32() as usize % 256).min(v.len() - a.max(b));
                let tmp = v[a..a + n].to_vec();
                v[b..b + n].copy_from_slice(&tmp);
            }
            6 if pos < v.len() => {
                v[pos] = [0x00, 0xff, 0x01, 0x10, 0x7f, 0x80][rng.next_u32() as usize % 6]
            }
            _ => {
                if rng.next_u32() % 64 == 0 {
                    let n = rng.next_u32() as usize % 70_000;
                    v = vec![0u8; n];
                    rng.fill_bytes(&mut v);
                }
            }
        }
    }
    v
}

/// Run `f` on `n` inputs spread over `threads` workers; panics are counted and fail the test.
fn drive(name: &str, n: u64, threads: u64, f: impl Fn(&mut ShakeRng) + Sync) {
    let panics = AtomicU64::new(0);
    let done = AtomicU64::new(0);
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            let (f, panics, done) = (&f, &panics, &done);
            s.spawn(move || {
                let mut rng = ShakeRng::new(b"fourfold/fuzz", format!("{name}/{t}").as_bytes());
                let per = n / threads + u64::from(t < n % threads);
                for _ in 0..per {
                    if catch_unwind(AssertUnwindSafe(|| f(&mut rng))).is_err() {
                        panics.fetch_add(1, Ordering::Relaxed);
                    }
                    done.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let p = panics.load(Ordering::Relaxed);
    println!(
        "fuzz {name}: {} inputs, {p} panics, {:.1}s",
        done.load(Ordering::Relaxed),
        t0.elapsed().as_secs_f64()
    );
    assert_eq!(p, 0, "{name}: panics found");
}

const FAST: Argon2Params = Argon2Params {
    m_kib: 64,
    t: 1,
    p: 1,
};

fn sample_files() -> (fourfold::kem::KemSecret, Vec<Vec<u8>>) {
    let sk = SecretKey::from_master([21u8; 32]);
    let k = sk.expand();
    let pk = PublicKey::from_bytes(k.public()).unwrap();
    let other = SecretKey::from_master([22u8; 32]).public();
    let mut files = Vec::new();
    for (rcpts, pass, size) in [
        (vec![pk.clone()], None, 0usize),
        (vec![pk.clone()], None, 70_000),
        (vec![other.clone(), pk.clone()], None, 1000),
        (vec![pk.clone()], Some(&b"pw"[..]), 100),
    ] {
        let mut out = Vec::new();
        format::encrypt(
            &rcpts,
            pass.map(|p| (p, FAST)),
            &mut Cursor::new(vec![7u8; size]),
            &mut out,
        )
        .unwrap();
        files.push(out);
    }
    (k, files)
}

/// Header parser and stanza loop, identity that matches no stanza (no KEM work: high iteration count).
#[test]
#[ignore]
fn fuzz_header_parse() {
    let (_, files) = sample_files();
    let stranger = SecretKey::from_master([23u8; 32]).expand();
    let hot = vec![0..12, 12..44, 44..80];
    drive("header", iters(100_000), 3, |rng| {
        let f = &files[rng.next_u32() as usize % files.len()];
        let m = mutate(f, rng, &hot);
        let mut out = Vec::new();
        let r = format::decrypt(&stranger, Some(b"pw"), &mut Cursor::new(&m), &mut out);
        assert!(r.is_err(), "stranger decrypted a file");
    });
}

/// Full decrypt with the right identity (every input runs all four decapsulations: ~25 ms each).
#[test]
#[ignore]
fn fuzz_decrypt_full() {
    let (k, files) = sample_files();
    let hot = vec![0..12, 12..44, 44..80];
    drive("decrypt", iters(100_000) / 25, 3, |rng| {
        let i = rng.next_u32() as usize % files.len();
        let m = mutate(&files[i], rng, &hot);
        let mut out = Vec::new();
        let r = format::decrypt(&k, Some(b"pw"), &mut Cursor::new(&m), &mut out);
        if m == files[i] {
            assert!(r.is_ok());
        } else {
            // A mutation may only succeed if it changed nothing authenticated: never for header/payload bytes.
            assert!(r.is_err(), "mutated file accepted");
        }
    });
}

/// STREAM payload decryptor alone (no KEM): chunk boundaries, last-chunk flag, truncation, reordering.
#[test]
#[ignore]
fn fuzz_stream() {
    let keys = || PayloadKeys {
        inner: Zeroizing::new([1u8; 32]),
        outer: Zeroizing::new([2u8; 32]),
        aad: [3u8; 32],
    };
    let mut payloads = Vec::new();
    for size in [0usize, 1, 65_535, 65_536, 65_537, 200_000] {
        let mut out = Vec::new();
        stream::encrypt(&keys(), &mut Cursor::new(vec![9u8; size]), &mut out).unwrap();
        payloads.push(out);
    }
    let k = keys();
    let hot = vec![0..64, 65_536..65_600, 131_100..131_200];
    drive("stream", iters(100_000), 3, |rng| {
        let i = rng.next_u32() as usize % payloads.len();
        let m = mutate(&payloads[i], rng, &hot);
        let mut out = Vec::new();
        let r = stream::decrypt(&k, &mut Cursor::new(&m), &mut out);
        if m != payloads[i] {
            assert!(r.is_err(), "mutated payload accepted");
        }
    });
}

/// PEM parsers for all four key kinds.
#[test]
#[ignore]
fn fuzz_pem() {
    let sk = SecretKey::from_master([24u8; 32]);
    let ss = SigSecret::from_master([25u8; 32]);
    let texts: Vec<Vec<u8>> = vec![
        sk.to_pem().as_bytes().to_vec(),
        sk.public().to_pem().into_bytes(),
        ss.to_pem().as_bytes().to_vec(),
        ss.public().to_pem().into_bytes(),
    ];
    let hot = vec![0..40, 40..120];
    drive("pem", iters(100_000), 3, |rng| {
        let t = &texts[rng.next_u32() as usize % texts.len()];
        let m = mutate(t, rng, &hot);
        let s = String::from_utf8_lossy(&m);
        let _ = SecretKey::from_pem(&s);
        let _ = PublicKey::from_pem(&s);
        let _ = SigSecret::from_pem(&s);
        let _ = SigPublic::from_pem(&s);
    });
}

/// Triple-signature verifier (each input runs Ed448 + ML-DSA-87 + SLH-DSA verification when it parses).
#[test]
#[ignore]
fn fuzz_sig_verify() {
    let ss = SigSecret::from_master([26u8; 32]);
    let pk = ss.public();
    let msg = b"fourfold fuzz message".to_vec();
    let sig = ss.sign(&mut Cursor::new(&msg)).unwrap();
    let hot = vec![0..12, 12..130, 130..4800];
    drive("sig", iters(100_000), 3, |rng| {
        let m = mutate(&sig, rng, &hot);
        let r = pk.verify(&mut Cursor::new(&msg), &m);
        if m != sig {
            assert!(r.is_err(), "mutated signature accepted");
        }
    });
}
