//! dudect-style constant-time evidence (SPEC §8.2, §11).
//!
//! For each target two input classes are interleaved at random; the wall-clock time of every call is recorded and
//! Welch's t-test is computed on the raw samples and on samples cropped at several percentiles (as in dudect).
//! |t| > 4.5 means the classes are distinguishable by timing (leak); below that no leak was detected at this
//! sample size. Classes: "valid" ciphertexts vs "invalid" ones that fail the Fujisaki–Okamoto re-encryption check
//! (implicit rejection must look the same), and for full `decrypt` two files damaged in different KEM layers
//! (which layer failed must not be visible).
//!
//! Fast targets (ML-KEM, ~25 µs) are timed in batches of 32 calls of one class: single-call timings are dominated
//! by clock granularity, and percentile crops of quantized samples produce spurious |t| even in the control run
//! (`CT_CONTROL=1`: two pools of valid ciphertexts).
//!
//! Run: cargo run --release --example ct_timing -- <hqc|frodo|mlkem|decrypt|all> <seconds per target>

use std::hint::black_box;
use std::io::Cursor;
use std::time::{Duration, Instant};

use fourfold::format::{self, STANZA_LEN, header_len};
use fourfold::kem::{CT_LEN, encapsulate};
use fourfold::keys::{PublicKey, SecretKey};
use fourfold::xof::ShakeRng;
use rand_core::Rng;

const POOL: usize = 64;

struct Welch {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl Welch {
    fn new() -> Self {
        Self {
            n: [0.0; 2],
            mean: [0.0; 2],
            m2: [0.0; 2],
        }
    }
    fn push(&mut self, c: usize, x: f64) {
        self.n[c] += 1.0;
        let d = x - self.mean[c];
        self.mean[c] += d / self.n[c];
        self.m2[c] += d * (x - self.mean[c]);
    }
    fn t(&self) -> f64 {
        if self.n[0] < 2.0 || self.n[1] < 2.0 {
            return 0.0;
        }
        let v0 = self.m2[0] / (self.n[0] - 1.0);
        let v1 = self.m2[1] / (self.n[1] - 1.0);
        (self.mean[0] - self.mean[1]) / (v0 / self.n[0] + v1 / self.n[1]).sqrt()
    }
}

/// Collect samples for `dur`, then report t on raw data and on dudect percentile crops. Returns max |t|.
fn run(name: &str, dur: Duration, batch: usize, mut f: impl FnMut(usize, usize)) -> f64 {
    let mut rng = ShakeRng::new(b"ct_timing", name.as_bytes());
    // warm-up
    for i in 0..20 {
        f(i % 2, i % POOL);
    }
    let mut samples: Vec<(usize, f64)> = Vec::new();
    let start = Instant::now();
    while start.elapsed() < dur {
        let c = (rng.next_u32() & 1) as usize;
        let idx: Vec<usize> = (0..batch).map(|_| rng.next_u32() as usize % POOL).collect();
        let t0 = Instant::now();
        for &i in &idx {
            f(c, i);
        }
        let ns = t0.elapsed().as_nanos() as f64 / batch as f64;
        samples.push((c, ns));
    }
    let mut sorted: Vec<f64> = samples.iter().map(|s| s.1).collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |p: f64| sorted[((sorted.len() - 1) as f64 * p) as usize];
    let mut report = Vec::new();
    let mut worst: f64 = 0.0;
    for (label, cut) in [
        ("raw", f64::INFINITY),
        ("p99", pct(0.99)),
        ("p90", pct(0.90)),
        ("p75", pct(0.75)),
        ("p50", pct(0.50)),
    ] {
        let mut w = Welch::new();
        for &(c, x) in &samples {
            if x <= cut {
                w.push(c, x);
            }
        }
        let t = w.t();
        worst = worst.max(t.abs());
        report.push(format!("{label}={t:+.2}"));
    }
    let mut w = Welch::new();
    for &(c, x) in &samples {
        w.push(c, x);
    }
    println!(
        "{name:8} n={:>7} mean0={:>10.0}ns mean1={:>10.0}ns  t: {}  max|t|={worst:.2} {}",
        samples.len(),
        w.mean[0],
        w.mean[1],
        report.join(" "),
        if worst > 4.5 { "LEAK?" } else { "ok" }
    );
    worst
}

fn flip(ct: &mut [u8], rng: &mut ShakeRng) {
    let i = rng.next_u32() as usize % ct.len();
    ct[i] ^= 1 << (rng.next_u32() % 8);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let which = args.get(1).map(String::as_str).unwrap_or("all").to_string();
    let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    let dur = Duration::from_secs(secs);
    let mut rng = ShakeRng::new(b"ct_timing/setup", b"seed");

    let k = SecretKey::from_master([5u8; 32]).expand();
    let pk = *k.public();
    // Pools of composite ciphertexts; components are sliced out for per-KEM targets.
    let valid: Vec<Box<[u8; CT_LEN]>> = (0..POOL)
        .map(|_| {
            let mut r = [0u8; 64];
            rng.fill_bytes(&mut r);
            encapsulate(&pk, &r).unwrap().0
        })
        .collect();
    let off = [0usize, 56, 56 + 1568, 56 + 1568 + 21696, CT_LEN];
    let mut results = Vec::new();

    let component = |ci: usize, rng: &mut ShakeRng| -> Vec<Vec<u8>> {
        valid
            .iter()
            .map(|c| {
                let mut v = c[off[ci]..off[ci + 1]].to_vec();
                flip(&mut v, rng);
                v
            })
            .collect()
    };

    if which == "mlkem" || which == "all" {
        use libcrux_ml_kem::mlkem1024;
        let m_seed = [11u8; 64];
        let kp = mlkem1024::generate_key_pair(m_seed);
        let good: Vec<_> = (0..POOL)
            .map(|i| mlkem1024::encapsulate(kp.public_key(), [i as u8; 32]).0)
            .collect();
        // CT_CONTROL=1: class 1 is a second pool of *valid* ciphertexts (harness sanity check, must show no leak).
        let control = std::env::var("CT_CONTROL").is_ok();
        let bad: Vec<_> = good
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if control {
                    return mlkem1024::encapsulate(kp.public_key(), [(i + 100) as u8; 32]).0;
                }
                let mut v: [u8; 1568] = *c.as_slice();
                flip(&mut v, &mut rng);
                mlkem1024::MlKem1024Ciphertext::from(v)
            })
            .collect();
        let _ = component;
        results.push((
            "mlkem",
            run("mlkem", dur, 32, |c, i| {
                let ct = if c == 0 { &good[i] } else { &bad[i] };
                black_box(mlkem1024::decapsulate(kp.private_key(), ct));
            }),
        ));
    }
    if which == "frodo" || which == "all" {
        use frodo_kem::Algorithm;
        let alg = Algorithm::FrodoKem1344Shake;
        let mut krng = ShakeRng::new(b"ct_timing/frodo", b"k");
        let (fpk, fsk) = alg.generate_keypair(&mut krng);
        let good: Vec<_> = (0..POOL)
            .map(|i| fpk.encapsulate([i as u8; 32], [7u8; 64]).unwrap().0)
            .collect();
        let bad: Vec<_> = good
            .iter()
            .map(|c| {
                let mut v = c.value().to_vec();
                flip(&mut v, &mut rng);
                alg.ciphertext_from_bytes(&v).unwrap()
            })
            .collect();
        results.push((
            "frodo",
            run("frodo", dur, 1, |c, i| {
                let ct = if c == 0 { &good[i] } else { &bad[i] };
                black_box(alg.decapsulate(&fsk, ct).unwrap());
            }),
        ));
    }
    if which == "hqc" || which == "all" {
        use hqc_kem::{Hqc256Params, HqcKem};
        let (hpk, hsk) = HqcKem::<Hqc256Params>::generate_key_deterministic(&[13u8; 32]);
        let good: Vec<_> = (0..POOL)
            .map(|i| {
                hpk.encapsulate_deterministic(&[i as u8; 32], &[3u8; 16])
                    .unwrap()
                    .0
            })
            .collect();
        let bad: Vec<_> = good
            .iter()
            .map(|c| {
                let mut v = c.as_ref().to_vec();
                flip(&mut v, &mut rng);
                hqc_kem::Ciphertext::<Hqc256Params>::try_from(&v[..]).unwrap()
            })
            .collect();
        results.push((
            "hqc",
            run("hqc", dur, 1, |c, i| {
                let ct = if c == 0 { &good[i] } else { &bad[i] };
                black_box(hsk.decapsulate(ct));
            }),
        ));
    }
    if which == "decrypt" || which == "all" {
        // Two classes of damaged files: ML-KEM ciphertext damaged vs HQC ciphertext damaged. Both must fail with the
        // same error after the same work.
        let pubk = PublicKey::from_bytes(&pk).unwrap();
        let files: Vec<Vec<u8>> = (0..POOL)
            .map(|_| {
                let mut out = Vec::new();
                format::encrypt(
                    std::slice::from_ref(&pubk),
                    None,
                    &mut Cursor::new(vec![0u8; 100]),
                    &mut out,
                )
                .unwrap();
                out
            })
            .collect();
        let st0 = header_len(format::SUITE_FF1, 1) - 32 - STANZA_LEN + 32; // start of the KEM ciphertext in stanza 0
        let dmg = |layer: usize, rng: &mut ShakeRng| -> Vec<Vec<u8>> {
            files
                .iter()
                .map(|f| {
                    let mut v = f.clone();
                    let span = off[layer + 1] - off[layer];
                    let i = st0 + off[layer] + rng.next_u32() as usize % span;
                    v[i] ^= 1;
                    v
                })
                .collect()
        };
        let a = dmg(1, &mut rng);
        let b = dmg(3, &mut rng);
        results.push((
            "decrypt",
            run("decrypt", dur, 1, |c, i| {
                let f = if c == 0 { &a[i] } else { &b[i] };
                let mut out = Vec::new();
                black_box(format::decrypt(&k, None, &mut Cursor::new(&f[..]), &mut out).is_err());
            }),
        ));
    }
    let worst = results.iter().map(|r| r.1).fold(0.0, f64::max);
    println!("worst max|t| = {worst:.2}");
}
