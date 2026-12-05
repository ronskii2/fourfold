//! Keccak-based helpers: SHAKE256 with domain labels, a deterministic SHAKE256 RNG, KMAC256 (NIST SP 800-185).

use core::convert::Infallible;

use cshake::CShake256;
use rand_core::{TryCryptoRng, TryRng};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use zeroize::Zeroizing;

/// Absorb `parts` with the first one (the domain label) length-prefixed: `left_encode(8·|label|) ‖ label ‖ rest…`
/// (SPEC §3, B4 of the 2026-12-05 review). No label is a prefix-ambiguous extension of another.
fn absorb(h: &mut Shake256, parts: &[&[u8]]) {
    let (label, rest) = parts.split_first().expect("label first");
    h.update(&left_encode(label.len() as u64 * 8));
    h.update(label);
    for p in rest {
        h.update(p);
    }
}

/// SHAKE256 over `label ‖ parts…` (label length-prefixed, see [`absorb`]), `N` output bytes.
pub fn shake256<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    let mut h = Shake256::default();
    absorb(&mut h, parts);
    let mut out = [0u8; N];
    h.finalize_xof().read(&mut out);
    out
}

/// Same as [`shake256`] but the output is wiped on drop (seeds, keys).
pub fn shake256_secret<const N: usize>(parts: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut h = Shake256::default();
    absorb(&mut h, parts);
    let mut out = Zeroizing::new([0u8; N]);
    h.finalize_xof().read(out.as_mut());
    out
}

/// Deterministic RNG: the SHAKE256 output stream of `label || seed`.
///
/// Used only where a component crate offers key generation from an RNG but no seed API (FrodoKEM). The stream
/// is a pseudorandom function of the seed, so the result is as strong as the seed.
pub struct ShakeRng(shake::Shake256Reader);

impl ShakeRng {
    pub fn new(label: &[u8], seed: &[u8]) -> Self {
        let mut h = Shake256::default();
        absorb(&mut h, &[label, seed]);
        Self(h.finalize_xof())
    }
}

impl core::fmt::Debug for ShakeRng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ShakeRng(..)")
    }
}

impl TryRng for ShakeRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.0.read(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.0.read(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.read(dst);
        Ok(())
    }
}

impl TryCryptoRng for ShakeRng {}

fn left_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
    let mut v = vec![(8 - skip) as u8];
    v.extend_from_slice(&bytes[skip..]);
    v
}

fn right_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
    let mut v = bytes[skip..].to_vec();
    v.push((8 - skip) as u8);
    v
}

/// KMAC256(K, X, L, S) per NIST SP 800-185 §4.3, built on cSHAKE256 with function name "KMAC".
pub fn kmac256<const L: usize>(key: &[u8], data: &[&[u8]], custom: &[u8]) -> [u8; L] {
    const RATE: usize = 136;
    let mut h = CShake256::new_with_function_name(b"KMAC", custom);
    // bytepad(encode_string(K), 136)
    let mut padded = Zeroizing::new(left_encode(RATE as u64));
    padded.extend_from_slice(&left_encode((key.len() as u64) * 8));
    padded.extend_from_slice(key);
    while padded.len() % RATE != 0 {
        padded.push(0);
    }
    h.update(&padded);
    for d in data {
        h.update(d);
    }
    h.update(&right_encode((L as u64) * 8));
    let mut out = [0u8; L];
    h.finalize_xof().read(&mut out);
    out
}

/// Constant-time equality of two byte strings of equal public length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// Constant-time "all bytes are zero" (rejection of a degenerate X448 output).
pub fn ct_is_zero(a: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    let mut acc = 0u8;
    for x in a {
        acc |= *x;
    }
    acc.ct_eq(&0u8).into()
}

/// Fill a buffer from the operating system CSPRNG.
pub fn os_random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut b = Zeroizing::new([0u8; N]);
    getrandom::fill(b.as_mut()).expect("OS random number generator failed");
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        base16ct::mixed::decode_vec(s.replace(' ', "")).unwrap()
    }

    // NIST SP 800-185 KMAC samples 4–6 (KMAC256).
    #[test]
    fn kmac256_nist_samples() {
        let key: Vec<u8> = (0x40u8..=0x5f).collect();
        let short = [0u8, 1, 2, 3];
        let long: Vec<u8> = (0u8..=0xc7).collect();
        let s4 = kmac256::<64>(&key, &[&short], b"My Tagged Application");
        assert_eq!(
            s4.to_vec(),
            hex(
                "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"
            )
        );
        let s5 = kmac256::<64>(&key, &[&long], b"");
        assert_eq!(
            s5.to_vec(),
            hex(
                "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69"
            )
        );
        let s6 = kmac256::<64>(&key, &[&long], b"My Tagged Application");
        assert_eq!(
            s6.to_vec(),
            hex(
                "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D970FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965"
            )
        );
    }

    #[test]
    fn encodings() {
        assert_eq!(left_encode(0), vec![1, 0]);
        assert_eq!(left_encode(136), vec![1, 136]);
        assert_eq!(right_encode(256), vec![1, 0, 2]);
    }
}
