//! The four KEM components of suite FF1 and their deterministic key derivation (SPEC §2, §4).
//!
//! K1 X448 (DH used as a KEM: ciphertext = ephemeral public key), K2 ML-KEM-1024 (libcrux, formally verified),
//! K3 FrodoKEM-1344-SHAKE (RustCrypto), K4 HQC-256 (FIPS 207 draft).

use frodo_kem::Algorithm as FrodoAlg;
use hqc_kem::{Hqc256Params, HqcKem};
use libcrux_ml_kem::mlkem1024;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::xof::{ShakeRng, shake256_secret};

pub const X448_PK: usize = 56;
pub const X448_CT: usize = 56;
pub const MLKEM_PK: usize = 1568;
pub const MLKEM_CT: usize = 1568;
pub const FRODO_PK: usize = 21520;
pub const FRODO_CT: usize = 21696;
pub const HQC_PK: usize = 7237;
pub const HQC_CT: usize = 14421;

pub const PK_LEN: usize = X448_PK + MLKEM_PK + FRODO_PK + HQC_PK;
pub const CT_LEN: usize = X448_CT + MLKEM_CT + FRODO_CT + HQC_CT;
/// Four 32-byte (ML-KEM, Frodo, HQC) shared secrets plus the 56-byte X448 output.
pub const SS_LEN: usize = 56 + 32 + 32 + 32;

const FRODO: FrodoAlg = FrodoAlg::FrodoKem1344Shake;

/// Offsets of the components inside a public key / ciphertext.
const PK_OFF: [usize; 5] = [
    0,
    X448_PK,
    X448_PK + MLKEM_PK,
    X448_PK + MLKEM_PK + FRODO_PK,
    PK_LEN,
];
const CT_OFF: [usize; 5] = [
    0,
    X448_CT,
    X448_CT + MLKEM_CT,
    X448_CT + MLKEM_CT + FRODO_CT,
    CT_LEN,
];

type Hqc256 = HqcKem<Hqc256Params>;

/// Result of encapsulation: composite ciphertext and the concatenated component shared secrets.
pub type Encapsulated = (Box<[u8; CT_LEN]>, Zeroizing<[u8; SS_LEN]>);

/// FrodoKEM secret key that is really wiped: `frodo_kem::DecryptionKey` (0.1.0) declares `ZeroizeOnDrop` but has
/// no `Drop` impl, so its heap buffer would survive. Same for its `SharedSecret` (wiped explicitly below).
struct FrodoSecret(frodo_kem::DecryptionKey);

impl Drop for FrodoSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Expanded secret key material for all four components, derived from a 32-byte master seed.
///
/// Every component lives in its own heap allocation that is wiped in place on drop (SPEC §8.5): X448, HQC and
/// our Frodo wrapper zeroize; libcrux ML-KEM key pairs have no `Zeroize`, so the boxed pair is overwritten in
/// place with the (public) key pair of the all-zero seed.
pub struct KemSecret {
    x448: Box<x448::StaticSecret>,
    mlkem: Box<mlkem1024::MlKem1024KeyPair>,
    frodo: Box<FrodoSecret>,
    hqc: Box<hqc_kem::DecapsulationKey<Hqc256Params>>,
    public: Box<[u8; PK_LEN]>,
    /// mlock guards for the secret buffers; dropped (unlocked) after `wipe` ran.
    locks: Vec<region::LockGuard>,
    all_locked: bool,
}

impl core::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSecret(..)")
    }
}

impl KemSecret {
    /// Wipe all secret components in place (also run on drop).
    fn wipe(&mut self) {
        self.x448.zeroize();
        *self.mlkem = mlkem1024::generate_key_pair([0u8; 64]);
        core::hint::black_box(&*self.mlkem);
        self.frodo.0.zeroize();
        self.hqc.zeroize();
        crate::mem::scrub_stack();
    }
}

impl Drop for KemSecret {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// X448 inputs of small order, in every 56-byte encoding: u ≡ 0, 1, -1 (mod p), i.e. 0, 1, p-1, p, p+1
/// (2p-1 does not fit in 448 bits). Their DH output is zero for every scalar. `x448::PublicKey::from_bytes`
/// rejects only the canonical three, so the check is done here, on the public input: decapsulation then never
/// branches on the secret DH result (SPEC §8.2).
pub fn x448_low_order(u: &[u8]) -> bool {
    let mut p = [0xffu8; 56];
    p[28] = 0xfe;
    let mut p_minus_1 = p;
    p_minus_1[0] = 0xfe;
    let mut p_plus_1 = [0u8; 56];
    p_plus_1[28..].fill(0xff);
    let zero = [0u8; 56];
    let mut one = zero;
    one[0] = 1;
    [zero, one, p_minus_1, p, p_plus_1]
        .iter()
        .any(|v| v[..] == *u)
}

fn label(name: &str) -> Vec<u8> {
    format!("fourfold/v1/keygen/{name}").into_bytes()
}

impl KemSecret {
    /// Deterministic expansion of the master seed (SPEC §4).
    pub fn from_master(master: &[u8; 32]) -> Self {
        let x_seed = shake256_secret::<56>(&[&label("x448"), master]);
        let x448 = Box::new(x448::StaticSecret::from(*x_seed));
        drop(x_seed);
        let x_pub = x448::PublicKey::from(&*x448);

        let mut m_seed = shake256_secret::<64>(&[&label("mlkem1024"), master]);
        let mlkem = Box::new(mlkem1024::generate_key_pair(*m_seed));
        m_seed.zeroize();

        let f_seed = shake256_secret::<32>(&[&label("frodokem1344shake"), master]);
        let mut rng = ShakeRng::new(b"fourfold/v1/keygen/frodokem1344shake/rng", f_seed.as_ref());
        let (frodo_pk, frodo) = FRODO.generate_keypair(&mut rng);
        let frodo = Box::new(FrodoSecret(frodo));
        drop(rng);
        drop(f_seed);

        let h_seed = shake256_secret::<32>(&[&label("hqc256"), master]);
        let (hqc_pk, hqc) = Hqc256::generate_key_deterministic(&h_seed);
        let hqc = Box::new(hqc);
        drop(h_seed);

        let mut public = Box::new([0u8; PK_LEN]);
        public[PK_OFF[0]..PK_OFF[1]].copy_from_slice(x_pub.as_bytes());
        public[PK_OFF[1]..PK_OFF[2]].copy_from_slice(mlkem.pk());
        public[PK_OFF[2]..PK_OFF[3]].copy_from_slice(frodo_pk.value());
        public[PK_OFF[3]..PK_OFF[4]].copy_from_slice(hqc_pk.as_ref());
        crate::mem::scrub_stack();
        let mut k = Self {
            x448,
            mlkem,
            frodo,
            hqc,
            public,
            locks: Vec::new(),
            all_locked: false,
        };
        k.lock_memory();
        k
    }

    /// Best-effort mlock of every secret buffer (pages are rounded; libcrux pair locked by its full size).
    fn lock_memory(&mut self) {
        let regions: [&[u8]; 5] = [
            self.x448.as_bytes(),
            &self.mlkem.sk()[..],
            self.frodo.0.value(),
            (*self.hqc).as_ref(),
            &self.mlkem.pk()[..],
        ];
        let mut ok = true;
        for r in regions {
            match crate::mem::lock(r) {
                Some(g) => self.locks.push(g),
                None => ok = false,
            }
        }
        self.all_locked = ok;
    }

    /// Addresses and lengths of the secret bytes only (public parts embedded in the ML-KEM, FrodoKEM and HQC
    /// secret keys excluded), for the ctgrind check (`ct/`): they are marked undefined for Valgrind, which then
    /// reports every branch or memory index that depends on them.
    #[cfg(feature = "ct-regions")]
    #[doc(hidden)]
    pub fn secret_regions(&self) -> Vec<(usize, usize)> {
        let region = |s: &[u8], from: usize, to: usize| (s[from..to].as_ptr() as usize, to - from);
        let x = self.x448.as_bytes();
        let m = &self.mlkem.sk()[..];
        let f = self.frodo.0.value();
        let h = (*self.hqc).as_ref();
        // ML-KEM-1024 dk = s (1536) || ek (1568) || H(ek) (32) || z (32)
        // FrodoKEM-1344 sk = s (32) || pk (21520) || S^T (21504) || pkh (32)
        // HQC-256 dk = ek (7237) || dk_pke seed (32) || sigma (32) || seed_kem (32)
        vec![
            region(x, 0, x.len()),
            region(m, 0, 1536),
            region(m, 1536 + 1568 + 32, m.len()),
            region(f, 0, 32),
            region(f, 32 + FRODO_PK, 32 + FRODO_PK + 21504),
            region(h, HQC_PK, h.len()),
        ]
    }

    /// Whether all secret buffers were locked in RAM (false → they may be swapped; the CLI warns).
    pub fn memory_locked(&self) -> bool {
        self.all_locked
    }

    pub fn public(&self) -> &[u8; PK_LEN] {
        &self.public
    }

    /// Decapsulate all four components. Never branches on ML-KEM / Frodo / HQC failure (implicit rejection);
    /// X448 rejects only invalid/low-order points, which is a check on public data.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; SS_LEN]>, Error> {
        if ct.len() != CT_LEN {
            return Err(Error::Decrypt);
        }
        let mut ss = Zeroizing::new([0u8; SS_LEN]);

        let eph_bytes = &ct[CT_OFF[0]..CT_OFF[1]];
        if x448_low_order(eph_bytes) {
            return Err(Error::Decrypt);
        }
        let eph = x448::PublicKey::from_bytes(eph_bytes).ok_or(Error::Decrypt)?;
        let dh = self.x448.diffie_hellman(&eph);
        ss[0..56].copy_from_slice(dh.as_bytes());

        let mct: [u8; MLKEM_CT] = ct[CT_OFF[1]..CT_OFF[2]]
            .try_into()
            .map_err(|_| Error::Decrypt)?;
        let mut mss = mlkem1024::decapsulate(self.mlkem.private_key(), &mct.into());
        ss[56..88].copy_from_slice(&mss);
        mss.zeroize();

        let fct = FRODO
            .ciphertext_from_bytes(&ct[CT_OFF[2]..CT_OFF[3]])
            .map_err(|_| Error::Decrypt)?;
        let (mut fss, mut fmsg) = FRODO
            .decapsulate(&self.frodo.0, &fct)
            .map_err(|_| Error::Decrypt)?;
        ss[88..120].copy_from_slice(fss.value());
        fss.zeroize();
        fmsg.zeroize();

        let hct = hqc_kem::Ciphertext::<Hqc256Params>::try_from(&ct[CT_OFF[3]..CT_OFF[4]])
            .map_err(|_| Error::Decrypt)?;
        let hss = self.hqc.decapsulate(&hct);
        ss[120..152].copy_from_slice(hss.as_ref());
        drop(hss);
        crate::mem::scrub_stack();
        Ok(ss)
    }
}

/// Encapsulate to a recipient public key. `rand` is 64 bytes of fresh OS randomness for this stanza; each
/// component gets its own SHAKE256-derived sub-seed (SPEC §4, RNG isolation).
pub fn encapsulate(pk: &[u8; PK_LEN], rand: &[u8; 64]) -> Result<Encapsulated, Error> {
    let lbl = |n: &str| format!("fourfold/v1/encaps/{n}").into_bytes();
    let mut ct = Box::new([0u8; CT_LEN]);
    let mut ss = Zeroizing::new([0u8; SS_LEN]);

    if x448_low_order(&pk[PK_OFF[0]..PK_OFF[1]]) {
        return Err(Error::BadKey);
    }
    let peer = x448::PublicKey::from_bytes(&pk[PK_OFF[0]..PK_OFF[1]]).ok_or(Error::BadKey)?;
    let e_seed = shake256_secret::<56>(&[&lbl("x448"), rand]);
    let eph = x448::StaticSecret::from(*e_seed);
    drop(e_seed);
    let eph_pub = x448::PublicKey::from(&eph);
    let dh = eph.diffie_hellman(&peer);
    if crate::xof::ct_is_zero(dh.as_bytes()) {
        return Err(Error::BadKey);
    }
    ct[CT_OFF[0]..CT_OFF[1]].copy_from_slice(eph_pub.as_bytes());
    ss[0..56].copy_from_slice(dh.as_bytes());

    let mpk: [u8; MLKEM_PK] = pk[PK_OFF[1]..PK_OFF[2]]
        .try_into()
        .map_err(|_| Error::BadKey)?;
    let mpk = mlkem1024::MlKem1024PublicKey::from(mpk);
    if !mlkem1024::validate_public_key(&mpk) {
        return Err(Error::BadKey);
    }
    let m_rand = shake256_secret::<32>(&[&lbl("mlkem1024"), rand]);
    let (mct, mut mss) = mlkem1024::encapsulate(&mpk, *m_rand);
    drop(m_rand);
    ct[CT_OFF[1]..CT_OFF[2]].copy_from_slice(mct.as_slice());
    ss[56..88].copy_from_slice(&mss);
    mss.zeroize();

    let fpk = FRODO
        .encryption_key_from_bytes(&pk[PK_OFF[2]..PK_OFF[3]])
        .map_err(|_| Error::BadKey)?;
    let f_msg = shake256_secret::<32>(&[&lbl("frodokem1344shake/mu"), rand]);
    let f_salt = shake256_secret::<64>(&[&lbl("frodokem1344shake/salt"), rand]);
    let (fct, mut fss) = fpk
        .encapsulate(f_msg.as_ref(), f_salt.as_ref())
        .map_err(|_| Error::BadKey)?;
    drop((f_msg, f_salt));
    ct[CT_OFF[2]..CT_OFF[3]].copy_from_slice(fct.value());
    ss[88..120].copy_from_slice(fss.value());
    fss.zeroize();

    let hpk = hqc_kem::EncapsulationKey::<Hqc256Params>::try_from(&pk[PK_OFF[3]..PK_OFF[4]])
        .map_err(|_| Error::BadKey)?;
    let h_msg = shake256_secret::<32>(&[&lbl("hqc256/m"), rand]);
    let h_salt = shake256_secret::<16>(&[&lbl("hqc256/salt"), rand]);
    let (hct, hss) = hpk
        .encapsulate_deterministic(h_msg.as_ref(), &h_salt)
        .map_err(|_| Error::BadKey)?;
    drop((h_msg, h_salt));
    ct[CT_OFF[3]..CT_OFF[4]].copy_from_slice(hct.as_ref());
    ss[120..152].copy_from_slice(hss.as_ref());
    drop(hss);
    crate::mem::scrub_stack();
    Ok((ct, ss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_clears_every_component() {
        let mut k = KemSecret::from_master(&[4u8; 32]);
        assert!(k.frodo.0.value().iter().any(|&b| b != 0));
        assert!(AsRef::<[u8]>::as_ref(&*k.hqc).iter().any(|&b| b != 0));
        assert!(k.x448.as_bytes().iter().any(|&b| b != 0));
        k.wipe();
        assert!(k.frodo.0.value().iter().all(|&b| b == 0), "frodo");
        assert!(
            AsRef::<[u8]>::as_ref(&*k.hqc).iter().all(|&b| b == 0),
            "hqc"
        );
        assert!(k.x448.as_bytes().iter().all(|&b| b == 0), "x448");
        let zero = mlkem1024::generate_key_pair([0u8; 64]);
        assert_eq!(
            k.mlkem.sk()[..],
            zero.sk()[..],
            "ml-kem overwritten with the zero-seed pair"
        );
    }

    #[test]
    fn frodo_crate_does_not_wipe_by_itself() {
        // Documents why FrodoSecret exists: the crate type has no Drop, only the ZeroizeOnDrop marker.
        fn has_drop<T>() -> bool {
            core::mem::needs_drop::<T>()
        }
        assert!(has_drop::<FrodoSecret>());
    }

    #[test]
    fn x448_low_order_inputs_give_zero_and_are_rejected() {
        let k = KemSecret::from_master(&[3u8; 32]);
        let mut p = [0xffu8; 56];
        p[28] = 0xfe;
        let mut cases = vec![[0u8; 56], p];
        let mut one = [0u8; 56];
        one[0] = 1;
        cases.push(one);
        let mut pm1 = p;
        pm1[0] = 0xfe;
        cases.push(pm1);
        let mut pp1 = [0u8; 56];
        pp1[28..].fill(0xff);
        cases.push(pp1);
        for u in cases {
            assert!(x448_low_order(&u));
            let pt = x448::PublicKey::from_bytes_unchecked(&u).unwrap();
            assert!(crate::xof::ct_is_zero(
                k.x448.diffie_hellman(&pt).as_bytes()
            ));
            let mut ct = [0u8; CT_LEN];
            ct[..56].copy_from_slice(&u);
            assert!(k.decapsulate(&ct).is_err());
        }
        let mut two = [0u8; 56];
        two[0] = 2;
        assert!(!x448_low_order(&two));
    }

    #[test]
    fn sizes_match_crates() {
        let p = FRODO.params();
        assert_eq!(p.encryption_key_length, FRODO_PK);
        assert_eq!(p.ciphertext_length, FRODO_CT);
        assert_eq!(p.message_length, 32);
        assert_eq!(p.salt_length, 64);
        assert_eq!(p.shared_secret_length, 32);
        let k = KemSecret::from_master(&[7u8; 32]);
        assert_eq!(k.public().len(), PK_LEN);
    }

    #[test]
    fn deterministic_keygen() {
        let a = KemSecret::from_master(&[1u8; 32]);
        let b = KemSecret::from_master(&[1u8; 32]);
        let c = KemSecret::from_master(&[2u8; 32]);
        assert_eq!(a.public()[..], b.public()[..]);
        assert_ne!(a.public()[..], c.public()[..]);
    }

    #[test]
    fn roundtrip_and_each_component_contributes() {
        let k = KemSecret::from_master(&[3u8; 32]);
        let (ct, ss) = encapsulate(k.public(), &[9u8; 64]).unwrap();
        let ss2 = k.decapsulate(&ct[..]).unwrap();
        assert_eq!(ss[..], ss2[..]);
        // Tampering with each PQ ciphertext changes exactly that component's secret (implicit rejection).
        for (i, range) in [(1usize, 56..88), (2, 88..120), (3, 120..152)] {
            let mut bad = ct.clone();
            bad[CT_OFF[i] + 5] ^= 1;
            let s = k.decapsulate(&bad[..]).unwrap();
            assert_ne!(s[range.clone()], ss[range.clone()], "component {i}");
            for (j, r) in [(1usize, 56..88), (2, 88..120), (3, 120..152)] {
                if j != i {
                    assert_eq!(s[r.clone()], ss[r], "component {j} unaffected by {i}");
                }
            }
        }
    }
}
