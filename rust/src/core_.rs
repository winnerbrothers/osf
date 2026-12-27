//! # osf-core
//!
//! OSF (Orbital State Function) for Rust, C and firmware.
//!
//! Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use alloc::{format, string::String, vec::Vec};
use core::fmt;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const LABEL: &str = "OSF";
/// Largest time value (2^53 - 1), so that every language represents it exactly.
pub const MAX_T: u64 = (1 << 53) - 1;
/// Fills a buffer from a cryptographic random generator.
pub type Rng<'a> = &'a mut dyn FnMut(&mut [u8]);

/// Why something was refused. Meant for logs; do not tell a remote peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    Malformed = -10, InvalidKey = -11, Forged = -12, Expired = -13, Stale = -14, Replay = -15,
    Identity = -16, Prediction = -17, Relay = -18, Dead = -19, Usage = -20, NotAllowed = -21,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") }
}
#[cfg(feature = "std")]
impl std::error::Error for Error {}
pub type Result<T> = core::result::Result<T, Error>;

/// Wall clock in ms since 1970 and a monotonic clock in µs that never jumps.
#[derive(Clone, Copy, Debug)]
pub struct Now { pub wall_ms: u64, pub mono_us: u64 }

#[cfg(feature = "std")]
pub fn now() -> Now {
    use std::{sync::OnceLock, time::{Instant, SystemTime, UNIX_EPOCH}};
    static START: OnceLock<Instant> = OnceLock::new();
    Now {
        wall_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
        mono_us: START.get_or_init(Instant::now).elapsed().as_micros() as u64,
    }
}
/// Operating-system randomness; panics if the system has none, because continuing would be unsafe.
#[cfg(feature = "std")]
pub fn os_random(b: &mut [u8]) { getrandom::getrandom(b).expect("no system randomness") }

pub(crate) fn rand<const N: usize>(rng: Rng) -> [u8; N] { let mut b = [0; N]; rng(&mut b); b }
pub fn hex(b: &[u8]) -> String {
    b.iter().flat_map(|x| [x >> 4, x & 15]).map(|n| char::from(b"0123456789abcdef"[n as usize])).collect()
}
pub(crate) fn unhex(s: &str) -> Result<Vec<u8>> {
    let v = |c: u8| match c { b'0'..=b'9' => Ok(c - 48), b'a'..=b'f' => Ok(c - 87), _ => Err(Error::Malformed) };
    if s.len() % 2 != 0 { return Err(Error::Malformed) }
    s.as_bytes().chunks(2).map(|p| Ok(v(p[0])? << 4 | v(p[1])?)).collect()
}
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
pub(crate) fn b64u(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 4 / 3 + 3);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() { s.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char) }
    }
    s
}
pub(crate) fn unb64u(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for c in s.as_bytes().chunks(4) {
        if c.len() == 1 { return Err(Error::Malformed) }
        let mut n = 0u32;
        for (i, x) in c.iter().enumerate() {
            let v = match x { b'A'..=b'Z' => x - 65, b'a'..=b'z' => x - 71, b'0'..=b'9' => x + 4, b'-' => 62, b'_' => 63, _ => return Err(Error::Malformed) };
            n |= (v as u32) << (18 - 6 * i);
        }
        let b = n.to_be_bytes();
        out.extend_from_slice(&b[1..c.len()]);
        if b[c.len()..].iter().any(|x| *x != 0) { return Err(Error::Malformed) }   // only one spelling is valid
    }
    Ok(out)
}
pub(crate) fn parse_t(s: &str) -> Result<u64> {
    let ok = !s.is_empty() && s.len() <= 16 && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    s.parse().ok().filter(|t| ok && *t <= MAX_T).ok_or(Error::Malformed)
}
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}
fn mac(key: &[u8]) -> Hmac<Sha256> { <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any length is valid") }
pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = mac(key);
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && core::hint::black_box(a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y))) == 0
}
pub(crate) fn gcm_seal(k: &[u8; 32], iv: &[u8; 12], msg: &[u8], aad: &[u8]) -> Vec<u8> {
    Aes256Gcm::new(k.into()).encrypt(iv.into(), Payload { msg, aad }).expect("message too long for AES-GCM")
}
pub(crate) fn gcm_open(k: &[u8; 32], iv: &[u8; 12], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    Aes256Gcm::new(k.into()).decrypt(iv.into(), Payload { msg, aad }).map_err(|_| Error::Forged)
}

/// Integer planet: longitude, latitude, azimuth and the two rotation rates, each in 2^-64 turns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Planet { pub t0: u64, pub lon: u64, pub lat: u64, pub az: u64, pub wh: u64, pub wv: u64 }
impl Planet {
    /// (lon, lat, az) at time t. Wrapping arithmetic is the rotation.
    pub fn at(&self, t: u64) -> [u64; 3] {
        let dt = t.wrapping_sub(self.t0);
        [self.lon.wrapping_add(self.wh.wrapping_mul(dt)), self.lat.wrapping_add(self.wv.wrapping_mul(dt)), self.az]
    }
}
pub(crate) fn u64_at(b: &[u8], i: usize) -> u64 { u64::from_be_bytes(b[i..i + 8].try_into().unwrap()) }

/// A shared secret key; wiped from memory when dropped.
#[derive(Clone)]
pub struct Key { t0: u64, seed: [u8; 32] }
impl Drop for Key { fn drop(&mut self) { self.seed.zeroize() } }
impl fmt::Debug for Key { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Key({})", self.fingerprint()) } }

impl Key {
    pub fn generate(now: Now, rng: Rng) -> Key { Key { t0: now.wall_ms.min(MAX_T), seed: rand(rng) } }
    /// Parse `osfk_...`
    pub fn parse(text: &str) -> Result<Key> {
        let mut raw = text.strip_prefix("osfk_").and_then(|s| unb64u(s).ok()).filter(|r| r.len() == 40).ok_or(Error::InvalidKey)?;
        let k = Key { t0: u64_at(&raw, 0), seed: raw[8..].try_into().unwrap() };
        raw.zeroize();
        if k.t0 > MAX_T { return Err(Error::InvalidKey) }
        Ok(k)
    }
    /// The secret text form.
    pub fn text(&self) -> String { format!("osfk_{}", b64u(&Zeroizing::new([&self.t0.to_be_bytes()[..], &self.seed].concat()))) }
    pub(crate) fn mac(&self, msg: &str) -> [u8; 32] { hmac(&self.seed, &[msg.as_bytes()]) }
    /// Safe to show or log.
    pub fn fingerprint(&self) -> String { hex(&self.mac("OSF|fingerprint")[..8]) }
    pub fn planet(&self, dev: &str) -> Planet {
        let a = self.mac(&format!("{LABEL}|planet|position|{}|{dev}", self.t0));
        let r = self.mac(&format!("{LABEL}|planet|rotation|{}|{dev}", self.t0));
        Planet { t0: self.t0, lon: u64_at(&a, 0), lat: u64_at(&a, 8), az: u64_at(&a, 16), wh: u64_at(&r, 0) | 1, wv: u64_at(&r, 8) | 1 }
    }
    pub fn state_key(&self, t: u64) -> [u8; 32] {
        let [lon, lat, az] = self.planet("").at(t);
        self.mac(&format!("{LABEL}|state|{t}|{lon:016x}|{lat:016x}|{az:016x}"))
    }
}

fn tag_mac(key: &Key, t: u64, nonce: &str, domain: &str, aad: &str) -> Result<[u8; 32]> {
    let word = |s: &str, max, upper| s.len() <= max && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-' || upper && c.is_ascii_uppercase());
    if t > MAX_T || domain.is_empty() || !word(domain, 32, false) || !word(nonce, 128, true) { return Err(Error::Usage) }
    Ok(hmac(&*Zeroizing::new(key.state_key(t)), &[format!("{LABEL}|tag|{domain}|{t}|{nonce}|{aad}").as_bytes()]))
}
pub fn tag(key: &Key, t: u64, nonce: &str, domain: &str, aad: &str) -> Result<String> { tag_mac(key, t, nonce, domain, aad).map(|m| hex(&m)) }
pub fn verify_tag(key: &Key, t: u64, nonce: &str, candidate: &str, domain: &str, aad: &str) -> bool {
    tag(key, t, nonce, domain, aad).is_ok_and(|x| ct_eq(x.as_bytes(), candidate.as_bytes()))
}

/// Authenticate data: `osfs.<t>.<nonce>.<tag>`
pub fn sign(key: &Key, data: &[u8], purpose: &str, now: Now, rng: Rng) -> Result<String> {
    let (t, n) = (now.wall_ms, hex(&rand::<16>(rng)));
    Ok(format!("osfs.{t}.{n}.{}", tag(key, t, &n, purpose, &hex(&sha256(&[data])))?))
}
pub fn verify(key: &Key, data: &[u8], token: &str, purpose: &str, max_age_ms: Option<u64>, now: Now) -> bool {
    let p: Vec<&str> = token.split('.').collect();
    let (true, Some(Ok(t))) = (p.len() == 4 && p[0] == "osfs", p.get(1).map(|s| parse_t(s))) else { return false };
    if max_age_ms.is_some_and(|m| t > now.wall_ms.saturating_add(1000) || now.wall_ms.saturating_sub(t) > m) { return false }
    verify_tag(key, t, p[2], p[3], purpose, &hex(&sha256(&[data])))
}

fn box_key(key: &Key, t: u64, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hmac(&*Zeroizing::new(key.state_key(t)), &[format!("{LABEL}|enc|{}", hex(salt)).as_bytes()]))
}
/// AES-256-GCM: `osfe.<t>.<salt>.<iv ‖ ciphertext>`
pub fn encrypt(key: &Key, data: &[u8], aad: &str, now: Now, rng: Rng) -> String {
    let (t, salt, iv) = (now.wall_ms.min(MAX_T), rand::<16>(rng), rand::<12>(rng));
    let head = format!("osfe.{t}.{}", b64u(&salt));
    let ct = gcm_seal(&box_key(key, t, &salt), &iv, data, format!("{head}|{aad}").as_bytes());
    format!("{head}.{}", b64u(&[&iv[..], &ct].concat()))
}
pub fn decrypt(key: &Key, boxed: &str, aad: &str) -> Result<Vec<u8>> {
    let p: Vec<&str> = boxed.split('.').collect();
    if p.len() != 4 || p[0] != "osfe" { return Err(Error::Malformed) }
    let (t, salt, raw) = (parse_t(p[1])?, unb64u(p[2])?, unb64u(p[3])?);
    if salt.len() != 16 || raw.len() < 28 { return Err(Error::Malformed) }
    gcm_open(&box_key(key, t, &salt), raw[..12].try_into().unwrap(), &raw[12..], format!("osfe.{}.{}|{aad}", p[1], p[2]).as_bytes())
}
