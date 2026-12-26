//! # osf-core
//!
//! OSF (Orbital State Function) for Rust, C and firmware.
//!
//! Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·

//! Storage planet (spec section 11): a planet as large as the data it carries, with a limited life.
use crate::core_::*;
use crate::link::{json_quote, json_str, valid_id};
use crate::meeting::{Meeting, MeetingOptions};
use alloc::{format, string::String, vec::Vec};
use zeroize::{Zeroize, Zeroizing};

/// The act of a meeting in which the recipient of a [`StoragePlanet`] asks for the keys.
pub const STORAGE_ACT: &str = "osf.storage";
/// Bytes of data in every piece but the last, which may be shorter.
pub const PIECE: usize = 1 << 20;
/// Bytes in front of the first piece of a packed file.
pub const STORAGE_HEAD: usize = 24;
const MAGIC: &[u8; 8] = b"OSFSTOR\n";
const SEALED: u64 = PIECE as u64 + 16;
const SAVED: &str = "storage-planet";

/// Kept by the owner. The data is encrypted piece by piece and may be copied anywhere; the keys of the pieces come only from the
/// planet. When its life ends they cannot be made any more. What the recipient has read before the end stays with the recipient.
///
/// ```
/// # #[cfg(feature = "std")] {
/// use osf_core::*;
/// let (key, mut rng, o) = (Key::generate(now(), &mut os_random), os_random, MeetingOptions::default());
/// let data = b"a film".repeat(1000);
/// let mut planet = StoragePlanet::new(data.len() as u64, 8 * 3600_000, "ET", now(), &mut rng).unwrap();
/// let file = planet.pack(&data, now()).unwrap();                    // may be copied anywhere
///
/// let visitor = Visitor::open(&file, file.len() as u64).unwrap();  // on ET's device
/// let mut et = visitor.meeting(&key, "ET", "owner", o).unwrap();
/// let mut owner = planet.meeting(&key, "owner", o).unwrap();
/// let (mut m, mut to_owner) = (Some(et.start(now(), &mut rng).unwrap()), true);
/// while let Some(x) = m {
///     m = if to_owner { &mut owner } else { &mut et }.step(&x, now(), &mut rng).unwrap();
///     to_owner = !to_owner;
/// }
/// let ask = visitor.ask(&mut et, 0, now()).unwrap();
/// let reply = planet.answer(&mut owner, &ask, now()).unwrap();
/// let (at, len) = visitor.place(0);
/// assert_eq!(visitor.read(&mut et, 0, &reply, &file[at as usize..][..len], now()).unwrap(), data);
///
/// planet.end();                                                    // or 8 hours later: no copy can be decrypted any more
/// # }
/// ```
pub struct StoragePlanet { size: u64, life_ms: u64, born_ms: u64, recipient: String, id: [u8; 16], seed: Option<Zeroizing<[u8; 32]>>, pieces: u64, used: u64, full: bool, end_us: u64 }

impl StoragePlanet {
    /// `size` is the most it can carry, in bytes; the life counts from now.
    pub fn new(size: u64, life_ms: u64, recipient: &str, now: Now, rng: Rng) -> Result<StoragePlanet> {
        if size > MAX_T || life_ms == 0 || life_ms > MAX_T || !valid_id(recipient) { return Err(Error::Usage) }
        let id = rand(rng);
        let mut seed = Zeroizing::new([0; 32]);
        rng(&mut *seed);
        Ok(StoragePlanet { size, life_ms, born_ms: now.wall_ms, recipient: recipient.into(), id, seed: Some(seed), pieces: 0, used: 0, full: false,
            end_us: now.mono_us.saturating_add(life_ms.saturating_mul(1000)) })
    }
    pub fn size(&self) -> u64 { self.size }
    pub fn recipient(&self) -> &str { &self.recipient }
    /// Public name of the planet. It is also in the packed file.
    pub fn id(&self) -> &[u8; 16] { &self.id }
    /// End of its life, in ms since 1970.
    pub fn ends_ms(&self) -> u64 { self.born_ms.saturating_add(self.life_ms) }
    /// Radius of a sphere with one unit of volume per byte.
    pub fn radius(&self) -> f64 { libm::cbrt(3.0 * self.size as f64 / (4.0 * core::f64::consts::PI)) }
    /// False from the end of its life. A planet that has once ended stays ended.
    pub fn alive(&mut self, now: Now) -> bool {
        if now.wall_ms.saturating_add(1000) < self.born_ms || now.wall_ms >= self.ends_ms() || now.mono_us >= self.end_us { self.end() }
        self.seed.is_some()
    }
    /// End its life now; the seed is wiped from memory. Delete every text made by [`save`](Self::save) as well.
    pub fn end(&mut self) { self.seed = None }

    fn piece_key(&mut self, i: u64, now: Now) -> Result<Zeroizing<[u8; 32]>> {
        self.alive(now);
        let seed = self.seed.as_ref().ok_or(Error::Dead)?;
        Ok(Zeroizing::new(hmac(&seed[..], &[LABEL.as_bytes(), b"|storage|", &self.id, &i.to_be_bytes()])))
    }

    /// The first [`STORAGE_HEAD`] bytes of the packed file. The results of [`pack_piece`](Self::pack_piece) follow.
    pub fn head(&self) -> [u8; STORAGE_HEAD] {
        let mut h = [0; STORAGE_HEAD];
        h[..8].copy_from_slice(MAGIC);
        h[8..].copy_from_slice(&self.id);
        h
    }
    /// Encrypt the next piece. Every piece but the last has [`PIECE`] bytes; empty data has one empty piece.
    /// `Usage`: wrong length, more than the planet can carry, or it is already loaded.
    pub fn pack_piece(&mut self, data: &[u8], last: bool, now: Now) -> Result<Vec<u8>> {
        let used = self.used + data.len() as u64;
        if self.full || used > self.size || data.len() > PIECE || !last && data.len() != PIECE || last && data.is_empty() && self.pieces > 0 { return Err(Error::Usage) }
        let i = self.pieces;
        let k = self.piece_key(i, now)?;
        (self.pieces, self.used, self.full) = (i + 1, used, last);
        Ok(gcm_seal(&k, &[0; 12], data, &aad(&self.id, i, last)))
    }
    /// Encrypt data that is in memory as a whole, once.
    pub fn pack(&mut self, data: &[u8], now: Now) -> Result<Vec<u8>> {
        if self.pieces > 0 || data.len() as u64 > self.size { return Err(Error::Usage) }
        let n = data.len().div_ceil(PIECE).max(1);
        let mut out = Vec::with_capacity(STORAGE_HEAD + data.len() + 16 * n);
        out.extend_from_slice(&self.head());
        for i in 0..n { out.extend_from_slice(&self.pack_piece(&data[i * PIECE..data.len().min((i + 1) * PIECE)], i == n - 1, now)?) }
        Ok(out)
    }

    /// The owner's side of a meeting with the recipient. When it is ready, give every message to [`answer`](Self::answer).
    pub fn meeting(&self, key: &Key, me: &str, o: MeetingOptions) -> Result<Meeting> { Meeting::accept(key, me, &self.recipient, &[STORAGE_ACT], o) }
    /// The key of the piece the recipient asked for in meeting `m`. When the planet has ended, the answer is the last message of the
    /// meeting and carries no key. A meeting that is not one with the recipient about this planet is ended with `Malformed`.
    pub fn answer(&mut self, m: &mut Meeting, msg: &[u8], now: Now) -> Result<Vec<u8>> {
        let q = m.hear(msg, now)?;
        let i = match <[u8; 8]>::try_from(&q[..]) {
            Ok(i) if m.act() == STORAGE_ACT && m.peer() == self.recipient && m.data() == self.id => u64::from_be_bytes(i),
            _ => { m.end(); return Err(Error::Malformed) }
        };
        match self.piece_key(i, now) { Ok(k) => m.say(&k[..], now), Err(_) => m.finish(b"", now) }
    }

    /// Encrypted text that [`load`](Self::load) accepts until the life ends. Only for a loaded planet: two copies could otherwise be
    /// loaded with different data under the same keys.
    pub fn save(&mut self, key: &Key, now: Now, rng: Rng) -> Result<String> {
        if !self.alive(now) { return Err(Error::Dead) }
        let seed = self.seed.as_ref().filter(|_| self.full).ok_or(Error::Usage)?;
        let secret = Zeroizing::new(hex(&seed[..]));
        let text = Zeroizing::new(format!("[{},{},\"{}\",{},\"{}\",\"{}\",true]", self.size, self.life_ms, json_quote(&self.recipient), self.born_ms, hex(&self.id), *secret));
        Ok(encrypt(key, text.as_bytes(), SAVED, now, rng))
    }
    /// Read what [`save`](Self::save), here or in another language, has written.
    pub fn load(key: &Key, text: &str, now: Now) -> Result<StoragePlanet> {
        let raw = Zeroizing::new(decrypt(key, text, SAVED)?);
        let mut it = core::str::from_utf8(&raw).map_err(|_| Error::Malformed)?.chars().peekable();
        let mut value = |sep: char, text: bool| -> Result<Zeroizing<String>> {
            if it.next() != Some(sep) { return Err(Error::Malformed) }
            while it.next_if_eq(&' ').is_some() {}
            if text { return if it.next() == Some('"') { json_str(&mut it).map(Zeroizing::new) } else { Err(Error::Malformed) } }
            let mut s = String::new();
            while let Some(c) = it.next_if(|c| c.is_ascii_digit()) { s.push(c) }
            Ok(Zeroizing::new(s))
        };
        let (size, life_ms, recipient) = (parse_t(&value('[', false)?)?, parse_t(&value(',', false)?)?, value(',', true)?);
        let (born_ms, id, secret) = (parse_t(&value(',', false)?)?, unhex(&value(',', true)?)?, Zeroizing::new(unhex(&value(',', true)?)?));
        let mut seed = Zeroizing::new([0; 32]);
        if secret.len() != 32 { return Err(Error::Malformed) }
        seed.copy_from_slice(&secret);
        let id = id.try_into().map_err(|_| Error::Malformed)?;
        // also on the monotonic clock, so that setting the clock back does not add to the life
        let end_us = now.mono_us.saturating_add(born_ms.saturating_add(life_ms).saturating_sub(now.wall_ms).saturating_mul(1000));
        let mut p = StoragePlanet { size, life_ms, born_ms, recipient: (*recipient).clone(), id, seed: Some(seed), pieces: 1, used: 0, full: true, end_us };
        if p.alive(now) { Ok(p) } else { Err(Error::Dead) }
    }
}

/// The recipient's side of a [`StoragePlanet`]: reads a packed file, one meeting per viewing. The program itself reads the file.
#[derive(Clone, Debug)]
pub struct Visitor { id: [u8; 16], len: u64, pieces: u64 }

impl Visitor {
    /// `start`: at least the first [`STORAGE_HEAD`] bytes of the file; `len`: length of the whole file.
    pub fn open(start: &[u8], len: u64) -> Result<Visitor> {
        if len < STORAGE_HEAD as u64 || start.len() < STORAGE_HEAD || start[..8] != MAGIC[..] { return Err(Error::Malformed) }
        let id = start[8..STORAGE_HEAD].try_into().map_err(|_| Error::Malformed)?;
        Ok(Visitor { id, len, pieces: (len - STORAGE_HEAD as u64).div_ceil(SEALED).max(1) })
    }
    /// Public name of the planet the file belongs to.
    pub fn id(&self) -> &[u8; 16] { &self.id }
    pub fn pieces(&self) -> u64 { self.pieces }
    /// Where piece `i`, counted from 0, is in the file: offset and length.
    pub fn place(&self, i: u64) -> (u64, usize) {
        let at = (STORAGE_HEAD as u64).saturating_add(i.saturating_mul(SEALED)).min(self.len);
        (at, (self.len - at).min(SEALED) as usize)
    }
    /// The recipient's side of a meeting with the owner.
    pub fn meeting(&self, key: &Key, me: &str, owner: &str, o: MeetingOptions) -> Result<Meeting> { Meeting::request(key, me, owner, STORAGE_ACT, &self.id, o) }
    /// Message that asks for piece `i`.
    pub fn ask(&self, m: &mut Meeting, i: u64, now: Now) -> Result<Vec<u8>> {
        if i >= self.pieces { return Err(Error::Usage) }
        m.say(&i.to_be_bytes(), now)
    }
    /// Data of piece `i`. `reply`: the owner's answer to [`ask`](Self::ask); `sealed`: the bytes of the file at [`place`](Self::place).
    /// `Dead`: the planet is gone. `Forged`: wrong key, or the file was altered or cut.
    pub fn read(&self, m: &mut Meeting, i: u64, reply: &[u8], sealed: &[u8], now: Now) -> Result<Vec<u8>> {
        if i >= self.pieces { return Err(Error::Usage) }
        open_piece(m, &self.id, i, i == self.pieces - 1, reply, sealed, now)
    }
}

pub(crate) fn open_piece(m: &mut Meeting, id: &[u8; 16], i: u64, last: bool, reply: &[u8], sealed: &[u8], now: Now) -> Result<Vec<u8>> {
    let mut got = m.hear(reply, now)?;
    let k = <[u8; 32]>::try_from(&got[..]).map(Zeroizing::new);
    got.zeroize();
    gcm_open(&*k.map_err(|_| Error::Dead)?, &[0; 12], sealed, &aad(id, i, last))
}
fn aad(id: &[u8; 16], i: u64, last: bool) -> [u8; 25] {
    let mut a = [last as u8; 25];
    a[..16].copy_from_slice(id);
    a[16..24].copy_from_slice(&i.to_be_bytes());
    a
}
