//! # osf-core
//!
//! OSF (Orbital State Function) for Rust, C and firmware.
//!
//! Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·

//! Device link (spec section 9), suite X25519. The other side must use the same suite.
use crate::core_::*;
use alloc::{boxed::Box, format, string::{String, ToString}, vec::Vec};
use core::f64::consts::TAU;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const SUITE: &str = "X25519";
const WINDOW: u64 = 1024;
const MAX_FRAMES: u64 = 1 << 32;

/// A planet token made for one connection (patent: 플래닛 토큰).
#[derive(Clone, PartialEq, Eq)]
pub struct PlanetToken { addr: String, p: Planet }
/// Only the address; the rest is secret.
impl core::fmt::Debug for PlanetToken { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "PlanetToken({})", self.addr) } }

impl Drop for PlanetToken {
    fn drop(&mut self) { self.addr.zeroize(); let p = &mut self.p; [&mut p.t0, &mut p.lon, &mut p.lat, &mut p.az, &mut p.wh, &mut p.wv].into_iter().for_each(|x| x.zeroize()) }
}
impl PlanetToken {
    fn address(p: &Planet) -> String {
        hex(&sha256(&[format!("{LABEL}|addr|{}|{:016x}|{:016x}|{:016x}", p.t0, p.lon, p.lat, p.az).as_bytes()]))
    }
    /// Give the stored planet a fresh random axis and express its point relative to that axis.
    pub fn create(key: &Key, dev: &str, t1: u64, rng: Rng) -> PlanetToken {
        type V = [f64; 3];
        let dot = |a: V, b: V| a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
        let cross = |a: V, b: V| [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
        let part = |u: u64| u as f64 / 18446744073709551616.0;
        let q = |rad: f64| { let f = rad / TAU; (((f - libm::floor(f)) * 9007199254740992.0) as u64) << 11 };
        let (old, r) = (key.planet(dev), rand::<40>(rng));
        let (lat, lon) = (libm::asin((part(old.lat) * 2.0 - 1.0).clamp(-1.0, 1.0)), part(old.lon) * TAU);
        let pt = [libm::cos(lat) * libm::cos(lon), libm::cos(lat) * libm::sin(lon), libm::sin(lat)];
        let (z, a) = (part(u64_at(&r, 0)) * 2.0 - 1.0, part(u64_at(&r, 8)) * TAU);
        let s = libm::sqrt((1.0 - z * z).max(0.0));
        let ax = [s * libm::cos(a), s * libm::sin(a), z];
        let e = cross(ax, if libm::fabs(z) < 0.9 { [0.0, 0.0, 1.0] } else { [1.0, 0.0, 0.0] });
        let e1 = e.map(|x| x / libm::sqrt(dot(e, e)));
        let e2 = cross(ax, e1);
        let p = Planet {
            t0: t1,
            lon: q(libm::atan2(dot(pt, e2), dot(pt, e1))),
            lat: q(libm::asin(dot(pt, ax).clamp(-1.0, 1.0))),
            az: q(libm::atan2(e1[2], e2[2])).wrapping_add(u64_at(&r, 32)),
            wh: u64_at(&r, 16) | 1,
            wv: u64_at(&r, 24) | 1,
        };
        PlanetToken { addr: Self::address(&p), p }
    }
    pub fn predict(&self, t: u64) -> String {
        let [lon, lat, az] = self.p.at(t);
        hex(&sha256(&[format!("{LABEL}|pred|{}|{t}|{lon:016x}|{lat:016x}|{az:016x}", self.addr).as_bytes()]))
    }
    /// The complete secret description; wipe it after use.
    pub fn info(&self) -> String {
        let p = &self.p;
        format!("{}|{}|{:016x}|{:016x}|{:016x}|{:016x}|{:016x}", self.addr, p.t0, p.lon, p.lat, p.az, p.wh, p.wv)
    }
    pub fn parse(s: &str) -> Result<PlanetToken> {
        let f: Vec<&str> = s.split('|').collect();
        if f.len() != 7 { return Err(Error::Malformed) }
        let v = |i: usize| unhex(f[i]).ok().filter(|b| b.len() == 8).map(|b| u64_at(&b, 0)).ok_or(Error::Malformed);
        let p = Planet { t0: parse_t(f[1])?, lon: v(2)?, lat: v(3)?, az: v(4)?, wh: v(5)?, wv: v(6)? };
        if !ct_eq(f[0].as_bytes(), Self::address(&p).as_bytes()) { return Err(Error::Malformed) }
        Ok(PlanetToken { addr: f[0].to_string(), p })
    }
}

fn frame_key(k: &[u8; 32], tok: &PlanetToken, head: &[u8], t: u64) -> Zeroizing<[u8; 32]> {
    let [a, b, c] = tok.p.at(t).map(u64::to_be_bytes);
    Zeroizing::new(hmac(k, &[head, &a, &b, &c]))
}
fn frame_iv(seq: u64) -> [u8; 12] { let mut iv = [0; 12]; iv[4..].copy_from_slice(&seq.to_be_bytes()); iv }

/// Build one frame. Public for the known-answer tests; use [`Channel::seal`].
#[doc(hidden)]
pub fn build_frame(k: &[u8; 32], tok: &PlanetToken, kind: u8, seq: u64, t: u64, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(34 + data.len());
    f.extend_from_slice(&[1, kind]);
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(&t.to_be_bytes());
    let ct = gcm_seal(&frame_key(k, tok, &f, t), &frame_iv(seq), data, &f);
    f.extend_from_slice(&ct);
    f
}

/// Established channel. Losing or reordering frames is harmless.
pub struct Channel {
    tk: [u8; 32], rk: [u8; 32], tt: Box<PlanetToken>, rt: Box<PlanetToken>,
    base_ms: u64, mono_us: u64, delta_ms: u64, expires: u64, session: String,
    seq: u64, hi: Option<u64>, bits: [u64; 16], ini: bool,
}
impl Drop for Channel { fn drop(&mut self) { self.tk.zeroize(); self.rk.zeroize() } }

impl Channel {
    pub fn session(&self) -> &str { &self.session }
    #[cfg(test)]
    pub(crate) fn secrets(&self) -> [Vec<u8>; 4] { [self.tk.to_vec(), self.rk.to_vec(), self.tt.p.lon.to_ne_bytes().to_vec(), self.rt.p.wh.to_ne_bytes().to_vec()] }
    /// Addresses of the accepting and the connecting side's planet.
    pub fn planets(&self) -> [&str; 2] { if self.ini { [&self.rt.addr, &self.tt.addr] } else { [&self.tt.addr, &self.rt.addr] } }
    /// The active time has passed.
    pub(crate) fn over(&self, now: Now) -> bool { self.time(now) >= self.expires }
    /// Shared link time; follows only the monotonic clock.
    pub fn time(&self, now: Now) -> u64 { self.base_ms.saturating_add(now.mono_us.saturating_sub(self.mono_us) / 1000) }
    pub fn seal(&mut self, kind: u8, data: &[u8], now: Now) -> Result<Vec<u8>> {
        let t = self.time(now);
        if t >= self.expires || self.seq >= MAX_FRAMES { return Err(Error::Expired) }
        self.seq += 1;
        Ok(build_frame(&self.tk, &self.tt, kind, self.seq - 1, t, data))
    }
    /// Returns (type, data).
    pub fn open(&mut self, f: &[u8], now: Now) -> Result<(u8, Vec<u8>)> {
        if f.len() < 34 || f[0] != 1 { return Err(Error::Malformed) }
        let (head, seq, t, now) = (&f[..18], u64_at(f, 2), u64_at(f, 10), self.time(now));
        if now >= self.expires { return Err(Error::Expired) }
        if now.abs_diff(t) > self.delta_ms { return Err(Error::Stale) }
        if seq >= MAX_FRAMES || self.hi.is_some_and(|h| seq + WINDOW <= h || seq <= h && self.bit(seq)) { return Err(Error::Replay) }
        let data = gcm_open(&frame_key(&self.rk, &self.rt, head, t), &frame_iv(seq), &f[18..], head)?;
        // State changes only after authentication. The window is a ring of 1024 bits indexed by seq.
        let first = self.hi.map_or(0, |h| h + 1);
        if self.hi.is_none_or(|h| seq > h) {
            if seq - first >= WINDOW { self.bits = [0; 16] } else { (first..seq).for_each(|s| self.set(s, false)) }
            self.hi = Some(seq);
        }
        self.set(seq, true);
        Ok((f[1], data))
    }
    fn bit(&self, s: u64) -> bool { self.bits[(s % WINDOW / 64) as usize] >> (s % 64) & 1 == 1 }
    fn set(&mut self, s: u64, on: bool) {
        let (w, m) = ((s % WINDOW / 64) as usize, 1u64 << (s % 64));
        if on { self.bits[w] |= m } else { self.bits[w] &= !m }
    }
}

#[derive(Clone, Copy, Debug)]
/// `max_rtt_us`: refuse a longer round trip. It includes the time this device needs for its own part of the key exchange, because the
/// clock is the one given to each call; measure it on a slow device before choosing a limit.
pub struct LinkOptions { pub delta_ms: u64, pub active_ms: u64, pub max_rtt_us: Option<u64> }
impl Default for LinkOptions { fn default() -> Self { LinkOptions { delta_ms: 2000, active_ms: 3_600_000, max_rtt_us: None } } }

/// Handshake: `connect(..).hello()`, then pass messages through `step()` until it returns `None`.
pub struct Link {
    // The tokens and the channel are boxed: moving them would leave a copy behind.
    k: Key, me: String, peer: String, ini: bool, opt: LinkOptions, n: u8,
    x: Option<StaticSecret>, m1: String, tb: u64, ta: u64, start: u64, mono: u64, rtt: Option<u64>, peer_at: (u64, u64),
    th: [u8; 32], prk: [u8; 32], hs_a: [u8; 32], hs_b: [u8; 32], t1: Option<Box<PlanetToken>>, t2: Option<Box<PlanetToken>>,
    channel: Option<Box<Channel>>,
}
impl Drop for Link { fn drop(&mut self) { self.wipe() } }
const DEAD: u8 = 99;
const HANDSHAKE_US: u64 = 30_000_000;   // a handshake must finish within this time

pub(crate) fn valid_id(s: &str) -> bool { !s.is_empty() && s.chars().count() <= 128 && !s.contains(['|', '\n']) }
impl Link {
    fn new(key: &Key, me: &str, peer: &str, ini: bool, opt: LinkOptions) -> Result<Link> {
        if !valid_id(me) || !valid_id(peer) || me == peer { return Err(Error::Usage) }
        Ok(Link { k: key.clone(), me: me.into(), peer: peer.into(), ini, opt, n: 0, x: None, m1: String::new(), tb: 0, ta: 0, start: 0, mono: 0,
            rtt: None, peer_at: (0, 0), th: [0; 32], prk: [0; 32], hs_a: [0; 32], hs_b: [0; 32], t1: None, t2: None, channel: None })
    }
    pub fn connect(key: &Key, me: &str, peer: &str, opt: LinkOptions) -> Result<Link> { Self::new(key, me, peer, true, opt) }
    pub fn accept(key: &Key, me: &str, peer: &str, opt: LinkOptions) -> Result<Link> { Self::new(key, me, peer, false, opt) }
    /// The channel, once the handshake is complete.
    pub fn channel(&mut self) -> Option<&mut Channel> { self.channel.as_deref_mut() }
    /// Moving the channel leaves a copy of its keys in memory that is not wiped; keep the `Link` and use [`channel`](Self::channel) where that matters.
    pub fn into_channel(mut self) -> Option<Channel> { self.channel.take().map(|c| *c) }
    pub(crate) fn take_channel(&mut self) -> Option<Box<Channel>> { self.channel.take() }

    pub fn hello(&mut self, now: Now, rng: Rng) -> Result<Vec<u8>> {
        if !self.ini || self.n != 0 { return Err(Error::Usage) }
        let (x, nb) = (StaticSecret::from(rand::<32>(rng)), hex(&rand::<32>(rng)));
        self.tb = now.wall_ms;
        self.m1 = format!("1|{SUITE}|{}|{}|{nb}|{}|{}", self.peer, self.me, self.tb, hex(PublicKey::from(&x).as_bytes()));
        let g = tag(&self.k, self.tb, &nb, "link1", &hex(&sha256(&[self.m1.as_bytes()])))?;
        (self.x, self.start, self.mono, self.n) = (Some(x), now.mono_us, now.mono_us, 1);
        Ok(json_out(&self.m1, "tag", &g))
    }

    /// Feed one received message; returns the reply, or `None` when the handshake is complete.
    pub fn step(&mut self, msg: &[u8], now: Now, rng: Rng) -> Result<Option<Vec<u8>>> {
        if self.n == DEAD { return Err(Error::Dead) }
        if self.n > 0 && now.mono_us.saturating_sub(self.start) > HANDSHAKE_US { self.wipe(); self.n = DEAD; return Err(Error::Expired) }
        let msg = core::str::from_utf8(msg).map_err(|_| Error::Malformed);
        let r = match (self.ini, self.n) {
            (false, 0) => msg.and_then(|m| self.on1(m, now, rng)),
            (true, 1) => msg.and_then(|m| self.on2(m, now)),
            (false, 2) => msg.and_then(|m| self.on3(m, now)),
            (true, 3) => msg.and_then(|m| self.on4(m, now, rng)),
            (false, 4) => msg.and_then(|m| self.on5(m, now)),
            (true, 5) => msg.and_then(|m| self.on6(m, now)),
            _ => return Err(Error::Usage),
        };
        match &r {
            Ok(_) => { self.n = if self.channel.is_some() { 6 } else { self.n + 2 }; self.mono = now.mono_us }
            Err(_) => { self.wipe(); self.n = DEAD }
        }
        r
    }

    fn on1(&mut self, msg: &str, now: Now, rng: Rng) -> Result<Option<Vec<u8>>> {
        let (m1, g) = json_in(msg, "tag")?;
        let f: Vec<&str> = m1.split('|').collect();
        if f.len() != 7 { return Err(Error::Malformed) }
        if !verify_tag(&self.k, parse_t(f[5])?, f[4], &g, "link1", &hex(&sha256(&[m1.as_bytes()]))) { return Err(Error::Forged) }
        if f[0] != "1" || f[1] != SUITE || f[2] != self.me || f[3] != self.peer { return Err(Error::Identity) }
        let x = StaticSecret::from(rand::<32>(rng));
        let mut ss = dh(&x, f[6])?;
        // The wall clock is read once; a later clock correction cannot disturb the link.
        (self.ta, self.start, self.peer_at) = (now.wall_ms, now.mono_us, (now.wall_ms, now.mono_us));
        let m2 = format!("1|{}|{}|{}", hex(&rand::<32>(rng)), self.ta, hex(PublicKey::from(&x).as_bytes()));
        self.keys(&m1, &m2, &ss);
        ss.zeroize();
        let t1 = Box::new(PlanetToken::create(&self.k, &self.me, self.ta, rng));      // claim 9 (a)
        let b = self.seal(false, 2, &Zeroizing::new(t1.info()));
        self.t1 = Some(t1);
        Ok(Some(json_out(&m2, "box", &b)))
    }
    fn on2(&mut self, msg: &str, now: Now) -> Result<Option<Vec<u8>>> {
        let (m2, b) = json_in(msg, "box")?;
        let f: Vec<&str> = m2.split('|').collect();
        if f.len() != 4 || f[0] != "1" { return Err(Error::Malformed) }
        let mut ss = dh(self.x.as_ref().ok_or(Error::Usage)?, f[3])?;
        self.x = None;
        self.keys(&self.m1.clone(), &m2, &ss);
        ss.zeroize();
        let t1 = Box::new(PlanetToken::parse(&Zeroizing::new(self.unseal(false, 2, &b)?))?);
        if t1.p.t0 != parse_t(f[2])? { return Err(Error::Malformed) }
        self.sample(now, Some(t1.p.t0));
        let t2 = t1.p.t0;                                                       // the instant message 2 arrived
        let out = self.seal(true, 3, &format!("{t2}|{}", t1.predict(t2)));      // claim 9 (b)
        self.t1 = Some(t1);
        Ok(Some(out.into_bytes()))
    }
    fn on3(&mut self, msg: &str, now: Now) -> Result<Option<Vec<u8>>> {
        let m = self.unseal(true, 3, msg)?;
        check(&m, self.t1.as_deref(), self.ta.saturating_add(now.mono_us.saturating_sub(self.mono) / 1000 + 50))?;
        self.sample(now, None);
        Ok(Some(self.seal(false, 4, &format!("connect|{}", self.link_time(now))).into_bytes()))
    }
    fn on4(&mut self, msg: &str, now: Now, rng: Rng) -> Result<Option<Vec<u8>>> {
        let m = self.unseal(false, 4, msg)?;
        let t = parse_t(m.strip_prefix("connect|").ok_or(Error::Malformed)?)?;
        self.sample(now, Some(t));
        self.relay_check()?;
        let t2 = Box::new(PlanetToken::create(&self.k, &self.me, self.link_time(now), rng)); // claim 9 (c)
        let out = self.seal(true, 5, &Zeroizing::new(t2.info()));
        self.t2 = Some(t2);
        Ok(Some(out.into_bytes()))
    }
    fn on5(&mut self, msg: &str, now: Now) -> Result<Option<Vec<u8>>> {
        let tok = Box::new(PlanetToken::parse(&Zeroizing::new(self.unseal(true, 5, msg)?))?);
        self.sample(now, None);
        self.relay_check()?;
        let t2 = tok.p.t0.max(self.link_time(now));
        let out = self.seal(false, 6, &format!("{t2}|{}", tok.predict(t2)));
        self.t2 = Some(tok);
        self.finish(now);
        Ok(Some(out.into_bytes()))
    }
    fn on6(&mut self, msg: &str, now: Now) -> Result<Option<Vec<u8>>> {
        let m = self.unseal(false, 6, msg)?;
        check(&m, self.t2.as_deref(), self.link_time(now).saturating_add(self.rtt.unwrap_or(0) / 1000 + 50))?;
        self.finish(now);
        Ok(None)
    }

    /// The accepting side's clock: its own on that side, an estimate on the connecting side.
    fn link_time(&self, now: Now) -> u64 { self.peer_at.0.saturating_add(now.mono_us.saturating_sub(self.peer_at.1) / 1000) }
    /// Keep the shorter of two round trips: its midpoint estimate is wrong by at most rtt/2.
    fn sample(&mut self, now: Now, peer_t: Option<u64>) {
        let rtt = now.mono_us.saturating_sub(self.mono);
        if self.rtt.is_none_or(|r| rtt < r) {
            self.rtt = Some(rtt);
            if let Some(t) = peer_t { self.peer_at = (t, self.mono + rtt / 2) }
        }
    }
    fn relay_check(&self) -> Result<()> {
        match (self.opt.max_rtt_us, self.rtt) { (Some(m), Some(r)) if r > m => Err(Error::Relay), _ => Ok(()) }
    }
    fn expand(&self, label: &str, th: &[u8; 32]) -> [u8; 32] { hmac(&self.prk, &[label.as_bytes(), th, &[1]]) }
    fn keys(&mut self, m1: &str, m2: &str, ikm: &[u8; 32]) {
        self.th = sha256(&[m1.as_bytes(), b"\n", m2.as_bytes()]);
        self.prk = hmac(&self.k.mac(&format!("{LABEL}|link|{}", hex(&self.th))), &[ikm]);
        self.hs_a = self.expand("osf hs a>b", &self.th);
        self.hs_b = self.expand("osf hs b>a", &self.th);
    }
    fn seal(&self, from_b: bool, n: u8, s: &str) -> String {
        let mut iv = [0; 12]; iv[11] = n;
        hex(&gcm_seal(if from_b { &self.hs_b } else { &self.hs_a }, &iv, s.as_bytes(), &self.th))
    }
    fn unseal(&self, from_b: bool, n: u8, s: &str) -> Result<String> {
        let mut iv = [0; 12]; iv[11] = n;
        String::from_utf8(gcm_open(if from_b { &self.hs_b } else { &self.hs_a }, &iv, &unhex(s)?, &self.th)?).map_err(|_| Error::Malformed)
    }
    fn finish(&mut self, now: Now) {
        let (t1, t2) = (self.t1.take().expect("set"), self.t2.take().expect("set"));
        let th = sha256(&[&self.th, &sha256(&[Zeroizing::new(t1.info()).as_bytes()]), &sha256(&[Zeroizing::new(t2.info()).as_bytes()])]);
        let (ka, kb) = (self.expand("osf ch a>b", &th), self.expand("osf ch b>a", &th));
        let base_ms = self.link_time(now);
        let expires = t1.p.t0.min(t2.p.t0).saturating_add(self.opt.active_ms);
        let (tk, rk, tt, rt) = if self.ini { (kb, ka, t2, t1) } else { (ka, kb, t1, t2) };
        self.channel = Some(Box::new(Channel { tk, rk, tt, rt, base_ms, mono_us: now.mono_us, delta_ms: self.opt.delta_ms, expires,
            session: hex(&th[..8]), seq: 0, hi: None, bits: [0; 16], ini: self.ini }));
        self.wipe();
    }
    fn wipe(&mut self) { self.x = None; self.t1 = None; self.t2 = None; self.prk.zeroize(); self.hs_a.zeroize(); self.hs_b.zeroize() }
}

fn dh(x: &StaticSecret, peer_hex: &str) -> Result<[u8; 32]> {
    let p: [u8; 32] = unhex(peer_hex)?.try_into().map_err(|_| Error::Malformed)?;
    let ss = x.diffie_hellman(&PublicKey::from(p));
    if ss.was_contributory() { Ok(*ss.as_bytes()) } else { Err(Error::Malformed) }
}
fn check(m: &str, tok: Option<&PlanetToken>, latest: u64) -> Result<()> {
    let (t, h) = m.split_once('|').ok_or(Error::Malformed)?;
    let (t, tok) = (parse_t(t)?, tok.ok_or(Error::Usage)?);
    if t < tok.p.t0 || t > latest || !ct_eq(tok.predict(t).as_bytes(), h.as_bytes()) { return Err(Error::Prediction) }
    Ok(())
}

// The two JSON envelopes hold exactly two string members, so a tiny parser is enough.
fn json_out(m: &str, name: &str, v: &str) -> Vec<u8> { format!("{{\"m\":\"{}\",\"{name}\":\"{v}\"}}", json_quote(m)).into_bytes() }
pub(crate) fn json_quote(m: &str) -> String {
    let mut s = String::with_capacity(m.len() + 8);
    for c in m.chars() {
        match c { '"' | '\\' => { s.push('\\'); s.push(c) } c if c < ' ' => s.push_str(&format!("\\u{:04x}", c as u32)), c => s.push(c) }
    }
    s
}
fn json_in(s: &str, second: &str) -> Result<(String, String)> {
    let mut it = s.chars().peekable();
    let (mut m, mut v, mut first) = (None, None, true);
    let ws = |it: &mut core::iter::Peekable<core::str::Chars>| while it.next_if(|c| " \t\r\n".contains(*c)).is_some() {};
    let want = |it: &mut core::iter::Peekable<core::str::Chars>, c| { ws(it); if it.next() == Some(c) { Ok(()) } else { Err(Error::Malformed) } };
    want(&mut it, '{')?;
    loop {
        if !first { ws(&mut it); match it.next() { Some(',') => {} Some('}') => break, _ => return Err(Error::Malformed) } }
        first = false;
        want(&mut it, '"')?;
        let k = json_str(&mut it)?;
        want(&mut it, ':')?;
        want(&mut it, '"')?;
        let x = Some(json_str(&mut it)?);
        if k == "m" && m.is_none() { m = x } else if k == second && v.is_none() { v = x } else { return Err(Error::Malformed) }
    }
    ws(&mut it);
    if it.next().is_some() { return Err(Error::Malformed) }
    m.zip(v).ok_or(Error::Malformed)
}
pub(crate) fn json_str(it: &mut core::iter::Peekable<core::str::Chars>) -> Result<String> {
    let mut s = String::new();
    let hex4 = |it: &mut core::iter::Peekable<core::str::Chars>| (0..4).try_fold(0u32, |n, _| it.next().and_then(|c| c.to_digit(16)).map(|d| n << 4 | d)).ok_or(Error::Malformed);
    loop {
        match it.next().ok_or(Error::Malformed)? {
            '"' => return Ok(s),
            '\\' => s.push(match it.next().ok_or(Error::Malformed)? {
                c @ ('"' | '\\' | '/') => c, 'n' => '\n', 't' => '\t', 'r' => '\r', 'b' => '\u{8}', 'f' => '\u{c}',
                'u' => {
                    let mut c = hex4(it)?;
                    if (0xd800..0xdc00).contains(&c) {
                        if it.next() != Some('\\') || it.next() != Some('u') { return Err(Error::Malformed) }
                        let l = hex4(it)?;
                        if !(0xdc00..0xe000).contains(&l) { return Err(Error::Malformed) }
                        c = 0x10000 + ((c - 0xd800) << 10) + (l - 0xdc00);
                    }
                    char::from_u32(c).ok_or(Error::Malformed)?
                }
                _ => return Err(Error::Malformed),
            }),
            c if c < ' ' => return Err(Error::Malformed),
            c => s.push(c),
        }
    }
}
