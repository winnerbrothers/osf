//! # osf-core
//!
//! OSF (Orbital State Function) for Rust, C and firmware.
//!
//! Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·

//! Meeting (spec section 10): two planets made for one act, gone when the act is done.
use crate::core_::*;
use crate::link::{Channel, Link, LinkOptions};
use alloc::{boxed::Box, string::{String, ToString}, vec::Vec};

const DATA: u8 = 0;
const ACT: u8 = 1;
const FINAL: u8 = 2;

#[derive(Clone, Copy, Debug)]
pub struct MeetingOptions {
    pub link: LinkOptions,
    /// The meeting ends when no valid message has arrived from the peer for this long. `None`: no limit.
    pub idle_ms: Option<u64>,
}
impl Default for MeetingOptions { fn default() -> Self { MeetingOptions { link: LinkOptions::default(), idle_ms: Some(60_000) } } }

/// One act between two parties. Each side makes a planet for it; both are forgotten when the act ends: with [`finish`](Self::finish)
/// on either side, with [`end`](Self::end), after the idle time or after the active time. Forged or damaged messages are refused and
/// do not end it, except during the handshake.
///
/// ```
/// # #[cfg(feature = "std")] {
/// use osf_core::*;
/// let (key, mut rng, o) = (Key::generate(now(), &mut os_random), os_random, MeetingOptions::default());
/// let mut phone = Meeting::request(&key, "phone", "door", "open", b"front", o).unwrap();
/// let mut door = Meeting::accept(&key, "door", "phone", &["open"], o).unwrap();
/// let (mut m, mut to_door) = (Some(phone.start(now(), &mut rng).unwrap()), true);
/// while let Some(x) = m {                                  // each device sends its messages over the network
///     m = if to_door { &mut door } else { &mut phone }.step(&x, now(), &mut rng).unwrap();
///     to_door = !to_door;
/// }
/// assert_eq!((door.act(), door.data()), ("open", &b"front"[..]));
/// let last = door.finish(b"opened", now()).unwrap();       // the door forgets both planets,
/// assert_eq!(phone.hear(&last, now()).unwrap(), b"opened"); // and so does the phone
/// assert!(!door.alive(now()) && !phone.alive(now()));
/// # }
/// ```
pub struct Meeting {
    // Boxed: moving them would leave a copy of the keys behind.
    link: Option<Box<Link>>, ch: Option<Box<Channel>>, allowed: Option<Vec<String>>, peer: String, act: String, data: Vec<u8>,
    idle_us: Option<u64>, heard: u64, ready: bool, planets: Option<[String; 2]>,
}

impl Meeting {
    /// The side that wants something done. `act` has 1 to 64 bytes.
    pub fn request(key: &Key, me: &str, peer: &str, act: &str, data: &[u8], o: MeetingOptions) -> Result<Meeting> {
        if act.is_empty() || act.len() > 64 { return Err(Error::Usage) }
        Ok(Self::new(Link::connect(key, me, peer, o.link)?, None, peer, act, data, o))
    }
    /// The side that does it, if the act is one of `allowed`.
    pub fn accept(key: &Key, me: &str, peer: &str, allowed: &[&str], o: MeetingOptions) -> Result<Meeting> {
        Ok(Self::new(Link::accept(key, me, peer, o.link)?, Some(allowed.iter().map(|a| a.to_string()).collect()), peer, "", b"", o))
    }
    fn new(link: Link, allowed: Option<Vec<String>>, peer: &str, act: &str, data: &[u8], o: MeetingOptions) -> Meeting {
        Meeting { link: Some(Box::new(link)), ch: None, allowed, peer: peer.into(), act: act.into(), data: data.into(), idle_us: o.idle_ms.map(|m| m.saturating_mul(1000)),
            heard: 0, ready: false, planets: None }
    }

    /// First message, on the requesting side.
    pub fn start(&mut self, now: Now, rng: Rng) -> Result<Vec<u8>> {
        if self.ch.is_some() { return Err(Error::Usage) }
        self.link.as_mut().ok_or(Error::Dead)?.hello(now, rng)
    }
    /// Feed one received message; returns the next one for the peer, or `None` when there is nothing to send. Then [`ready`](Self::ready) is true.
    pub fn step(&mut self, msg: &[u8], now: Now, rng: Rng) -> Result<Option<Vec<u8>>> {
        if self.ready { return Err(if self.alive(now) { Error::Usage } else { Error::Dead }) }
        if self.ch.is_some() { return self.on_act(msg, now) }
        let link = self.link.as_mut().ok_or(Error::Dead)?;
        let out = match link.step(msg, now, rng) {
            Err(Error::Usage) => return Err(Error::Usage),
            Err(e) => { self.end(); return Err(e) }
            Ok(out) => out,
        };
        if link.channel().is_none() { return Ok(out) }
        self.ch = link.take_channel();
        self.link = None;
        self.heard = now.mono_us;
        let ch = self.ch.as_mut().ok_or(Error::Dead)?;
        self.planets = Some(ch.planets().map(String::from));
        if self.allowed.is_some() { return Ok(out) }
        let head = [self.act.len() as u8];
        let out = ch.seal(ACT, &[&head[..], self.act.as_bytes(), &self.data].concat(), now);
        if out.is_ok() { self.ready = true } else { self.end() }      // the active time is already over
        out.map(Some)
    }
    fn on_act(&mut self, msg: &[u8], now: Now) -> Result<Option<Vec<u8>>> {
        let (kind, d) = self.open_channel(now)?.open(msg, now)?;
        let n = d.first().map_or(0, |n| *n as usize);
        let act = d.get(1..1 + n).and_then(|a| core::str::from_utf8(a).ok()).filter(|_| kind == ACT && (1..=64).contains(&n));
        let e = match (act, &self.allowed) {
            (Some(a), Some(l)) if l.iter().any(|x| x == a) => {
                (self.act, self.data, self.ready, self.heard) = (a.into(), d[1 + n..].into(), true, now.mono_us);
                return Ok(None);
            }
            (Some(_), _) => Error::NotAllowed,
            _ => Error::Malformed,
        };
        self.end();
        Err(e)
    }

    /// The planets have met, the peer is who it should be, and the act is allowed: it can be carried out now.
    pub fn ready(&self) -> bool { self.ready }
    /// What is asked for; on the accepting side known when `ready`.
    pub fn act(&self) -> &str { &self.act }
    pub fn data(&self) -> &[u8] { &self.data }
    /// Name of the other side, as given to `request` or `accept`.
    pub fn peer(&self) -> &str { &self.peer }
    /// Addresses of the accepting and the requesting side's planet, once they have met.
    pub fn planets(&self) -> Option<&[String; 2]> { self.planets.as_ref() }

    pub fn say(&mut self, data: &[u8], now: Now) -> Result<Vec<u8>> { self.working(now)?.seal(DATA, data, now) }
    /// Data from the peer. After the peer's `finish` the planets are gone and `alive` is false.
    pub fn hear(&mut self, msg: &[u8], now: Now) -> Result<Vec<u8>> {
        let (kind, d) = self.working(now)?.open(msg, now)?;
        self.heard = now.mono_us;
        if kind != DATA && kind != FINAL { return Err(Error::Malformed) }
        if kind == FINAL { self.end() }
        Ok(d)
    }
    /// Last message of the act. This side's planets are gone at once, the peer's when the message arrives.
    pub fn finish(&mut self, data: &[u8], now: Now) -> Result<Vec<u8>> {
        let out = self.working(now)?.seal(FINAL, data, now)?;
        self.end();
        Ok(out)
    }
    /// Forget both planets and all keys; they are wiped from memory.
    pub fn end(&mut self) { self.link = None; self.ch = None }
    /// The planets have met and still exist; false during the handshake. Checks the idle and the active time; call it now and then on a device that only waits.
    pub fn alive(&mut self, now: Now) -> bool {
        let over = self.ch.as_ref().is_some_and(|c| c.over(now) || self.idle_us.is_some_and(|i| now.mono_us.saturating_sub(self.heard) > i));
        if over { self.end() }
        self.ch.is_some()
    }
    fn open_channel(&mut self, now: Now) -> Result<&mut Channel> {
        if !self.alive(now) { return Err(Error::Dead) }
        self.ch.as_deref_mut().ok_or(Error::Dead)
    }
    fn working(&mut self, now: Now) -> Result<&mut Channel> {
        if !self.ready && (self.link.is_some() || self.ch.is_some()) { return Err(Error::Usage) }
        self.open_channel(now)
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    /// The memory of an ended meeting holds none of its keys.
    #[test]
    fn end_leaves_no_keys() {
        let bytes = |m: &Meeting| unsafe { core::slice::from_raw_parts(m as *const Meeting as *const core::mem::MaybeUninit<u8>, core::mem::size_of::<Meeting>()) }
            .iter().map(|b| unsafe { core::ptr::read_volatile(b.as_ptr()) }).collect::<Vec<u8>>();
        let (now, rng) = (crate::now, &mut crate::os_random);
        let k = Key::generate(now(), rng);
        let mut a = Meeting::accept(&k, "door", "phone", &["open"], Default::default()).unwrap();
        let mut b = Meeting::request(&k, "phone", "door", "open", b"", Default::default()).unwrap();
        let (mut m, mut on_a) = (Some(b.start(now(), rng).unwrap()), true);
        while let Some(x) = m { m = if on_a { a.step(&x, now(), rng) } else { b.step(&x, now(), rng) }.unwrap(); on_a = !on_a }
        for x in [&mut a, &mut b] {
            let keys = x.ch.as_ref().unwrap().secrets();
            x.end();
            let all = bytes(x);
            for k in keys { assert!(!all.windows(8).any(|w| k.windows(8).any(|v| v == w)), "a key is still there") }
        }
    }
}
