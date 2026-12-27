//! # osf-core
//!
//! OSF (Orbital State Function) for Rust, C and firmware.
//!
//! Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·

//! C ABI, declared in `include/osf.h`.
use crate::{now, os_random, Error, FileCipher, Key, Link, LinkOptions, Meeting, MeetingOptions, StoragePlanet, Visitor, FILE_HEAD, PIECE};
use core::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

const TOO_SMALL: i64 = -1;
const BAD_ARG: i64 = -2;
/// A time in milliseconds. -1 in C is the largest number here and would switch a limit off.
fn span(ms: u64) -> Result<u64, E> { if ms <= crate::MAX_T { Ok(ms) } else { Err(E(BAD_ARG)) } }
fn link_options(delta_ms: u64, active_ms: u64, max_rtt_ms: u64) -> Result<LinkOptions, E> {
    Ok(LinkOptions { delta_ms: span(delta_ms)?, active_ms: span(active_ms)?, max_rtt_us: Some(span(max_rtt_ms)?).filter(|m| *m > 0).map(|m| m.saturating_mul(1000)) })
}
const INTERNAL: i64 = -3;

struct E(i64);
impl From<Error> for E { fn from(e: Error) -> E { E(e as i32 as i64) } }
type R = Result<i64, E>;

fn guard(f: impl FnOnce() -> R) -> i64 {
    match catch_unwind(AssertUnwindSafe(f)) { Ok(Ok(n)) => n, Ok(Err(E(e))) => e, Err(_) => INTERNAL }
}
unsafe fn s<'a>(p: *const c_char) -> Result<&'a str, E> {
    if p.is_null() { return Err(E(BAD_ARG)) }
    CStr::from_ptr(p).to_str().map_err(|_| E(BAD_ARG))
}
unsafe fn bytes<'a>(p: *const u8, n: usize) -> Result<&'a [u8], E> {
    if n == 0 { return Ok(&[]) }
    if p.is_null() || n > isize::MAX as usize { return Err(E(BAD_ARG)) }
    Ok(core::slice::from_raw_parts(p, n))
}
unsafe fn put(d: &[u8], out: *mut u8, cap: usize, nul: bool) -> R {
    if out.is_null() { return Err(E(BAD_ARG)) }
    if d.len() + nul as usize > cap { return Err(E(TOO_SMALL)) }
    core::ptr::copy_nonoverlapping(d.as_ptr(), out, d.len());
    if nul { *out.add(d.len()) = 0 }
    Ok(d.len() as i64)
}

/// # Safety
/// For all functions: strings are NUL-terminated, buffers have the stated length, and nothing overlaps.
#[no_mangle]
pub unsafe extern "C" fn osf_new_key(out: *mut c_char, cap: usize) -> i64 {
    guard(|| put(zeroize::Zeroizing::new(Key::generate(now(), &mut os_random).text()).as_bytes(), out as *mut u8, cap, true))
}
/// # Safety
/// See [`osf_new_key`].
#[no_mangle]
pub unsafe extern "C" fn osf_tag(key: *const c_char, t: u64, nonce: *const c_char, domain: *const c_char, aad: *const c_char, out: *mut c_char, cap: usize) -> i64 {
    guard(|| put(crate::tag(&Key::parse(s(key)?)?, t, s(nonce)?, s(domain)?, s(aad)?)?.as_bytes(), out as *mut u8, cap, true))
}
/// # Safety
/// See [`osf_new_key`].
#[no_mangle]
pub unsafe extern "C" fn osf_sign(key: *const c_char, data: *const u8, len: usize, purpose: *const c_char, out: *mut c_char, cap: usize) -> i64 {
    guard(|| put(crate::sign(&Key::parse(s(key)?)?, bytes(data, len)?, s(purpose)?, now(), &mut os_random)?.as_bytes(), out as *mut u8, cap, true))
}
/// # Safety
/// See [`osf_new_key`].
#[no_mangle]
pub unsafe extern "C" fn osf_verify(key: *const c_char, data: *const u8, len: usize, token: *const c_char, purpose: *const c_char, max_age_ms: i64) -> i64 {
    guard(|| Ok(crate::verify(&Key::parse(s(key)?)?, bytes(data, len)?, s(token)?, s(purpose)?, u64::try_from(max_age_ms).ok(), now()) as i64))
}
/// # Safety
/// See [`osf_new_key`].
#[no_mangle]
pub unsafe extern "C" fn osf_encrypt(key: *const c_char, data: *const u8, len: usize, aad: *const c_char, out: *mut c_char, cap: usize) -> i64 {
    guard(|| put(crate::encrypt(&Key::parse(s(key)?)?, bytes(data, len)?, s(aad)?, now(), &mut os_random).as_bytes(), out as *mut u8, cap, true))
}
/// # Safety
/// See [`osf_new_key`].
#[no_mangle]
pub unsafe extern "C" fn osf_decrypt(key: *const c_char, boxed: *const c_char, aad: *const c_char, out: *mut u8, cap: usize) -> i64 {
    guard(|| put(&crate::decrypt(&Key::parse(s(key)?)?, s(boxed)?, s(aad)?)?, out, cap, false))
}
/// # Safety
/// See [`osf_new_key`]. Free the result with [`osf_link_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_link_new(connect: i32, key: *const c_char, me: *const c_char, peer: *const c_char, delta_ms: u64, active_ms: u64, max_rtt_ms: u64) -> *mut Link {
    let mut l = None;
    guard(|| {
        let o = link_options(delta_ms, active_ms, max_rtt_ms)?;
        let k = Key::parse(s(key)?)?;
        l = Some(if connect != 0 { Link::connect(&k, s(me)?, s(peer)?, o)? } else { Link::accept(&k, s(me)?, s(peer)?, o)? });
        Ok(0)
    });
    l.map_or(core::ptr::null_mut(), |l| Box::into_raw(Box::new(l)))
}
/// # Safety
/// `l` comes from [`osf_link_new`] and is used by one thread at a time.
#[no_mangle]
pub unsafe extern "C" fn osf_link_hello(l: *mut Link, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < OSF_MSG_MAX { return Err(E(TOO_SMALL)) }          // checked first: a retry must stay possible
        put(&l.as_mut().ok_or(E(BAD_ARG))?.hello(now(), &mut os_random)?, out, cap, false)
    })
}
const OSF_MSG_MAX: usize = 2048;
/// # Safety
/// See [`osf_link_hello`].
#[no_mangle]
pub unsafe extern "C" fn osf_link_step(l: *mut Link, msg: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < OSF_MSG_MAX { return Err(E(TOO_SMALL)) }
        match l.as_mut().ok_or(E(BAD_ARG))?.step(bytes(msg, len)?, now(), &mut os_random)? { Some(m) => put(&m, out, cap, false), None => Ok(0) }
    })
}
/// # Safety
/// See [`osf_link_hello`].
#[no_mangle]
pub unsafe extern "C" fn osf_link_is_open(l: *mut Link) -> i32 { l.as_mut().is_some_and(|l| l.channel().is_some()) as i32 }
/// # Safety
/// See [`osf_link_hello`].
#[no_mangle]
pub unsafe extern "C" fn osf_link_seal(l: *mut Link, kind: u8, data: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        let d = bytes(data, len)?;
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < len.saturating_add(34) { return Err(E(TOO_SMALL)) }
        put(&l.as_mut().and_then(|l| l.channel()).ok_or(E(BAD_ARG))?.seal(kind, d, now())?, out, cap, false)
    })
}
/// # Safety
/// See [`osf_link_hello`]. `kind` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn osf_link_open(l: *mut Link, frame: *const u8, len: usize, kind: *mut u8, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        let f = bytes(frame, len)?;
        if out.is_null() || cap < len.saturating_sub(34) { return Err(E(if out.is_null() { BAD_ARG } else { TOO_SMALL })) }
        let (t, d) = l.as_mut().and_then(|l| l.channel()).ok_or(E(BAD_ARG))?.open(f, now())?;
        if !kind.is_null() { *kind = t }
        put(&d, out, cap, false)
    })
}
/// # Safety
/// `l` is NULL or comes from [`osf_link_new`], and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn osf_link_free(l: *mut Link) { if !l.is_null() { drop(Box::from_raw(l)) } }

unsafe fn boxed<T>(f: impl FnOnce() -> Result<T, E>) -> *mut T {
    let mut v = None;
    guard(|| { v = Some(f()?); Ok(0) });
    v.map_or(core::ptr::null_mut(), |v| Box::into_raw(Box::new(v)))
}
fn meeting_options(delta_ms: u64, active_ms: u64, max_rtt_ms: u64, idle_ms: u64) -> Result<MeetingOptions, E> {
    Ok(MeetingOptions { link: link_options(delta_ms, active_ms, max_rtt_ms)?, idle_ms: Some(span(idle_ms)?).filter(|m| *m > 0) })
}
/// # Safety
/// See [`osf_new_key`]. Free the result with [`osf_meeting_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_request(key: *const c_char, me: *const c_char, peer: *const c_char, act: *const c_char, data: *const u8, len: usize,
    delta_ms: u64, active_ms: u64, max_rtt_ms: u64, idle_ms: u64) -> *mut Meeting {
    boxed(|| Ok(Meeting::request(&Key::parse(s(key)?)?, s(me)?, s(peer)?, s(act)?, bytes(data, len)?, meeting_options(delta_ms, active_ms, max_rtt_ms, idle_ms)?)?))
}
/// # Safety
/// See [`osf_new_key`]. `allowed` has `count` strings. Free the result with [`osf_meeting_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_accept(key: *const c_char, me: *const c_char, peer: *const c_char, allowed: *const *const c_char, count: usize,
    delta_ms: u64, active_ms: u64, max_rtt_ms: u64, idle_ms: u64) -> *mut Meeting {
    boxed(|| {
        if allowed.is_null() && count > 0 { return Err(E(BAD_ARG)) }
        let acts = (0..count).map(|i| s(*allowed.add(i))).collect::<Result<Vec<_>, _>>()?;
        Ok(Meeting::accept(&Key::parse(s(key)?)?, s(me)?, s(peer)?, &acts, meeting_options(delta_ms, active_ms, max_rtt_ms, idle_ms)?)?)
    })
}
unsafe fn met<'a>(m: *mut Meeting) -> Result<&'a mut Meeting, E> { m.as_mut().ok_or(E(BAD_ARG)) }
/// Room for the largest message that `start` or `step` can produce: a handshake message, or the act with its data.
fn step_size(m: &Meeting) -> usize { OSF_MSG_MAX.max(35 + m.act().len() + m.data().len()) }
/// # Safety
/// `m` comes from [`osf_meeting_request`] or [`osf_meeting_accept`] and is used by one thread at a time.
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_start(m: *mut Meeting, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        let m = met(m)?;
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < step_size(m) { return Err(E(TOO_SMALL)) }
        put(&m.start(now(), &mut os_random)?, out, cap, false)
    })
}
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_step(m: *mut Meeting, msg: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        let m = met(m)?;
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < step_size(m) { return Err(E(TOO_SMALL)) }
        match m.step(bytes(msg, len)?, now(), &mut os_random)? { Some(r) => put(&r, out, cap, false), None => Ok(0) }
    })
}
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_ready(m: *mut Meeting) -> i32 { m.as_ref().is_some_and(|m| m.ready()) as i32 }
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_alive(m: *mut Meeting) -> i32 { m.as_mut().is_some_and(|m| m.alive(now())) as i32 }
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_act(m: *mut Meeting, out: *mut c_char, cap: usize) -> i64 { guard(|| put(met(m)?.act().as_bytes(), out as *mut u8, cap, true)) }
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_data(m: *mut Meeting, out: *mut u8, cap: usize) -> i64 { guard(|| put(met(m)?.data(), out, cap, false)) }
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_planets(m: *mut Meeting, out: *mut c_char, cap: usize) -> i64 {
    guard(|| put(met(m)?.planets().ok_or(E(Error::Usage as i32 as i64))?.join(",").as_bytes(), out as *mut u8, cap, true))
}
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_say(m: *mut Meeting, data: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| { let d = room(data, len, out, cap)?; put(&met(m)?.say(d, now())?, out, cap, false) })
}
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_finish(m: *mut Meeting, data: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| { let d = room(data, len, out, cap)?; put(&met(m)?.finish(d, now())?, out, cap, false) })
}
/// Checked before anything is sealed: a message that does not fit must not end the act or use up a number.
unsafe fn room<'a>(data: *const u8, len: usize, out: *mut u8, cap: usize) -> Result<&'a [u8], E> {
    if out.is_null() { return Err(E(BAD_ARG)) }
    if cap < len.saturating_add(34) { return Err(E(TOO_SMALL)) }
    bytes(data, len)
}
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_hear(m: *mut Meeting, msg: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        let f = bytes(msg, len)?;
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < len.saturating_sub(34) { return Err(E(TOO_SMALL)) }
        put(&met(m)?.hear(f, now())?, out, cap, false)
    })
}
/// # Safety
/// See [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_end(m: *mut Meeting) { if let Some(m) = m.as_mut() { m.end() } }
/// # Safety
/// `m` is NULL or comes from [`osf_meeting_request`] or [`osf_meeting_accept`], and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn osf_meeting_free(m: *mut Meeting) { if !m.is_null() { drop(Box::from_raw(m)) } }

/// # Safety
/// See [`osf_new_key`]. `head` points to [`FILE_HEAD`] writable bytes. Free the result with [`osf_file_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_file_encrypt(key: *const c_char, head: *mut u8) -> *mut FileCipher {
    boxed(|| {
        if head.is_null() { return Err(E(BAD_ARG)) }
        let f = FileCipher::encrypt(&Key::parse(s(key)?)?, now(), &mut os_random);
        core::ptr::copy_nonoverlapping(f.head().as_ptr(), head, FILE_HEAD);
        Ok(f)
    })
}
/// # Safety
/// See [`osf_new_key`]. `head` points to [`FILE_HEAD`] readable bytes. Free the result with [`osf_file_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_file_decrypt(key: *const c_char, head: *const u8) -> *mut FileCipher {
    boxed(|| Ok(FileCipher::decrypt(&Key::parse(s(key)?)?, bytes(head, FILE_HEAD)?)?))
}
/// # Safety
/// `f` comes from [`osf_file_encrypt`] or [`osf_file_decrypt`] and is used by one thread at a time; `data` points to `len` readable and
/// `out` to `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn osf_file_chunk(f: *mut FileCipher, data: *const u8, len: usize, last: i32, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        let (f, d) = (f.as_mut().ok_or(E(BAD_ARG))?, bytes(data, len)?);
        if out.is_null() { return Err(E(BAD_ARG)) }
        if len <= crate::FILE_CHUNK + 16 && cap < f.result_len(len) { return Err(E(TOO_SMALL)) }       // checked first: a retry must stay possible
        put(&f.chunk(d, last != 0)?, out, cap, false)
    })
}
/// # Safety
/// `f` is NULL or comes from [`osf_file_encrypt`] or [`osf_file_decrypt`], and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn osf_file_free(f: *mut FileCipher) { if !f.is_null() { drop(Box::from_raw(f)) } }

/// # Safety
/// See [`osf_new_key`]. Free the result with [`osf_storage_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_storage_new(size: u64, life_ms: u64, recipient: *const c_char) -> *mut StoragePlanet {
    boxed(|| Ok(StoragePlanet::new(size, life_ms, s(recipient)?, now(), &mut os_random)?))
}
/// # Safety
/// See [`osf_new_key`]. Free the result with [`osf_storage_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_storage_load(key: *const c_char, text: *const c_char) -> *mut StoragePlanet {
    boxed(|| Ok(StoragePlanet::load(&Key::parse(s(key)?)?, s(text)?, now())?))
}
unsafe fn planet<'a>(p: *mut StoragePlanet) -> Result<&'a mut StoragePlanet, E> { p.as_mut().ok_or(E(BAD_ARG)) }
/// # Safety
/// `p` comes from [`osf_storage_new`] or [`osf_storage_load`] and is used by one thread at a time.
#[no_mangle]
pub unsafe extern "C" fn osf_storage_save(p: *mut StoragePlanet, key: *const c_char, out: *mut c_char, cap: usize) -> i64 {
    guard(|| put(planet(p)?.save(&Key::parse(s(key)?)?, now(), &mut os_random)?.as_bytes(), out as *mut u8, cap, true))
}
/// # Safety
/// See [`osf_storage_save`].
#[no_mangle]
pub unsafe extern "C" fn osf_storage_head(p: *mut StoragePlanet, out: *mut u8, cap: usize) -> i64 { guard(|| put(&planet(p)?.head(), out, cap, false)) }
/// # Safety
/// See [`osf_storage_save`].
#[no_mangle]
pub unsafe extern "C" fn osf_storage_pack(p: *mut StoragePlanet, data: *const u8, len: usize, last: i32, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        let d = bytes(data, len)?;
        if out.is_null() { return Err(E(BAD_ARG)) }
        if len <= PIECE && cap < len + 16 { return Err(E(TOO_SMALL)) }        // checked first: a retry must stay possible
        put(&planet(p)?.pack_piece(d, last != 0, now())?, out, cap, false)
    })
}
/// # Safety
/// See [`osf_storage_save`] and [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_storage_answer(p: *mut StoragePlanet, m: *mut Meeting, msg: *const u8, len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < 32 + 34 { return Err(E(TOO_SMALL)) }
        put(&planet(p)?.answer(met(m)?, bytes(msg, len)?, now())?, out, cap, false)
    })
}
/// # Safety
/// See [`osf_storage_save`].
#[no_mangle]
pub unsafe extern "C" fn osf_storage_alive(p: *mut StoragePlanet) -> i32 { p.as_mut().is_some_and(|p| p.alive(now())) as i32 }
/// # Safety
/// See [`osf_storage_save`].
#[no_mangle]
pub unsafe extern "C" fn osf_storage_end(p: *mut StoragePlanet) { if let Some(p) = p.as_mut() { p.end() } }
/// # Safety
/// `p` is NULL or comes from [`osf_storage_new`] or [`osf_storage_load`], and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn osf_storage_free(p: *mut StoragePlanet) { if !p.is_null() { drop(Box::from_raw(p)) } }

/// # Safety
/// See [`osf_new_key`]. Free the result with [`osf_visitor_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_visitor_open(head: *const u8, len: usize, file_size: u64) -> *mut Visitor { boxed(|| Ok(Visitor::open(bytes(head, len)?, file_size)?)) }
unsafe fn visitor<'a>(v: *const Visitor) -> Result<&'a Visitor, E> { v.as_ref().ok_or(E(BAD_ARG)) }
/// # Safety
/// `v` comes from [`osf_visitor_open`]; for the strings see [`osf_new_key`]. Free the result with [`osf_meeting_free`].
#[no_mangle]
pub unsafe extern "C" fn osf_visitor_meeting(v: *const Visitor, key: *const c_char, me: *const c_char, owner: *const c_char,
    delta_ms: u64, active_ms: u64, max_rtt_ms: u64, idle_ms: u64) -> *mut Meeting {
    boxed(|| Ok(visitor(v)?.meeting(&Key::parse(s(key)?)?, s(me)?, s(owner)?, meeting_options(delta_ms, active_ms, max_rtt_ms, idle_ms)?)?))
}
/// # Safety
/// See [`osf_visitor_meeting`].
#[no_mangle]
pub unsafe extern "C" fn osf_visitor_pieces(v: *const Visitor) -> i64 { guard(|| Ok(visitor(v)?.pieces() as i64)) }
/// # Safety
/// See [`osf_visitor_meeting`] and [`osf_meeting_start`].
#[no_mangle]
pub unsafe extern "C" fn osf_visitor_ask(v: *const Visitor, m: *mut Meeting, i: u64, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < 8 + 34 { return Err(E(TOO_SMALL)) }
        put(&visitor(v)?.ask(met(m)?, i, now())?, out, cap, false)
    })
}
/// # Safety
/// See [`osf_visitor_ask`].
#[no_mangle]
pub unsafe extern "C" fn osf_visitor_read(v: *const Visitor, m: *mut Meeting, i: u64, reply: *const u8, reply_len: usize, sealed: *const u8, sealed_len: usize, out: *mut u8, cap: usize) -> i64 {
    guard(|| {
        if out.is_null() { return Err(E(BAD_ARG)) }
        if cap < sealed_len.saturating_sub(16) { return Err(E(TOO_SMALL)) }
        put(&visitor(v)?.read(met(m)?, i, bytes(reply, reply_len)?, bytes(sealed, sealed_len)?, now())?, out, cap, false)
    })
}
/// # Safety
/// `v` is NULL or comes from [`osf_visitor_open`], and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn osf_visitor_free(v: *mut Visitor) { if !v.is_null() { drop(Box::from_raw(v)) } }

#[no_mangle]
pub extern "C" fn osf_version() -> *const c_char { concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char }
