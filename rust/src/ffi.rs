//! # osf-core
//!
//! OSF (Orbital State Function) for Rust, C and firmware.
//!
//! Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·

//! C ABI, declared in `include/osf.h`.
use crate::{now, os_random, Error, Key, Link, LinkOptions};
use core::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

const TOO_SMALL: i64 = -1;
const BAD_ARG: i64 = -2;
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
    guard(|| put(Key::generate(now(), &mut os_random).text().as_bytes(), out as *mut u8, cap, true))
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
        let o = LinkOptions { delta_ms, active_ms, max_rtt_us: (max_rtt_ms > 0).then(|| max_rtt_ms.saturating_mul(1000)) };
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
#[no_mangle]
pub extern "C" fn osf_version() -> *const c_char { concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char }
