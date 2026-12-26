//! # osf-core
//!
//! OSF (Orbital State Function) for Rust, C and firmware.
//!
//! Rights: Winner Brothers Group · Applicant: LEE Junghoon · Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong ·

//! What is computed: see `spec/OSF.md`.
//!
//! ```
//! # #[cfg(feature = "std")] {
//! use osf_core as osf;
//! let key = osf::Key::generate(osf::now(), &mut osf::os_random);
//! let boxed = osf::encrypt(&key, b"hello", "", osf::now(), &mut osf::os_random);
//! assert_eq!(osf::decrypt(&key, &boxed, "").unwrap(), b"hello");
//! # }
//! ```
//!
//! Without the `std` feature the crate is `no_std` + `alloc`: pass your own clock and random generator.
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

mod core_;
mod file;
mod link;
mod meeting;
mod storage;
#[cfg(feature = "std")]
mod ffi;

pub use core_::*;
pub use file::*;
pub use link::*;
pub use meeting::*;
pub use storage::*;
