//! Files: 64 KiB chunks, each with its own tag. Spec §6. The caller does the reading and writing.
use crate::core_::*;
use alloc::{format, vec::Vec};
use zeroize::Zeroizing;

/// Bytes of data in every chunk but the last, which may be shorter.
pub const FILE_CHUNK: usize = 1 << 16;
/// Bytes in front of the first chunk of an encrypted file.
pub const FILE_HEAD: usize = 32;
const MAGIC: &[u8; 8] = b"OSFFILE\n";

/// Encrypts or decrypts one file of any size, chunk by chunk. After a `fork` only one of the two processes may go on with it:
/// different data under the same key and counter would be revealed.
///
/// ```
/// # #[cfg(feature = "std")] {
/// use osf_core::*;
/// let key = Key::generate(now(), &mut os_random);
/// let mut f = FileCipher::encrypt(&key, now(), &mut os_random);
/// let mut file = f.head().to_vec();
/// file.extend(f.chunk(b"a letter", true).unwrap());
///
/// let mut f = FileCipher::decrypt(&key, &file[..FILE_HEAD]).unwrap();
/// assert_eq!(f.chunk(&file[FILE_HEAD..], true).unwrap(), b"a letter");
/// # }
/// ```
pub struct FileCipher { k: Zeroizing<[u8; 32]>, head: [u8; FILE_HEAD], i: u64, enc: bool, done: bool }

impl FileCipher {
    pub fn encrypt(key: &Key, now: Now, rng: Rng) -> FileCipher {
        let mut head = [0; FILE_HEAD];
        head[..8].copy_from_slice(MAGIC);
        head[8..16].copy_from_slice(&now.wall_ms.min(MAX_T).to_be_bytes());
        rng(&mut head[16..]);
        Self::new(key, head, true)
    }
    /// `head`: the first [`FILE_HEAD`] bytes of the file.
    pub fn decrypt(key: &Key, head: &[u8]) -> Result<FileCipher> {
        let head: [u8; FILE_HEAD] = head.try_into().map_err(|_| Error::Malformed)?;
        if &head[..8] != MAGIC || time(&head) > MAX_T { return Err(Error::Malformed) }
        Ok(Self::new(key, head, false))
    }
    fn new(key: &Key, head: [u8; FILE_HEAD], enc: bool) -> FileCipher {
        let k = Zeroizing::new(hmac(&*Zeroizing::new(key.state_key(time(&head))), &[format!("{LABEL}|file|{}", hex(&head[16..])).as_bytes()]));
        FileCipher { k, head, i: 0, enc, done: false }
    }
    /// Write this before the first chunk.
    pub fn head(&self) -> &[u8; FILE_HEAD] { &self.head }
    /// The next chunk: [`FILE_CHUNK`] bytes, 16 more when decrypting, and `last` for the one that ends the file, which may be shorter.
    /// Read ahead to know which one is the last, and do not take a read error for the end; an empty chunk is allowed only for an empty file. When decrypting, only the
    /// success of the last chunk proves that the file is complete. After an error the rest is refused.
    pub fn chunk(&mut self, data: &[u8], last: bool) -> Result<Vec<u8>> {
        let full = FILE_CHUNK + if self.enc { 0 } else { 16 };
        if self.done || data.len() > full || !last && data.len() != full || self.enc && data.is_empty() && self.i > 0 { return Err(Error::Usage) }
        let mut iv = [0; 12];
        iv[3..11].copy_from_slice(&self.i.to_be_bytes());
        iv[11] = last as u8;
        let r = if self.enc { Ok(gcm_seal(&self.k, &iv, data, &self.head)) } else { gcm_open(&self.k, &iv, data, &self.head) };
        (self.i, self.done) = (self.i + 1, last || r.is_err());
        r
    }
    #[cfg(feature = "std")]
    pub(crate) fn result_len(&self, len: usize) -> usize { if self.enc { len + 16 } else { len.saturating_sub(16) } }
}
fn time(head: &[u8; FILE_HEAD]) -> u64 { u64::from_be_bytes(head[8..16].try_into().unwrap()) }
