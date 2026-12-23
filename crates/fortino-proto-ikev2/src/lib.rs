//! Sans-IO IKEv2 (RFC 7296) and ESP (RFC 4303, RFC 3948) for a remote-access client.
//!
//! Only what a FortiGate dial-up gateway needs from a client is here: AES-GCM for IKE and ESP
//! (RFC 5282, RFC 4106), HMAC-SHA-2 PRFs, MODP Diffie-Hellman groups 14 to 16 (RFC 3526),
//! configuration payloads, NAT traversal and EAP-MSCHAPv2 (RFC 2759, RFC 3079) for the user.
//! Every parser bounds what it reads from the network and never panics.

pub mod cp;
pub mod crypto;
pub mod dh;
pub mod eap;
pub mod esp;
pub mod ike;
pub mod message;
pub mod payload;
pub mod responder;
pub mod sa;

/// Largest IKE message accepted or built. Messages above the path MTU would need IKE
/// fragmentation, which isn't implemented; this bound is for memory only.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Most payloads in one message.
pub const MAX_PAYLOADS: usize = 64;

/// A malformed or unacceptable message. Carries no peer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than its fields say, or a length field out of range.
    #[error("truncated or inconsistent length")]
    Length,
    /// A field holds a value that isn't allowed here.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// Integrity check or decryption failed.
    #[error("integrity check failed")]
    Integrity,
    /// Too many elements.
    #[error("too many {0}")]
    TooMany(&'static str),
    /// A critical payload this implementation doesn't know.
    #[error("unsupported critical payload")]
    UnsupportedCritical,
}

/// Result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// A bounds-checked reader over a byte slice.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.buf)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.buf.len() {
            return Err(Error::Length);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }
}

/// Appends a big-endian length that must fit in 16 bits.
pub(crate) fn put_len16(out: &mut Vec<u8>, n: usize) -> Result<()> {
    let n = u16::try_from(n).map_err(|_| Error::Length)?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

/// Writes a 16-bit length at `at`.
pub(crate) fn set_len16(out: &mut [u8], at: usize, n: usize) -> Result<()> {
    let n = u16::try_from(n).map_err(|_| Error::Length)?;
    out.get_mut(at..at + 2)
        .ok_or(Error::Length)?
        .copy_from_slice(&n.to_be_bytes());
    Ok(())
}
