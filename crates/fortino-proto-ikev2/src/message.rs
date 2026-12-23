//! The IKE header and the payload chain.
//!
//! A message is the 28-byte header followed by generic payloads, each naming the type of the
//! next. Encrypted messages carry one SK payload (type 46), always last, whose plaintext is a
//! chain of its own starting with the type the SK payload names; see [`crate::crypto`].

use crate::{Error, MAX_MESSAGE, MAX_PAYLOADS, Reader, Result, set_len16};

/// IKE header length.
pub const HEADER_LEN: usize = 28;
/// Generic payload header length.
pub const PAYLOAD_HEADER_LEN: usize = 4;
/// IKEv2 major and minor version.
const VERSION: u8 = 0x20;

/// Payload type numbers (RFC 7296 section 3.2).
pub mod pt {
    /// No next payload.
    pub const NONE: u8 = 0;
    /// Security association.
    pub const SA: u8 = 33;
    /// Key exchange.
    pub const KE: u8 = 34;
    /// Initiator identification.
    pub const IDI: u8 = 35;
    /// Responder identification.
    pub const IDR: u8 = 36;
    /// Certificate.
    pub const CERT: u8 = 37;
    /// Certificate request.
    pub const CERTREQ: u8 = 38;
    /// Authentication.
    pub const AUTH: u8 = 39;
    /// Nonce.
    pub const NONCE: u8 = 40;
    /// Notify.
    pub const NOTIFY: u8 = 41;
    /// Delete.
    pub const DELETE: u8 = 42;
    /// Vendor ID.
    pub const VENDOR: u8 = 43;
    /// Traffic selector, initiator.
    pub const TSI: u8 = 44;
    /// Traffic selector, responder.
    pub const TSR: u8 = 45;
    /// Encrypted and authenticated.
    pub const SK: u8 = 46;
    /// Configuration.
    pub const CP: u8 = 47;
    /// EAP.
    pub const EAP: u8 = 48;
    /// Encrypted fragment (RFC 7383).
    pub const SKF: u8 = 53;
}

/// Exchange types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    /// IKE_SA_INIT.
    SaInit,
    /// IKE_AUTH.
    Auth,
    /// CREATE_CHILD_SA.
    CreateChild,
    /// INFORMATIONAL.
    Informational,
}

impl Exchange {
    /// Wire value.
    pub fn value(self) -> u8 {
        match self {
            Exchange::SaInit => 34,
            Exchange::Auth => 35,
            Exchange::CreateChild => 36,
            Exchange::Informational => 37,
        }
    }

    fn from_value(v: u8) -> Result<Self> {
        Ok(match v {
            34 => Exchange::SaInit,
            35 => Exchange::Auth,
            36 => Exchange::CreateChild,
            37 => Exchange::Informational,
            _ => return Err(Error::Invalid("exchange type")),
        })
    }
}

/// Header flags.
pub mod flags {
    /// Sent by the original initiator of the IKE SA.
    pub const INITIATOR: u8 = 0x08;
    /// A response.
    pub const RESPONSE: u8 = 0x20;
}

/// The IKE header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Initiator's SPI.
    pub spi_i: u64,
    /// Responder's SPI; zero in the first message.
    pub spi_r: u64,
    /// Type of the first payload.
    pub next: u8,
    /// Exchange.
    pub exchange: Exchange,
    /// Flags ([`flags`]).
    pub flags: u8,
    /// Message ID.
    pub message_id: u32,
    /// Whole message length.
    pub length: u32,
}

impl Header {
    /// Parses the header and checks the length against `msg`.
    pub fn parse(msg: &[u8]) -> Result<Self> {
        if msg.len() > MAX_MESSAGE {
            return Err(Error::Length);
        }
        let mut r = Reader::new(msg);
        let spi_i = r.u64()?;
        let spi_r = r.u64()?;
        let next = r.u8()?;
        let version = r.u8()?;
        if version >> 4 != 2 {
            return Err(Error::Invalid("version"));
        }
        let exchange = Exchange::from_value(r.u8()?)?;
        let flags = r.u8()?;
        let message_id = r.u32()?;
        let length = r.u32()?;
        if usize::try_from(length).ok() != Some(msg.len()) {
            return Err(Error::Length);
        }
        Ok(Self {
            spi_i,
            spi_r,
            next,
            exchange,
            flags,
            message_id,
            length,
        })
    }

    /// Whether this is a response.
    pub fn is_response(&self) -> bool {
        self.flags & flags::RESPONSE != 0
    }

    /// Appends the header; the length is fixed up by [`finish`].
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.spi_i.to_be_bytes());
        out.extend_from_slice(&self.spi_r.to_be_bytes());
        out.push(self.next);
        out.push(VERSION);
        out.push(self.exchange.value());
        out.push(self.flags);
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
    }
}

/// Writes the total length into a finished message.
pub fn finish(msg: &mut [u8]) -> Result<()> {
    let n = u32::try_from(msg.len()).map_err(|_| Error::Length)?;
    if msg.len() > MAX_MESSAGE || msg.len() < HEADER_LEN {
        return Err(Error::Length);
    }
    msg[24..28].copy_from_slice(&n.to_be_bytes());
    Ok(())
}

/// One payload of a chain: its type, critical bit and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPayload<'a> {
    /// Payload type.
    pub kind: u8,
    /// The critical bit.
    pub critical: bool,
    /// The generic header's next-payload field. For an SK payload, the type of the first
    /// payload inside it.
    pub next: u8,
    /// Body, without the generic header.
    pub body: &'a [u8],
}

/// Splits a payload chain starting with type `first`. For an SK payload, the chain stops
/// there: its body holds the rest, and it must be last.
pub fn payloads(first: u8, buf: &[u8]) -> Result<Vec<RawPayload<'_>>> {
    let mut r = Reader::new(buf);
    let mut out = Vec::new();
    let mut kind = first;
    while kind != pt::NONE {
        if out.len() >= MAX_PAYLOADS {
            return Err(Error::TooMany("payloads"));
        }
        let next = r.u8()?;
        let critical = r.u8()? & 0x80 != 0;
        let len = usize::from(r.u16()?);
        let body = r.take(len.checked_sub(PAYLOAD_HEADER_LEN).ok_or(Error::Length)?)?;
        out.push(RawPayload {
            kind,
            critical,
            next,
            body,
        });
        if kind == pt::SK || kind == pt::SKF {
            if r.remaining() != 0 {
                return Err(Error::Invalid("payload after SK"));
            }
            return Ok(out);
        }
        kind = next;
    }
    if r.remaining() != 0 {
        return Err(Error::Length);
    }
    Ok(out)
}

/// Builds a payload chain. Each entry is a payload type and its body.
#[derive(Debug, Default)]
pub struct Chain {
    items: Vec<(u8, Vec<u8>)>,
}

impl Chain {
    /// An empty chain.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a payload.
    pub fn push(&mut self, kind: u8, body: Vec<u8>) -> &mut Self {
        self.items.push((kind, body));
        self
    }

    /// Type of the first payload.
    pub fn first(&self) -> u8 {
        self.items.first().map_or(pt::NONE, |(k, _)| *k)
    }

    /// Serializes the chain; the last payload's next is `last_next`.
    pub fn encode(&self, last_next: u8) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (i, (_, body)) in self.items.iter().enumerate() {
            let next = self.items.get(i + 1).map_or(last_next, |(k, _)| *k);
            out.push(next);
            out.push(0);
            let at = out.len();
            out.extend_from_slice(&[0, 0]);
            set_len16(&mut out, at, body.len() + PAYLOAD_HEADER_LEN)?;
            out.extend_from_slice(body);
        }
        if out.len() > MAX_MESSAGE {
            return Err(Error::Length);
        }
        Ok(out)
    }
}

/// A whole unencrypted message: header (length fixed up) plus the chain.
pub fn build_plain(mut h: Header, chain: &Chain) -> Result<Vec<u8>> {
    h.next = chain.first();
    let mut out = Vec::with_capacity(512);
    h.write(&mut out);
    out.extend(chain.encode(pt::NONE)?);
    finish(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut c = Chain::new();
        c.push(pt::NONCE, vec![1; 32]).push(pt::VENDOR, vec![2, 3]);
        let h = Header {
            spi_i: 7,
            spi_r: 0,
            next: 0,
            exchange: Exchange::SaInit,
            flags: flags::INITIATOR,
            message_id: 0,
            length: 0,
        };
        let m = build_plain(h, &c).unwrap();
        let h2 = Header::parse(&m).unwrap();
        assert_eq!(h2.spi_i, 7);
        assert_eq!(h2.next, pt::NONCE);
        let p = payloads(h2.next, &m[HEADER_LEN..]).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[1].body, [2, 3]);
        assert!(Header::parse(&m[..m.len() - 1]).is_err());
    }

    proptest::proptest! {
        #[test]
        fn never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..300)) {
            if let Ok(h) = Header::parse(&b) {
                let _ = payloads(h.next, &b[HEADER_LEN..]);
            }
            let _ = payloads(b.first().copied().unwrap_or(0), &b);
        }
    }
}
