//! Security association payloads: proposals and transforms (RFC 7296 section 3.3).

use crate::{Error, Reader, Result, put_len16, set_len16};

/// Most proposals in one SA payload.
const MAX_PROPOSALS: usize = 32;
/// Most transforms in one proposal.
const MAX_TRANSFORMS: usize = 64;

/// Protocol IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// The IKE SA itself.
    Ike,
    /// ESP.
    Esp,
}

impl Protocol {
    /// Wire value.
    pub fn value(self) -> u8 {
        match self {
            Protocol::Ike => 1,
            Protocol::Esp => 3,
        }
    }

    /// From the wire value.
    pub fn from_value(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Protocol::Ike),
            3 => Ok(Protocol::Esp),
            _ => Err(Error::Invalid("protocol")),
        }
    }
}

/// Transform types.
pub mod tt {
    /// Encryption.
    pub const ENCR: u8 = 1;
    /// Pseudo-random function.
    pub const PRF: u8 = 2;
    /// Integrity.
    pub const INTEG: u8 = 3;
    /// Diffie-Hellman group.
    pub const DH: u8 = 4;
    /// Extended sequence numbers.
    pub const ESN: u8 = 5;
}

/// Transform IDs this implementation uses.
pub mod id {
    /// AES-GCM with a 16-octet ICV (RFC 5282, RFC 4106).
    pub const ENCR_AES_GCM_16: u16 = 20;
    /// PRF_HMAC_SHA2_256.
    pub const PRF_HMAC_SHA2_256: u16 = 5;
    /// PRF_HMAC_SHA2_384.
    pub const PRF_HMAC_SHA2_384: u16 = 6;
    /// PRF_HMAC_SHA2_512.
    pub const PRF_HMAC_SHA2_512: u16 = 7;
    /// No extended sequence numbers.
    pub const ESN_NONE: u16 = 0;
}

/// The key length attribute (type 14, TV format).
const ATTR_KEY_LENGTH: u16 = 0x800e;

/// One transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transform {
    /// Transform type ([`tt`]).
    pub kind: u8,
    /// Transform ID.
    pub id: u16,
    /// Key length in bits, for variable-length ciphers.
    pub key_bits: Option<u16>,
}

impl Transform {
    /// A transform without attributes.
    pub fn new(kind: u8, id: u16) -> Self {
        Self {
            kind,
            id,
            key_bits: None,
        }
    }

    /// An encryption transform with a key length.
    pub fn encr(id: u16, key_bits: u16) -> Self {
        Self {
            kind: tt::ENCR,
            id,
            key_bits: Some(key_bits),
        }
    }
}

/// One proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// Proposal number, from 1.
    pub num: u8,
    /// Protocol.
    pub protocol: Protocol,
    /// SPI: empty for the first IKE proposal, 8 bytes for an IKE rekey, 4 for ESP.
    pub spi: Vec<u8>,
    /// Transforms.
    pub transforms: Vec<Transform>,
}

impl Proposal {
    /// The transform of `kind`, if any (the first one).
    pub fn get(&self, kind: u8) -> Option<Transform> {
        self.transforms.iter().find(|t| t.kind == kind).copied()
    }

    /// All transforms of `kind`.
    pub fn all(&self, kind: u8) -> impl Iterator<Item = &Transform> {
        self.transforms.iter().filter(move |t| t.kind == kind)
    }
}

/// Encodes an SA payload body.
pub fn encode(proposals: &[Proposal]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (pi, p) in proposals.iter().enumerate() {
        let start = out.len();
        out.push(if pi + 1 == proposals.len() { 0 } else { 2 });
        out.push(0);
        out.extend_from_slice(&[0, 0]);
        out.push(p.num);
        out.push(p.protocol.value());
        out.push(u8::try_from(p.spi.len()).map_err(|_| Error::Length)?);
        out.push(u8::try_from(p.transforms.len()).map_err(|_| Error::TooMany("transforms"))?);
        out.extend_from_slice(&p.spi);
        for (ti, t) in p.transforms.iter().enumerate() {
            out.push(if ti + 1 == p.transforms.len() { 0 } else { 3 });
            out.push(0);
            put_len16(&mut out, if t.key_bits.is_some() { 12 } else { 8 })?;
            out.push(t.kind);
            out.push(0);
            out.extend_from_slice(&t.id.to_be_bytes());
            if let Some(k) = t.key_bits {
                out.extend_from_slice(&ATTR_KEY_LENGTH.to_be_bytes());
                out.extend_from_slice(&k.to_be_bytes());
            }
        }
        let len = out.len() - start;
        set_len16(&mut out, start + 2, len)?;
    }
    Ok(out)
}

/// Parses an SA payload body. Transforms with attributes other than a key length are kept
/// without them only if the attribute isn't understood: such a transform is then dropped.
pub fn parse(body: &[u8]) -> Result<Vec<Proposal>> {
    let mut r = Reader::new(body);
    let mut out = Vec::new();
    loop {
        if out.len() >= MAX_PROPOSALS {
            return Err(Error::TooMany("proposals"));
        }
        let last = r.u8()?;
        r.u8()?;
        let len = usize::from(r.u16()?);
        let mut p = Reader::new(r.take(len.checked_sub(4).ok_or(Error::Length)?)?);
        let num = p.u8()?;
        let protocol = Protocol::from_value(p.u8()?)?;
        let spi_len = usize::from(p.u8()?);
        let count = usize::from(p.u8()?);
        if count > MAX_TRANSFORMS {
            return Err(Error::TooMany("transforms"));
        }
        let spi = p.take(spi_len)?.to_vec();
        let mut transforms = Vec::with_capacity(count);
        for _ in 0..count {
            p.u8()?;
            p.u8()?;
            let tlen = usize::from(p.u16()?);
            let mut t = Reader::new(p.take(tlen.checked_sub(4).ok_or(Error::Length)?)?);
            let kind = t.u8()?;
            t.u8()?;
            let id = t.u16()?;
            let mut key_bits = None;
            let mut understood = true;
            while t.remaining() > 0 {
                let ty = t.u16()?;
                if ty & 0x8000 != 0 {
                    let v = t.u16()?;
                    if ty == ATTR_KEY_LENGTH {
                        key_bits = Some(v);
                    } else {
                        understood = false;
                    }
                } else {
                    let l = usize::from(t.u16()?);
                    t.take(l)?;
                    understood = false;
                }
            }
            if understood {
                transforms.push(Transform { kind, id, key_bits });
            }
        }
        if p.remaining() != 0 {
            return Err(Error::Length);
        }
        out.push(Proposal {
            num,
            protocol,
            spi,
            transforms,
        });
        match last {
            0 => break,
            2 => {}
            _ => return Err(Error::Invalid("proposal")),
        }
    }
    if r.remaining() != 0 {
        return Err(Error::Length);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let p = vec![
            Proposal {
                num: 1,
                protocol: Protocol::Ike,
                spi: vec![],
                transforms: vec![
                    Transform::encr(id::ENCR_AES_GCM_16, 256),
                    Transform::new(tt::PRF, id::PRF_HMAC_SHA2_256),
                    Transform::new(tt::DH, 15),
                ],
            },
            Proposal {
                num: 2,
                protocol: Protocol::Esp,
                spi: vec![1, 2, 3, 4],
                transforms: vec![
                    Transform::encr(id::ENCR_AES_GCM_16, 128),
                    Transform::new(tt::ESN, id::ESN_NONE),
                ],
            },
        ];
        let b = encode(&p).unwrap();
        assert_eq!(parse(&b).unwrap(), p);
        assert_eq!(p[0].get(tt::DH).unwrap().id, 15);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            let _ = parse(&b);
        }
    }
}
