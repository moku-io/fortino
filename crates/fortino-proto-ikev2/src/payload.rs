//! Payload bodies other than SA, CP and EAP: KE, Nonce, Notify, ID, AUTH, TS and Delete.

use std::net::Ipv4Addr;

use crate::{Error, Reader, Result};

/// Notify message types used here (RFC 7296 section 3.10.1, RFC 7383).
pub mod notify {
    /// A critical payload wasn't understood.
    pub const UNSUPPORTED_CRITICAL_PAYLOAD: u16 = 1;
    /// The message was malformed.
    pub const INVALID_SYNTAX: u16 = 7;
    /// No proposal was acceptable.
    pub const NO_PROPOSAL_CHOSEN: u16 = 14;
    /// The responder wants another Diffie-Hellman group.
    pub const INVALID_KE_PAYLOAD: u16 = 17;
    /// Authentication failed.
    pub const AUTHENTICATION_FAILED: u16 = 24;
    /// No address could be assigned.
    pub const INTERNAL_ADDRESS_FAILURE: u16 = 36;
    /// A configuration payload is required.
    pub const FAILED_CP_REQUIRED: u16 = 37;
    /// The traffic selectors were refused.
    pub const TS_UNACCEPTABLE: u16 = 38;
    /// Try again later.
    pub const TEMPORARY_FAILURE: u16 = 43;
    /// The child SA to rekey is unknown.
    pub const CHILD_SA_NOT_FOUND: u16 = 44;
    /// Highest error type.
    pub const LAST_ERROR: u16 = 16383;
    /// First contact: the responder may drop older SAs of this identity.
    pub const INITIAL_CONTACT: u16 = 16384;
    /// NAT detection: hash of the sender's address.
    pub const NAT_DETECTION_SOURCE_IP: u16 = 16388;
    /// Private type: one byte naming which of its tunnels the client wants, on a gateway where
    /// several share an address. Such a gateway doesn't answer an IKE_SA_INIT without it.
    pub const NETWORK_ID: u16 = 61520;
    /// NAT detection: hash of the receiver's address.
    pub const NAT_DETECTION_DESTINATION_IP: u16 = 16389;
    /// Cookie challenge.
    pub const COOKIE: u16 = 16390;
    /// The SA being rekeyed.
    pub const REKEY_SA: u16 = 16393;
    /// EAP-only authentication (RFC 5998).
    pub const EAP_ONLY_AUTHENTICATION: u16 = 16417;
    /// IKE fragmentation (RFC 7383).
    pub const IKEV2_FRAGMENTATION_SUPPORTED: u16 = 16430;
}

/// Identification types.
pub mod id_type {
    /// An IPv4 address.
    pub const IPV4_ADDR: u8 = 1;
    /// A fully-qualified domain name.
    pub const FQDN: u8 = 2;
    /// An e-mail address.
    pub const RFC822_ADDR: u8 = 3;
    /// An opaque key ID.
    pub const KEY_ID: u8 = 11;
}

/// The AUTH method for a shared key (RFC 7296 section 3.8).
pub const AUTH_SHARED_KEY: u8 = 2;

/// A key exchange payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ke {
    /// Diffie-Hellman group.
    pub group: u16,
    /// Public value.
    pub data: Vec<u8>,
}

impl Ke {
    /// Encodes the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.extend_from_slice(&self.group.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.data);
        out
    }

    /// Parses the body.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let group = r.u16()?;
        r.u16()?;
        Ok(Self {
            group,
            data: r.rest().to_vec(),
        })
    }
}

/// A nonce body: 16 to 256 bytes.
pub fn parse_nonce(b: &[u8]) -> Result<Vec<u8>> {
    if !(16..=256).contains(&b.len()) {
        return Err(Error::Invalid("nonce"));
    }
    Ok(b.to_vec())
}

/// A notify payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify {
    /// Protocol of the SA it concerns (0 for none).
    pub protocol: u8,
    /// SPI of the SA it concerns.
    pub spi: Vec<u8>,
    /// Message type ([`notify`]).
    pub kind: u16,
    /// Data.
    pub data: Vec<u8>,
}

impl Notify {
    /// A notify without SPI.
    pub fn new(kind: u16, data: Vec<u8>) -> Self {
        Self {
            protocol: 0,
            spi: Vec::new(),
            kind,
            data,
        }
    }

    /// Whether this reports an error.
    pub fn is_error(&self) -> bool {
        self.kind <= notify::LAST_ERROR
    }

    /// Encodes the body.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(4 + self.spi.len() + self.data.len());
        out.push(self.protocol);
        out.push(u8::try_from(self.spi.len()).map_err(|_| Error::Length)?);
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&self.spi);
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// Parses the body.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let protocol = r.u8()?;
        let spi_len = usize::from(r.u8()?);
        let kind = r.u16()?;
        let spi = r.take(spi_len)?.to_vec();
        Ok(Self {
            protocol,
            spi,
            kind,
            data: r.rest().to_vec(),
        })
    }
}

/// An identification payload. Its whole body is what AUTH signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Id {
    /// Type ([`id_type`]).
    pub kind: u8,
    /// Data.
    pub data: Vec<u8>,
}

impl Id {
    /// Encodes the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push(self.kind);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&self.data);
        out
    }

    /// Parses the body.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let kind = r.u8()?;
        r.take(3)?;
        Ok(Self {
            kind,
            data: r.rest().to_vec(),
        })
    }

    /// The identity for a configured string: an IPv4 address, an e-mail address, a name, or
    /// else a key ID.
    pub fn from_text(s: &str) -> Self {
        let kind = if s.parse::<Ipv4Addr>().is_ok() {
            id_type::IPV4_ADDR
        } else if s.contains('@') {
            id_type::RFC822_ADDR
        } else if s.contains('.') && !s.contains(char::is_whitespace) {
            id_type::FQDN
        } else {
            id_type::KEY_ID
        };
        let data = match s.parse::<Ipv4Addr>() {
            Ok(a) => a.octets().to_vec(),
            Err(_) => s.as_bytes().to_vec(),
        };
        Self { kind, data }
    }
}

/// An authentication payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    /// Method.
    pub method: u8,
    /// Data.
    pub data: Vec<u8>,
}

impl Auth {
    /// Encodes the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push(self.method);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&self.data);
        out
    }

    /// Parses the body.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let method = r.u8()?;
        r.take(3)?;
        Ok(Self {
            method,
            data: r.rest().to_vec(),
        })
    }
}

/// An IPv4 traffic selector: an address range, any port, one protocol (0 for all).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selector {
    /// IP protocol, 0 for any.
    pub protocol: u8,
    /// First address.
    pub start: Ipv4Addr,
    /// Last address.
    pub end: Ipv4Addr,
}

impl Selector {
    /// Every IPv4 address, every protocol.
    pub const ALL: Self = Self {
        protocol: 0,
        start: Ipv4Addr::UNSPECIFIED,
        end: Ipv4Addr::BROADCAST,
    };
}

/// Most selectors in one TS payload.
const MAX_SELECTORS: usize = 256;
/// TS_IPV4_ADDR_RANGE.
const TS_IPV4: u8 = 7;
/// TS_IPV6_ADDR_RANGE.
const TS_IPV6: u8 = 8;

/// Encodes a TS payload body.
pub fn encode_ts(sel: &[Selector]) -> Result<Vec<u8>> {
    let mut out = vec![
        u8::try_from(sel.len()).map_err(|_| Error::TooMany("selectors"))?,
        0,
        0,
        0,
    ];
    for s in sel {
        out.push(TS_IPV4);
        out.push(s.protocol);
        out.extend_from_slice(&16u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&u16::MAX.to_be_bytes());
        out.extend_from_slice(&s.start.octets());
        out.extend_from_slice(&s.end.octets());
    }
    Ok(out)
}

/// Parses a TS payload body. IPv6 selectors are skipped.
pub fn parse_ts(b: &[u8]) -> Result<Vec<Selector>> {
    let mut r = Reader::new(b);
    let n = usize::from(r.u8()?);
    if n > MAX_SELECTORS {
        return Err(Error::TooMany("selectors"));
    }
    r.take(3)?;
    let mut out = Vec::new();
    for _ in 0..n {
        let kind = r.u8()?;
        let protocol = r.u8()?;
        let len = usize::from(r.u16()?);
        let mut s = Reader::new(r.take(len.checked_sub(4).ok_or(Error::Length)?)?);
        match kind {
            TS_IPV4 => {
                s.u32()?;
                let a = s.take(4)?;
                let b = s.take(4)?;
                if s.remaining() != 0 {
                    return Err(Error::Length);
                }
                out.push(Selector {
                    protocol,
                    start: Ipv4Addr::new(a[0], a[1], a[2], a[3]),
                    end: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                });
            }
            TS_IPV6 => {}
            _ => return Err(Error::Invalid("traffic selector")),
        }
    }
    if r.remaining() != 0 {
        return Err(Error::Length);
    }
    Ok(out)
}

/// The prefixes that exactly cover an address range, largest first.
pub fn range_to_prefixes(start: Ipv4Addr, end: Ipv4Addr) -> Vec<(Ipv4Addr, u8)> {
    let (mut a, b) = (u64::from(u32::from(start)), u64::from(u32::from(end)));
    let mut out = Vec::new();
    while a <= b && out.len() < 64 {
        // Largest block aligned at `a` that stays within `b`.
        let mut size = if a == 0 {
            1u64 << 32
        } else {
            1u64 << a.trailing_zeros().min(32)
        };
        while a + size - 1 > b {
            size >>= 1;
        }
        let prefix = 32 - size.trailing_zeros();
        out.push((
            Ipv4Addr::from(u32::try_from(a).unwrap_or(u32::MAX)),
            u8::try_from(prefix).unwrap_or(32),
        ));
        a += size;
    }
    out
}

/// A delete payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delete {
    /// Protocol (1 for the IKE SA, which carries no SPIs).
    pub protocol: u8,
    /// SPIs of the deleted SAs.
    pub spis: Vec<Vec<u8>>,
}

impl Delete {
    /// Encodes the body.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let size = self.spis.first().map_or(0, Vec::len);
        let mut out = vec![
            self.protocol,
            u8::try_from(size).map_err(|_| Error::Length)?,
        ];
        out.extend_from_slice(
            &u16::try_from(self.spis.len())
                .map_err(|_| Error::TooMany("spis"))?
                .to_be_bytes(),
        );
        for s in &self.spis {
            out.extend_from_slice(s);
        }
        Ok(out)
    }

    /// Parses the body.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let protocol = r.u8()?;
        let size = usize::from(r.u8()?);
        let n = usize::from(r.u16()?);
        if n > 256 {
            return Err(Error::TooMany("spis"));
        }
        let mut spis = Vec::with_capacity(n);
        for _ in 0..n {
            spis.push(r.take(size)?.to_vec());
        }
        Ok(Self { protocol, spis })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let p = range_to_prefixes(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST);
        assert_eq!(p, [(Ipv4Addr::UNSPECIFIED, 0)]);
        let p = range_to_prefixes("10.1.0.0".parse().unwrap(), "10.1.255.255".parse().unwrap());
        assert_eq!(p, [("10.1.0.0".parse().unwrap(), 16)]);
        let p = range_to_prefixes("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn ts_round_trip() {
        let s = [Selector::ALL];
        assert_eq!(parse_ts(&encode_ts(&s).unwrap()).unwrap(), s);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..120)) {
            let _ = parse_ts(&b);
            let _ = Notify::parse(&b);
            let _ = Delete::parse(&b);
            let _ = Ke::parse(&b);
            let _ = Id::parse(&b);
            let _ = Auth::parse(&b);
        }

        #[test]
        fn ranges_cover_exactly(a in proptest::num::u32::ANY, len in 0u32..100_000) {
            let b = a.saturating_add(len);
            let p = range_to_prefixes(Ipv4Addr::from(a), Ipv4Addr::from(b));
            let total: u64 = p.iter().map(|(_, l)| 1u64 << (32 - u32::from(*l))).sum();
            proptest::prop_assert_eq!(total, u64::from(b - a) + 1);
        }
    }
}
