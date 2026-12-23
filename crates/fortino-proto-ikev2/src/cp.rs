//! Configuration payloads (RFC 7296 section 3.15, RFC 8598 for DNS domains).
//!
//! The client asks for an address, DNS servers and domains, and the networks behind the
//! gateway; the gateway's reply assigns them.

use std::net::Ipv4Addr;

use crate::{Error, Reader, Result, put_len16};

/// CFG_REQUEST.
pub const CFG_REQUEST: u8 = 1;
/// CFG_REPLY.
pub const CFG_REPLY: u8 = 2;

/// Attribute types.
pub mod attr {
    /// INTERNAL_IP4_ADDRESS.
    pub const IP4_ADDRESS: u16 = 1;
    /// INTERNAL_IP4_NETMASK.
    pub const IP4_NETMASK: u16 = 2;
    /// INTERNAL_IP4_DNS.
    pub const IP4_DNS: u16 = 3;
    /// INTERNAL_IP4_SUBNET.
    pub const IP4_SUBNET: u16 = 13;
    /// INTERNAL_DNS_DOMAIN (RFC 8598).
    pub const DNS_DOMAIN: u16 = 25;
}

/// Most attributes accepted in a reply.
const MAX_ATTRS: usize = 512;
/// Most of each list kept.
const MAX_LIST: usize = 256;

/// The client's request: an address, DNS servers, domains and subnets.
pub fn request() -> Result<Vec<u8>> {
    let mut out = vec![CFG_REQUEST, 0, 0, 0];
    for a in [
        attr::IP4_ADDRESS,
        attr::IP4_NETMASK,
        attr::IP4_DNS,
        attr::IP4_SUBNET,
        attr::DNS_DOMAIN,
    ] {
        out.extend_from_slice(&a.to_be_bytes());
        put_len16(&mut out, 0)?;
    }
    Ok(out)
}

/// What the gateway assigned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    /// This client's address.
    pub address: Option<Ipv4Addr>,
    /// DNS servers.
    pub dns: Vec<Ipv4Addr>,
    /// Networks reachable through the tunnel.
    pub subnets: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// DNS domains (RFC 8598).
    pub domains: Vec<String>,
}

fn v4(b: &[u8]) -> Option<Ipv4Addr> {
    (b.len() >= 4).then(|| Ipv4Addr::new(b[0], b[1], b[2], b[3]))
}

/// Parses a CFG_REPLY body. Attributes of other kinds, and malformed values, are skipped.
pub fn parse_reply(b: &[u8]) -> Result<Reply> {
    let mut r = Reader::new(b);
    if r.u8()? != CFG_REPLY {
        return Err(Error::Invalid("configuration type"));
    }
    r.take(3)?;
    let mut out = Reply::default();
    let mut n = 0;
    while r.remaining() > 0 {
        n += 1;
        if n > MAX_ATTRS {
            return Err(Error::TooMany("attributes"));
        }
        let ty = r.u16()? & 0x7fff;
        let len = usize::from(r.u16()?);
        let v = r.take(len)?;
        match ty {
            attr::IP4_ADDRESS if out.address.is_none() && len == 4 => out.address = v4(v),
            attr::IP4_DNS if len == 4 && out.dns.len() < MAX_LIST => out.dns.extend(v4(v)),
            attr::IP4_SUBNET if len == 8 && out.subnets.len() < MAX_LIST => {
                if let (Some(a), Some(m)) = (v4(v), v.get(4..).and_then(v4)) {
                    out.subnets.push((a, m));
                }
            }
            attr::DNS_DOMAIN if len > 0 && out.domains.len() < MAX_LIST => {
                if let Ok(s) = std::str::from_utf8(v) {
                    out.domains.push(s.trim_end_matches('.').to_owned());
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Builds a CFG_REPLY (for tests and the mock gateway).
pub fn reply(r: &Reply) -> Result<Vec<u8>> {
    let mut out = vec![CFG_REPLY, 0, 0, 0];
    let mut put = |t: u16, v: &[u8]| -> Result<()> {
        out.extend_from_slice(&t.to_be_bytes());
        put_len16(&mut out, v.len())?;
        out.extend_from_slice(v);
        Ok(())
    };
    if let Some(a) = r.address {
        put(attr::IP4_ADDRESS, &a.octets())?;
    }
    for d in &r.dns {
        put(attr::IP4_DNS, &d.octets())?;
    }
    for (a, m) in &r.subnets {
        let mut v = a.octets().to_vec();
        v.extend_from_slice(&m.octets());
        put(attr::IP4_SUBNET, &v)?;
    }
    for d in &r.domains {
        put(attr::DNS_DOMAIN, d.as_bytes())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let r = Reply {
            address: Some(Ipv4Addr::new(10, 9, 0, 2)),
            dns: vec![Ipv4Addr::new(10, 9, 0, 1)],
            subnets: vec![(Ipv4Addr::new(10, 20, 0, 0), Ipv4Addr::new(255, 255, 0, 0))],
            domains: vec!["corp.example".into()],
        };
        assert_eq!(parse_reply(&reply(&r).unwrap()).unwrap(), r);
        assert!(parse_reply(&request().unwrap()).is_err());
    }

    proptest::proptest! {
        #[test]
        fn never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            let _ = parse_reply(&b);
        }
    }
}
