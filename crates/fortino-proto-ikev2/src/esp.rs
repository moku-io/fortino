//! ESP with AES-GCM (RFC 4303, RFC 4106) in UDP (RFC 3948).
//!
//! On port 4500 a datagram starting with four zero bytes is IKE (the non-ESP marker), a single
//! 0xFF byte is a NAT keepalive, and anything else is ESP: SPI, sequence number, 8-byte IV,
//! ciphertext of the inner packet with padding, pad length and next header, then a 16-byte ICV.

use crate::crypto::{Aead, ICV_LEN, IV_LEN, Key};
use crate::{Error, Result};

/// The non-ESP marker before IKE messages on port 4500.
pub const NON_ESP_MARKER: [u8; 4] = [0; 4];
/// A NAT keepalive.
pub const NAT_KEEPALIVE: [u8; 1] = [0xff];
/// Next header for an IPv4 packet.
pub const NEXT_IPV4: u8 = 4;
/// Next header for a dummy packet (RFC 4303 section 2.6), dropped on receipt.
pub const NEXT_NONE: u8 = 59;
/// ESP header: SPI and sequence number.
const HEADER: usize = 8;
/// Largest inner packet carried.
pub const MAX_INNER: usize = 65_535;
/// Replay window, in packets.
const WINDOW: u64 = 64;

/// What a datagram on the NAT-T port holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// An IKE message (marker stripped).
    Ike(&'a [u8]),
    /// ESP.
    Esp(&'a [u8]),
    /// A keepalive.
    Keepalive,
}

/// Classifies a datagram received on port 4500.
pub fn classify(d: &[u8]) -> Result<Datagram<'_>> {
    match d {
        [0xff] => Ok(Datagram::Keepalive),
        [0, 0, 0, 0, rest @ ..] => Ok(Datagram::Ike(rest)),
        _ if d.len() >= HEADER + IV_LEN + ICV_LEN => Ok(Datagram::Esp(d)),
        _ => Err(Error::Length),
    }
}

/// One direction of a child SA.
#[derive(Debug)]
pub struct Outbound {
    spi: u32,
    aead: Aead,
    key: Key,
    seq: u32,
}

impl Outbound {
    /// The SA the peer chose `spi` for.
    pub fn new(spi: u32, aead: Aead, key: Key) -> Self {
        Self {
            spi,
            aead,
            key,
            seq: 0,
        }
    }

    /// The peer's SPI.
    pub fn spi(&self) -> u32 {
        self.spi
    }

    /// Packets sent so far.
    pub fn sent(&self) -> u32 {
        self.seq
    }

    /// Encrypts an inner packet. Fails once the 32-bit sequence space is used up (the SA must
    /// be rekeyed long before).
    pub fn seal(&mut self, inner: &[u8], next: u8) -> Result<Vec<u8>> {
        if inner.len() > MAX_INNER {
            return Err(Error::Length);
        }
        self.seq = self.seq.checked_add(1).ok_or(Error::TooMany("packets"))?;
        let mut out = Vec::with_capacity(HEADER + IV_LEN + inner.len() + 5 + ICV_LEN);
        out.extend_from_slice(&self.spi.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        // The sequence number never repeats under one key, so it makes a unique IV.
        let iv = u64::from(self.seq).to_be_bytes();
        out.extend_from_slice(&iv);
        let start = out.len();
        out.extend_from_slice(inner);
        let pad = (4 - (inner.len() + 2) % 4) % 4;
        for i in 1..=pad {
            out.push(u8::try_from(i).unwrap_or(0));
        }
        out.push(u8::try_from(pad).unwrap_or(0));
        out.push(next);
        let aad: [u8; HEADER] = {
            let mut a = [0u8; HEADER];
            a.copy_from_slice(&out[..HEADER]);
            a
        };
        let tag = self.aead.seal(&self.key, &iv, &aad, &mut out[start..])?;
        out.extend_from_slice(&tag);
        Ok(out)
    }
}

/// The other direction of a child SA.
#[derive(Debug)]
pub struct Inbound {
    spi: u32,
    aead: Aead,
    key: Key,
    top: u64,
    bitmap: u64,
}

impl Inbound {
    /// The SA we chose `spi` for.
    pub fn new(spi: u32, aead: Aead, key: Key) -> Self {
        Self {
            spi,
            aead,
            key,
            top: 0,
            bitmap: 0,
        }
    }

    /// Our SPI.
    pub fn spi(&self) -> u32 {
        self.spi
    }

    /// The SPI a packet is for.
    pub fn spi_of(packet: &[u8]) -> Option<u32> {
        let b = packet.get(..4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn fresh(&self, seq: u64) -> bool {
        seq != 0
            && (seq > self.top
                || (self.top - seq < WINDOW && self.bitmap & (1 << (self.top - seq)) == 0))
    }

    fn mark(&mut self, seq: u64) {
        if seq > self.top {
            let shift = seq - self.top;
            self.bitmap = if shift >= WINDOW {
                0
            } else {
                self.bitmap << shift
            };
            self.top = seq;
        }
        self.bitmap |= 1 << (self.top - seq);
    }

    /// Decrypts a packet for this SA: the inner packet and its next header. Replays and
    /// forgeries are refused.
    pub fn open(&mut self, packet: &[u8]) -> Result<(Vec<u8>, u8)> {
        if packet.len() < HEADER + IV_LEN + 2 + ICV_LEN || packet.len() > MAX_INNER + 64 {
            return Err(Error::Length);
        }
        if Self::spi_of(packet) != Some(self.spi) {
            return Err(Error::Invalid("SPI"));
        }
        let seq = u64::from(u32::from_be_bytes([
            packet[4], packet[5], packet[6], packet[7],
        ]));
        if !self.fresh(seq) {
            return Err(Error::Invalid("replayed packet"));
        }
        let (aad, rest) = packet.split_at(HEADER);
        let (iv, rest) = rest.split_at(IV_LEN);
        let (ct, tag) = rest.split_at(rest.len() - ICV_LEN);
        let mut buf = ct.to_vec();
        self.aead.open(&self.key, iv, aad, &mut buf, tag)?;
        self.mark(seq);
        let next = buf.pop().ok_or(Error::Length)?;
        let pad = usize::from(buf.pop().ok_or(Error::Length)?);
        let keep = buf.len().checked_sub(pad).ok_or(Error::Length)?;
        buf.truncate(keep);
        Ok((buf, next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn pair() -> (Outbound, Inbound) {
        let k = Zeroizing::new(vec![7u8; 36]);
        (
            Outbound::new(0x1234, Aead::Aes256Gcm, k.clone()),
            Inbound::new(0x1234, Aead::Aes256Gcm, k),
        )
    }

    #[test]
    fn round_trip_and_replay() {
        let (mut o, mut i) = pair();
        for n in 0..5usize {
            let inner = vec![0x45; 20 + n];
            let p = o.seal(&inner, NEXT_IPV4).unwrap();
            assert!(matches!(classify(&p).unwrap(), Datagram::Esp(_)));
            let (got, next) = i.open(&p).unwrap();
            assert_eq!((got, next), (inner, NEXT_IPV4));
            assert!(i.open(&p).is_err());
        }
        let p = o.seal(&[1, 2, 3], NEXT_IPV4).unwrap();
        let mut bad = p.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(i.open(&bad), Err(Error::Integrity));
        assert!(i.open(&p).is_ok());
        assert_eq!(classify(&[0, 0, 0, 0, 9]).unwrap(), Datagram::Ike(&[9]));
        assert_eq!(classify(&[0xff]).unwrap(), Datagram::Keepalive);
    }

    #[test]
    fn out_of_order() {
        let (mut o, mut i) = pair();
        let a = o.seal(&[1], NEXT_IPV4).unwrap();
        let b = o.seal(&[2], NEXT_IPV4).unwrap();
        assert!(i.open(&b).is_ok());
        assert!(i.open(&a).is_ok());
        assert!(i.open(&a).is_err());
    }

    proptest::proptest! {
        #[test]
        fn never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            let (_, mut i) = pair();
            let _ = classify(&b);
            let _ = i.open(&b);
        }
    }
}
