//! MODP Diffie-Hellman groups 14, 15 and 16 (RFC 3526), generator 2.
//!
//! The primes were computed from their definition in RFC 3526,
//! p = 2^N - 2^(N-64) - 1 + 2^64 * (floor(2^(N-130) * pi) + k), and checked to be safe primes.

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Bits of private exponent: twice the strength of the largest group used.
const EXPONENT_BITS: u32 = 512;

const MODP_2048: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
);
const MODP_3072: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);
const MODP_4096: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8",
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF",
);

fn prime(group: u16) -> Option<&'static str> {
    match group {
        14 => Some(MODP_2048),
        15 => Some(MODP_3072),
        16 => Some(MODP_4096),
        _ => None,
    }
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|c| {
            let d = |b: u8| match b {
                b'0'..=b'9' => b - b'0',
                b'A'..=b'F' => b - b'A' + 10,
                _ => 0,
            };
            d(c[0]) << 4 | c.get(1).map_or(0, |b| d(*b))
        })
        .collect()
}

/// One side's key pair for a group.
pub struct KeyPair {
    group: u16,
    params: BoxedMontyParams,
    bits: u32,
    len: usize,
    secret: BoxedUint,
    /// The public value, as sent in the KE payload (the prime's length, big-endian).
    pub public: Vec<u8>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

fn pad(b: &[u8], len: usize) -> Vec<u8> {
    let b = &b[b.len().saturating_sub(len)..];
    let mut out = vec![0u8; len - b.len()];
    out.extend_from_slice(b);
    out
}

impl KeyPair {
    /// A fresh key pair for `group`, or `None` if the group isn't implemented.
    pub fn generate(group: u16) -> Option<Self> {
        let mut x = Zeroizing::new([0u8; (EXPONENT_BITS / 8) as usize]);
        rand::thread_rng().fill_bytes(&mut *x);
        Self::from_secret(group, &x[..])
    }

    /// A key pair from a given private exponent (tests).
    pub fn from_secret(group: u16, x: &[u8]) -> Option<Self> {
        let p = unhex(prime(group)?);
        let len = p.len();
        let bits = u32::try_from(len * 8).ok()?;
        let modulus = BoxedUint::from_be_slice(&p, bits).ok()?;
        let params = BoxedMontyParams::new(Option::from(Odd::new(modulus))?);
        let secret = BoxedUint::from_be_slice(&pad(x, len), bits).ok()?;
        let g = BoxedMontyForm::new(
            BoxedUint::from_be_slice(&pad(&[2], len), bits).ok()?,
            params.clone(),
        );
        let public = pad(&g.pow(&secret).retrieve().to_be_bytes(), len);
        Some(Self {
            group,
            params,
            bits,
            len,
            secret,
            public,
        })
    }

    /// The group.
    pub fn group(&self) -> u16 {
        self.group
    }

    /// The shared secret with the peer's public value, padded to the prime's length. A value
    /// outside 2..p-2 is refused (it would give a trivial secret).
    pub fn shared(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if peer.len() != self.len {
            return Err(Error::Invalid("key exchange length"));
        }
        let y = BoxedUint::from_be_slice(peer, self.bits)
            .map_err(|_| Error::Invalid("key exchange"))?;
        let one = BoxedUint::from_be_slice(&pad(&[1], self.len), self.bits)
            .map_err(|_| Error::Invalid("key exchange"))?;
        let p_minus_one = self.params.modulus().as_ref().wrapping_sub(&one);
        if y <= one || y >= p_minus_one {
            return Err(Error::Invalid("key exchange"));
        }
        let z = BoxedMontyForm::new(y, self.params.clone())
            .pow(&self.secret)
            .retrieve();
        Ok(Zeroizing::new(pad(&z.to_be_bytes(), self.len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agreement() {
        for g in [14, 15, 16] {
            let a = KeyPair::from_secret(g, &[3; 64]).unwrap();
            let b = KeyPair::from_secret(g, &[5; 64]).unwrap();
            assert_eq!(*a.shared(&b.public).unwrap(), *b.shared(&a.public).unwrap());
            assert_eq!(a.public.len() * 8, [2048, 3072, 4096][usize::from(g - 14)]);
        }
        let a = KeyPair::from_secret(15, &[3; 64]).unwrap();
        assert!(a.shared(&[0; 384]).is_err());
        assert!(a.shared(&[1; 10]).is_err());
        assert!(KeyPair::generate(2).is_none());
    }
}
