//! Key derivation, the SK payload and AUTH (RFC 7296 sections 2.13 to 2.17, 3.14; RFC 5282).

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use hmac::{Hmac, Mac};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::message::{HEADER_LEN, Header, PAYLOAD_HEADER_LEN, finish, pt};
use crate::{Error, MAX_MESSAGE, Result};

/// Secret bytes.
pub type Key = Zeroizing<Vec<u8>>;

/// Pseudo-random functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prf {
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-384.
    Sha384,
    /// HMAC-SHA-512.
    Sha512,
}

impl Prf {
    /// The transform ID.
    pub fn id(self) -> u16 {
        use crate::sa::id;
        match self {
            Prf::Sha256 => id::PRF_HMAC_SHA2_256,
            Prf::Sha384 => id::PRF_HMAC_SHA2_384,
            Prf::Sha512 => id::PRF_HMAC_SHA2_512,
        }
    }

    /// From a transform ID.
    pub fn from_id(v: u16) -> Option<Self> {
        use crate::sa::id;
        match v {
            id::PRF_HMAC_SHA2_256 => Some(Prf::Sha256),
            id::PRF_HMAC_SHA2_384 => Some(Prf::Sha384),
            id::PRF_HMAC_SHA2_512 => Some(Prf::Sha512),
            _ => None,
        }
    }

    /// Output length, which is also the preferred key length.
    pub fn out_len(self) -> usize {
        match self {
            Prf::Sha256 => 32,
            Prf::Sha384 => 48,
            Prf::Sha512 => 64,
        }
    }

    /// prf(key, data).
    pub fn prf(self, key: &[u8], parts: &[&[u8]]) -> Key {
        fn run<M: Mac + KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            // HMAC takes keys of any length, so this never fails.
            let Ok(mut m) = <M as KeyInit>::new_from_slice(key) else {
                return Vec::new();
            };
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        }
        Zeroizing::new(match self {
            Prf::Sha256 => run::<Hmac<sha2::Sha256>>(key, parts),
            Prf::Sha384 => run::<Hmac<sha2::Sha384>>(key, parts),
            Prf::Sha512 => run::<Hmac<sha2::Sha512>>(key, parts),
        })
    }

    /// prf+(key, seed), `len` bytes.
    pub fn prf_plus(self, key: &[u8], seed: &[&[u8]], len: usize) -> Key {
        let mut out = Zeroizing::new(Vec::with_capacity(len + self.out_len()));
        let mut t: Key = Zeroizing::new(Vec::new());
        let mut i = 1u8;
        while out.len() < len {
            let mut parts: Vec<&[u8]> = vec![&t];
            parts.extend_from_slice(seed);
            let c = [i];
            parts.push(&c);
            t = self.prf(key, &parts);
            out.extend_from_slice(&t);
            i = i.wrapping_add(1);
        }
        out.truncate(len);
        out
    }
}

/// AES-GCM with a 16-byte ICV and an 8-byte explicit IV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aead {
    /// 128-bit key.
    Aes128Gcm,
    /// 256-bit key.
    Aes256Gcm,
}

/// Explicit IV length.
pub const IV_LEN: usize = 8;
/// ICV length.
pub const ICV_LEN: usize = 16;
/// Salt length, the last bytes of each key.
pub const SALT_LEN: usize = 4;

impl Aead {
    /// Key length in bits, as in the transform's attribute.
    pub fn key_bits(self) -> u16 {
        match self {
            Aead::Aes128Gcm => 128,
            Aead::Aes256Gcm => 256,
        }
    }

    /// From the transform's key length.
    pub fn from_key_bits(b: u16) -> Option<Self> {
        match b {
            128 => Some(Aead::Aes128Gcm),
            256 => Some(Aead::Aes256Gcm),
            _ => None,
        }
    }

    /// Key material length: the key and its salt.
    pub fn keymat_len(self) -> usize {
        usize::from(self.key_bits() / 8) + SALT_LEN
    }

    /// Encrypts `buf` in place and returns the tag.
    pub fn seal(
        self,
        keymat: &[u8],
        iv: &[u8; IV_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; ICV_LEN]> {
        let (key, salt) = keymat.split_at(keymat.len().checked_sub(SALT_LEN).ok_or(Error::Length)?);
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(salt);
        nonce[4..].copy_from_slice(iv);
        let n = Nonce::from_slice(&nonce);
        let tag = match self {
            Aead::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map_err(|_| Error::Length)?
                .encrypt_in_place_detached(n, aad, buf),
            Aead::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(|_| Error::Length)?
                .encrypt_in_place_detached(n, aad, buf),
        }
        .map_err(|_| Error::Length)?;
        let mut out = [0u8; ICV_LEN];
        out.copy_from_slice(&tag);
        Ok(out)
    }

    /// Decrypts `buf` in place, checking `tag`.
    pub fn open(
        self,
        keymat: &[u8],
        iv: &[u8],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        if iv.len() != IV_LEN || tag.len() != ICV_LEN {
            return Err(Error::Length);
        }
        let (key, salt) = keymat.split_at(keymat.len().checked_sub(SALT_LEN).ok_or(Error::Length)?);
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(salt);
        nonce[4..].copy_from_slice(iv);
        let n = Nonce::from_slice(&nonce);
        let t = Tag::from_slice(tag);
        match self {
            Aead::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map_err(|_| Error::Length)?
                .decrypt_in_place_detached(n, aad, buf, t),
            Aead::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(|_| Error::Length)?
                .decrypt_in_place_detached(n, aad, buf, t),
        }
        .map_err(|_| Error::Integrity)
    }
}

/// The IKE SA's keys.
#[derive(Debug)]
pub struct IkeKeys {
    /// PRF.
    pub prf: Prf,
    /// Cipher.
    pub aead: Aead,
    /// For child SA keys.
    pub sk_d: Key,
    /// Encrypts what the initiator sends.
    pub sk_ei: Key,
    /// Encrypts what the responder sends.
    pub sk_er: Key,
    /// For the initiator's AUTH.
    pub sk_pi: Key,
    /// For the responder's AUTH.
    pub sk_pr: Key,
}

impl IkeKeys {
    /// Derives the keys of a new IKE SA. AES-GCM needs no integrity keys.
    pub fn derive(
        prf: Prf,
        aead: Aead,
        shared: &[u8],
        ni: &[u8],
        nr: &[u8],
        spi_i: u64,
        spi_r: u64,
    ) -> Self {
        let skeyseed = prf.prf(&[ni, nr].concat(), &[shared]);
        let (d, e, p) = (prf.out_len(), aead.keymat_len(), prf.out_len());
        let km = prf.prf_plus(
            &skeyseed,
            &[ni, nr, &spi_i.to_be_bytes(), &spi_r.to_be_bytes()],
            d + 2 * e + 2 * p,
        );
        let cut = |a: usize, b: usize| Zeroizing::new(km[a..b].to_vec());
        Self {
            prf,
            aead,
            sk_d: cut(0, d),
            sk_ei: cut(d, d + e),
            sk_er: cut(d + e, d + 2 * e),
            sk_pi: cut(d + 2 * e, d + 2 * e + p),
            sk_pr: cut(d + 2 * e + p, d + 2 * e + 2 * p),
        }
    }

    /// Key material for a child SA: `(initiator to responder, responder to initiator)`.
    /// `shared` is the new Diffie-Hellman secret of a rekey with PFS.
    pub fn child_keys(
        &self,
        aead: Aead,
        shared: Option<&[u8]>,
        ni: &[u8],
        nr: &[u8],
    ) -> (Key, Key) {
        let n = aead.keymat_len();
        let mut seed: Vec<&[u8]> = Vec::new();
        if let Some(s) = shared {
            seed.push(s);
        }
        seed.push(ni);
        seed.push(nr);
        let km = self.prf.prf_plus(&self.sk_d, &seed, 2 * n);
        (
            Zeroizing::new(km[..n].to_vec()),
            Zeroizing::new(km[n..].to_vec()),
        )
    }

    /// AUTH for a shared secret: prf(prf(secret, "Key Pad for IKEv2"), octets), where octets
    /// are the sender's first message, the peer's nonce and prf(SK_p, ID body).
    pub fn auth(
        &self,
        secret: &[u8],
        initiator: bool,
        first_message: &[u8],
        peer_nonce: &[u8],
        id_body: &[u8],
    ) -> Key {
        let sk_p = if initiator { &self.sk_pi } else { &self.sk_pr };
        let mac_id = self.prf.prf(sk_p, &[id_body]);
        let pad = self.prf.prf(secret, &[b"Key Pad for IKEv2"]);
        self.prf.prf(&pad, &[first_message, peer_nonce, &mac_id])
    }

    /// Builds an encrypted message: the header, then one SK payload holding `inner` (a payload
    /// chain whose first type is `first`). `initiator` says whose key encrypts.
    pub fn seal(&self, mut h: Header, first: u8, inner: &[u8], initiator: bool) -> Result<Vec<u8>> {
        let key = if initiator { &self.sk_ei } else { &self.sk_er };
        h.next = pt::SK;
        let mut out = Vec::with_capacity(
            HEADER_LEN + PAYLOAD_HEADER_LEN + IV_LEN + inner.len() + 1 + ICV_LEN,
        );
        h.write(&mut out);
        let sk_len = PAYLOAD_HEADER_LEN + IV_LEN + inner.len() + 1 + ICV_LEN;
        if HEADER_LEN + sk_len > MAX_MESSAGE {
            return Err(Error::Length);
        }
        out.push(first);
        out.push(0);
        out.extend_from_slice(
            &u16::try_from(sk_len)
                .map_err(|_| Error::Length)?
                .to_be_bytes(),
        );
        // The header's length must be final before it is authenticated.
        let total = out.len() + sk_len - PAYLOAD_HEADER_LEN;
        out[24..28].copy_from_slice(
            &u32::try_from(total)
                .map_err(|_| Error::Length)?
                .to_be_bytes(),
        );
        let mut iv = [0u8; IV_LEN];
        rand::thread_rng().fill_bytes(&mut iv);
        let aad = out.clone();
        out.extend_from_slice(&iv);
        let start = out.len();
        out.extend_from_slice(inner);
        // No padding is needed for GCM: just the pad length byte.
        out.push(0);
        let tag = self.aead.seal(key, &iv, &aad, &mut out[start..])?;
        out.extend_from_slice(&tag);
        finish(&mut out)?;
        Ok(out)
    }

    /// Opens a message whose last payload is SK. Returns the first inner type and the inner
    /// chain. `from_initiator` says whose key encrypted it.
    pub fn open(&self, msg: &[u8], from_initiator: bool) -> Result<(u8, Vec<u8>)> {
        let h = Header::parse(msg)?;
        let list = crate::message::payloads(h.next, &msg[HEADER_LEN..])?;
        let sk = list
            .last()
            .filter(|p| p.kind == pt::SK)
            .ok_or(Error::Invalid("missing SK payload"))?;
        let key = if from_initiator {
            &self.sk_ei
        } else {
            &self.sk_er
        };
        let body_start = msg.len() - sk.body.len();
        let aad = &msg[..body_start];
        let b = sk.body;
        if b.len() < IV_LEN + ICV_LEN + 1 {
            return Err(Error::Length);
        }
        let (iv, rest) = b.split_at(IV_LEN);
        let (ct, tag) = rest.split_at(rest.len() - ICV_LEN);
        let mut pt_buf = ct.to_vec();
        self.aead.open(key, iv, aad, &mut pt_buf, tag)?;
        let pad = usize::from(*pt_buf.last().ok_or(Error::Length)?);
        let keep = pt_buf.len().checked_sub(pad + 1).ok_or(Error::Length)?;
        pt_buf.truncate(keep);
        Ok((sk.next, pt_buf))
    }
}

/// The NAT detection hash: SHA-1(SPIi | SPIr | IP | port).
pub fn nat_hash(spi_i: u64, spi_r: u64, ip: std::net::Ipv4Addr, port: u16) -> Vec<u8> {
    use sha1::Digest;
    let mut h = sha1::Sha1::new();
    h.update(spi_i.to_be_bytes());
    h.update(spi_r.to_be_bytes());
    h.update(ip.octets());
    h.update(port.to_be_bytes());
    h.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Chain, Exchange, flags, payloads};

    /// RFC 4231 test case 2.
    #[test]
    fn hmac_sha256_vector() {
        let out = Prf::Sha256.prf(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            hex::encode(&*out),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(Prf::Sha256.prf_plus(b"k", &[b"s"], 70).len(), 70);
    }

    /// The GCM test case 3 of the original specification (AES-128, 96-bit IV, no AAD).
    #[test]
    fn gcm_vector() {
        let mut keymat = hex::decode("feffe9928665731c6d6a8f9467308308").unwrap();
        let nonce = hex::decode("cafebabefacedbaddecaf888").unwrap();
        keymat.extend_from_slice(&nonce[..4]);
        let mut iv = [0u8; 8];
        iv.copy_from_slice(&nonce[4..]);
        let mut buf = hex::decode(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        )
        .unwrap();
        let tag = Aead::Aes128Gcm.seal(&keymat, &iv, &[], &mut buf).unwrap();
        assert_eq!(hex::encode(tag), "4d5c2af327cd64a62cf35abd2ba6fab4");
        assert_eq!(&hex::encode(&buf)[..18], "42831ec2217774244b");
    }

    #[test]
    fn sk_round_trip() {
        let k = IkeKeys::derive(
            Prf::Sha256,
            Aead::Aes256Gcm,
            &[1; 384],
            &[2; 32],
            &[3; 32],
            1,
            2,
        );
        let mut c = Chain::new();
        c.push(pt::NONCE, vec![9; 20]);
        let h = Header {
            spi_i: 1,
            spi_r: 2,
            next: 0,
            exchange: Exchange::Auth,
            flags: flags::INITIATOR,
            message_id: 1,
            length: 0,
        };
        let m = k.seal(h, c.first(), &c.encode(0).unwrap(), true).unwrap();
        let (first, inner) = k.open(&m, true).unwrap();
        assert_eq!(first, pt::NONCE);
        assert_eq!(payloads(first, &inner).unwrap()[0].body, [9; 20]);
        assert_eq!(k.open(&m, false), Err(Error::Integrity));
        let mut bad = m.clone();
        bad[10] ^= 1;
        assert!(k.open(&bad, true).is_err());
    }

    proptest::proptest! {
        #[test]
        fn open_never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            let k = IkeKeys::derive(Prf::Sha256, Aead::Aes128Gcm, &[1; 32], &[2; 16], &[3; 16], 1, 2);
            let _ = k.open(&b, true);
        }
    }
}
