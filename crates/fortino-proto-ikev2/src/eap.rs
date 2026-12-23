//! EAP (RFC 3748) and EAP-MSCHAPv2 for the client side.
//!
//! MS-CHAPv2 itself is RFC 2759; its key derivation, which gives the EAP master session key
//! that authenticates the last IKE_AUTH messages, is RFC 3079. The EAP framing of MS-CHAPv2
//! (type 26: opcode, MS-CHAPv2 ID, MS-Length) is the one every IKEv2 gateway uses.

use des::Des;
use des::cipher::{BlockEncrypt, KeyInit};
use md4::{Digest, Md4};
use rand::RngCore;
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::{Error, Reader, Result};

/// EAP codes.
pub mod code {
    /// Request.
    pub const REQUEST: u8 = 1;
    /// Response.
    pub const RESPONSE: u8 = 2;
    /// Success.
    pub const SUCCESS: u8 = 3;
    /// Failure.
    pub const FAILURE: u8 = 4;
}

/// EAP method types.
pub mod method {
    /// Identity.
    pub const IDENTITY: u8 = 1;
    /// Notification.
    pub const NOTIFICATION: u8 = 2;
    /// Legacy Nak.
    pub const NAK: u8 = 3;
    /// EAP-MSCHAPv2.
    pub const MSCHAPV2: u8 = 26;
}

/// MS-CHAPv2 opcodes.
mod op {
    pub const CHALLENGE: u8 = 1;
    pub const RESPONSE: u8 = 2;
    pub const SUCCESS: u8 = 3;
    pub const FAILURE: u8 = 4;
}

/// Longest user name or password accepted.
const MAX_CREDENTIAL: usize = 256;

/// An EAP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Code.
    pub code: u8,
    /// Identifier.
    pub id: u8,
    /// Method type, for requests and responses.
    pub method: Option<u8>,
    /// Method data.
    pub data: Vec<u8>,
}

impl Packet {
    /// Parses an EAP payload body.
    pub fn parse(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let code = r.u8()?;
        let id = r.u8()?;
        let len = usize::from(r.u16()?);
        if len != b.len() {
            return Err(Error::Length);
        }
        let method = match code {
            code::REQUEST | code::RESPONSE => Some(r.u8()?),
            code::SUCCESS | code::FAILURE => None,
            _ => return Err(Error::Invalid("EAP code")),
        };
        Ok(Self {
            code,
            id,
            method,
            data: r.rest().to_vec(),
        })
    }

    /// Encodes the packet.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![self.code, self.id, 0, 0];
        if let Some(m) = self.method {
            out.push(m);
        }
        out.extend_from_slice(&self.data);
        let n = out.len();
        crate::set_len16(&mut out, 2, n)?;
        Ok(out)
    }

    /// A response of `method` to request `id`.
    pub fn response(id: u8, method: u8, data: Vec<u8>) -> Self {
        Self {
            code: code::RESPONSE,
            id,
            method: Some(method),
            data,
        }
    }
}

/// Why MS-CHAPv2 failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsChapError {
    /// The message was malformed.
    Malformed,
    /// The server refused the credentials (`E=` code, e.g. 691), with its retry flag.
    Refused {
        /// The error code.
        code: u32,
    },
    /// The server's proof doesn't match: it doesn't know this password.
    BadServerProof,
}

fn credential(s: &str) -> std::result::Result<(), MsChapError> {
    if s.is_empty() || s.len() > MAX_CREDENTIAL {
        Err(MsChapError::Malformed)
    } else {
        Ok(())
    }
}

/// The user name MS-CHAPv2 hashes: without a `DOMAIN\` prefix.
fn bare_user(user: &str) -> &str {
    user.rsplit_once('\\').map_or(user, |(_, u)| u)
}

/// MD4 of the password in UTF-16LE.
fn nt_password_hash(password: &str) -> Zeroizing<[u8; 16]> {
    let mut w = Zeroizing::new(Vec::with_capacity(password.len() * 2));
    for u in password.encode_utf16() {
        w.extend_from_slice(&u.to_le_bytes());
    }
    Zeroizing::new(Md4::digest(&*w).into())
}

fn challenge_hash(peer: &[u8; 16], auth: &[u8; 16], user: &str) -> [u8; 8] {
    let d = Sha1::new()
        .chain_update(peer)
        .chain_update(auth)
        .chain_update(bare_user(user).as_bytes())
        .finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

/// Spreads 7 key bytes over 8, leaving the parity bits clear (DES ignores them).
fn des_key(k: &[u8]) -> [u8; 8] {
    let mut bits = 0u64;
    for b in k.iter().take(7) {
        bits = bits << 8 | u64::from(*b);
    }
    let mut out = [0u8; 8];
    for (i, o) in out.iter_mut().enumerate() {
        let shift = 49 - 7 * i;
        *o = u8::try_from((bits >> shift) & 0x7f).unwrap_or(0) << 1;
    }
    out
}

fn nt_response(hash: &[u8; 16], ch: &[u8; 8]) -> [u8; 24] {
    let mut z = [0u8; 21];
    z[..16].copy_from_slice(hash);
    let mut out = [0u8; 24];
    for i in 0..3 {
        let key = des_key(&z[i * 7..i * 7 + 7]);
        let mut block = des::cipher::generic_array::GenericArray::clone_from_slice(ch);
        if let Ok(c) = Des::new_from_slice(&key) {
            c.encrypt_block(&mut block);
        }
        out[i * 8..i * 8 + 8].copy_from_slice(&block);
    }
    z.fill(0);
    out
}

const MAGIC1: &[u8] = b"Magic server to client signing constant";
const MAGIC2: &[u8] = b"Pad to make it do more than one iteration";
const MPPE_MASTER: &[u8] = b"This is the MPPE Master Key";
const MPPE_SEND_CLIENT: &[u8] =
    b"On the client side, this is the send key; on the server side, it is the receive key.";
const MPPE_RECV_CLIENT: &[u8] =
    b"On the client side, this is the receive key; on the server side, it is the send key.";

fn authenticator_response(hash_hash: &[u8; 16], nt: &[u8; 24], ch: &[u8; 8]) -> String {
    let d = Sha1::new()
        .chain_update(hash_hash)
        .chain_update(nt)
        .chain_update(MAGIC1)
        .finalize();
    let d = Sha1::new()
        .chain_update(d)
        .chain_update(ch)
        .chain_update(MAGIC2)
        .finalize();
    let mut s = String::from("S=");
    for b in d {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

fn master_key(hash_hash: &[u8; 16], nt: &[u8; 24]) -> Zeroizing<[u8; 16]> {
    let d = Sha1::new()
        .chain_update(hash_hash)
        .chain_update(nt)
        .chain_update(MPPE_MASTER)
        .finalize();
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&d[..16]);
    out
}

fn start_key(master: &[u8; 16], magic: &[u8]) -> [u8; 16] {
    let d = Sha1::new()
        .chain_update(master)
        .chain_update([0u8; 40])
        .chain_update(magic)
        .chain_update([0xf2u8; 40])
        .finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// The master session key: the server's receive key then its send key. HMAC pads keys with
/// zeros, so this equals the 64-byte form some peers use.
fn msk(master: &[u8; 16]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(32));
    out.extend_from_slice(&start_key(master, MPPE_SEND_CLIENT));
    out.extend_from_slice(&start_key(master, MPPE_RECV_CLIENT));
    out
}

/// An answered MS-CHAPv2 challenge, waiting for the server's verdict.
pub struct MsChapPending {
    expected: String,
    master: Zeroizing<[u8; 16]>,
    ms_id: u8,
}

impl std::fmt::Debug for MsChapPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MsChapPending")
    }
}

fn ms_header(opcode: u8, ms_id: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![opcode, ms_id, 0, 0];
    out.extend_from_slice(body);
    let n = out.len();
    crate::set_len16(&mut out, 2, n)?;
    Ok(out)
}

/// Answers an EAP-MSCHAPv2 challenge request.
pub fn mschap_respond(
    req: &Packet,
    user: &str,
    password: &str,
) -> std::result::Result<(Packet, MsChapPending), MsChapError> {
    let mut peer = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut peer);
    mschap_respond_with(req, user, password, peer)
}

fn mschap_respond_with(
    req: &Packet,
    user: &str,
    password: &str,
    peer: [u8; 16],
) -> std::result::Result<(Packet, MsChapPending), MsChapError> {
    credential(user)?;
    credential(password)?;
    let mut r = Reader::new(&req.data);
    let bad = |_| MsChapError::Malformed;
    if r.u8().map_err(bad)? != op::CHALLENGE {
        return Err(MsChapError::Malformed);
    }
    let ms_id = r.u8().map_err(bad)?;
    r.u16().map_err(bad)?;
    if r.u8().map_err(bad)? != 16 {
        return Err(MsChapError::Malformed);
    }
    let mut auth = [0u8; 16];
    auth.copy_from_slice(r.take(16).map_err(bad)?);
    let hash = nt_password_hash(password);
    let hash_hash: Zeroizing<[u8; 16]> = Zeroizing::new(Md4::digest(*hash).into());
    let ch = challenge_hash(&peer, &auth, user);
    let nt = nt_response(&hash, &ch);
    let mut body = vec![49];
    body.extend_from_slice(&peer);
    body.extend_from_slice(&[0; 8]);
    body.extend_from_slice(&nt);
    body.push(0);
    body.extend_from_slice(user.as_bytes());
    let data = ms_header(op::RESPONSE, ms_id, &body).map_err(|_| MsChapError::Malformed)?;
    Ok((
        Packet::response(req.id, method::MSCHAPV2, data),
        MsChapPending {
            expected: authenticator_response(&hash_hash, &nt, &ch),
            master: master_key(&hash_hash, &nt),
            ms_id,
        },
    ))
}

/// What the server said after the response.
#[derive(Debug)]
pub enum MsChapOutcome {
    /// Accepted and proven: send `ack`; `msk` authenticates the final AUTH payloads.
    Success {
        /// The acknowledgement to send.
        ack: Packet,
        /// Master session key.
        msk: Zeroizing<Vec<u8>>,
    },
    /// Refused: send `ack`, then expect EAP Failure.
    Failure {
        /// The acknowledgement to send.
        ack: Packet,
        /// The error.
        error: MsChapError,
    },
}

impl MsChapPending {
    /// Handles the server's success or failure request.
    pub fn verdict(self, req: &Packet) -> std::result::Result<MsChapOutcome, MsChapError> {
        if req.code != code::REQUEST || req.method != Some(method::MSCHAPV2) {
            return Err(MsChapError::Malformed);
        }
        let opcode = *req.data.first().ok_or(MsChapError::Malformed)?;
        let text = String::from_utf8_lossy(req.data.get(4..).unwrap_or_default()).into_owned();
        let ack = |opc: u8| Packet::response(req.id, method::MSCHAPV2, vec![opc]);
        match opcode {
            op::SUCCESS => {
                let proof = text.split_whitespace().next().unwrap_or_default();
                // Compared in full; the value is public once sent.
                if !proof.eq_ignore_ascii_case(&self.expected) {
                    return Err(MsChapError::BadServerProof);
                }
                let _ = self.ms_id;
                Ok(MsChapOutcome::Success {
                    ack: ack(op::SUCCESS),
                    msk: msk(&self.master),
                })
            }
            op::FAILURE => {
                let code = text
                    .split_whitespace()
                    .find_map(|w| w.strip_prefix("E="))
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(0);
                Ok(MsChapOutcome::Failure {
                    ack: ack(op::FAILURE),
                    error: MsChapError::Refused { code },
                })
            }
            _ => Err(MsChapError::Malformed),
        }
    }
}

/// The server side of MS-CHAPv2, for the test responder and mock gateways.
pub mod server {
    use super::*;

    /// A challenge request with a random authenticator challenge.
    pub fn challenge(id: u8, ms_id: u8) -> (Packet, [u8; 16]) {
        let mut auth = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut auth);
        let mut body = vec![16];
        body.extend_from_slice(&auth);
        body.extend_from_slice(b"gateway");
        let data = ms_header(op::CHALLENGE, ms_id, &body).unwrap_or_default();
        (
            Packet {
                code: code::REQUEST,
                id,
                method: Some(method::MSCHAPV2),
                data,
            },
            auth,
        )
    }

    /// Checks a response against the password. On success returns the success request and
    /// the master session key; otherwise the failure request.
    pub fn verify(
        resp: &Packet,
        auth: &[u8; 16],
        password: &str,
        next_id: u8,
    ) -> std::result::Result<(Packet, Zeroizing<Vec<u8>>), Packet> {
        let fail = || Packet {
            code: code::REQUEST,
            id: next_id,
            method: Some(method::MSCHAPV2),
            data: ms_header(op::FAILURE, 0, b"E=691 R=0 V=3").unwrap_or_default(),
        };
        let d = &resp.data;
        if resp.method != Some(method::MSCHAPV2)
            || d.len() < 4 + 49
            || d[0] != op::RESPONSE
            || d[4] != 49
        {
            return Err(fail());
        }
        let mut peer = [0u8; 16];
        peer.copy_from_slice(&d[5..21]);
        let nt: &[u8] = &d[29..53];
        let user = String::from_utf8_lossy(&d[54..]).into_owned();
        let hash = nt_password_hash(password);
        let ch = challenge_hash(&peer, auth, &user);
        let want = nt_response(&hash, &ch);
        if want != nt {
            return Err(fail());
        }
        let hh: [u8; 16] = Md4::digest(*hash).into();
        let s = authenticator_response(&hh, &want, &ch);
        let data =
            ms_header(op::SUCCESS, d[1], format!("{s} M=welcome").as_bytes()).unwrap_or_default();
        Ok((
            Packet {
                code: code::REQUEST,
                id: next_id,
                method: Some(method::MSCHAPV2),
                data,
            },
            msk(&master_key(&hh, &want)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    /// RFC 2759 section 9.2 and RFC 3079 section 3.5.3 (whose start key is the server's send key).
    #[test]
    fn rfc_vectors() {
        let auth: [u8; 16] = unhex("5B5D7C7D7B3F2F3E3C2C602132262628")
            .try_into()
            .unwrap();
        let peer: [u8; 16] = unhex("21402324255E262A28295F2B3A337C7E")
            .try_into()
            .unwrap();
        let hash = nt_password_hash("clientPass");
        assert_eq!(hash.to_vec(), unhex("44EBBA8D5312B8D611474411F56989AE"));
        let ch = challenge_hash(&peer, &auth, "User");
        assert_eq!(ch.to_vec(), unhex("D02E4386BCE91226"));
        let nt = nt_response(&hash, &ch);
        assert_eq!(
            nt.to_vec(),
            unhex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
        );
        let hh: [u8; 16] = Md4::digest(*hash).into();
        assert_eq!(
            authenticator_response(&hh, &nt, &ch),
            "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        );
        let mk = master_key(&hh, &nt);
        assert_eq!(mk.to_vec(), unhex("FDECE3717A8C838CB388E527AE3CDD31"));
        assert_eq!(
            start_key(&mk, MPPE_RECV_CLIENT).to_vec(),
            unhex("8B7CDC149B993A1BA118CB153F56DCCB")
        );
    }

    #[test]
    fn exchange() {
        let mut data = vec![op::CHALLENGE, 7, 0, 0, 16];
        data.extend_from_slice(&unhex("5B5D7C7D7B3F2F3E3C2C602132262628"));
        data.extend_from_slice(b"gw");
        let req = Packet {
            code: code::REQUEST,
            id: 3,
            method: Some(method::MSCHAPV2),
            data,
        };
        let peer: [u8; 16] = unhex("21402324255E262A28295F2B3A337C7E")
            .try_into()
            .unwrap();
        let (resp, pending) = mschap_respond_with(&req, "User", "clientPass", peer).unwrap();
        let enc = resp.encode().unwrap();
        assert_eq!(Packet::parse(&enc).unwrap(), resp);
        assert_eq!(resp.data.len(), 4 + 1 + 49 + 4);
        let mut ok = vec![op::SUCCESS, 7, 0, 0];
        ok.extend_from_slice(b"S=407A5589115FD0D6209F510FE9C04566932CDA56 M=ok");
        let req = Packet {
            code: code::REQUEST,
            id: 4,
            method: Some(method::MSCHAPV2),
            data: ok,
        };
        match pending.verdict(&req).unwrap() {
            MsChapOutcome::Success { msk, .. } => assert_eq!(msk.len(), 32),
            MsChapOutcome::Failure { .. } => panic!("expected success"),
        }
    }

    proptest::proptest! {
        #[test]
        fn never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..120)) {
            if let Ok(p) = Packet::parse(&b) {
                let _ = mschap_respond(&p, "u", "p");
                let mut d = vec![op::CHALLENGE, 1, 0, 0, 16];
                d.extend_from_slice(&[0; 16]);
                let ch = Packet { code: code::REQUEST, id: 1, method: Some(26), data: d };
                if let Ok((_, pending)) = mschap_respond(&ch, "u", "p") {
                    let _ = pending.verdict(&p);
                }
            }
        }
    }
}
