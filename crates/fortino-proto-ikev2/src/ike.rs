//! The client's IKE SA, without I/O: builds requests, checks responses, answers the gateway's
//! requests (liveness checks, deletes, rekeys) and derives the child SA keys.
//!
//! Authentication: the gateway always proves the preshared key in its first IKE_AUTH
//! response, before any user credential is sent. The client then proves the same key, or,
//! with EAP, runs EAP-MSCHAPv2 and both sides prove the EAP master session key.

use crate::cp;
use crate::crypto::{Aead, IkeKeys, Key, Prf, nat_hash};
use crate::dh::KeyPair;
use crate::eap::{self, MsChapError, MsChapOutcome, MsChapPending, Packet};
use crate::esp::{Inbound, Outbound};
use crate::message::{
    Chain, Exchange, HEADER_LEN, Header, RawPayload, build_plain, flags, payloads, pt,
};
use crate::payload::{
    AUTH_SHARED_KEY, Auth, Delete, Id, Ke, Notify, Selector, encode_ts, notify, parse_nonce,
    parse_ts,
};
use crate::sa::{self, Proposal, Protocol, Transform, tt};
use rand::RngCore;
use std::net::SocketAddrV4;
use zeroize::Zeroizing;

/// Nonce length sent.
const NONCE_LEN: usize = 32;
/// Most retries after INVALID_KE_PAYLOAD or a cookie.
const MAX_INIT_RETRIES: u8 = 3;

/// What the client offers and who it is.
#[derive(Debug, Clone)]
pub struct Config {
    /// IKE SA proposals, in order of preference.
    pub ike: Vec<(Aead, Prf)>,
    /// Diffie-Hellman groups for the IKE SA; the first is used for the first key exchange.
    pub dh_groups: Vec<u16>,
    /// ESP proposals.
    pub esp: Vec<Aead>,
    /// Groups accepted for a key exchange when the gateway rekeys the child SA.
    pub pfs_groups: Vec<u16>,
    /// This client's identity.
    pub local_id: String,
    /// The identity the gateway must present, if pinned.
    pub peer_id: Option<String>,
    /// Which of the gateway's tunnels to use, where several share its address.
    pub network_id: Option<u8>,
    /// Authenticate the user with EAP.
    pub eap: bool,
    /// The gateway's address, for NAT detection.
    pub gateway: SocketAddrV4,
}

/// Why the IKE SA failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IkeError {
    /// A malformed or unexpected message.
    #[error("protocol error: {0}")]
    Protocol(#[from] crate::Error),
    /// The gateway accepted none of the proposals.
    #[error("the gateway accepted none of the proposed algorithms")]
    NoProposal,
    /// The gateway's proof of the preshared key is wrong.
    #[error("the gateway did not prove the preshared key")]
    PeerAuth,
    /// The gateway presented another identity than the one configured.
    #[error("the gateway presented an unexpected identity")]
    PeerIdentity,
    /// The gateway refused the authentication.
    #[error("the gateway refused the authentication")]
    AuthFailed,
    /// The gateway refused the user's credentials (MS-CHAPv2 error code).
    #[error("the gateway refused the user name or password")]
    Credentials(u32),
    /// The gateway wants an EAP method other than MS-CHAPv2.
    #[error("the gateway requires an EAP method this client doesn't support")]
    EapMethod,
    /// The gateway reported an error.
    #[error("the gateway reported error {0}")]
    Notify(u16),
    /// The gateway assigned no address.
    #[error("the gateway assigned no address")]
    NoAddress,
}

/// A child SA's two directions.
#[derive(Debug)]
pub struct ChildSa {
    /// What this client sends.
    pub outbound: Outbound,
    /// What this client receives.
    pub inbound: Inbound,
}

/// The tunnel, once established.
#[derive(Debug)]
pub struct Established {
    /// ESP keys.
    pub child: ChildSa,
    /// Address and DNS settings.
    pub config: cp::Reply,
    /// The networks behind the gateway.
    pub remote: Vec<Selector>,
}

/// The result of an IKE_SA_INIT response.
#[derive(Debug)]
pub enum InitStep {
    /// Send this IKE_SA_INIT again (a cookie or another group was asked for).
    Retry(Vec<u8>),
    /// The IKE SA has keys; continue with IKE_AUTH.
    Done,
}

/// The result of an IKE_AUTH response.
#[derive(Debug)]
pub enum AuthStep {
    /// Send this.
    Send(Vec<u8>),
    /// The gateway proved the key and asks for the user's password: call
    /// [`Initiator::password`].
    NeedPassword,
    /// Established.
    Established(Box<Established>),
}

/// Something the established IKE SA wants done.
#[derive(Debug)]
pub enum Event {
    /// Send this datagram.
    Send(Vec<u8>),
    /// The gateway answered our request.
    Answered,
    /// New ESP keys replace the current ones.
    Rekeyed(Box<ChildSa>),
    /// The gateway closed the tunnel.
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waiting {
    Nothing,
    SaInit,
    Auth,
    Informational,
    DeleteChild,
    RekeyChild,
}

struct ChildRekey {
    spi: u32,
    nonce: Vec<u8>,
    dh: Option<KeyPair>,
    aead_choices: Vec<Aead>,
}

/// The client's IKE SA.
pub struct Initiator {
    cfg: Config,
    psk: Key,
    spi_i: u64,
    spi_r: u64,
    ni: Vec<u8>,
    nr: Vec<u8>,
    dh: Option<KeyPair>,
    cookie: Option<Vec<u8>>,
    retries: u8,
    init_req: Vec<u8>,
    init_resp: Vec<u8>,
    keys: Option<IkeKeys>,
    next_id: u32,
    peer_next: u32,
    outstanding: Option<(u32, Vec<u8>)>,
    waiting: Waiting,
    last_response: Option<(u32, Vec<u8>)>,
    id_i: Vec<u8>,
    id_r: Option<Vec<u8>>,
    user: String,
    child_spi: u32,
    peer_proven: bool,
    mschap: Option<(u8, MsChapPendingBox)>,
    msk: Option<Key>,
    /// Our inbound SPI and the gateway's for the current child SA.
    current: Option<(u32, u32)>,
    rekey: Option<ChildRekey>,
    /// Old inbound SPIs to delete once a rekey is done.
    retired: Vec<u32>,
}

/// Holds the pending MS-CHAPv2 challenge, if the password is still to come.
enum MsChapPendingBox {
    Challenge(Packet),
    Answered(MsChapPending),
}

impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator")
            .field("spi_i", &format_args!("{:016x}", self.spi_i))
            .field("spi_r", &format_args!("{:016x}", self.spi_r))
            .field("waiting", &self.waiting)
            .finish_non_exhaustive()
    }
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut v);
    v
}

fn random_spi32() -> u32 {
    // SPIs below 256 are reserved.
    loop {
        let s = rand::random::<u32>();
        if s >= 256 {
            return s;
        }
    }
}

fn find<'a>(list: &'a [RawPayload<'a>], kind: u8) -> Option<&'a RawPayload<'a>> {
    list.iter().find(|p| p.kind == kind)
}

fn notifies(list: &[RawPayload<'_>]) -> Vec<Notify> {
    list.iter()
        .filter(|p| p.kind == pt::NOTIFY)
        .filter_map(|p| Notify::parse(p.body).ok())
        .collect()
}

/// The first error notify, mapped.
fn error_in(list: &[RawPayload<'_>]) -> Option<IkeError> {
    notifies(list)
        .into_iter()
        .find(Notify::is_error)
        .map(|n| match n.kind {
            notify::NO_PROPOSAL_CHOSEN => IkeError::NoProposal,
            notify::AUTHENTICATION_FAILED => IkeError::AuthFailed,
            notify::INTERNAL_ADDRESS_FAILURE | notify::FAILED_CP_REQUIRED => IkeError::NoAddress,
            k => IkeError::Notify(k),
        })
}

fn critical_check(list: &[RawPayload<'_>]) -> Result<(), IkeError> {
    const KNOWN: [u8; 15] = [
        pt::SA,
        pt::KE,
        pt::IDI,
        pt::IDR,
        pt::CERT,
        pt::CERTREQ,
        pt::AUTH,
        pt::NONCE,
        pt::NOTIFY,
        pt::DELETE,
        pt::VENDOR,
        pt::TSI,
        pt::TSR,
        pt::CP,
        pt::EAP,
    ];
    if list.iter().any(|p| p.critical && !KNOWN.contains(&p.kind)) {
        return Err(crate::Error::UnsupportedCritical.into());
    }
    Ok(())
}

fn esp_proposals(esp: &[Aead], spi: u32) -> Vec<Proposal> {
    esp.iter()
        .enumerate()
        .map(|(i, a)| Proposal {
            num: u8::try_from(i + 1).unwrap_or(u8::MAX),
            protocol: Protocol::Esp,
            spi: spi.to_be_bytes().to_vec(),
            transforms: vec![
                Transform::encr(sa::id::ENCR_AES_GCM_16, a.key_bits()),
                Transform::new(tt::ESN, sa::id::ESN_NONE),
            ],
        })
        .collect()
}

/// The ESP cipher and the gateway's SPI from a chosen proposal.
fn chosen_esp(body: &[u8], offered: &[Aead]) -> Result<(Aead, u32), IkeError> {
    let p = sa::parse(body)?;
    let [p] = p.as_slice() else {
        return Err(crate::Error::Invalid("chosen proposals").into());
    };
    if p.protocol != Protocol::Esp {
        return Err(crate::Error::Invalid("chosen protocol").into());
    }
    let e = p.get(tt::ENCR).ok_or(IkeError::NoProposal)?;
    let aead = (e.id == sa::id::ENCR_AES_GCM_16)
        .then(|| e.key_bits.and_then(Aead::from_key_bits))
        .flatten()
        .filter(|a| offered.contains(a))
        .ok_or(IkeError::NoProposal)?;
    if p.get(tt::ESN).is_some_and(|t| t.id != sa::id::ESN_NONE) {
        return Err(IkeError::NoProposal);
    }
    let spi: [u8; 4] = p
        .spi
        .as_slice()
        .try_into()
        .map_err(|_| crate::Error::Invalid("SPI"))?;
    Ok((aead, u32::from_be_bytes(spi)))
}

impl Initiator {
    /// A new IKE SA. `psk` is the key shared with the gateway.
    pub fn new(cfg: Config, psk: &[u8], user: &str) -> Result<Self, IkeError> {
        if cfg.ike.is_empty() || cfg.dh_groups.is_empty() || cfg.esp.is_empty() || psk.is_empty() {
            return Err(crate::Error::Invalid("configuration").into());
        }
        let id_i = Id::from_text(&cfg.local_id).encode();
        Ok(Self {
            psk: Zeroizing::new(psk.to_vec()),
            spi_i: loop {
                let s = rand::random::<u64>();
                if s != 0 {
                    break s;
                }
            },
            spi_r: 0,
            ni: random_bytes(NONCE_LEN),
            nr: Vec::new(),
            dh: None,
            cookie: None,
            retries: 0,
            init_req: Vec::new(),
            init_resp: Vec::new(),
            keys: None,
            next_id: 0,
            peer_next: 0,
            outstanding: None,
            waiting: Waiting::Nothing,
            last_response: None,
            id_i,
            id_r: None,
            user: user.to_owned(),
            child_spi: random_spi32(),
            peer_proven: false,
            mschap: None,
            msk: None,
            current: None,
            rekey: None,
            retired: Vec::new(),
            cfg,
        })
    }

    /// The IKE SPIs, for logs.
    pub fn spis(&self) -> (u64, u64) {
        (self.spi_i, self.spi_r)
    }

    /// Whether a request is waiting for its response.
    pub fn busy(&self) -> bool {
        self.outstanding.is_some()
    }

    /// The outstanding request, to send again after a timeout.
    pub fn retransmit(&self) -> Option<&[u8]> {
        self.outstanding.as_ref().map(|(_, m)| m.as_slice())
    }

    fn header(&self, exchange: Exchange, id: u32, response: bool) -> Header {
        Header {
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            next: 0,
            exchange,
            flags: flags::INITIATOR | if response { flags::RESPONSE } else { 0 },
            message_id: id,
            length: 0,
        }
    }

    fn keys(&self) -> Result<&IkeKeys, IkeError> {
        self.keys
            .as_ref()
            .ok_or(IkeError::Protocol(crate::Error::Invalid("state")))
    }

    fn request(
        &mut self,
        exchange: Exchange,
        chain: &Chain,
        waiting: Waiting,
    ) -> Result<Vec<u8>, IkeError> {
        let id = self.next_id;
        let msg = self.keys()?.seal(
            self.header(exchange, id, false),
            chain.first(),
            &chain.encode(pt::NONE)?,
            true,
        )?;
        self.next_id = self.next_id.wrapping_add(1);
        self.outstanding = Some((id, msg.clone()));
        self.waiting = waiting;
        Ok(msg)
    }

    /// Builds the IKE_SA_INIT request.
    pub fn sa_init(&mut self) -> Result<Vec<u8>, IkeError> {
        let group = self
            .dh
            .as_ref()
            .map_or(self.cfg.dh_groups[0], KeyPair::group);
        let dh = match self.dh.take() {
            Some(d) if d.group() == group => d,
            _ => KeyPair::generate(group).ok_or(IkeError::NoProposal)?,
        };
        let proposals: Vec<Proposal> = self
            .cfg
            .ike
            .iter()
            .enumerate()
            .map(|(i, (a, p))| {
                let mut transforms = vec![
                    Transform::encr(sa::id::ENCR_AES_GCM_16, a.key_bits()),
                    Transform::new(tt::PRF, p.id()),
                ];
                // The group of the KE payload first.
                transforms.push(Transform::new(tt::DH, group));
                transforms.extend(
                    self.cfg
                        .dh_groups
                        .iter()
                        .filter(|g| **g != group)
                        .map(|g| Transform::new(tt::DH, *g)),
                );
                Proposal {
                    num: u8::try_from(i + 1).unwrap_or(u8::MAX),
                    protocol: Protocol::Ike,
                    spi: Vec::new(),
                    transforms,
                }
            })
            .collect();
        let mut c = Chain::new();
        if let Some(cookie) = &self.cookie {
            c.push(
                pt::NOTIFY,
                Notify::new(notify::COOKIE, cookie.clone()).encode()?,
            );
        }
        c.push(pt::SA, sa::encode(&proposals)?);
        c.push(
            pt::KE,
            Ke {
                group,
                data: dh.public.clone(),
            }
            .encode(),
        );
        c.push(pt::NONCE, self.ni.clone());
        // A source hash that matches no address tells the gateway this client is behind NAT,
        // so ESP is carried in UDP on port 4500: the tunnel device can't receive bare ESP.
        c.push(
            pt::NOTIFY,
            Notify::new(notify::NAT_DETECTION_SOURCE_IP, random_bytes(20)).encode()?,
        );
        let g = self.cfg.gateway;
        c.push(
            pt::NOTIFY,
            Notify::new(
                notify::NAT_DETECTION_DESTINATION_IP,
                nat_hash(self.spi_i, 0, *g.ip(), g.port()),
            )
            .encode()?,
        );
        if let Some(id) = self.cfg.network_id {
            c.push(
                pt::NOTIFY,
                Notify::new(notify::NETWORK_ID, vec![id]).encode()?,
            );
        }
        self.dh = Some(dh);
        let msg = build_plain(self.header(Exchange::SaInit, 0, false), &c)?;
        self.init_req = msg.clone();
        self.outstanding = Some((0, msg.clone()));
        self.waiting = Waiting::SaInit;
        self.next_id = 1;
        Ok(msg)
    }

    /// Handles the IKE_SA_INIT response.
    pub fn on_sa_init(&mut self, msg: &[u8]) -> Result<InitStep, IkeError> {
        let h = Header::parse(msg)?;
        if self.waiting != Waiting::SaInit
            || h.exchange != Exchange::SaInit
            || !h.is_response()
            || h.message_id != 0
            || h.spi_i != self.spi_i
        {
            return Err(crate::Error::Invalid("unexpected message").into());
        }
        let list = payloads(h.next, &msg[HEADER_LEN..])?;
        critical_check(&list)?;
        for n in notifies(&list) {
            match n.kind {
                notify::COOKIE if self.retries < MAX_INIT_RETRIES && n.data.len() <= 64 => {
                    self.retries += 1;
                    self.cookie = Some(n.data);
                    return Ok(InitStep::Retry(self.sa_init()?));
                }
                notify::INVALID_KE_PAYLOAD if self.retries < MAX_INIT_RETRIES => {
                    let g = n.data.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
                    let g = g
                        .filter(|g| self.cfg.dh_groups.contains(g))
                        .ok_or(IkeError::NoProposal)?;
                    self.retries += 1;
                    self.dh = Some(KeyPair::generate(g).ok_or(IkeError::NoProposal)?);
                    return Ok(InitStep::Retry(self.sa_init()?));
                }
                _ => {}
            }
        }
        if let Some(e) = error_in(&list) {
            return Err(e);
        }
        if h.spi_r == 0 {
            return Err(crate::Error::Invalid("responder SPI").into());
        }
        let props = sa::parse(
            find(&list, pt::SA)
                .ok_or(crate::Error::Invalid("missing SA"))?
                .body,
        )?;
        let [p] = props.as_slice() else {
            return Err(crate::Error::Invalid("chosen proposals").into());
        };
        let e = p.get(tt::ENCR).ok_or(IkeError::NoProposal)?;
        let aead = (e.id == sa::id::ENCR_AES_GCM_16)
            .then(|| e.key_bits.and_then(Aead::from_key_bits))
            .flatten()
            .ok_or(IkeError::NoProposal)?;
        let prf = p
            .get(tt::PRF)
            .and_then(|t| Prf::from_id(t.id))
            .ok_or(IkeError::NoProposal)?;
        if !self.cfg.ike.contains(&(aead, prf)) {
            return Err(IkeError::NoProposal);
        }
        let ke = Ke::parse(
            find(&list, pt::KE)
                .ok_or(crate::Error::Invalid("missing KE"))?
                .body,
        )?;
        let dh = self.dh.as_ref().ok_or(crate::Error::Invalid("state"))?;
        if ke.group != dh.group() || p.get(tt::DH).map(|t| t.id) != Some(dh.group()) {
            return Err(IkeError::NoProposal);
        }
        self.nr = parse_nonce(
            find(&list, pt::NONCE)
                .ok_or(crate::Error::Invalid("missing nonce"))?
                .body,
        )?;
        let shared = dh.shared(&ke.data)?;
        self.spi_r = h.spi_r;
        self.keys = Some(IkeKeys::derive(
            prf, aead, &shared, &self.ni, &self.nr, self.spi_i, self.spi_r,
        ));
        self.dh = None;
        self.init_resp = msg.to_vec();
        self.outstanding = None;
        self.waiting = Waiting::Nothing;
        Ok(InitStep::Done)
    }

    /// Builds the first IKE_AUTH request.
    pub fn auth(&mut self) -> Result<Vec<u8>, IkeError> {
        let mut c = Chain::new();
        c.push(pt::IDI, self.id_i.clone());
        if let Some(peer) = &self.cfg.peer_id {
            c.push(pt::IDR, Id::from_text(peer).encode());
        }
        if !self.cfg.eap {
            let data = self
                .keys()?
                .auth(&self.psk, true, &self.init_req, &self.nr, &self.id_i);
            c.push(
                pt::AUTH,
                Auth {
                    method: AUTH_SHARED_KEY,
                    data: data.to_vec(),
                }
                .encode(),
            );
        }
        c.push(pt::CP, cp::request()?);
        c.push(
            pt::SA,
            sa::encode(&esp_proposals(&self.cfg.esp, self.child_spi))?,
        );
        c.push(pt::TSI, encode_ts(&[Selector::ALL])?);
        c.push(pt::TSR, encode_ts(&[Selector::ALL])?);
        self.request(Exchange::Auth, &c, Waiting::Auth)
    }

    fn open_response(&mut self, msg: &[u8], exchange: Exchange) -> Result<(u8, Vec<u8>), IkeError> {
        let h = Header::parse(msg)?;
        let (id, _) = self
            .outstanding
            .as_ref()
            .ok_or(crate::Error::Invalid("unexpected response"))?;
        if h.exchange != exchange
            || !h.is_response()
            || h.message_id != *id
            || h.spi_i != self.spi_i
            || h.spi_r != self.spi_r
        {
            return Err(crate::Error::Invalid("unexpected message").into());
        }
        let inner = self.keys()?.open(msg, false)?;
        self.outstanding = None;
        self.waiting = Waiting::Nothing;
        Ok(inner)
    }

    fn check_peer(&mut self, list: &[RawPayload<'_>], key: &[u8]) -> Result<(), IkeError> {
        let idr = find(list, pt::IDR)
            .ok_or(crate::Error::Invalid("missing IDr"))?
            .body;
        if let Some(peer) = &self.cfg.peer_id
            && Id::parse(idr)?.data != Id::from_text(peer).data
        {
            return Err(IkeError::PeerIdentity);
        }
        let auth = Auth::parse(find(list, pt::AUTH).ok_or(IkeError::AuthFailed)?.body)?;
        if auth.method != AUTH_SHARED_KEY {
            return Err(IkeError::PeerAuth);
        }
        let want = self
            .keys()?
            .auth(key, false, &self.init_resp, &self.ni, idr);
        if !constant_eq(&want, &auth.data) {
            return Err(IkeError::PeerAuth);
        }
        self.id_r = Some(idr.to_vec());
        Ok(())
    }

    /// Handles an IKE_AUTH response.
    pub fn on_auth(&mut self, msg: &[u8]) -> Result<AuthStep, IkeError> {
        if self.waiting != Waiting::Auth {
            return Err(crate::Error::Invalid("unexpected message").into());
        }
        let (first, inner) = self.open_response(msg, Exchange::Auth)?;
        let list = payloads(first, &inner)?;
        critical_check(&list)?;
        if let Some(e) = error_in(&list) {
            return Err(e);
        }
        if !self.peer_proven {
            let psk = self.psk.clone();
            self.check_peer(&list, &psk)?;
            self.peer_proven = true;
        } else if let Some(msk) = self.msk.clone()
            && find(&list, pt::AUTH).is_some()
        {
            // The final response: the gateway proves the EAP key.
            let idr = self.id_r.clone().unwrap_or_default();
            let auth = Auth::parse(find(&list, pt::AUTH).ok_or(IkeError::AuthFailed)?.body)?;
            let want = self
                .keys()?
                .auth(&msk, false, &self.init_resp, &self.ni, &idr);
            if auth.method != AUTH_SHARED_KEY || !constant_eq(&want, &auth.data) {
                return Err(IkeError::PeerAuth);
            }
        }
        if let Some(e) = find(&list, pt::EAP) {
            return self.on_eap(&Packet::parse(e.body)?);
        }
        if self.cfg.eap && self.msk.is_none() {
            return Err(crate::Error::Invalid("missing EAP").into());
        }
        self.established(&list)
            .map(|e| AuthStep::Established(Box::new(e)))
    }

    fn eap_request(&mut self, p: &Packet) -> Result<AuthStep, IkeError> {
        let mut c = Chain::new();
        c.push(pt::EAP, p.encode()?);
        Ok(AuthStep::Send(self.request(
            Exchange::Auth,
            &c,
            Waiting::Auth,
        )?))
    }

    fn on_eap(&mut self, p: &Packet) -> Result<AuthStep, IkeError> {
        match (p.code, p.method) {
            (eap::code::REQUEST, Some(eap::method::IDENTITY)) => {
                let r =
                    Packet::response(p.id, eap::method::IDENTITY, self.user.as_bytes().to_vec());
                self.eap_request(&r)
            }
            (eap::code::REQUEST, Some(eap::method::NOTIFICATION)) => {
                let r = Packet::response(p.id, eap::method::NOTIFICATION, Vec::new());
                self.eap_request(&r)
            }
            (eap::code::REQUEST, Some(eap::method::MSCHAPV2)) => match self.mschap.take() {
                None => {
                    self.mschap = Some((p.id, MsChapPendingBox::Challenge(p.clone())));
                    Ok(AuthStep::NeedPassword)
                }
                Some((_, MsChapPendingBox::Answered(pending))) => match pending.verdict(p) {
                    Ok(MsChapOutcome::Success { ack, msk }) => {
                        self.msk = Some(msk);
                        self.eap_request(&ack)
                    }
                    Ok(MsChapOutcome::Failure {
                        error: MsChapError::Refused { code },
                        ..
                    }) => Err(IkeError::Credentials(code)),
                    Ok(MsChapOutcome::Failure { .. }) | Err(MsChapError::Malformed) => {
                        Err(crate::Error::Invalid("MS-CHAPv2").into())
                    }
                    Err(MsChapError::BadServerProof) | Err(MsChapError::Refused { .. }) => {
                        Err(IkeError::PeerAuth)
                    }
                },
                Some((_, MsChapPendingBox::Challenge(_))) => {
                    Err(crate::Error::Invalid("MS-CHAPv2").into())
                }
            },
            (eap::code::REQUEST, Some(_)) => {
                // Legacy Nak: MS-CHAPv2 is the only method offered.
                let r = Packet::response(p.id, eap::method::NAK, vec![eap::method::MSCHAPV2]);
                if self.mschap.is_some() {
                    return Err(IkeError::EapMethod);
                }
                self.eap_request(&r)
            }
            (eap::code::SUCCESS, _) => {
                let msk = self.msk.clone().ok_or(IkeError::EapMethod)?;
                let data = self
                    .keys()?
                    .auth(&msk, true, &self.init_req, &self.nr, &self.id_i);
                let mut c = Chain::new();
                c.push(
                    pt::AUTH,
                    Auth {
                        method: AUTH_SHARED_KEY,
                        data: data.to_vec(),
                    }
                    .encode(),
                );
                Ok(AuthStep::Send(self.request(
                    Exchange::Auth,
                    &c,
                    Waiting::Auth,
                )?))
            }
            (eap::code::FAILURE, _) => Err(IkeError::Credentials(0)),
            _ => Err(crate::Error::Invalid("EAP").into()),
        }
    }

    /// Answers the gateway's MS-CHAPv2 challenge with the password.
    pub fn password(&mut self, password: &str) -> Result<Vec<u8>, IkeError> {
        let Some((id, MsChapPendingBox::Challenge(req))) = self.mschap.take() else {
            return Err(crate::Error::Invalid("state").into());
        };
        let (resp, pending) = eap::mschap_respond(&req, &self.user, password)
            .map_err(|_| IkeError::Protocol(crate::Error::Invalid("credentials")))?;
        self.mschap = Some((id, MsChapPendingBox::Answered(pending)));
        let mut c = Chain::new();
        c.push(pt::EAP, resp.encode()?);
        self.request(Exchange::Auth, &c, Waiting::Auth)
    }

    fn established(&mut self, list: &[RawPayload<'_>]) -> Result<Established, IkeError> {
        let (aead, peer_spi) = chosen_esp(
            find(list, pt::SA)
                .ok_or(crate::Error::Invalid("missing SA"))?
                .body,
            &self.cfg.esp,
        )?;
        let config = find(list, pt::CP)
            .map(|p| cp::parse_reply(p.body))
            .transpose()?
            .unwrap_or_default();
        if config.address.is_none() {
            return Err(IkeError::NoAddress);
        }
        let remote = find(list, pt::TSR)
            .map(|p| parse_ts(p.body))
            .transpose()?
            .unwrap_or_default();
        let (out_key, in_key) = self.keys()?.child_keys(aead, None, &self.ni, &self.nr);
        self.current = Some((self.child_spi, peer_spi));
        Ok(Established {
            child: ChildSa {
                outbound: Outbound::new(peer_spi, aead, out_key),
                inbound: Inbound::new(self.child_spi, aead, in_key),
            },
            config,
            remote,
        })
    }

    /// An empty INFORMATIONAL request: a liveness check. `None` while another request waits.
    pub fn liveness(&mut self) -> Result<Option<Vec<u8>>, IkeError> {
        if self.busy() {
            return Ok(None);
        }
        self.request(
            Exchange::Informational,
            &Chain::new(),
            Waiting::Informational,
        )
        .map(Some)
    }

    /// A request deleting the IKE SA (and with it the child SA), sent when disconnecting.
    /// No answer is awaited.
    pub fn delete(&mut self) -> Result<Vec<u8>, IkeError> {
        let mut c = Chain::new();
        c.push(
            pt::DELETE,
            Delete {
                protocol: Protocol::Ike.value(),
                spis: Vec::new(),
            }
            .encode()?,
        );
        let id = self.next_id;
        let msg = self.keys()?.seal(
            self.header(Exchange::Informational, id, false),
            c.first(),
            &c.encode(pt::NONE)?,
            true,
        )?;
        self.next_id = self.next_id.wrapping_add(1);
        Ok(msg)
    }

    /// Starts rekeying the child SA. `None` while another request waits.
    pub fn rekey_child(&mut self) -> Result<Option<Vec<u8>>, IkeError> {
        let Some((ours, _)) = self.current else {
            return Ok(None);
        };
        if self.busy() || self.rekey.is_some() {
            return Ok(None);
        }
        let spi = random_spi32();
        let nonce = random_bytes(NONCE_LEN);
        let dh = match self.cfg.pfs_groups.first() {
            Some(g) => Some(KeyPair::generate(*g).ok_or(IkeError::NoProposal)?),
            None => None,
        };
        let mut props = esp_proposals(&self.cfg.esp, spi);
        if let Some(d) = &dh {
            for p in &mut props {
                p.transforms.push(Transform::new(tt::DH, d.group()));
            }
        }
        let mut c = Chain::new();
        let mut n = Notify::new(notify::REKEY_SA, Vec::new());
        n.protocol = Protocol::Esp.value();
        n.spi = ours.to_be_bytes().to_vec();
        c.push(pt::NOTIFY, n.encode()?);
        c.push(pt::SA, sa::encode(&props)?);
        c.push(pt::NONCE, nonce.clone());
        if let Some(d) = &dh {
            c.push(
                pt::KE,
                Ke {
                    group: d.group(),
                    data: d.public.clone(),
                }
                .encode(),
            );
        }
        c.push(pt::TSI, encode_ts(&[Selector::ALL])?);
        c.push(pt::TSR, encode_ts(&[Selector::ALL])?);
        let msg = self.request(Exchange::CreateChild, &c, Waiting::RekeyChild)?;
        self.rekey = Some(ChildRekey {
            spi,
            nonce,
            dh,
            aead_choices: self.cfg.esp.clone(),
        });
        Ok(Some(msg))
    }

    /// Handles any message once established: answers to our requests and the gateway's own
    /// requests. A message that fails to authenticate is an error the caller drops.
    pub fn handle(&mut self, msg: &[u8]) -> Result<Vec<Event>, IkeError> {
        let h = Header::parse(msg)?;
        if h.spi_i != self.spi_i || h.spi_r != self.spi_r || h.flags & flags::INITIATOR != 0 {
            return Err(crate::Error::Invalid("unknown SA").into());
        }
        if h.is_response() {
            return self.on_response(msg, h);
        }
        // A retransmitted request gets the same answer.
        if let Some((id, resp)) = &self.last_response
            && *id == h.message_id
        {
            return Ok(vec![Event::Send(resp.clone())]);
        }
        if h.message_id != self.peer_next {
            return Err(crate::Error::Invalid("message ID").into());
        }
        let (first, inner) = self.keys()?.open(msg, false)?;
        let list = payloads(first, &inner)?;
        critical_check(&list)?;
        let mut events = Vec::new();
        let mut reply = Chain::new();
        let mut closed = false;
        match h.exchange {
            Exchange::Informational => {
                for p in list.iter().filter(|p| p.kind == pt::DELETE) {
                    let d = Delete::parse(p.body)?;
                    if d.protocol == Protocol::Ike.value() {
                        closed = true;
                    } else if d.protocol == Protocol::Esp.value() {
                        let mut ours = Vec::new();
                        for s in &d.spis {
                            let Ok(s4) = <[u8; 4]>::try_from(s.as_slice()) else {
                                continue;
                            };
                            let theirs = u32::from_be_bytes(s4);
                            if let Some((mine, peer)) = self.current
                                && peer == theirs
                            {
                                ours.push(mine.to_be_bytes().to_vec());
                                closed = true;
                            }
                        }
                        if !ours.is_empty() {
                            reply.push(
                                pt::DELETE,
                                Delete {
                                    protocol: Protocol::Esp.value(),
                                    spis: ours,
                                }
                                .encode()?,
                            );
                        }
                    }
                }
            }
            Exchange::CreateChild => match self.respond_rekey(&list) {
                Ok((chain, child)) => {
                    reply = chain;
                    events.push(Event::Rekeyed(Box::new(child)));
                }
                Err(kind) => {
                    reply.push(pt::NOTIFY, Notify::new(kind, Vec::new()).encode()?);
                }
            },
            Exchange::SaInit | Exchange::Auth => {
                return Err(crate::Error::Invalid("exchange").into());
            }
        }
        let resp = self.keys()?.seal(
            self.header(h.exchange, h.message_id, true),
            reply.first(),
            &reply.encode(pt::NONE)?,
            true,
        )?;
        self.peer_next = self.peer_next.wrapping_add(1);
        self.last_response = Some((h.message_id, resp.clone()));
        events.insert(0, Event::Send(resp));
        if closed {
            events.push(Event::Closed);
        }
        Ok(events)
    }

    fn on_response(&mut self, msg: &[u8], h: Header) -> Result<Vec<Event>, IkeError> {
        let waiting = self.waiting;
        let (first, inner) = self.open_response(msg, h.exchange)?;
        let list = payloads(first, &inner)?;
        let mut events = vec![Event::Answered];
        match waiting {
            Waiting::RekeyChild => {
                let r = self.rekey.take().ok_or(crate::Error::Invalid("state"))?;
                if let Some(e) = error_in(&list) {
                    // The current SA stays; the gateway rekeys it itself, or it expires.
                    let _ = e;
                    return Ok(events);
                }
                let (aead, peer_spi) = chosen_esp(
                    find(&list, pt::SA)
                        .ok_or(crate::Error::Invalid("missing SA"))?
                        .body,
                    &r.aead_choices,
                )?;
                let nr = parse_nonce(
                    find(&list, pt::NONCE)
                        .ok_or(crate::Error::Invalid("missing nonce"))?
                        .body,
                )?;
                let shared = match (&r.dh, find(&list, pt::KE)) {
                    (Some(d), Some(k)) => {
                        let ke = Ke::parse(k.body)?;
                        if ke.group != d.group() {
                            return Err(IkeError::NoProposal);
                        }
                        Some(d.shared(&ke.data)?)
                    }
                    (None, None) => None,
                    _ => return Err(IkeError::NoProposal),
                };
                let (o, i) = self.keys()?.child_keys(
                    aead,
                    shared.as_deref().map(|v| v.as_slice()),
                    &r.nonce,
                    &nr,
                );
                if let Some((old, _)) = self.current.replace((r.spi, peer_spi)) {
                    self.retired.push(old);
                }
                events.push(Event::Rekeyed(Box::new(ChildSa {
                    outbound: Outbound::new(peer_spi, aead, o),
                    inbound: Inbound::new(r.spi, aead, i),
                })));
                // Delete the old SA now that traffic moved.
                let spis: Vec<Vec<u8>> = self
                    .retired
                    .drain(..)
                    .map(|s| s.to_be_bytes().to_vec())
                    .collect();
                let mut c = Chain::new();
                c.push(
                    pt::DELETE,
                    Delete {
                        protocol: Protocol::Esp.value(),
                        spis,
                    }
                    .encode()?,
                );
                events.push(Event::Send(self.request(
                    Exchange::Informational,
                    &c,
                    Waiting::DeleteChild,
                )?));
            }
            Waiting::Informational | Waiting::DeleteChild | Waiting::Nothing => {}
            Waiting::SaInit | Waiting::Auth => return Err(crate::Error::Invalid("state").into()),
        }
        Ok(events)
    }

    /// Answers the gateway's rekey of the child SA. Returns the reply or the notify to refuse
    /// it with. Rekeying the IKE SA itself is refused: the gateway then reauthenticates.
    fn respond_rekey(&mut self, list: &[RawPayload<'_>]) -> Result<(Chain, ChildSa), u16> {
        let sa_body = find(list, pt::SA).ok_or(notify::INVALID_SYNTAX)?.body;
        let props = sa::parse(sa_body).map_err(|_| notify::INVALID_SYNTAX)?;
        let rekeyed = notifies(list)
            .into_iter()
            .find(|n| n.kind == notify::REKEY_SA)
            .ok_or(notify::NO_PROPOSAL_CHOSEN)?;
        let (_, peer_old) = self.current.ok_or(notify::CHILD_SA_NOT_FOUND)?;
        if rekeyed.spi != peer_old.to_be_bytes() {
            return Err(notify::CHILD_SA_NOT_FOUND);
        }
        let ni = find(list, pt::NONCE)
            .and_then(|p| parse_nonce(p.body).ok())
            .ok_or(notify::INVALID_SYNTAX)?;
        let ke = find(list, pt::KE).and_then(|p| Ke::parse(p.body).ok());
        // The first proposal this client accepts.
        let (aead, peer_spi, num, group) = props
            .iter()
            .filter(|p| p.protocol == Protocol::Esp)
            .find_map(|p| {
                let a = p.all(tt::ENCR).find_map(|t| {
                    (t.id == sa::id::ENCR_AES_GCM_16)
                        .then(|| t.key_bits.and_then(Aead::from_key_bits))
                        .flatten()
                        .filter(|a| self.cfg.esp.contains(a))
                })?;
                if p.get(tt::ESN).is_some_and(|t| t.id != sa::id::ESN_NONE) {
                    return None;
                }
                let group = match &ke {
                    Some(k) => Some(
                        p.all(tt::DH)
                            .map(|t| t.id)
                            .find(|g| *g == k.group && self.cfg.pfs_groups.contains(g))?,
                    ),
                    None => None,
                };
                let spi = <[u8; 4]>::try_from(p.spi.as_slice()).ok()?;
                Some((a, u32::from_be_bytes(spi), p.num, group))
            })
            .ok_or(notify::NO_PROPOSAL_CHOSEN)?;
        let (dh, shared) = match (group, &ke) {
            (Some(g), Some(k)) => {
                let d = KeyPair::generate(g).ok_or(notify::NO_PROPOSAL_CHOSEN)?;
                let s = d.shared(&k.data).map_err(|_| notify::INVALID_SYNTAX)?;
                (Some(d), Some(s))
            }
            _ => (None, None),
        };
        let spi = random_spi32();
        let nr = random_bytes(NONCE_LEN);
        let keys = self.keys.as_ref().ok_or(notify::TEMPORARY_FAILURE)?;
        // The gateway initiated: the first keys are its outbound, our inbound.
        let (to_us, from_us) =
            keys.child_keys(aead, shared.as_deref().map(|v| v.as_slice()), &ni, &nr);
        let mut transforms = vec![
            Transform::encr(sa::id::ENCR_AES_GCM_16, aead.key_bits()),
            Transform::new(tt::ESN, sa::id::ESN_NONE),
        ];
        if let Some(d) = &dh {
            transforms.push(Transform::new(tt::DH, d.group()));
        }
        let mut c = Chain::new();
        let chosen = Proposal {
            num,
            protocol: Protocol::Esp,
            spi: spi.to_be_bytes().to_vec(),
            transforms,
        };
        c.push(
            pt::SA,
            sa::encode(&[chosen]).map_err(|_| notify::TEMPORARY_FAILURE)?,
        );
        c.push(pt::NONCE, nr);
        if let Some(d) = &dh {
            c.push(
                pt::KE,
                Ke {
                    group: d.group(),
                    data: d.public.clone(),
                }
                .encode(),
            );
        }
        c.push(
            pt::TSI,
            encode_ts(&[Selector::ALL]).map_err(|_| notify::TEMPORARY_FAILURE)?,
        );
        c.push(
            pt::TSR,
            encode_ts(&[Selector::ALL]).map_err(|_| notify::TEMPORARY_FAILURE)?,
        );
        // The gateway deletes the old SA once it has moved.
        self.current = Some((spi, peer_spi));
        Ok((
            c,
            ChildSa {
                outbound: Outbound::new(peer_spi, aead, from_us),
                inbound: Inbound::new(spi, aead, to_us),
            },
        ))
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
