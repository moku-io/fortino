//! A minimal IKEv2 responder, for tests and mock gateways: a preshared key, optional
//! EAP-MSCHAPv2, a configuration reply, liveness checks, deletes and child SA rekeys.
//!
//! It plays the gateway as the client expects one to behave. UNVERIFIED: how a FortiGate
//! orders the EAP exchange (identity request first, then MS-CHAPv2) and that it proves the
//! preshared key in its first IKE_AUTH response are assumptions this mock shares with the
//! client; they follow RFC 7296 section 2.16.

use crate::cp;
use crate::crypto::{Aead, IkeKeys, Key, Prf};
use crate::dh::KeyPair;
use crate::eap::{self, Packet};
use crate::esp::{Inbound, Outbound};
use crate::ike::ChildSa;
use crate::message::{Chain, Exchange, HEADER_LEN, Header, build_plain, flags, payloads, pt};
use crate::payload::{
    AUTH_SHARED_KEY, Auth, Delete, Id, Ke, Notify, Selector, encode_ts, notify, parse_nonce,
};
use crate::sa::{self, Proposal, Protocol, Transform, tt};
use crate::{Error, Result};

/// How the mock gateway behaves.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The preshared key.
    pub psk: Vec<u8>,
    /// The identity it presents.
    pub id: String,
    /// The user and password EAP accepts; `None` authenticates the client by the key alone.
    pub eap_user: Option<(String, String)>,
    /// The group it insists on (answers INVALID_KE_PAYLOAD to others).
    pub group: Option<u16>,
    /// What it assigns.
    pub config: cp::Reply,
    /// The networks it routes (TSr).
    pub remote: Vec<Selector>,
}

#[derive(Debug, PartialEq, Eq)]
enum Stage {
    Init,
    Auth,
    EapIdentity,
    EapChallenge,
    EapAck,
    FinalAuth,
    Up,
}

/// The mock gateway's side of one IKE SA.
pub struct Responder {
    s: Settings,
    stage: Stage,
    spi_i: u64,
    spi_r: u64,
    ni: Vec<u8>,
    nr: Vec<u8>,
    init_req: Vec<u8>,
    init_resp: Vec<u8>,
    keys: Option<IkeKeys>,
    id_i: Vec<u8>,
    id_r: Vec<u8>,
    child_offer: Vec<u8>,
    child_spi: u32,
    eap_id: u8,
    auth_challenge: [u8; 16],
    msk: Option<Key>,
    peer_next: u32,
    next_id: u32,
    last: Option<(u32, Vec<u8>)>,
    /// The current child SA, from the gateway's side.
    pub child: Option<ChildSa>,
    /// Set once the client deleted the IKE SA.
    pub deleted: bool,
    /// Requests answered after establishment (liveness checks included).
    pub informational: u32,
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder")
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

fn first<'a>(list: &'a [crate::message::RawPayload<'a>], kind: u8) -> Result<&'a [u8]> {
    list.iter()
        .find(|p| p.kind == kind)
        .map(|p| p.body)
        .ok_or(Error::Invalid("missing payload"))
}

/// Picks the first acceptable ESP proposal: AES-GCM without extended sequence numbers.
fn pick_esp(body: &[u8], with_dh: Option<u16>) -> Result<(Aead, u32, u8)> {
    for p in sa::parse(body)? {
        let Some(a) = p.all(tt::ENCR).find_map(|t| {
            (t.id == sa::id::ENCR_AES_GCM_16)
                .then(|| t.key_bits.and_then(Aead::from_key_bits))
                .flatten()
        }) else {
            continue;
        };
        if let Some(g) = with_dh
            && !p.all(tt::DH).any(|t| t.id == g)
        {
            continue;
        }
        let spi = <[u8; 4]>::try_from(p.spi.as_slice()).map_err(|_| Error::Invalid("SPI"))?;
        return Ok((a, u32::from_be_bytes(spi), p.num));
    }
    Err(Error::Invalid("no acceptable proposal"))
}

fn chosen(num: u8, aead: Aead, spi: u32, dh: Option<u16>) -> Result<Vec<u8>> {
    let mut transforms = vec![
        Transform::encr(sa::id::ENCR_AES_GCM_16, aead.key_bits()),
        Transform::new(tt::ESN, sa::id::ESN_NONE),
    ];
    if let Some(g) = dh {
        transforms.push(Transform::new(tt::DH, g));
    }
    sa::encode(&[Proposal {
        num,
        protocol: Protocol::Esp,
        spi: spi.to_be_bytes().to_vec(),
        transforms,
    }])
}

impl Responder {
    /// A responder waiting for IKE_SA_INIT.
    pub fn new(s: Settings) -> Self {
        Self {
            id_r: Id::from_text(&s.id).encode(),
            s,
            stage: Stage::Init,
            spi_i: 0,
            spi_r: rand::random::<u64>() | 1,
            ni: Vec::new(),
            nr: vec![0x5a; 32],
            init_req: Vec::new(),
            init_resp: Vec::new(),
            keys: None,
            id_i: Vec::new(),
            child_offer: Vec::new(),
            child_spi: rand::random::<u32>() | 0x100,
            eap_id: 1,
            auth_challenge: [0; 16],
            msk: None,
            peer_next: 0,
            next_id: 0,
            last: None,
            child: None,
            deleted: false,
            informational: 0,
        }
    }

    /// Whether the tunnel is up.
    pub fn is_up(&self) -> bool {
        self.stage == Stage::Up
    }

    fn keys(&self) -> Result<&IkeKeys> {
        self.keys.as_ref().ok_or(Error::Invalid("state"))
    }

    fn header(&self, exchange: Exchange, id: u32, response: bool) -> Header {
        Header {
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            next: 0,
            exchange,
            flags: if response { flags::RESPONSE } else { 0 },
            message_id: id,
            length: 0,
        }
    }

    fn reply(&mut self, exchange: Exchange, id: u32, c: &Chain) -> Result<Vec<u8>> {
        let m = self.keys()?.seal(
            self.header(exchange, id, true),
            c.first(),
            &c.encode(pt::NONE)?,
            false,
        )?;
        self.last = Some((id, m.clone()));
        self.peer_next = id.wrapping_add(1);
        Ok(m)
    }

    /// Handles one message from the client and returns the answer, if any.
    pub fn handle(&mut self, msg: &[u8]) -> Result<Option<Vec<u8>>> {
        let h = Header::parse(msg)?;
        if h.is_response() {
            // An answer to the gateway's own request.
            self.keys()?.open(msg, true)?;
            return Ok(None);
        }
        if let Some((id, m)) = &self.last
            && *id == h.message_id
            && self.stage != Stage::Init
        {
            return Ok(Some(m.clone()));
        }
        if h.exchange == Exchange::SaInit {
            return self.sa_init(msg, h).map(Some);
        }
        if h.spi_i != self.spi_i || h.spi_r != self.spi_r || h.message_id != self.peer_next {
            return Err(Error::Invalid("unexpected message"));
        }
        let (f, inner) = self.keys()?.open(msg, true)?;
        let list = payloads(f, &inner)?;
        let mut c = Chain::new();
        match (h.exchange, &self.stage) {
            (Exchange::Auth, Stage::Auth) => {
                self.id_i = first(&list, pt::IDI)?.to_vec();
                self.child_offer = first(&list, pt::SA)?.to_vec();
                let my_auth =
                    self.keys()?
                        .auth(&self.s.psk, false, &self.init_resp, &self.ni, &self.id_r);
                c.push(pt::IDR, self.id_r.clone());
                c.push(
                    pt::AUTH,
                    Auth {
                        method: AUTH_SHARED_KEY,
                        data: my_auth.to_vec(),
                    }
                    .encode(),
                );
                if self.s.eap_user.is_some() {
                    c.push(
                        pt::EAP,
                        Packet {
                            code: eap::code::REQUEST,
                            id: self.eap_id,
                            method: Some(eap::method::IDENTITY),
                            data: Vec::new(),
                        }
                        .encode()?,
                    );
                    self.stage = Stage::EapIdentity;
                } else {
                    let auth = Auth::parse(first(&list, pt::AUTH)?)?;
                    let want =
                        self.keys()?
                            .auth(&self.s.psk, true, &self.init_req, &self.nr, &self.id_i);
                    if auth.data != *want {
                        let mut c = Chain::new();
                        c.push(
                            pt::NOTIFY,
                            Notify::new(notify::AUTHENTICATION_FAILED, Vec::new()).encode()?,
                        );
                        return self.reply(h.exchange, h.message_id, &c).map(Some);
                    }
                    self.finish(&mut c)?;
                }
            }
            (Exchange::Auth, Stage::EapIdentity) => {
                Packet::parse(first(&list, pt::EAP)?)?;
                self.eap_id = self.eap_id.wrapping_add(1);
                let (p, auth) = eap::server::challenge(self.eap_id, 9);
                self.auth_challenge = auth;
                c.push(pt::EAP, p.encode()?);
                self.stage = Stage::EapChallenge;
            }
            (Exchange::Auth, Stage::EapChallenge) => {
                let resp = Packet::parse(first(&list, pt::EAP)?)?;
                let (user, password) = self.s.eap_user.clone().unwrap_or_default();
                self.eap_id = self.eap_id.wrapping_add(1);
                let named = resp.data.get(54..).is_some_and(|u| u == user.as_bytes());
                match eap::server::verify(
                    &resp,
                    &self.auth_challenge,
                    if named { &password } else { "\u{0}" },
                    self.eap_id,
                ) {
                    Ok((p, msk)) => {
                        self.msk = Some(msk);
                        c.push(pt::EAP, p.encode()?);
                        self.stage = Stage::EapAck;
                    }
                    Err(p) => {
                        c.push(pt::EAP, p.encode()?);
                        self.stage = Stage::Init;
                    }
                }
            }
            (Exchange::Auth, Stage::EapAck) => {
                Packet::parse(first(&list, pt::EAP)?)?;
                self.eap_id = self.eap_id.wrapping_add(1);
                c.push(
                    pt::EAP,
                    Packet {
                        code: eap::code::SUCCESS,
                        id: self.eap_id,
                        method: None,
                        data: Vec::new(),
                    }
                    .encode()?,
                );
                self.stage = Stage::FinalAuth;
            }
            (Exchange::Auth, Stage::FinalAuth) => {
                let msk = self.msk.clone().ok_or(Error::Invalid("state"))?;
                let auth = Auth::parse(first(&list, pt::AUTH)?)?;
                let want = self
                    .keys()?
                    .auth(&msk, true, &self.init_req, &self.nr, &self.id_i);
                if auth.data != *want {
                    c.push(
                        pt::NOTIFY,
                        Notify::new(notify::AUTHENTICATION_FAILED, Vec::new()).encode()?,
                    );
                } else {
                    let mine =
                        self.keys()?
                            .auth(&msk, false, &self.init_resp, &self.ni, &self.id_r);
                    c.push(
                        pt::AUTH,
                        Auth {
                            method: AUTH_SHARED_KEY,
                            data: mine.to_vec(),
                        }
                        .encode(),
                    );
                    self.finish(&mut c)?;
                }
            }
            (Exchange::Informational, Stage::Up) => {
                self.informational += 1;
                for p in list.iter().filter(|p| p.kind == pt::DELETE) {
                    if Delete::parse(p.body)?.protocol == Protocol::Ike.value() {
                        self.deleted = true;
                    }
                }
            }
            (Exchange::CreateChild, Stage::Up) => {
                let ni = parse_nonce(first(&list, pt::NONCE)?)?;
                let ke = list
                    .iter()
                    .find(|p| p.kind == pt::KE)
                    .map(|p| Ke::parse(p.body))
                    .transpose()?;
                let (aead, client_spi, num) =
                    pick_esp(first(&list, pt::SA)?, ke.as_ref().map(|k| k.group))?;
                let nr = vec![0x6b; 32];
                let (dh, shared) = match &ke {
                    Some(k) => {
                        let d = KeyPair::generate(k.group).ok_or(Error::Invalid("group"))?;
                        let s = d.shared(&k.data)?;
                        (Some(d), Some(s))
                    }
                    None => (None, None),
                };
                let spi = rand::random::<u32>() | 0x100;
                let (i2r, r2i) = self.keys()?.child_keys(
                    aead,
                    shared.as_deref().map(|v| v.as_slice()),
                    &ni,
                    &nr,
                );
                c.push(
                    pt::SA,
                    chosen(num, aead, spi, dh.as_ref().map(KeyPair::group))?,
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
                c.push(pt::TSI, encode_ts(&[Selector::ALL])?);
                c.push(pt::TSR, encode_ts(&self.s.remote)?);
                self.child = Some(ChildSa {
                    outbound: Outbound::new(client_spi, aead, r2i),
                    inbound: Inbound::new(spi, aead, i2r),
                });
            }
            _ => return Err(Error::Invalid("unexpected exchange")),
        }
        self.reply(h.exchange, h.message_id, &c).map(Some)
    }

    fn finish(&mut self, c: &mut Chain) -> Result<()> {
        let (aead, client_spi, num) = pick_esp(&self.child_offer, None)?;
        c.push(pt::CP, cp::reply(&self.s.config)?);
        c.push(pt::SA, chosen(num, aead, self.child_spi, None)?);
        c.push(pt::TSI, encode_ts(&[Selector::ALL])?);
        c.push(pt::TSR, encode_ts(&self.s.remote)?);
        let (i2r, r2i) = self.keys()?.child_keys(aead, None, &self.ni, &self.nr);
        self.child = Some(ChildSa {
            outbound: Outbound::new(client_spi, aead, r2i),
            inbound: Inbound::new(self.child_spi, aead, i2r),
        });
        self.stage = Stage::Up;
        Ok(())
    }

    fn sa_init(&mut self, msg: &[u8], h: Header) -> Result<Vec<u8>> {
        let list = payloads(h.next, &msg[HEADER_LEN..])?;
        let props = sa::parse(first(&list, pt::SA)?)?;
        let ke = Ke::parse(first(&list, pt::KE)?)?;
        self.spi_i = h.spi_i;
        let plain = |c: &Chain, spi_r: u64| {
            build_plain(
                Header {
                    spi_i: h.spi_i,
                    spi_r,
                    next: 0,
                    exchange: Exchange::SaInit,
                    flags: flags::RESPONSE,
                    message_id: 0,
                    length: 0,
                },
                c,
            )
        };
        if let Some(g) = self.s.group
            && ke.group != g
        {
            let mut c = Chain::new();
            c.push(
                pt::NOTIFY,
                Notify::new(notify::INVALID_KE_PAYLOAD, g.to_be_bytes().to_vec()).encode()?,
            );
            return plain(&c, 0);
        }
        let p = props
            .iter()
            .find(|p| p.protocol == Protocol::Ike && p.all(tt::DH).any(|t| t.id == ke.group))
            .ok_or(Error::Invalid("no acceptable proposal"))?;
        let e = p.get(tt::ENCR).ok_or(Error::Invalid("ENCR"))?;
        let aead = e
            .key_bits
            .and_then(Aead::from_key_bits)
            .ok_or(Error::Invalid("ENCR"))?;
        let prf = p
            .get(tt::PRF)
            .and_then(|t| Prf::from_id(t.id))
            .ok_or(Error::Invalid("PRF"))?;
        let dh = KeyPair::generate(ke.group).ok_or(Error::Invalid("group"))?;
        let shared = dh.shared(&ke.data)?;
        self.ni = parse_nonce(first(&list, pt::NONCE)?)?;
        self.keys = Some(IkeKeys::derive(
            prf, aead, &shared, &self.ni, &self.nr, self.spi_i, self.spi_r,
        ));
        let mut c = Chain::new();
        c.push(
            pt::SA,
            sa::encode(&[Proposal {
                num: p.num,
                protocol: Protocol::Ike,
                spi: Vec::new(),
                transforms: vec![
                    Transform::encr(sa::id::ENCR_AES_GCM_16, aead.key_bits()),
                    Transform::new(tt::PRF, prf.id()),
                    Transform::new(tt::DH, ke.group),
                ],
            }])?,
        );
        c.push(
            pt::KE,
            Ke {
                group: ke.group,
                data: dh.public.clone(),
            }
            .encode(),
        );
        c.push(pt::NONCE, self.nr.clone());
        self.init_req = msg.to_vec();
        self.init_resp = plain(&c, self.spi_r)?;
        self.stage = Stage::Auth;
        self.peer_next = 1;
        Ok(self.init_resp.clone())
    }

    /// A liveness check from the gateway.
    pub fn liveness(&mut self) -> Result<Vec<u8>> {
        let id = self.next_id;
        self.next_id += 1;
        self.keys()?.seal(
            self.header(Exchange::Informational, id, false),
            pt::NONE,
            &[],
            false,
        )
    }

    /// Deletes the IKE SA from the gateway's side.
    pub fn delete(&mut self) -> Result<Vec<u8>> {
        let id = self.next_id;
        self.next_id += 1;
        let mut c = Chain::new();
        c.push(
            pt::DELETE,
            Delete {
                protocol: Protocol::Ike.value(),
                spis: Vec::new(),
            }
            .encode()?,
        );
        self.keys()?.seal(
            self.header(Exchange::Informational, id, false),
            c.first(),
            &c.encode(pt::NONE)?,
            false,
        )
    }

    /// Rekeys the child SA from the gateway's side. Returns the request and what to install
    /// when the client's answer arrives ([`Responder::finish_rekey`]).
    pub fn rekey(&mut self) -> Result<(Vec<u8>, PendingRekey)> {
        let old = self
            .child
            .as_ref()
            .ok_or(Error::Invalid("state"))?
            .inbound
            .spi();
        let spi = rand::random::<u32>() | 0x100;
        let ni: Vec<u8> = vec![0x7c; 32];
        let mut c = Chain::new();
        let mut n = Notify::new(notify::REKEY_SA, Vec::new());
        n.protocol = Protocol::Esp.value();
        n.spi = old.to_be_bytes().to_vec();
        c.push(pt::NOTIFY, n.encode()?);
        c.push(pt::SA, chosen(1, Aead::Aes256Gcm, spi, None)?);
        c.push(pt::NONCE, ni.clone());
        c.push(pt::TSI, encode_ts(&[Selector::ALL])?);
        c.push(pt::TSR, encode_ts(&self.s.remote)?);
        let id = self.next_id;
        self.next_id += 1;
        let m = self.keys()?.seal(
            self.header(Exchange::CreateChild, id, false),
            c.first(),
            &c.encode(pt::NONE)?,
            false,
        )?;
        Ok((m, PendingRekey { spi, ni }))
    }

    /// Installs the child SA the client agreed to.
    pub fn finish_rekey(&mut self, answer: &[u8], r: PendingRekey) -> Result<()> {
        let (f, inner) = self.keys()?.open(answer, true)?;
        let list = payloads(f, &inner)?;
        let (aead, client_spi, _) = pick_esp(first(&list, pt::SA)?, None)?;
        let nr = parse_nonce(first(&list, pt::NONCE)?)?;
        let (i2r, r2i): (Key, Key) = self.keys()?.child_keys(aead, None, &r.ni, &nr);
        // The gateway initiated: the first keys are what it sends.
        self.child = Some(ChildSa {
            outbound: Outbound::new(client_spi, aead, i2r),
            inbound: Inbound::new(r.spi, aead, r2i),
        });
        Ok(())
    }
}

/// A gateway-initiated rekey waiting for the client's answer.
#[derive(Debug)]
pub struct PendingRekey {
    spi: u32,
    ni: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esp::NEXT_IPV4;
    use crate::ike::{AuthStep, Config, Event, IkeError, InitStep, Initiator};
    use std::net::Ipv4Addr;

    fn settings(eap: bool) -> Settings {
        Settings {
            psk: b"shared secret".to_vec(),
            id: "vpn.example.com".into(),
            eap_user: eap.then(|| ("alice".into(), "correct horse".into())),
            group: None,
            config: cp::Reply {
                address: Some(Ipv4Addr::new(10, 212, 134, 200)),
                dns: vec![Ipv4Addr::new(10, 0, 0, 53)],
                subnets: vec![],
                domains: vec!["corp.example".into()],
            },
            remote: vec![Selector::ALL],
        }
    }

    fn config(eap: bool) -> Config {
        Config {
            ike: vec![(Aead::Aes256Gcm, Prf::Sha256)],
            dh_groups: vec![14, 15],
            esp: vec![Aead::Aes256Gcm],
            pfs_groups: vec![14],
            local_id: "alice".into(),
            peer_id: None,
            network_id: None,
            eap,
            gateway: "192.0.2.1:500".parse().unwrap(),
        }
    }

    #[test]
    fn network_id_goes_in_the_first_message() {
        // Protocol 0, no SPI, type 61520, one byte.
        let notify = [0, 0, 0xF0, 0x50, 7];
        for id in [None, Some(7)] {
            let mut cfg = config(true);
            cfg.network_id = id;
            let mut c = Initiator::new(cfg, b"key", "alice").unwrap();
            let m = c.sa_init().unwrap();
            assert_eq!(m.ends_with(&notify), id.is_some());
        }
    }

    /// Runs the handshake; returns both sides once up, or the client's error.
    fn connect(
        cfg: Config,
        psk: &[u8],
        password: &str,
        gw: &mut Responder,
    ) -> std::result::Result<(Initiator, crate::ike::Established), IkeError> {
        let mut c = Initiator::new(cfg, psk, "alice")?;
        let mut m = c.sa_init()?;
        loop {
            let r = gw.handle(&m).unwrap().unwrap();
            match c.on_sa_init(&r)? {
                InitStep::Retry(n) => m = n,
                InitStep::Done => break,
            }
        }
        let mut m = c.auth()?;
        loop {
            let r = gw.handle(&m).unwrap().unwrap();
            match c.on_auth(&r)? {
                AuthStep::Send(n) => m = n,
                AuthStep::NeedPassword => m = c.password(password)?,
                AuthStep::Established(e) => return Ok((c, *e)),
            }
        }
    }

    fn traffic(client: &mut ChildSa, gw: &mut ChildSa) {
        let p = client.outbound.seal(&[0x45, 0, 0, 20], NEXT_IPV4).unwrap();
        assert_eq!(gw.inbound.open(&p).unwrap().0, [0x45, 0, 0, 20]);
        let p = gw.outbound.seal(&[0x45, 1], NEXT_IPV4).unwrap();
        assert_eq!(client.inbound.open(&p).unwrap().0, [0x45, 1]);
    }

    #[test]
    fn psk_only() {
        let mut gw = Responder::new(settings(false));
        let (_, mut e) = connect(config(false), b"shared secret", "", &mut gw).unwrap();
        assert_eq!(e.config.address, Some(Ipv4Addr::new(10, 212, 134, 200)));
        traffic(&mut e.child, gw.child.as_mut().unwrap());
    }

    #[test]
    fn eap_and_maintenance() {
        let mut gw = Responder::new(Settings {
            group: Some(15),
            ..settings(true)
        });
        let (mut c, mut e) =
            connect(config(true), b"shared secret", "correct horse", &mut gw).unwrap();
        assert_eq!(e.config.domains, ["corp.example"]);
        traffic(&mut e.child, gw.child.as_mut().unwrap());

        // Liveness both ways.
        let m = c.liveness().unwrap().unwrap();
        assert!(c.liveness().unwrap().is_none());
        let r = gw.handle(&m).unwrap().unwrap();
        assert!(matches!(c.handle(&r).unwrap()[..], [Event::Answered]));
        let req = gw.liveness().unwrap();
        let ev = c.handle(&req).unwrap();
        let [Event::Send(ans)] = &ev[..] else {
            panic!("{ev:?}")
        };
        assert!(gw.handle(ans).unwrap().is_none());
        // A retransmitted request gets the same answer.
        assert!(matches!(&c.handle(&req).unwrap()[..], [Event::Send(a)] if a == ans));

        // The client rekeys.
        let m = c.rekey_child().unwrap().unwrap();
        let r = gw.handle(&m).unwrap().unwrap();
        let ev = c.handle(&r).unwrap();
        let mut child = None;
        for x in ev {
            match x {
                Event::Rekeyed(ch) => child = Some(*ch),
                Event::Send(del) => assert!(gw.handle(&del).unwrap().is_some()),
                Event::Answered => {}
                Event::Closed => panic!("closed"),
            }
        }
        let mut child = child.unwrap();
        traffic(&mut child, gw.child.as_mut().unwrap());

        // The gateway rekeys.
        let (req, pending) = gw.rekey().unwrap();
        let ev = c.handle(&req).unwrap();
        let mut it = ev.into_iter();
        let (Some(Event::Send(ans)), Some(Event::Rekeyed(ch))) = (it.next(), it.next()) else {
            panic!("rekey")
        };
        gw.finish_rekey(&ans, pending).unwrap();
        let mut ch = *ch;
        traffic(&mut ch, gw.child.as_mut().unwrap());

        // The client disconnects; then the gateway's delete closes a second session.
        let d = c.delete().unwrap();
        gw.handle(&d).unwrap();
        assert!(gw.deleted);
        let req = gw.delete().unwrap();
        assert!(matches!(
            c.handle(&req).unwrap()[..],
            [Event::Send(_), Event::Closed]
        ));
    }

    #[test]
    fn wrong_psk_is_caught_before_the_password() {
        let mut gw = Responder::new(settings(true));
        let e = connect(config(true), b"not the key", "correct horse", &mut gw).unwrap_err();
        assert_eq!(e, IkeError::PeerAuth);
        // Without EAP the gateway checks the client's proof first.
        let mut gw = Responder::new(settings(false));
        let e = connect(config(false), b"not the key", "", &mut gw).unwrap_err();
        assert_eq!(e, IkeError::AuthFailed);
    }

    #[test]
    fn wrong_password() {
        let mut gw = Responder::new(settings(true));
        let e = connect(config(true), b"shared secret", "wrong", &mut gw).unwrap_err();
        assert_eq!(e, IkeError::Credentials(691));
    }

    proptest::proptest! {
        // Each case runs a modular exponentiation.
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]
        #[test]
        fn initiator_never_panics(b in proptest::collection::vec(proptest::num::u8::ANY, 0..400)) {
            let mut c = Initiator::new(config(true), b"k", "alice").unwrap();
            let _ = c.on_sa_init(&b);
            let _ = c.sa_init();
            let _ = c.on_sa_init(&b);
            let _ = c.on_auth(&b);
            let _ = c.handle(&b);
            let mut gw = Responder::new(settings(true));
            let _ = gw.handle(&b);
        }
    }
}
