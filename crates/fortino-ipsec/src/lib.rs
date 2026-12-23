//! Native IPsec worker: IKEv2 with a preshared key and EAP-MSCHAPv2, ESP in UDP.
//!
//! One attempt: resolve the gateway → ask for the user name if needed and for the preshared
//! key → IKE_SA_INIT → IKE_AUTH, where the gateway proves the key before the password is asked
//! for → a tun device carrying IPv4 → `Up` to the daemon, which applies routes, DNS and the
//! IPv6 block. Then ESP packets move between the device and the gateway while the IKE SA
//! answers liveness checks, rekeys the child SA and notices a gateway that went away.
//!
//! The protocol is `fortino-proto-ikev2`'s, without I/O; this crate owns the sockets, the
//! device, the timers and the attempt's lifecycle.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fortino_config::ipsec::{Cipher, Prf as CfgPrf};
use fortino_config::{CredentialMode, Host, IpPolicy, IpsecSpec};
use fortino_core::ErrorCode;
use fortino_core::proto::ChallengeKind;
use fortino_core::worker::{
    Termination, TunnelConfig, WorkerCommand, WorkerConfig, WorkerEvent, WorkerFactory,
    WorkerHandle, WorkerStage,
};
use fortino_platform::device::{DeviceFactory, LinkParams};
use fortino_platform::{IpNet, PacketIo, TunDevice};
use fortino_proto_ikev2::crypto::{Aead, Prf};
use fortino_proto_ikev2::esp::{self, Datagram, Inbound};
use fortino_proto_ikev2::ike::{self, AuthStep, ChildSa, Event, IkeError, InitStep, Initiator};
use fortino_proto_ikev2::payload::range_to_prefixes;
use fortino_proto_sslvpn::saml;
use fortino_secret::Secret;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// Tunnel MTU: a 1500-byte path less IPv4, UDP and ESP with AES-GCM (at most 73 bytes), rounded
/// down.
pub const DEFAULT_MTU: u16 = 1400;
/// The NAT traversal port.
const NATT_PORT: u16 = 4500;
/// The standard IKE port; any other configured port carries everything, NAT-T framed.
const IKE_PORT: u16 = 500;
/// Retransmission delays for a request; the attempt gives up after the last.
const RETRANSMITS: [u64; 5] = [1, 2, 3, 4, 4];
/// NAT keepalive interval while nothing else is sent.
const KEEPALIVE: Duration = Duration::from_secs(20);
/// Liveness checks when the profile sets no interval.
const DEFAULT_DPD: Duration = Duration::from_secs(30);
/// Unanswered retransmissions of a request after which the gateway is considered gone.
const DPD_RETRIES: u32 = 3;
/// Largest datagram.
const BUF: usize = 65_535 + 128;

/// What starting a single sign-on returns: the ticket of the sign-in page.
pub type SsoFuture<'a> = Pin<Box<dyn Future<Output = Result<String, Termination>> + Send + 'a>>;

/// The gateway's single sign-on service (HTTPS). Implemented where the TLS transport is.
pub trait SsoGateway: std::fmt::Debug + Send + Sync {
    /// Announces a sign-in as `uid` whose browser ends at `127.0.0.1:callback_port`.
    fn start<'a>(
        &'a self,
        host: &'a Host,
        port: u16,
        uid: &'a str,
        callback_port: u16,
    ) -> SsoFuture<'a>;
}

/// The IPsec worker.
#[derive(Debug, Clone)]
pub struct IpsecWorker {
    /// Creates the tun device once the tunnel is up.
    pub devices: Arc<dyn DeviceFactory>,
    /// Retransmission delays during the handshake, in seconds.
    pub retransmits: Vec<u64>,
    /// Single sign-on, for profiles that use it.
    pub sso: Option<Arc<dyn SsoGateway>>,
}

impl IpsecWorker {
    /// A worker creating its interfaces with `devices`.
    pub fn new(devices: Arc<dyn DeviceFactory>) -> Self {
        Self {
            devices,
            retransmits: RETRANSMITS.to_vec(),
            sso: None,
        }
    }
}

impl WorkerFactory for IpsecWorker {
    fn spawn(&self, cfg: WorkerConfig) -> WorkerHandle {
        let (ev_tx, ev_rx) = mpsc::channel(16);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let me = self.clone();
        tokio::spawn(async move {
            let mut link = Link {
                events: ev_tx,
                commands: cmd_rx,
            };
            // Held until the end is reported: the daemon removes the routes first, so until then
            // traffic for the tunnel stops at the device instead of leaving on the uplink.
            let mut device = None;
            let term = match me.attempt(&cfg, &mut link, &mut device).await {
                Ok(()) => Termination {
                    code: None,
                    message: "stopped".into(),
                },
                Err(t) => {
                    tracing::info!(attempt = %cfg.attempt_id, code = ?t.code, "attempt ended: {}", t.message);
                    t
                }
            };
            link.emit(WorkerEvent::Terminated(term)).await;
            drop(device);
        });
        WorkerHandle {
            events: ev_rx,
            commands: cmd_tx,
        }
    }
}

fn fail(code: ErrorCode, message: impl Into<String>) -> Termination {
    Termination {
        code: Some(code),
        message: message.into(),
    }
}

/// What the user sees for an IKE failure. Never includes peer data.
fn ike_failure(e: &IkeError) -> Termination {
    use ErrorCode::*;
    match e {
        IkeError::PeerAuth => fail(
            AuthDenied,
            "the gateway did not prove the preshared key: check the key",
        ),
        IkeError::AuthFailed => fail(
            AuthDenied,
            "the gateway refused the authentication: check the preshared key and the local identity",
        ),
        IkeError::Credentials(_) => fail(AuthDenied, "the gateway refused the user's sign-in"),
        IkeError::PeerIdentity => fail(
            TrustFailure,
            "the gateway presented another identity than the profile's",
        ),
        IkeError::NoProposal => fail(
            UnsupportedPolicy,
            "the gateway accepted none of the profile's algorithms",
        ),
        IkeError::EapMethod => fail(
            UnsupportedPolicy,
            "the gateway requires an EAP method other than MS-CHAPv2",
        ),
        IkeError::NoAddress => fail(UnsupportedPolicy, "the gateway assigned no address"),
        IkeError::Notify(k) => fail(
            BackendFailure,
            format!("the gateway reported IKE error {k}"),
        ),
        IkeError::Protocol(p) => fail(BackendFailure, format!("IKE protocol error: {p}")),
    }
}

/// The attempt's link to the daemon.
struct Link {
    events: mpsc::Sender<WorkerEvent>,
    commands: mpsc::Receiver<WorkerCommand>,
}

impl Link {
    async fn emit(&self, e: WorkerEvent) {
        let _ = self.events.send(e).await;
    }

    /// Resolves once the daemon stops the attempt. Answers to nothing are ignored.
    async fn stopped(&mut self) {
        loop {
            match self.commands.recv().await {
                None | Some(WorkerCommand::Stop) => return,
                Some(WorkerCommand::Respond { .. }) => {}
            }
        }
    }

    /// Runs `fut`, abandoning it if the daemon stops the attempt meanwhile.
    async fn guard<T>(
        &mut self,
        fut: impl Future<Output = Result<T, Termination>>,
    ) -> Result<T, Termination> {
        tokio::select! {
            r = fut => r,
            () = self.stopped() => Err(fail(ErrorCode::Cancelled, "cancelled")),
        }
    }

    /// Asks for an answer. The daemon owns the deadline.
    async fn ask(
        &mut self,
        id: &str,
        kind: ChallengeKind,
        prompt: &str,
    ) -> Result<Secret, Termination> {
        self.ask_with(id, kind, prompt, None).await
    }

    /// [`Link::ask`], with the callback port and ticket of a single sign-on.
    async fn ask_with(
        &mut self,
        id: &str,
        kind: ChallengeKind,
        prompt: &str,
        saml: Option<(u16, String)>,
    ) -> Result<Secret, Termination> {
        let (callback_port, ticket) = saml.map_or((None, None), |(p, t)| (Some(p), Some(t)));
        self.emit(WorkerEvent::Challenge {
            id: id.into(),
            kind,
            prompt: prompt.into(),
            push: false,
            callback_port,
            ticket,
        })
        .await;
        loop {
            match self.commands.recv().await {
                None | Some(WorkerCommand::Stop) => {
                    return Err(fail(ErrorCode::Cancelled, "cancelled"));
                }
                Some(WorkerCommand::Respond {
                    challenge_id,
                    value,
                }) if challenge_id == id => return Ok(value),
                Some(WorkerCommand::Respond { .. }) => {}
            }
        }
    }
}

/// The gateway's IPv4 address. The daemon pins it to the uplink, so it is resolved once.
async fn resolve(host: &Host, port: u16) -> Result<SocketAddrV4, Termination> {
    let unreachable = |m: String| fail(ErrorCode::TransportFailure, format!("IPsec gateway: {m}"));
    tokio::net::lookup_host((host.to_string(), port))
        .await
        .map_err(|e| unreachable(format!("name lookup failed: {e}")))?
        .find_map(|a| match a {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| unreachable("no IPv4 address".into()))
}

/// The engine's settings from the profile.
fn engine_config(spec: &IpsecSpec, local_id: String, gateway: SocketAddrV4) -> ike::Config {
    let aead = |c: Cipher| match c {
        Cipher::Aes128Gcm => Aead::Aes128Gcm,
        Cipher::Aes256Gcm => Aead::Aes256Gcm,
    };
    let prf = |p: CfgPrf| match p {
        CfgPrf::HmacSha256 => Prf::Sha256,
        CfgPrf::HmacSha384 => Prf::Sha384,
        CfgPrf::HmacSha512 => Prf::Sha512,
    };
    ike::Config {
        ike: spec
            .ike_proposals
            .iter()
            .map(|p| (aead(p.cipher), prf(p.prf)))
            .collect(),
        dh_groups: spec.dh_groups.iter().map(|g| g.id()).collect(),
        esp: spec.esp_proposals.iter().map(|p| aead(p.cipher)).collect(),
        pfs_groups: spec.pfs_groups.iter().map(|g| g.id()).collect(),
        local_id,
        peer_id: spec.peer_id.clone(),
        network_id: spec.network_id,
        eap: spec.eap,
        gateway,
    }
}

/// The UDP side: IKE and ESP to the gateway.
struct Carrier {
    udp: UdpSocket,
    /// NAT-T framing: IKE messages carry the non-ESP marker.
    natt: bool,
    last_sent: Instant,
    last_received: Instant,
}

impl Carrier {
    async fn open(gateway: SocketAddrV4, natt: bool) -> Result<Self, Termination> {
        let err = |e: std::io::Error| {
            fail(
                ErrorCode::TransportFailure,
                format!("could not open a UDP socket: {e}"),
            )
        };
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .map_err(err)?;
        udp.connect(gateway).await.map_err(err)?;
        let now = Instant::now();
        Ok(Self {
            udp,
            natt,
            last_sent: now,
            last_received: now,
        })
    }

    /// Sends a datagram. A send error is a lost packet; retransmissions and liveness checks
    /// notice a gateway that stays unreachable.
    async fn send_raw(&mut self, d: &[u8]) {
        self.last_sent = Instant::now();
        if let Err(e) = self.udp.send(d).await {
            tracing::debug!("send to the gateway failed: {e}");
        }
    }

    async fn send_ike(&mut self, msg: &[u8]) {
        if self.natt {
            let mut d = Vec::with_capacity(4 + msg.len());
            d.extend_from_slice(&esp::NON_ESP_MARKER);
            d.extend_from_slice(msg);
            self.send_raw(&d).await;
        } else {
            self.send_raw(msg).await;
        }
    }

    /// Receives one datagram into `buf`; returns its length.
    async fn recv(&mut self, buf: &mut [u8]) -> usize {
        loop {
            match self.udp.recv(buf).await {
                Ok(n) => {
                    self.last_received = Instant::now();
                    return n;
                }
                Err(e) => {
                    // Usually an ICMP error for an earlier datagram; the pause keeps a lasting
                    // one from spinning.
                    tracing::debug!("receive failed: {e}");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    /// The IKE message in a datagram, if it is one.
    fn ike<'a>(&self, d: &'a [u8]) -> Option<&'a [u8]> {
        if self.natt {
            match esp::classify(d) {
                Ok(Datagram::Ike(m)) => Some(m),
                _ => None,
            }
        } else {
            Some(d)
        }
    }

    /// Sends `msg` and feeds what comes back to `handle` until it accepts an answer.
    /// Messages it can't authenticate or that answer something else are ignored.
    async fn exchange<T>(
        &mut self,
        delays: &[u64],
        msg: &[u8],
        mut handle: impl FnMut(&[u8]) -> Result<T, IkeError>,
    ) -> Result<T, Termination> {
        let mut buf = vec![0; BUF];
        let mut ignored: Option<IkeError> = None;
        for d in delays {
            self.send_ike(msg).await;
            let until = tokio::time::Instant::now() + Duration::from_secs(*d);
            loop {
                let n = tokio::select! {
                    n = self.recv(&mut buf) => n,
                    () = tokio::time::sleep_until(until) => break,
                };
                let Some(m) = self.ike(&buf[..n]) else {
                    continue;
                };
                match handle(m) {
                    Ok(t) => return Ok(t),
                    Err(e @ IkeError::Protocol(_)) => ignored = Some(e),
                    Err(e) => return Err(ike_failure(&e)),
                }
            }
        }
        Err(match ignored {
            Some(e) => ike_failure(&e),
            None => fail(
                ErrorCode::TransportFailure,
                "the IPsec gateway did not answer: check its address and that it accepts IKEv2",
            ),
        })
    }
}

impl IpsecWorker {
    async fn attempt(
        &self,
        cfg: &WorkerConfig,
        link: &mut Link,
        device: &mut Option<TunDevice>,
    ) -> Result<(), Termination> {
        let spec = cfg
            .ipsec
            .as_ref()
            .ok_or_else(|| fail(ErrorCode::BackendFailure, "not an IPsec profile"))?;
        link.emit(WorkerEvent::Stage(WorkerStage::Transport)).await;
        let gateway = link
            .guard(resolve(&cfg.endpoint.host, cfg.endpoint.port))
            .await?;

        link.emit(WorkerEvent::Stage(WorkerStage::Authenticating))
            .await;
        // The user name is EAP's identity, and this client's IKE identity when the profile sets
        // none. UNVERIFIED: that the gateway accepts the user name as the IKE identity.
        let sso = cfg.credential_mode == CredentialMode::Saml;
        let needs_user = !sso && (spec.eap || spec.local_id.is_none());
        let mut user = match (&cfg.username, needs_user) {
            (Some(u), _) => u.clone(),
            (None, true) => {
                let u = link.ask("c0", ChallengeKind::Username, "Username").await?;
                if u.is_empty() {
                    return Err(fail(ErrorCode::AuthDenied, "user name required"));
                }
                u.expose().trim().to_owned()
            }
            (None, false) => String::new(),
        };
        let psk = link
            .ask("c1", ChallengeKind::PresharedKey, "Preshared key")
            .await?;
        if psk.is_empty() {
            return Err(fail(ErrorCode::AuthDenied, "preshared key required"));
        }
        // A single sign-on comes before IKE: the gateway drops a half-open IKE SA long before a
        // person finishes signing in. Its identifier and token are then the EAP credentials.
        let token = if sso {
            let (uid, token) = self.single_sign_on(cfg, spec, link).await?;
            user = uid;
            Some(token)
        } else {
            None
        };
        let local_id = spec.local_id.clone().unwrap_or_else(|| user.clone());
        let mut engine = Initiator::new(
            engine_config(spec, local_id, gateway),
            psk.expose().as_bytes(),
            &user,
        )
        .map_err(|e| ike_failure(&e))?;
        drop(psk);

        link.emit(WorkerEvent::Stage(WorkerStage::Negotiating))
            .await;
        let delays = self.retransmits.clone();
        let standard = gateway.port() == IKE_PORT;
        // UNVERIFIED: a gateway on another port than 500 takes NAT-T framing from the first
        // message on that port, as on 4500.
        let mut carrier = link.guard(Carrier::open(gateway, !standard)).await?;
        let first = engine.sa_init().map_err(|e| ike_failure(&e))?;
        let mut msg = first;
        loop {
            let step = link
                .guard(carrier.exchange(&delays, &msg, |m| engine.on_sa_init(m)))
                .await?;
            match step {
                InitStep::Retry(m) => msg = m,
                InitStep::Done => break,
            }
        }
        if standard {
            carrier = link
                .guard(Carrier::open(
                    SocketAddrV4::new(*gateway.ip(), NATT_PORT),
                    true,
                ))
                .await?;
        }
        let mut msg = engine.auth().map_err(|e| ike_failure(&e))?;
        let est = loop {
            let step = link
                .guard(carrier.exchange(&delays, &msg, |m| engine.on_auth(m)))
                .await?;
            match step {
                AuthStep::Send(m) => msg = m,
                AuthStep::NeedPassword => {
                    msg = match &token {
                        Some(t) => engine.password(t),
                        None => {
                            let pw = link.ask("c2", ChallengeKind::Password, "Password").await?;
                            engine.password(pw.expose())
                        }
                    }
                    .map_err(|e| ike_failure(&e))?;
                }
                AuthStep::Established(e) => break *e,
            }
        };
        let address = est
            .config
            .address
            .ok_or_else(|| ike_failure(&IkeError::NoAddress))?;

        let dev = self
            .devices
            .create(&LinkParams {
                local: address,
                peer: address,
                mtu: DEFAULT_MTU,
            })
            .map_err(|e| fail(ErrorCode::NetworkConfigFailure, format!("tun device: {e}")))?;
        let interface = dev.name.clone();
        let dev = device.insert(dev);
        link.emit(WorkerEvent::Up(tunnel_config(
            spec,
            cfg.ip_policy,
            &est,
            interface,
            *gateway.ip(),
        )))
        .await;
        let mut tunnel = Tunnel {
            child: est.child,
            old_inbound: None,
            address,
            rekey_at: Instant::now() + rekey_after(spec.child_lifetime),
            child_lifetime: spec.child_lifetime,
            dpd: spec
                .dpd_interval
                .map_or(DEFAULT_DPD, |s| Duration::from_secs(u64::from(s))),
            retries: 0,
            last_attempt: Instant::now(),
            traffic: Traffic::default(),
        };
        let r = tokio::select! {
            r = tunnel.run(&mut carrier, &mut engine, dev.io.as_mut()) => r,
            () = link.stopped() => Ok(()),
        };
        // Counts only: tells a gateway that never answers from packets refused here.
        tracing::info!(traffic = ?tunnel.traffic, "tunnel ended");
        // Tell the gateway, so it frees the address at once. Best effort.
        if let Ok(d) = engine.delete() {
            carrier.send_ike(&d).await;
        }
        r
    }
}

impl IpsecWorker {
    /// Signs the user in in the browser. Returns the EAP identity and password.
    async fn single_sign_on(
        &self,
        cfg: &WorkerConfig,
        spec: &IpsecSpec,
        link: &mut Link,
    ) -> Result<(String, Zeroizing<String>), Termination> {
        let (Some(gw), Some(port)) = (&self.sso, spec.saml_port) else {
            return Err(fail(
                ErrorCode::UnsupportedPolicy,
                "the profile names no single sign-on port",
            ));
        };
        // Names this sign-in to the gateway, in the form it expects: 32 hexadecimal digits.
        let uid: String = rand::random::<[u8; 16]>()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let callback = saml::DEFAULT_CALLBACK_PORT;
        let ticket = link
            .guard(gw.start(&cfg.endpoint.host, port, &uid, callback))
            .await?;
        let answer = link
            .ask_with(
                "c3",
                ChallengeKind::Saml,
                "Single sign-on",
                Some((callback, ticket)),
            )
            .await?;
        let token = saml::ike_token(answer.expose())
            .ok_or_else(|| fail(ErrorCode::AuthDenied, "single sign-on returned no token"))?;
        Ok((uid, token))
    }
}

/// When to rekey the child SA: at nine tenths of its lifetime.
fn rekey_after(lifetime: u32) -> Duration {
    Duration::from_secs(u64::from(lifetime) * 9 / 10)
}

/// The settings the daemon applies.
fn tunnel_config(
    spec: &IpsecSpec,
    policy: IpPolicy,
    est: &ike::Established,
    interface: String,
    gateway_ip: Ipv4Addr,
) -> TunnelConfig {
    // A profile with networks of its own (the daemon applies them) is split whatever its
    // configuration names.
    let full = policy == IpPolicy::FullIpv4 && spec.is_full_tunnel();
    let mut routes: Vec<IpNet> = Vec::new();
    if !full {
        let mut add = |addr: Ipv4Addr, prefix: u8| {
            let n = IpNet {
                addr: IpAddr::V4(addr),
                prefix,
            };
            if !routes.contains(&n) && prefix > 0 {
                routes.push(n);
            }
        };
        for n in &spec.remote_networks {
            add(n.addr, n.prefix);
        }
        // Networks the gateway announces in its configuration reply.
        for (a, m) in &est.config.subnets {
            let prefix = u32::from(*m).leading_ones();
            if u32::from(*m).count_ones() == prefix {
                add(*a, u8::try_from(prefix).unwrap_or(32));
            }
        }
        // Narrowed traffic selectors also name networks.
        for s in est.remote.iter().filter(|s| s.protocol == 0) {
            for (a, p) in range_to_prefixes(s.start, s.end) {
                if p > 0 && spec.remote_networks.is_empty() {
                    add(a, p);
                }
            }
        }
    }
    TunnelConfig {
        interface,
        assigned_ip: est.config.address.unwrap_or(Ipv4Addr::UNSPECIFIED),
        // A full tunnel's routes are the daemon's own; it refuses a default route here.
        routes,
        dns_servers: est.config.dns.clone(),
        dns_domains: if est.config.dns.is_empty() {
            Vec::new()
        } else {
            est.config.domains.clone()
        },
        split_dns: Vec::new(),
        gateway_ip,
        // IPv6 isn't carried. With everything else in the tunnel it would leak around it.
        block_ipv6: full,
    }
}

/// Packets carried.
#[derive(Debug, Default)]
struct Traffic {
    sent: u64,
    received: u64,
    /// ESP for no SA of ours, or that failed to decrypt.
    undecryptable: u64,
    /// Decrypted, but not IPv4 for this client's address.
    refused: u64,
}

struct Tunnel {
    child: ChildSa,
    /// The SA replaced by the last rekey, for packets already on their way.
    old_inbound: Option<Inbound>,
    address: Ipv4Addr,
    rekey_at: Instant,
    child_lifetime: u32,
    dpd: Duration,
    /// Unanswered retransmissions of the current request.
    retries: u32,
    last_attempt: Instant,
    traffic: Traffic,
}

impl Tunnel {
    fn install(&mut self, c: ChildSa) {
        let old = std::mem::replace(&mut self.child, c);
        self.old_inbound = Some(old.inbound);
        self.rekey_at = Instant::now() + rekey_after(self.child_lifetime);
    }

    /// Acts on what the IKE SA reports.
    async fn events(
        &mut self,
        carrier: &mut Carrier,
        events: Vec<Event>,
    ) -> Result<(), Termination> {
        for e in events {
            match e {
                Event::Send(m) => {
                    carrier.send_ike(&m).await;
                    self.last_attempt = Instant::now();
                }
                Event::Answered => self.retries = 0,
                Event::Rekeyed(c) => self.install(*c),
                Event::Closed => {
                    return Err(fail(
                        ErrorCode::TransportFailure,
                        "the IPsec gateway closed the tunnel",
                    ));
                }
            }
        }
        Ok(())
    }

    async fn on_datagram(
        &mut self,
        carrier: &mut Carrier,
        engine: &mut Initiator,
        dev: &mut dyn PacketIo,
        d: &[u8],
    ) -> Result<(), Termination> {
        match esp::classify(d) {
            Ok(Datagram::Ike(m)) => match engine.handle(m) {
                Ok(ev) => self.events(carrier, ev).await?,
                // Unauthenticated or stray: dropped.
                Err(e) => tracing::debug!("IKE message dropped: {e}"),
            },
            Ok(Datagram::Esp(p)) => {
                let spi = Inbound::spi_of(p);
                let sa = if spi == Some(self.child.inbound.spi()) {
                    Some(&mut self.child.inbound)
                } else {
                    self.old_inbound.as_mut().filter(|o| Some(o.spi()) == spi)
                };
                let Some(sa) = sa else {
                    self.traffic.undecryptable += 1;
                    return Ok(());
                };
                match sa.open(p) {
                    // Only IPv4 for this client's address goes to the device.
                    Ok((inner, esp::NEXT_IPV4))
                        if inner.len() >= 20
                            && inner[0] >> 4 == 4
                            && inner[16..20] == self.address.octets() =>
                    {
                        self.traffic.received += 1;
                        if let Err(e) = dev.send(&inner).await {
                            tracing::debug!("the tunnel interface refused a packet: {e}");
                        }
                    }
                    Ok(_) => self.traffic.refused += 1,
                    Err(e) => {
                        self.traffic.undecryptable += 1;
                        tracing::trace!("ESP packet dropped: {e}");
                    }
                }
            }
            Ok(Datagram::Keepalive) | Err(_) => {}
        }
        Ok(())
    }

    async fn tick(
        &mut self,
        carrier: &mut Carrier,
        engine: &mut Initiator,
    ) -> Result<(), Termination> {
        let now = Instant::now();
        if let Some(m) = engine.retransmit().map(<[u8]>::to_vec) {
            if now.duration_since(self.last_attempt) >= self.dpd.max(Duration::from_secs(2)) {
                self.retries += 1;
                if self.retries > DPD_RETRIES {
                    return Err(fail(
                        ErrorCode::TransportFailure,
                        "the IPsec gateway stopped answering",
                    ));
                }
                carrier.send_ike(&m).await;
                self.last_attempt = now;
            }
        } else if now >= self.rekey_at {
            if let Some(m) = engine.rekey_child().map_err(|e| ike_failure(&e))? {
                carrier.send_ike(&m).await;
                self.last_attempt = now;
            }
        } else if now.duration_since(carrier.last_received) >= self.dpd
            && let Some(m) = engine.liveness().map_err(|e| ike_failure(&e))?
        {
            carrier.send_ike(&m).await;
            self.last_attempt = now;
        }
        if now.duration_since(carrier.last_sent) >= KEEPALIVE {
            carrier.send_raw(&esp::NAT_KEEPALIVE).await;
        }
        Ok(())
    }

    /// Carries packets until the tunnel fails. Cancelling it loses at most one packet.
    async fn run(
        &mut self,
        carrier: &mut Carrier,
        engine: &mut Initiator,
        dev: &mut dyn PacketIo,
    ) -> Result<(), Termination> {
        let mut buf = vec![0; BUF];
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                n = carrier.recv(&mut buf) => {
                    let d = buf[..n].to_vec();
                    self.on_datagram(carrier, engine, dev, &d).await?;
                }
                p = dev.recv() => {
                    let p = p.map_err(|_| fail(ErrorCode::NetworkConfigFailure, "the tunnel interface closed"))?;
                    if p.first().is_some_and(|b| b >> 4 == 4) {
                        match self.child.outbound.seal(&p, esp::NEXT_IPV4) {
                            Ok(d) => {
                                self.traffic.sent += 1;
                                carrier.send_raw(&d).await;
                            }
                            Err(e) => tracing::debug!("packet not sent: {e}"),
                        }
                    }
                }
                _ = tick.tick() => self.tick(carrier, engine).await?,
            }
        }
    }
}
