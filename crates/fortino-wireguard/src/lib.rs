//! Native WireGuard worker.
//!
//! One attempt: resolve the peer → ask the daemon for the private key (the user's CLI or app
//! answers it from their Keychain) → handshake over UDP → a tun device carrying IPv4 → `Up` to
//! the daemon, which applies routes, DNS and the IPv6 block. `Up` is sent only once the peer has
//! completed a handshake, so "connected" means the keys are right and the peer answers.
//!
//! The protocol itself (Noise handshake, sessions, timers) is `boringtun`'s, used as a sans-IO
//! engine; this crate owns the socket, the device and the attempt's lifecycle.

mod carrier;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use fortino_config::wireguard::{WgPublicKey, WgSecrets};
use fortino_config::{Host, WireGuardSpec};
use fortino_core::ErrorCode;
use fortino_core::proto::ChallengeKind;
use fortino_core::worker::{
    Termination, TunnelConfig, WorkerCommand, WorkerConfig, WorkerEvent, WorkerFactory,
    WorkerHandle, WorkerStage,
};
use fortino_platform::device::{DeviceFactory, LinkParams};
use fortino_platform::{IpNet, TunDevice};
use fortino_secret::Secret;
use tokio::sync::mpsc;

use carrier::Carrier;

/// Tunnel MTU when the profile sets none: a 1500-byte path less the largest outer headers
/// (IPv6, UDP and WireGuard: 80 bytes).
pub const DEFAULT_MTU: u16 = 1420;

/// How long the first handshake may take. Initiations are repeated every 5 seconds, so this is
/// three tries; it ends before the daemon's own transport deadline, whose message is vaguer.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(14);

/// The WireGuard worker.
#[derive(Debug, Clone)]
pub struct WireGuardWorker {
    /// Creates the tun device once the peer answered.
    pub devices: Arc<dyn DeviceFactory>,
    /// Longest wait for the first handshake.
    pub handshake_timeout: Duration,
}

impl WireGuardWorker {
    /// A worker creating its interfaces with `devices`.
    pub fn new(devices: Arc<dyn DeviceFactory>) -> Self {
        Self {
            devices,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }
    }
}

impl WorkerFactory for WireGuardWorker {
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

    /// Asks for the profile's key. The daemon owns the deadline.
    async fn ask_key(&mut self) -> Result<Secret, Termination> {
        const ID: &str = "c1";
        self.emit(WorkerEvent::Challenge {
            id: ID.into(),
            kind: ChallengeKind::Password,
            prompt: "WireGuard private key".into(),
            push: false,
            callback_port: None,
            ticket: None,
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
                }) if challenge_id == ID => return Ok(value),
                Some(WorkerCommand::Respond { .. }) => {}
            }
        }
    }
}

/// The peer's IPv4 address. The daemon pins it to the uplink, so it is resolved once.
async fn resolve(host: &Host, port: u16) -> Result<SocketAddr, Termination> {
    let unreachable = |m: String| fail(ErrorCode::TransportFailure, format!("WireGuard peer: {m}"));
    tokio::net::lookup_host((host.to_string(), port))
        .await
        .map_err(|e| unreachable(format!("name lookup failed: {e}")))?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| unreachable("no IPv4 address".into()))
}

/// Parses the answer and checks that it is this profile's key.
fn check_key(
    answer: &Secret,
    own: Option<&str>,
    wg: &WireGuardSpec,
) -> Result<WgSecrets, Termination> {
    let denied = |m: &str| fail(ErrorCode::AuthDenied, m);
    let keys =
        WgSecrets::parse(answer).map_err(|_| denied("that is not a WireGuard private key"))?;
    if let Some(own) = own.and_then(|o| o.parse::<WgPublicKey>().ok())
        && own != keys.public_key()
    {
        return Err(denied("the private key is not the one this profile uses"));
    }
    if wg.preshared_key && keys.preshared_key.is_none() {
        return Err(denied(
            "this peer also needs its preshared key: import the configuration file again",
        ));
    }
    Ok(keys)
}

impl WireGuardWorker {
    async fn attempt(
        &self,
        cfg: &WorkerConfig,
        link: &mut Link,
        device: &mut Option<TunDevice>,
    ) -> Result<(), Termination> {
        let wg = cfg
            .wireguard
            .as_ref()
            .ok_or_else(|| fail(ErrorCode::BackendFailure, "not a WireGuard profile"))?;
        link.emit(WorkerEvent::Stage(WorkerStage::Transport)).await;
        let peer = link
            .guard(resolve(&cfg.endpoint.host, cfg.endpoint.port))
            .await?;
        let IpAddr::V4(gateway_ip) = peer.ip() else {
            return Err(fail(ErrorCode::TransportFailure, "no IPv4 address"));
        };

        link.emit(WorkerEvent::Stage(WorkerStage::Authenticating))
            .await;
        let answer = link.ask_key().await?;
        let keys = check_key(&answer, cfg.username.as_deref(), wg)?;
        drop(answer);

        link.emit(WorkerEvent::Stage(WorkerStage::Negotiating))
            .await;
        let mut carrier = Carrier::open(peer, wg, &keys).await.map_err(|e| {
            fail(
                ErrorCode::TransportFailure,
                format!("could not open a UDP socket: {e}"),
            )
        })?;
        drop(keys);
        let handshake = async {
            tokio::time::timeout(self.handshake_timeout, carrier.handshake())
                .await
                .map_err(|_| {
                    // A peer says nothing to a key it doesn't know, so the causes look alike.
                    fail(
                        ErrorCode::TransportFailure,
                        "the WireGuard peer did not answer: check its address and port, and that it knows this device's public key",
                    )
                })
        };
        link.guard(handshake).await?;

        let dev = self
            .devices
            .create(&LinkParams {
                local: wg.address,
                // WireGuard has no far-side address. Our own labels the link and routes nothing.
                peer: wg.address,
                mtu: wg.mtu.unwrap_or(DEFAULT_MTU),
            })
            .map_err(|e| fail(ErrorCode::NetworkConfigFailure, format!("tun device: {e}")))?;
        let interface = dev.name.clone();
        let dev = device.insert(dev);
        link.emit(WorkerEvent::Up(tunnel_config(wg, interface, gateway_ip)))
            .await;
        tokio::select! {
            r = carrier.run(dev.io.as_mut(), wg) => r,
            () = link.stopped() => Ok(()),
        }
    }
}

/// The settings the daemon applies.
fn tunnel_config(wg: &WireGuardSpec, interface: String, gateway_ip: Ipv4Addr) -> TunnelConfig {
    let full = wg.is_full_tunnel();
    TunnelConfig {
        interface,
        assigned_ip: wg.address,
        // A full tunnel's routes are the daemon's own; it refuses a default route here.
        routes: if full {
            Vec::new()
        } else {
            wg.allowed_ips
                .iter()
                .map(|n| IpNet {
                    addr: IpAddr::V4(n.addr),
                    prefix: n.prefix,
                })
                .collect()
        },
        dns_servers: wg.dns_servers.clone(),
        dns_domains: if wg.dns_servers.is_empty() {
            Vec::new()
        } else {
            wg.dns_domains.clone()
        },
        split_dns: Vec::new(),
        gateway_ip,
        // IPv6 isn't carried. With everything else in the tunnel it would leak around it, so it
        // is blocked; a split tunnel only claims the prefixes it names and leaves IPv6 alone.
        block_ipv6: full,
    }
}
