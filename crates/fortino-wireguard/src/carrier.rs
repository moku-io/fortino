//! The UDP carrier: moves packets between the tun device, the protocol engine and the socket.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use fortino_config::WireGuardSpec;
use fortino_config::wireguard::WgSecrets;
use fortino_core::ErrorCode;
use fortino_core::worker::Termination;
use fortino_platform::PacketIo;
use tokio::net::UdpSocket;

/// How often the engine's timers run (retransmissions, rekeys, keepalives).
const TICK: Duration = Duration::from_millis(250);
/// The engine gives a handshake up after 90 seconds without an answer. It reports an idle tunnel
/// whose keys ran out the same way; an attempt at least this old tells them apart.
const GAVE_UP: Duration = Duration::from_secs(85);
/// Largest UDP payload. The engine's output never exceeds its input plus 32 bytes, and needs 148
/// for a handshake message.
const BUF: usize = 64 * 1024 + 256;

pub(crate) struct Carrier {
    tunn: Tunn,
    udp: UdpSocket,
    peer: SocketAddr,
    /// Engine output.
    out: Vec<u8>,
    /// When the handshake now unanswered was first sent.
    unanswered: Option<Instant>,
    keepalive: bool,
}

/// What the engine wants done after one call.
enum Step {
    /// Nothing.
    Idle,
    /// Send `out[..n]` to the peer.
    Send(usize),
    /// `out[..n]` is an IPv4 packet from this address for the device.
    Deliver(usize, Ipv4Addr),
    /// The keys ran out: idle for too long, or a handshake went unanswered.
    Expired,
}

fn step(r: TunnResult<'_>) -> Step {
    match r {
        TunnResult::WriteToNetwork(p) => Step::Send(p.len()),
        TunnResult::WriteToTunnelV4(p, src) => Step::Deliver(p.len(), src),
        TunnResult::Err(WireGuardError::ConnectionExpired) => Step::Expired,
        // Anything malformed, replayed or not for us is dropped; IPv6 is not carried.
        TunnResult::Err(e) => {
            tracing::trace!("dropped: {e:?}");
            Step::Idle
        }
        TunnResult::Done | TunnResult::WriteToTunnelV6(..) => Step::Idle,
    }
}

impl Carrier {
    /// Opens the socket. Nothing is sent yet.
    pub async fn open(peer: SocketAddr, wg: &WireGuardSpec, keys: &WgSecrets) -> io::Result<Self> {
        // Not connected to the peer: the source address is then chosen per packet, so the tunnel
        // survives a change of network.
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        Ok(Self {
            tunn: Tunn::new(
                StaticSecret::from(*keys.private_key),
                PublicKey::from(wg.peer_public_key.0),
                keys.preshared_key.as_deref().copied(),
                wg.persistent_keepalive,
                // The engine uses the upper 24 bits of the session index.
                rand::random::<u32>() >> 8,
                None,
            ),
            udp,
            peer,
            out: vec![0; BUF],
            unanswered: None,
            keepalive: wg.persistent_keepalive.is_some(),
        })
    }

    /// Sends `out[..n]`. A send error is a lost packet: the engine repeats what matters, and a
    /// peer that stays unreachable ends the tunnel through its timers.
    async fn send(&mut self, n: usize) {
        let pkt = &self.out[..n];
        // Type 1 is a handshake initiation, the only message that waits for an answer.
        if pkt.starts_with(&[1, 0, 0, 0]) && self.unanswered.is_none() {
            self.unanswered = Some(Instant::now());
        }
        if let Err(e) = self.udp.send_to(pkt, self.peer).await {
            tracing::debug!("send to the peer failed: {e}");
        }
    }

    /// Feeds one datagram to the engine and sends what it answers. Returns an IPv4 packet for the
    /// device as its length in `out` and its source address.
    async fn receive(&mut self, from: SocketAddr, data: &[u8]) -> Option<(usize, Ipv4Addr)> {
        // An empty datagram would mean "flush the queue" to the engine.
        if from != self.peer || data.is_empty() {
            return None;
        }
        let mut s = step(self.tunn.decapsulate(Some(from.ip()), data, &mut self.out));
        if self
            .tunn
            .time_since_last_handshake()
            .is_some_and(|t| self.unanswered.is_some_and(|u| t <= u.elapsed() + TICK))
        {
            self.unanswered = None;
        }
        // After an answer of its own the engine may have queued packets ready to go.
        while let Step::Send(n) = s {
            self.send(n).await;
            s = step(self.tunn.decapsulate(None, &[], &mut self.out));
        }
        match s {
            Step::Deliver(n, src) => Some((n, src)),
            _ => None,
        }
    }

    /// Runs the timers. Fails once the peer has left a handshake unanswered for too long.
    async fn tick(&mut self) -> Result<(), Termination> {
        match step(self.tunn.update_timers(&mut self.out)) {
            Step::Send(n) => self.send(n).await,
            Step::Expired => {
                if self
                    .unanswered
                    .take()
                    .is_some_and(|t| t.elapsed() >= GAVE_UP)
                {
                    return Err(Termination {
                        code: Some(ErrorCode::TransportFailure),
                        message: "the WireGuard peer stopped answering".into(),
                    });
                }
                // Idle until the keys ran out (asleep, usually). The next packet starts a new
                // handshake by itself; a tunnel with keepalives must not wait for one.
                if self.keepalive {
                    self.initiate().await;
                }
            }
            Step::Idle | Step::Deliver(..) => {}
        }
        Ok(())
    }

    async fn initiate(&mut self) {
        if let Step::Send(n) = step(self.tunn.format_handshake_initiation(&mut self.out, false)) {
            self.send(n).await;
        }
    }

    /// Completes the first handshake. Never gives up by itself; the caller sets the limit.
    pub async fn handshake(&mut self) {
        self.initiate().await;
        let mut buf = vec![0; BUF];
        let mut tick = tokio::time::interval(TICK);
        while self.tunn.time_since_last_handshake().is_none() {
            tokio::select! {
                r = self.udp.recv_from(&mut buf) => match r {
                    Ok((n, from)) => {
                        self.receive(from, &buf[..n]).await;
                    }
                    Err(e) => receive_error(&e).await,
                },
                _ = tick.tick() => {
                    let _ = self.tick().await;
                }
            }
        }
    }

    /// Carries packets until the tunnel fails. Cancelling it loses at most one packet.
    pub async fn run(
        &mut self,
        dev: &mut dyn PacketIo,
        wg: &WireGuardSpec,
    ) -> Result<(), Termination> {
        let mut buf = vec![0; BUF];
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                r = self.udp.recv_from(&mut buf) => match r {
                    Ok((n, from)) => {
                        if let Some((n, src)) = self.receive(from, &buf[..n]).await {
                            // The peer may only speak for the addresses it was given.
                            if wg.allows(src)
                                && let Err(e) = dev.send(&self.out[..n]).await
                            {
                                tracing::debug!("the tunnel interface refused a packet: {e}");
                            }
                        }
                    }
                    Err(e) => receive_error(&e).await,
                },
                p = dev.recv() => {
                    let p = p.map_err(|_| Termination {
                        code: Some(ErrorCode::NetworkConfigFailure),
                        message: "the tunnel interface closed".into(),
                    })?;
                    let allowed = matches!(Tunn::dst_address(&p), Some(IpAddr::V4(d)) if wg.allows(d));
                    if allowed
                        && p.len() + 32 <= self.out.len()
                        && let Step::Send(n) = step(self.tunn.encapsulate(&p, &mut self.out))
                    {
                        self.send(n).await;
                    }
                }
                _ = tick.tick() => self.tick().await?,
            }
        }
    }
}

/// A receive error on an unconnected UDP socket is passing (the network changed); the pause
/// keeps one that isn't from spinning.
async fn receive_error(e: &io::Error) {
    tracing::debug!("receive failed: {e}");
    tokio::time::sleep(TICK).await;
}
