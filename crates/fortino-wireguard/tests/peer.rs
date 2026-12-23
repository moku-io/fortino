//! The worker against a WireGuard peer on loopback, with an in-memory tun device.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use fortino_config::wireguard::{WgPublicKey, WireGuardSpec};
use fortino_config::{Endpoint, IpPolicy};
use fortino_core::ErrorCode;
use fortino_core::proto::ChallengeKind;
use fortino_core::worker::{
    TunnelConfig, WorkerCommand, WorkerConfig, WorkerEvent, WorkerFactory, WorkerHandle,
    WorkerStage,
};
use fortino_platform::device::MemoryDevices;
use fortino_secret::Secret;
use fortino_wireguard::{DEFAULT_MTU, WireGuardWorker};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const CLIENT: [u8; 32] = [7; 32];
const SERVER: [u8; 32] = [9; 32];
const PSK: [u8; 32] = [3; 32];

fn public(k: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(k)).to_bytes()
}

/// A peer that answers handshakes, reports the packets it decrypts and sends those it is given.
struct Peer {
    port: u16,
    received: mpsc::Receiver<Vec<u8>>,
    inject: mpsc::Sender<Vec<u8>>,
}

async fn peer(knows: [u8; 32], psk: Option<[u8; 32]>) -> Peer {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let (tx, received) = mpsc::channel(16);
    let (inject, mut rx) = mpsc::channel::<Vec<u8>>(16);
    tokio::spawn(async move {
        let mut t = Tunn::new(
            StaticSecret::from(SERVER),
            PublicKey::from(knows),
            psk,
            None,
            1,
            None,
        );
        let mut client = None;
        let (mut buf, mut out) = (vec![0; 2048], vec![0; 2048]);
        loop {
            tokio::select! {
                r = udp.recv_from(&mut buf) => {
                    let (n, from) = r.unwrap();
                    client = Some(from);
                    match t.decapsulate(Some(from.ip()), &buf[..n], &mut out) {
                        TunnResult::WriteToNetwork(p) => { udp.send_to(p, from).await.unwrap(); }
                        TunnResult::WriteToTunnelV4(p, _) => tx.send(p.to_vec()).await.unwrap(),
                        _ => {}
                    }
                }
                Some(p) = rx.recv() => {
                    if let TunnResult::WriteToNetwork(p) = t.encapsulate(&p, &mut out) {
                        udp.send_to(p, client.unwrap()).await.unwrap();
                    }
                }
            }
        }
    });
    Peer {
        port,
        received,
        inject,
    }
}

fn spec(allowed: &[&str], psk: bool) -> WireGuardSpec {
    WireGuardSpec {
        peer_public_key: WgPublicKey(public(SERVER)),
        address: Ipv4Addr::new(10, 8, 0, 2),
        allowed_ips: allowed.iter().map(|s| s.parse().unwrap()).collect(),
        dns_servers: vec![Ipv4Addr::new(10, 8, 0, 1)],
        dns_domains: vec!["corp.example".into()],
        persistent_keepalive: None,
        mtu: None,
        preshared_key: psk,
    }
}

fn start(devices: &MemoryDevices, port: u16, wg: WireGuardSpec) -> WorkerHandle {
    let mut w = WireGuardWorker::new(Arc::new(devices.clone()));
    w.handshake_timeout = Duration::from_secs(2);
    w.spawn(WorkerConfig {
        attempt_id: "a-1".into(),
        endpoint: Endpoint {
            host: "127.0.0.1".parse().unwrap(),
            port,
            realm: None,
            ems: None,
        },
        username: Some(WgPublicKey(public(CLIENT)).to_string()),
        trust_id: "system".into(),
        ip_policy: IpPolicy::SplitIpv4,
        ems: None,
        fct_uid: None,
        debug_ems_sysinfo: Default::default(),
        wireguard: Some(wg),
        ipsec: None,
        credential_mode: fortino_config::CredentialMode::Password,
    })
}

async fn next(h: &mut WorkerHandle) -> WorkerEvent {
    tokio::time::timeout(Duration::from_secs(10), h.events.recv())
        .await
        .expect("worker stalled")
        .expect("worker gone")
}

/// Answers the key prompt and returns the first event after the handshake.
async fn answer(h: &mut WorkerHandle, key: &str) -> WorkerEvent {
    let mut stages = Vec::new();
    loop {
        match next(h).await {
            WorkerEvent::Stage(s) => stages.push(s),
            WorkerEvent::Challenge { id, kind, .. } => {
                assert_eq!(kind, ChallengeKind::Password);
                assert_eq!(
                    stages,
                    [WorkerStage::Transport, WorkerStage::Authenticating]
                );
                h.commands
                    .send(WorkerCommand::Respond {
                        challenge_id: id,
                        value: Secret::new(key),
                    })
                    .await
                    .unwrap();
            }
            other => return other,
        }
    }
}

async fn up(h: &mut WorkerHandle, key: &str) -> TunnelConfig {
    match answer(h, key).await {
        WorkerEvent::Up(t) => t,
        other => panic!("{other:?}"),
    }
}

async fn failure(h: &mut WorkerHandle, key: &str) -> (Option<ErrorCode>, String) {
    match answer(h, key).await {
        WorkerEvent::Terminated(t) => (t.code, t.message),
        other => panic!("{other:?}"),
    }
}

fn packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 24, 0, 1, 0, 0, 64, 253, 0, 0];
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(b"ping");
    p
}

async fn recv(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("no packet")
        .unwrap()
}

#[tokio::test]
async fn carries_allowed_packets_both_ways_and_stops() {
    let mut p = peer(public(CLIENT), Some(PSK)).await;
    let devices = MemoryDevices::default();
    let mut h = start(
        &devices,
        p.port,
        spec(&["10.8.0.0/24", "10.20.0.0/16"], true),
    );
    let key = format!("{} {}", STANDARD.encode(CLIENT), STANDARD.encode(PSK));
    let t = up(&mut h, &key).await;
    assert_eq!(t.assigned_ip, Ipv4Addr::new(10, 8, 0, 2));
    assert_eq!(t.gateway_ip, Ipv4Addr::LOCALHOST);
    assert_eq!(t.routes.len(), 2);
    assert_eq!(t.dns_domains, ["corp.example"]);
    assert!(!t.block_ipv6);

    let mut os = devices.peers.lock().unwrap().remove(0);
    assert_eq!(os.link.mtu, DEFAULT_MTU);
    // Out: the packet to an address the peer doesn't carry is dropped, the next one arrives.
    let me = [10, 8, 0, 2];
    os.to_tunnel.send(packet(me, [192, 0, 2, 1])).await.unwrap();
    let out = packet(me, [10, 20, 1, 1]);
    os.to_tunnel.send(out.clone()).await.unwrap();
    assert_eq!(recv(&mut p.received).await, out);
    // In: the peer can't speak for an address it wasn't given.
    p.inject.send(packet([192, 0, 2, 1], me)).await.unwrap();
    let back = packet([10, 20, 1, 1], me);
    p.inject.send(back.clone()).await.unwrap();
    assert_eq!(recv(&mut os.from_tunnel).await, back);

    h.commands.send(WorkerCommand::Stop).await.unwrap();
    match next(&mut h).await {
        WorkerEvent::Terminated(t) => assert_eq!(t.code, None),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn full_tunnel_leaves_routes_to_the_daemon_and_blocks_ipv6() {
    let p = peer(public(CLIENT), None).await;
    let mut h = start(
        &MemoryDevices::default(),
        p.port,
        spec(&["0.0.0.0/0"], false),
    );
    let t = up(&mut h, &STANDARD.encode(CLIENT)).await;
    assert!(t.routes.is_empty() && t.block_ipv6);
}

/// A peer that doesn't know the key says nothing: the key isn't reported as rejected.
#[tokio::test]
async fn an_unknown_key_times_out() {
    let p = peer(public([8; 32]), None).await;
    let devices = MemoryDevices::default();
    let mut h = start(&devices, p.port, spec(&["10.8.0.0/24"], false));
    let (code, m) = failure(&mut h, &STANDARD.encode(CLIENT)).await;
    assert_eq!(code, Some(ErrorCode::TransportFailure));
    assert!(m.contains("did not answer"), "{m}");
    // No interface was created.
    assert!(devices.peers.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refuses_a_key_that_is_not_the_profiles() {
    for (key, psk, want) in [
        ("hunter2".to_owned(), false, "not a WireGuard private key"),
        (STANDARD.encode([8; 32]), false, "not the one"),
        (STANDARD.encode(CLIENT), true, "preshared key"),
    ] {
        let mut h = start(&MemoryDevices::default(), 9, spec(&["10.8.0.0/24"], psk));
        let (code, m) = failure(&mut h, &key).await;
        assert_eq!(code, Some(ErrorCode::AuthDenied));
        assert!(m.contains(want) && !m.contains(&key), "{m}");
    }
}

#[tokio::test]
async fn stops_while_the_handshake_is_pending() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let mut h = start(
        &MemoryDevices::default(),
        port,
        spec(&["10.8.0.0/24"], false),
    );
    let stop = h.commands.clone();
    tokio::spawn(async move {
        // The initiation has arrived, so the key was answered.
        silent.recv_from(&mut [0; 256]).await.unwrap();
        stop.send(WorkerCommand::Stop).await.unwrap();
    });
    let (code, _) = failure(&mut h, &STANDARD.encode(CLIENT)).await;
    assert_eq!(code, Some(ErrorCode::Cancelled));
}
