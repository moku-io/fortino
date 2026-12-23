//! The worker against a mock IKEv2 gateway on loopback, with an in-memory tun device.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use fortino_config::ipsec::{Cipher, DhGroup, EspProposal, IkeProposal, IpsecSpec, Prf};
use fortino_config::{CredentialMode, Endpoint, IpPolicy};
use fortino_core::ErrorCode;
use fortino_core::proto::ChallengeKind;
use fortino_core::worker::{
    TunnelConfig, WorkerCommand, WorkerConfig, WorkerEvent, WorkerFactory, WorkerHandle,
};
use fortino_ipsec::IpsecWorker;
use fortino_platform::device::MemoryDevices;
use fortino_proto_ikev2::cp;
use fortino_proto_ikev2::esp::{self, Datagram};
use fortino_proto_ikev2::payload::Selector;
use fortino_proto_ikev2::responder::{Responder, Settings};
use fortino_secret::Secret;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const PSK: &str = "a shared secret";

/// A gateway on one UDP port with NAT-T framing: reports the packets it decrypts, sends those
/// it is given.
struct Gateway {
    port: u16,
    received: mpsc::Receiver<Vec<u8>>,
    inject: mpsc::Sender<Vec<u8>>,
}

async fn gateway(eap: bool) -> Gateway {
    gateway_for(eap.then(|| ("alice".into(), "correct horse".into()))).await
}

/// The token the mock's single sign-on ends with.
const TOKEN: &str = "0F1E2D3C";

async fn gateway_for(eap_user: Option<(String, String)>) -> Gateway {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let (tx, received) = mpsc::channel(16);
    let (inject, mut rx) = mpsc::channel::<Vec<u8>>(16);
    let mut gw = Responder::new(Settings {
        psk: PSK.as_bytes().to_vec(),
        id: "vpn.example.com".into(),
        eap_user,
        group: None,
        config: cp::Reply {
            address: Some(Ipv4Addr::new(10, 212, 134, 200)),
            dns: vec![Ipv4Addr::new(10, 0, 0, 53)],
            subnets: vec![(Ipv4Addr::new(10, 30, 0, 0), Ipv4Addr::new(255, 255, 0, 0))],
            domains: vec!["corp.example".into()],
        },
        remote: vec![Selector::ALL],
    });
    tokio::spawn(async move {
        let mut buf = vec![0; 4096];
        let mut client = None;
        loop {
            tokio::select! {
                r = udp.recv_from(&mut buf) => {
                    let (n, from) = r.unwrap();
                    client = Some(from);
                    match esp::classify(&buf[..n]) {
                        Ok(Datagram::Ike(m)) => {
                            if let Ok(Some(ans)) = gw.handle(m) {
                                let mut d = esp::NON_ESP_MARKER.to_vec();
                                d.extend_from_slice(&ans);
                                udp.send_to(&d, from).await.unwrap();
                            }
                        }
                        Ok(Datagram::Esp(p)) => {
                            if let Some(c) = gw.child.as_mut()
                                && let Ok((inner, _)) = c.inbound.open(p)
                            {
                                tx.send(inner).await.unwrap();
                            }
                        }
                        _ => {}
                    }
                }
                Some(p) = rx.recv() => {
                    let d = gw.child.as_mut().unwrap().outbound.seal(&p, esp::NEXT_IPV4).unwrap();
                    udp.send_to(&d, client.unwrap()).await.unwrap();
                }
            }
        }
    });
    Gateway {
        port,
        received,
        inject,
    }
}

fn spec(eap: bool) -> IpsecSpec {
    IpsecSpec {
        ike_proposals: vec![IkeProposal {
            cipher: Cipher::Aes256Gcm,
            prf: Prf::HmacSha256,
        }],
        dh_groups: vec![DhGroup::Modp2048],
        esp_proposals: vec![EspProposal {
            cipher: Cipher::Aes256Gcm,
        }],
        pfs_groups: vec![DhGroup::Modp2048],
        eap,
        saml_port: None,
        local_id: None,
        peer_id: None,
        network_id: None,
        remote_networks: vec!["10.20.0.0/16".parse().unwrap()],
        dpd_interval: Some(5),
        ike_lifetime: 86_400,
        child_lifetime: 28_800,
    }
}

fn start(devices: &MemoryDevices, port: u16, spec: IpsecSpec) -> WorkerHandle {
    let mut w = IpsecWorker::new(Arc::new(devices.clone()));
    w.retransmits = vec![1, 1];
    w.spawn(config(port, spec))
}

fn config(port: u16, spec: IpsecSpec) -> WorkerConfig {
    WorkerConfig {
        attempt_id: "a-1".into(),
        endpoint: Endpoint {
            host: "127.0.0.1".parse().unwrap(),
            port,
            realm: None,
            ems: None,
        },
        username: Some("alice".into()),
        trust_id: "system".into(),
        ip_policy: IpPolicy::SplitIpv4,
        ems: None,
        fct_uid: None,
        debug_ems_sysinfo: Default::default(),
        wireguard: None,
        ipsec: Some(spec),
        credential_mode: CredentialMode::Password,
    }
}

async fn next(h: &mut WorkerHandle) -> WorkerEvent {
    tokio::time::timeout(Duration::from_secs(20), h.events.recv())
        .await
        .expect("worker stalled")
        .expect("worker gone")
}

/// Answers prompts and returns the first other event, with the prompts seen.
async fn answer(
    h: &mut WorkerHandle,
    psk: &str,
    password: &str,
) -> (WorkerEvent, Vec<ChallengeKind>) {
    answer_with(h, psk, password, "").await
}

async fn answer_with(
    h: &mut WorkerHandle,
    psk: &str,
    password: &str,
    callback: &str,
) -> (WorkerEvent, Vec<ChallengeKind>) {
    let mut asked = Vec::new();
    loop {
        match next(h).await {
            WorkerEvent::Stage(_) => {}
            WorkerEvent::Challenge {
                id, kind, ticket, ..
            } => {
                assert_eq!(ticket.is_some(), kind == ChallengeKind::Saml);
                asked.push(kind);
                let v = match kind {
                    ChallengeKind::PresharedKey => psk,
                    ChallengeKind::Password => password,
                    ChallengeKind::Saml => callback,
                    other => panic!("{other:?}"),
                };
                h.commands
                    .send(WorkerCommand::Respond {
                        challenge_id: id,
                        value: Secret::new(v),
                    })
                    .await
                    .unwrap();
            }
            other => return (other, asked),
        }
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
async fn eap_tunnel_carries_packets_and_stops() {
    let mut g = gateway(true).await;
    let devices = MemoryDevices::default();
    let mut h = start(&devices, g.port, spec(true));
    let (ev, asked) = answer(&mut h, PSK, "correct horse").await;
    assert_eq!(
        asked,
        [ChallengeKind::PresharedKey, ChallengeKind::Password]
    );
    let WorkerEvent::Up(t): WorkerEvent = ev else {
        panic!("{ev:?}")
    };
    let t: TunnelConfig = t;
    assert_eq!(t.assigned_ip, Ipv4Addr::new(10, 212, 134, 200));
    assert_eq!(t.gateway_ip, Ipv4Addr::LOCALHOST);
    assert_eq!(t.dns_servers, [Ipv4Addr::new(10, 0, 0, 53)]);
    assert_eq!(t.dns_domains, ["corp.example"]);
    // The profile's network and the one the gateway announced.
    assert_eq!(t.routes.len(), 2);
    assert!(!t.block_ipv6);

    let mut os = devices.peers.lock().unwrap().remove(0);
    let me = [10, 212, 134, 200];
    let out = packet(me, [10, 20, 1, 1]);
    os.to_tunnel.send(out.clone()).await.unwrap();
    assert_eq!(recv(&mut g.received).await, out);
    // Back in: only packets for this client's address reach the device.
    g.inject
        .send(packet([10, 20, 1, 1], [10, 9, 9, 9]))
        .await
        .unwrap();
    let inb = packet([10, 20, 1, 1], me);
    g.inject.send(inb.clone()).await.unwrap();
    assert_eq!(recv(&mut os.from_tunnel).await, inb);

    h.commands.send(WorkerCommand::Stop).await.unwrap();
    match next(&mut h).await {
        WorkerEvent::Terminated(t) => assert_eq!(t.code, None),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_wrong_preshared_key_never_reaches_the_password() {
    let g = gateway(true).await;
    let devices = MemoryDevices::default();
    let mut h = start(&devices, g.port, spec(true));
    let (ev, asked) = answer(&mut h, "not the key", "correct horse").await;
    assert_eq!(asked, [ChallengeKind::PresharedKey]);
    match ev {
        WorkerEvent::Terminated(t) => {
            assert_eq!(t.code, Some(ErrorCode::AuthDenied));
            assert!(t.message.contains("preshared key"), "{}", t.message);
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_wrong_password_is_denied() {
    let g = gateway(true).await;
    let devices = MemoryDevices::default();
    let mut h = start(&devices, g.port, spec(true));
    let (ev, _) = answer(&mut h, PSK, "wrong").await;
    match ev {
        WorkerEvent::Terminated(t) => assert_eq!(t.code, Some(ErrorCode::AuthDenied)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn preshared_key_only() {
    let g = gateway(false).await;
    let devices = MemoryDevices::default();
    let mut h = start(&devices, g.port, spec(false));
    let (ev, asked) = answer(&mut h, PSK, "").await;
    assert_eq!(asked, [ChallengeKind::PresharedKey]);
    assert!(matches!(ev, WorkerEvent::Up(_)), "{ev:?}");
}

#[tokio::test]
async fn a_silent_gateway_times_out() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let devices = MemoryDevices::default();
    let mut h = start(&devices, udp.local_addr().unwrap().port(), spec(true));
    let (ev, _) = answer(&mut h, PSK, "").await;
    match ev {
        WorkerEvent::Terminated(t) => assert_eq!(t.code, Some(ErrorCode::TransportFailure)),
        other => panic!("{other:?}"),
    }
}

/// Starts the mock IKE gateway once the sign-in is announced, for that sign-in's identifier.
#[derive(Debug)]
struct FakeSso(tokio::sync::mpsc::Sender<String>);

impl fortino_ipsec::SsoGateway for FakeSso {
    fn start<'a>(
        &'a self,
        _host: &'a fortino_config::Host,
        port: u16,
        uid: &'a str,
        callback_port: u16,
    ) -> fortino_ipsec::SsoFuture<'a> {
        Box::pin(async move {
            assert_eq!((port, callback_port), (1001, 8020));
            assert!(uid.len() == 32 && uid.bytes().all(|b| b.is_ascii_hexdigit()));
            self.0.send(uid.to_owned()).await.unwrap();
            Ok("ab12".into())
        })
    }
}

/// Signs in with `query` as the browser's callback; the gateway expects [`TOKEN`].
async fn single_sign_on(query: &str) -> (WorkerEvent, Vec<ChallengeKind>) {
    // The gateway learns the identifier from the sign-in, so its port forwards to a mock made
    // for that identifier.
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = front.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let uid: String = rx.recv().await.unwrap();
        let g = gateway_for(Some((uid, TOKEN.into()))).await;
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(("127.0.0.1", g.port)).await.unwrap();
        let (mut a, mut b) = (vec![0; 4096], vec![0; 4096]);
        let mut client = None;
        loop {
            tokio::select! {
                r = front.recv_from(&mut a) => {
                    let (n, from) = r.unwrap();
                    client = Some(from);
                    back.send(&a[..n]).await.unwrap();
                }
                r = back.recv(&mut b) => {
                    front.send_to(&b[..r.unwrap()], client.unwrap()).await.unwrap();
                }
            }
        }
    });
    let devices = MemoryDevices::default();
    let mut sp = spec(true);
    sp.saml_port = Some(1001);
    let mut w = IpsecWorker::new(Arc::new(devices.clone()));
    w.retransmits = vec![1, 1];
    w.sso = Some(Arc::new(FakeSso(tx)));
    let mut cfg = config(port, sp);
    cfg.credential_mode = CredentialMode::Saml;
    cfg.username = None;
    let mut h = w.spawn(cfg);
    answer_with(&mut h, PSK, "", query).await
}

#[tokio::test]
async fn single_sign_on_before_ike() {
    let (ev, asked) = single_sign_on("tokenid=0F1E2D3C&username=alice%40example.com").await;
    assert_eq!(asked, [ChallengeKind::PresharedKey, ChallengeKind::Saml]);
    assert!(matches!(ev, WorkerEvent::Up(_)), "{ev:?}");
    for bad in ["tokenid=00", "username=alice"] {
        match single_sign_on(bad).await.0 {
            WorkerEvent::Terminated(t) => assert_eq!(t.code, Some(ErrorCode::AuthDenied)),
            other => panic!("{other:?}"),
        }
    }
}
