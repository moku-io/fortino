#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The EMS agent's debug log: what was sent and received, never the connection key.
//!
//! In a test binary of its own: a thread-local log subscriber can miss events when other tests
//! in the same binary reach the same callsites first, without it.

use fortino_config::EmsServer;
use fortino_ems::{Agent, Connection, Store};
use fortino_mock::ems::{self, EmsScenario, MockEms};
use fortino_platform::facts::{Facts, Interface};
use fortino_proto_ems::ids::Uid;
use fortino_tls::Trust;

fn agent(dir: &std::path::Path) -> Agent {
    Agent {
        compat: Default::default(),
        facts: Facts {
            hostname: "mac-01".into(),
            os_version: "macOS 15.6".into(),
            arch: "ARM",
            interfaces: vec![Interface {
                name: "lo0".into(),
                ip: "127.0.0.1".parse().unwrap(),
                mac: [0xaa, 0, 0, 0, 0, 1],
                gateway: None,
                up: true,
                is_vpn: false,
            }],
            ..Facts::default()
        },
        uid: Uid::parse("0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9").unwrap(),
        device_uid: Uid::parse("0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9").unwrap(),
        store: Store::open(dir).unwrap(),
        overrides: Default::default(),
    }
}

fn conn(m: &MockEms, name: &str) -> Connection {
    let server: EmsServer = format!("{name}:8013").parse().unwrap();
    Connection::new(server, &Trust::Roots(vec![m.handle.cert_der.clone()]))
        .unwrap()
        .connect_to(m.handle.addr)
}

/// Captures formatted log output for one test.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

#[tokio::test]
async fn sysinfo_is_logged_at_debug_without_the_connection_key() {
    let out = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(out.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let sc = EmsScenario {
        key: Some("k3y-secret".into()),
        ..EmsScenario::default()
    };
    let m = ems::start(&sc).await.unwrap();
    let d = tempfile::tempdir().unwrap();
    let a = agent(d.path());
    let c = conn(&m, "ems.test");
    a.register(&c, Some("k3y-secret")).await.unwrap();
    a.keepalive(&c, true).await.unwrap();
    a.keepalive(&c, false).await.unwrap();

    let log = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("EMS SYSINFO sent"))
        .collect();
    assert_eq!(lines.len(), 3, "{log}");
    assert!(lines[0].contains("request=\"register\""), "{}", lines[0]);
    assert!(lines[0].contains(r#"OSVER="macOS 15.6""#), "{}", lines[0]);
    assert!(lines[0].contains("AVSIG_VER="), "{}", lines[0]);
    assert!(lines[1].contains("keepalive (full)"), "{}", lines[1]);
    assert!(lines[1].contains("FCTVER="), "{}", lines[1]);
    assert!(lines[2].contains("FCTOS="), "{}", lines[2]);
    assert!(!lines[2].contains("FCTVER="), "{}", lines[2]);
    assert!(
        !log.contains("k3y-secret"),
        "the connection key must not be logged"
    );
    assert!(!log.contains("REG_KEY"), "{log}");

    // Every request names the endpoint UID it presents and where it comes from.
    let requests: Vec<&str> = log.lines().filter(|l| l.contains("EMS request")).collect();
    assert!(requests.len() >= 4, "{log}");
    for l in &requests {
        assert!(l.contains("uid=0A1B2C3D4E5F60718293A4B5C6D7E8F9"), "{l}");
        assert!(l.contains("uid_source=\"device\""), "{l}");
        // The address the header reports, and the local address that reached the EMS.
        assert!(
            l.contains("ip=127.0.0.1 mac=aa-00-00-00-00-01 local_ip=127.0.0.1"),
            "{l}"
        );
    }
    // Every reply is logged, with short values shown and pushed objects only sized.
    let replies: Vec<&str> = log.lines().filter(|l| l.contains("EMS reply")).collect();
    assert!(replies.len() >= 4, "{log}");
    assert!(log.contains("EMS registration after keepalive"), "{log}");
}
