//! WireGuard profiles: the stored settings and the `wg-quick` configuration importer.
//!
//! A WireGuard profile is a [`ProfileSpec`] with [`ProfileSpec::wireguard`] set. It names one
//! peer; the endpoint is the peer's UDP address. Nothing secret is stored in it: the private key
//! (and the preshared key, if any) stay in the user's secret store as the profile's saved
//! password, and the worker asks for them like for any password. The account that password
//! belongs to is this device's own public key, kept in `username_hint`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use fortino_secret::Secret;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::import::{ImportError, MAX_INPUT, Preview, PreviewEntry};
use crate::model::{DnsMode, FieldError, Host, IpPolicy, ProfileSpec, normalize_name};

/// Default WireGuard port, used when a hand-written endpoint has none.
pub const DEFAULT_WIREGUARD_PORT: u16 = 51820;
/// Most allowed-IP prefixes on one profile.
pub const MAX_ALLOWED_IPS: usize = 512;
/// Most DNS servers on one profile.
pub const MAX_DNS_SERVERS: usize = 8;
/// Most DNS match domains on one profile.
pub const MAX_DNS_DOMAINS: usize = 64;
/// Accepted tunnel MTUs.
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 576..=1500;

/// A WireGuard public key. Written in base64, as `wg` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WgPublicKey(pub [u8; 32]);

impl FromStr for WgPublicKey {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        decode_key(s).map(|k| Self(*k)).ok_or("invalid_key")
    }
}

impl fmt::Display for WgPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&STANDARD.encode(self.0))
    }
}

impl TryFrom<String> for WgPublicKey {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<WgPublicKey> for String {
    fn from(k: WgPublicKey) -> Self {
        k.to_string()
    }
}

/// Decodes a 32-byte base64 key.
fn decode_key(s: &str) -> Option<Zeroizing<[u8; 32]>> {
    let s = s.trim();
    if s.len() != 44 {
        return None;
    }
    let mut buf = Zeroizing::new([0u8; 33]);
    let n = STANDARD.decode_slice(s, &mut *buf).ok()?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(buf.get(..n).filter(|b| b.len() == 32)?);
    Some(key)
}

/// The secret half of a WireGuard profile, as it is saved and answered: the private key, then
/// the preshared key after a space if there is one, both in base64.
pub struct WgSecrets {
    /// This device's private key.
    pub private_key: Zeroizing<[u8; 32]>,
    /// The key shared with the peer, if it uses one.
    pub preshared_key: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for WgSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(fortino_secret::REDACTED)
    }
}

impl WgSecrets {
    /// Parses the saved form. Errors never echo the input.
    pub fn parse(s: &Secret) -> Result<Self, &'static str> {
        let mut words = s.expose().split_ascii_whitespace();
        let private_key = words.next().and_then(decode_key).ok_or("invalid_key")?;
        let preshared_key = match words.next() {
            Some(w) => Some(decode_key(w).ok_or("invalid_key")?),
            None => None,
        };
        if words.next().is_some() {
            return Err("invalid_key");
        }
        Ok(Self {
            private_key,
            preshared_key,
        })
    }

    /// The saved form.
    pub fn to_secret(&self) -> Secret {
        let mut s = STANDARD.encode(*self.private_key);
        if let Some(p) = &self.preshared_key {
            // Built in place: growing could leave a copy of the private key behind.
            let mut joined = String::with_capacity(90);
            joined.push_str(&s);
            joined.push(' ');
            joined.push_str(&Zeroizing::new(STANDARD.encode(**p)));
            zeroize::Zeroize::zeroize(&mut s);
            s = joined;
        }
        Secret::new(s)
    }

    /// The public key that belongs to the private key.
    pub fn public_key(&self) -> WgPublicKey {
        WgPublicKey(PublicKey::from(&StaticSecret::from(*self.private_key)).to_bytes())
    }
}

/// An IPv4 prefix in CIDR notation, with the host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ipv4Cidr {
    /// Network address.
    pub addr: Ipv4Addr,
    /// Prefix length, 0 to 32.
    pub prefix: u8,
}

impl Ipv4Cidr {
    fn mask(prefix: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    }

    /// Builds a prefix, clearing host bits.
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        (prefix <= 32).then(|| Self {
            addr: Ipv4Addr::from(u32::from(addr) & Self::mask(prefix)),
            prefix,
        })
    }

    /// Whether `a` is inside.
    pub fn contains(&self, a: Ipv4Addr) -> bool {
        u32::from(a) & Self::mask(self.prefix) == u32::from(self.addr)
    }
}

impl FromStr for Ipv4Cidr {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, p) = s.split_once('/').unwrap_or((s, "32"));
        let addr = a.parse().map_err(|_| "invalid_prefix")?;
        let prefix = p.parse().map_err(|_| "invalid_prefix")?;
        Self::new(addr, prefix).ok_or("invalid_prefix")
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl TryFrom<String> for Ipv4Cidr {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Ipv4Cidr> for String {
    fn from(c: Ipv4Cidr) -> Self {
        c.to_string()
    }
}

// `skip_serializing_if` passes a reference.
fn is_false(b: &bool) -> bool {
    !*b
}

/// WireGuard settings of a profile. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireGuardSpec {
    /// The peer's public key.
    pub peer_public_key: WgPublicKey,
    /// This device's address inside the tunnel.
    pub address: Ipv4Addr,
    /// What the peer carries: these prefixes are routed into the tunnel, and only packets from
    /// them are accepted out of it.
    pub allowed_ips: Vec<Ipv4Cidr>,
    /// DNS servers for `dns_domains`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<Ipv4Addr>,
    /// Domains `dns_servers` answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_domains: Vec<String>,
    /// Seconds between keepalives, if the peer needs them (NAT).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
    /// Tunnel MTU; the worker picks one when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// The peer also needs a preshared key, saved with the private key.
    #[serde(default, skip_serializing_if = "is_false")]
    pub preshared_key: bool,
}

fn unicast(a: Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
}

impl WireGuardSpec {
    /// The allowed IPs cover every IPv4 address (`0.0.0.0/0`, or its two halves).
    pub fn is_full_tunnel(&self) -> bool {
        let has = |a: [u8; 4], prefix| {
            self.allowed_ips.contains(&Ipv4Cidr {
                addr: a.into(),
                prefix,
            })
        };
        has([0, 0, 0, 0], 0) || (has([0, 0, 0, 0], 1) && has([128, 0, 0, 0], 1))
    }

    /// The routing scope the allowed IPs amount to.
    pub fn ip_policy(&self) -> IpPolicy {
        if self.is_full_tunnel() {
            IpPolicy::FullIpv4
        } else {
            IpPolicy::SplitIpv4
        }
    }

    /// Whether the peer may carry traffic to or from `a`.
    pub fn allows(&self, a: Ipv4Addr) -> bool {
        self.allowed_ips.iter().any(|n| n.contains(a))
    }

    /// Validates and normalizes the settings.
    pub fn validate(mut self) -> Result<Self, FieldError> {
        let err = |f: &str, c: &str| FieldError::new(format!("wireguard.{f}"), c);
        if !unicast(self.address) {
            return Err(err("address", "invalid_address"));
        }
        if self.allowed_ips.is_empty() {
            return Err(err("allowedIps", "empty"));
        }
        if self.allowed_ips.len() > MAX_ALLOWED_IPS {
            return Err(err("allowedIps", "too_many"));
        }
        let mut seen = std::collections::HashSet::new();
        self.allowed_ips.retain(|n| seen.insert(*n));
        if self.dns_servers.len() > MAX_DNS_SERVERS {
            return Err(err("dnsServers", "too_many"));
        }
        if self.dns_servers.iter().any(|a| !unicast(*a)) {
            return Err(err("dnsServers", "invalid_address"));
        }
        if self.dns_domains.len() > MAX_DNS_DOMAINS {
            return Err(err("dnsDomains", "too_many"));
        }
        let mut domains = Vec::with_capacity(self.dns_domains.len());
        for d in &self.dns_domains {
            match d.parse() {
                Ok(Host::Dns(d)) if !domains.contains(&d) => domains.push(d),
                Ok(Host::Dns(_)) => {}
                _ => return Err(err("dnsDomains", "invalid_hostname")),
            }
        }
        self.dns_domains = domains;
        if self.persistent_keepalive == Some(0) {
            self.persistent_keepalive = None;
        }
        if self.mtu.is_some_and(|m| !MTU_RANGE.contains(&m)) {
            return Err(err("mtu", "invalid_mtu"));
        }
        Ok(self)
    }
}

/// Whether `bytes` look like a `wg-quick` configuration: the first line that isn't blank or a
/// comment is a section header. A FortiClient file starts with XML.
pub fn looks_like_conf(bytes: &[u8]) -> bool {
    let text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    text.split(|b| *b == b'\n')
        .map(<[u8]>::trim_ascii)
        .find(|l| !l.is_empty() && !l.starts_with(b"#"))
        .is_some_and(|l| {
            l.eq_ignore_ascii_case(b"[interface]") || l.eq_ignore_ascii_case(b"[peer]")
        })
}

/// A parsed `wg-quick` configuration: the profile for the preview, and its keys.
#[derive(Debug)]
pub struct WgImport {
    /// One entry, in the same form as a FortiClient import.
    pub preview: Preview,
    /// The keys to save for the profile.
    pub secrets: WgSecrets,
}

fn bad(msg: impl Into<String>) -> ImportError {
    ImportError::WireGuard(msg.into())
}

/// Parses a `wg-quick` configuration. `name` becomes the profile's name (the file name, usually).
/// Scripts in it are never run. Errors name the key at fault, never its value.
pub fn parse_conf(bytes: &[u8], name: &str) -> Result<WgImport, ImportError> {
    #[derive(PartialEq)]
    enum Section {
        None,
        Interface,
        Peer,
    }
    if bytes.len() > MAX_INPUT {
        return Err(ImportError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| bad("the file is not text"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut section = Section::None;
    let mut interfaces = 0usize;
    let mut peers = 0usize;
    let mut private_key = None;
    let mut preshared_key = None;
    let mut peer_key = None;
    let mut endpoint: Option<(Host, u16)> = None;
    let mut addresses: Vec<Ipv4Addr> = Vec::new();
    let mut allowed_ips = Vec::new();
    let mut dns_servers = Vec::new();
    let mut dns_domains = Vec::new();
    let mut persistent_keepalive = None;
    let mut mtu = None;
    let mut ipv6_address = false;
    let mut ipv6_dns = false;
    let mut ipv6_allowed = false;
    let mut warnings: Vec<String> = Vec::new();
    let mut omitted: Vec<String> = Vec::new();

    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if line.eq_ignore_ascii_case("[interface]") {
                section = Section::Interface;
                interfaces += 1;
            } else if line.eq_ignore_ascii_case("[peer]") {
                section = Section::Peer;
                peers += 1;
            } else {
                return Err(bad(format!("line {}: unknown section", i + 1)));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(bad(format!("line {}: expected KEY = VALUE", i + 1)));
        };
        let (key, value) = (key.trim(), value.trim());
        let items = || value.split(',').map(str::trim).filter(|v| !v.is_empty());
        let invalid = || bad(format!("line {}: invalid {key}", i + 1));
        match (&section, key.to_ascii_lowercase().as_str()) {
            (Section::Interface, "privatekey") => {
                private_key = Some(decode_key(value).ok_or_else(invalid)?);
            }
            (Section::Interface, "address") => {
                for a in items() {
                    let host = a.split('/').next().unwrap_or_default();
                    match host.parse().map_err(|_| invalid())? {
                        IpAddr::V4(a) => addresses.push(a),
                        IpAddr::V6(_) => ipv6_address = true,
                    }
                }
            }
            (Section::Interface, "dns") => {
                for d in items() {
                    match d.parse() {
                        Ok(IpAddr::V4(a)) => dns_servers.push(a),
                        Ok(IpAddr::V6(_)) => ipv6_dns = true,
                        Err(_) => match d.parse() {
                            Ok(Host::Dns(d)) => dns_domains.push(d),
                            _ => return Err(invalid()),
                        },
                    }
                }
            }
            (Section::Interface, "mtu") => mtu = Some(value.parse().map_err(|_| invalid())?),
            (Section::Interface, "preup" | "postup" | "predown" | "postdown") => {
                let w = "the scripts in this file (PreUp, PostUp, PreDown, PostDown) are never run";
                if !warnings.iter().any(|x| x == w) {
                    warnings.push(w.into());
                }
            }
            (Section::Interface, "table") if !value.eq_ignore_ascii_case("auto") => {
                warnings
                    .push("Table is ignored: the allowed IPs are routed into the tunnel".into());
            }
            (Section::Interface, "table") => {}
            (Section::Interface, "listenport" | "fwmark" | "saveconfig") => {
                omitted.push(key.to_owned());
            }
            (Section::Peer, "publickey") => {
                peer_key = Some(value.parse::<WgPublicKey>().map_err(|_| invalid())?);
            }
            (Section::Peer, "presharedkey") => {
                preshared_key = Some(decode_key(value).ok_or_else(invalid)?);
            }
            (Section::Peer, "endpoint") => {
                if value.starts_with('[') {
                    return Err(bad(
                        "the Endpoint is an IPv6 address, which Fortino doesn't support yet",
                    ));
                }
                let (h, p) = value.rsplit_once(':').ok_or_else(invalid)?;
                let port: u16 = p.parse().map_err(|_| invalid())?;
                if port == 0 {
                    return Err(invalid());
                }
                endpoint = Some((h.parse().map_err(|_| invalid())?, port));
            }
            (Section::Peer, "allowedips") => {
                for a in items() {
                    if a.contains(':') {
                        ipv6_allowed = true;
                    } else {
                        allowed_ips.push(a.parse::<Ipv4Cidr>().map_err(|_| invalid())?);
                    }
                }
            }
            (Section::Peer, "persistentkeepalive") => {
                persistent_keepalive = if value.eq_ignore_ascii_case("off") {
                    None
                } else {
                    Some(value.parse().map_err(|_| invalid())?)
                };
            }
            // A key this importer doesn't know may matter (other WireGuard variants add some).
            _ => return Err(bad(format!("line {}: unknown setting", i + 1))),
        }
    }

    if interfaces != 1 {
        return Err(bad("expected one [Interface] section"));
    }
    if peers > 1 {
        return Err(bad(
            "the file has several peers; Fortino supports one per profile",
        ));
    }
    let private_key = private_key.ok_or_else(|| bad("PrivateKey is missing"))?;
    let peer_public_key = peer_key.ok_or_else(|| bad("the peer's PublicKey is missing"))?;
    let (host, port) = endpoint.ok_or_else(|| bad("the peer has no Endpoint to connect to"))?;
    let Some(address) = addresses.first().copied() else {
        return Err(bad(
            "the file has no IPv4 Address; IPv6-only tunnels aren't supported yet",
        ));
    };
    if allowed_ips.is_empty() {
        return Err(bad("the peer has no IPv4 AllowedIPs"));
    }
    if addresses.len() > 1 {
        warnings.push("only the first IPv4 Address is used".into());
    }

    let secrets = WgSecrets {
        private_key,
        preshared_key,
    };
    let wg = WireGuardSpec {
        peer_public_key,
        address,
        allowed_ips,
        dns_servers,
        dns_domains,
        persistent_keepalive,
        mtu,
        preshared_key: secrets.preshared_key.is_some(),
    };
    let full = wg.is_full_tunnel();
    if ipv6_address || ipv6_allowed || ipv6_dns {
        if full {
            omitted.push("IPv6 (blocked while connected)".into());
        } else if ipv6_allowed {
            warnings.push(
                "the IPv6 networks in AllowedIPs are not tunneled: that traffic stays on your normal connection".into(),
            );
        } else {
            omitted.push("IPv6 addresses".into());
        }
    }
    let name = normalize_name(name).unwrap_or_else(|_| "WireGuard".into());
    let mut spec = ProfileSpec::new(name, host);
    spec.endpoint.port = port;
    spec.username_hint = Some(secrets.public_key().to_string());
    spec.save_password = true;
    if !wg.dns_servers.is_empty() && wg.dns_domains.is_empty() {
        // The daemon applies resolvers per domain only (see `netctl::plan`), and refuses a full
        // tunnel that asks for more.
        warnings.push(
            "the DNS servers in this file are not used, because they name no domain: this Mac's own DNS keeps answering".into(),
        );
        if full {
            spec.dns_mode = DnsMode::Local;
        }
    } else if wg.dns_servers.is_empty() && !wg.dns_domains.is_empty() {
        omitted.push("DNS search domains".into());
    }
    spec.wireguard = Some(wg);
    let spec = spec
        .validate()
        .map_err(|e| bad(format!("invalid {}: {}", e.field, e.code)))?;
    Ok(WgImport {
        preview: Preview {
            entries: vec![PreviewEntry {
                ordinal: 1,
                spec,
                warnings,
                omitted,
                skipped: None,
                blocked: None,
            }],
            ..Preview::default()
        },
        secrets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> String {
        STANDARD.encode([b; 32])
    }

    fn conf(interface: &str, peer: &str) -> String {
        format!(
            "# office\n[Interface]\nPrivateKey = {}\nAddress = 10.8.0.2/24\n{interface}\n\n\
             [Peer]\nPublicKey = {}\nEndpoint = wg.example.org:51820\n{peer}\n",
            key(7),
            key(9)
        )
    }

    fn parse(c: &str) -> Result<WgImport, ImportError> {
        parse_conf(c.as_bytes(), "office")
    }

    fn entry(c: &str) -> PreviewEntry {
        parse(c).unwrap().preview.entries.remove(0)
    }

    #[test]
    fn split_tunnel_with_domains() {
        let c = conf(
            "DNS = 10.8.0.1, corp.example",
            "PresharedKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
             AllowedIPs = 10.8.0.5/24, 10.20.0.0/16 # sites\nAllowedIPs = 192.0.2.1\nPersistentKeepalive = 25",
        );
        assert!(looks_like_conf(c.as_bytes()));
        let i = parse(&c).unwrap();
        let e = &i.preview.entries[0];
        assert!(e.warnings.is_empty() && e.omitted.is_empty(), "{e:?}");
        assert_eq!(e.spec.name, "office");
        assert_eq!(e.spec.ip_policy, IpPolicy::SplitIpv4);
        assert_eq!(e.spec.endpoint.port, 51820);
        assert!(e.spec.save_password);
        let wg = e.spec.wireguard.as_ref().unwrap();
        let nets: Vec<String> = wg.allowed_ips.iter().map(ToString::to_string).collect();
        assert_eq!(nets, ["10.8.0.0/24", "10.20.0.0/16", "192.0.2.1/32"]);
        assert_eq!(wg.dns_domains, ["corp.example"]);
        assert_eq!(wg.persistent_keepalive, Some(25));
        assert!(wg.preshared_key);
        // The account is the device's public key, and the saved form parses back.
        let s = WgSecrets::parse(&i.secrets.to_secret()).unwrap();
        assert_eq!(
            e.spec.username_hint.as_deref(),
            Some(s.public_key().to_string().as_str())
        );
        assert_eq!(*s.preshared_key.unwrap(), [1; 32]);
        // No key reaches the preview, its JSON or debug output.
        let shown = format!("{i:?}{}", serde_json::to_string(&i.preview).unwrap());
        assert!(!shown.contains(&key(7)) && !shown.contains(&key(1)));
        // The profile survives storage.
        let j = serde_json::to_string(&e.spec).unwrap();
        assert_eq!(serde_json::from_str::<ProfileSpec>(&j).unwrap(), e.spec);
    }

    #[test]
    fn full_tunnel_keeps_local_dns() {
        for nets in ["0.0.0.0/0, ::/0", "0.0.0.0/1, 128.0.0.0/1, ::/0"] {
            let e = entry(&conf("DNS = 10.8.0.1", &format!("AllowedIPs = {nets}")));
            assert_eq!(e.spec.ip_policy, IpPolicy::FullIpv4);
            assert_eq!(e.spec.dns_mode, DnsMode::Local);
            assert_eq!(e.warnings.len(), 1, "{:?}", e.warnings);
            assert_eq!(e.omitted, ["IPv6 (blocked while connected)"]);
        }
    }

    #[test]
    fn scripts_and_split_ipv6_are_reported() {
        let e = entry(&conf(
            "PostUp = rm -rf / # x=1\nPostDown = true\nListenPort = 1",
            "AllowedIPs = 10.0.0.0/8, fd00::/8",
        ));
        assert_eq!(e.warnings.len(), 2, "{:?}", e.warnings);
        assert_eq!(e.omitted, ["ListenPort"]);
        assert!(!format!("{e:?}").contains("rm -rf"));
    }

    #[test]
    fn refuses_what_it_cannot_run() {
        let ok = "AllowedIPs = 10.0.0.0/8";
        for (c, want) in [
            (conf("", ""), "AllowedIPs"),
            (conf("MTU = 9000", ok), "mtu"),
            (conf("Jc = 4", ok), "unknown setting"),
            (conf("", &format!("{ok}\n[Peer]")), "several peers"),
            (conf("", &format!("{ok}\nEndpoint = [::1]:1")), "IPv6"),
            (
                conf("", &format!("{ok}\nEndpoint = a.example:0")),
                "Endpoint",
            ),
            (conf("", "AllowedIPs = 10.0.0.0/33"), "AllowedIPs"),
            (conf("PrivateKey = SENTINEL", ok), "PrivateKey"),
            ("[Interface]\n".into(), "PrivateKey is missing"),
            ("[Bogus]\n".into(), "unknown section"),
        ] {
            let e = parse(&c).unwrap_err().to_string();
            assert!(e.contains(want), "{want}: {e}");
            assert!(!e.contains("SENTINEL"));
        }
        assert!(!looks_like_conf(b"<?xml version='1.0'?>"));
    }

    #[test]
    fn secrets_need_whole_keys() {
        for s in [
            "",
            "x",
            &format!("{} x", key(1)),
            &format!("{0} {0} {0}", key(1)),
        ] {
            assert!(WgSecrets::parse(&Secret::new(s)).is_err());
        }
    }

    proptest::proptest! {
        #[test]
        fn never_panics(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..400)) {
            let _ = looks_like_conf(&b);
            let _ = parse_conf(&b, "x");
        }

        #[test]
        fn never_panics_on_settings(k in "[A-Za-z]{1,20}", v in "[ -~]{0,60}") {
            let _ = parse_conf(format!("[Interface]\n{k}={v}\n[Peer]\n{k}={v}\n").as_bytes(), "x");
            let _ = parse_conf(conf("", &format!("AllowedIPs = {v}\nEndpoint = {v}")).as_bytes(), &v);
        }
    }
}
