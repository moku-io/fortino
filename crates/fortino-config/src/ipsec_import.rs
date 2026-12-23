//! IPsec connections of a FortiClient file (`vpn/ipsecvpn`).
//!
//! Each connection becomes an IPsec [`ProfileSpec`] when this client can run it (IKEv2, a
//! preshared key, mode configuration, AES-GCM), and is blocked with the reason otherwise.
//! Stored secrets are never imported: the preshared key and the account in the file are
//! encrypted by FortiClient, and a plain one is still a secret that belongs in the user's
//! secret store, typed when the profile first connects.

use crate::import::{
    EntryErr, ImportError, MAX_CONNECTIONS, Node, Preview, PreviewEntry, Rejected, bool01,
};
use crate::ipsec::{
    DEFAULT_IKE_PORT, DEFAULT_SAML_PORT, DhGroup, EspProposal, IkeProposal, IpsecSpec,
};
use crate::model::{CredentialMode, DnsMode, Host, ProfileSpec, normalize_name};
use crate::wireguard::Ipv4Cidr;

/// Reads one `vpn/ipsecvpn` section into `p`.
pub(crate) fn parse_section(section: &Node, p: &mut Preview) -> Result<(), ImportError> {
    let disabled = section
        .child("options")
        .and_then(|o| o.child("enabled"))
        .is_some_and(|e| bool01(e) == Ok(false));
    let conns: Vec<&Node> = section
        .child("connections")
        .map(|c| c.all("connection").collect())
        .unwrap_or_default();
    let base = p.entries.len() + p.rejected.len();
    if base + conns.len() > MAX_CONNECTIONS {
        return Err(ImportError::TooManyConnections);
    }
    for (i, c) in conns.into_iter().enumerate() {
        let ordinal = base + i + 1;
        match parse_connection(ordinal, c, disabled) {
            Ok(e) => p.entries.push(e),
            Err((field, code)) => p.rejected.push(Rejected {
                ordinal,
                field: field.into(),
                code: code.into(),
            }),
        }
    }
    Ok(())
}

fn text<'a>(n: &'a Node, path: &[&str]) -> Option<&'a str> {
    let mut cur = n;
    for name in path {
        cur = cur.child(name)?;
    }
    Some(cur.text.trim()).filter(|t| !t.is_empty())
}

fn flag(n: &Node, path: &[&str]) -> Option<bool> {
    let mut cur = n;
    for name in path {
        cur = cur.child(name)?;
    }
    bool01(cur).ok()
}

/// A `dhgroup` list: `15;` or `14;15`. Unknown groups are dropped and reported.
fn dh_groups(s: Option<&str>, omitted: &mut bool) -> Vec<DhGroup> {
    let mut out = Vec::new();
    for g in s.unwrap_or_default().split([';', ',', ' ']) {
        let g = g.trim();
        if g.is_empty() {
            continue;
        }
        match g.parse().ok().and_then(DhGroup::from_id) {
            Some(d) => out.push(d),
            None => *omitted = true,
        }
    }
    out
}

/// Parses `proposals/proposal`, keeping those this client implements.
fn proposals<T: std::str::FromStr>(n: Option<&Node>, omitted: &mut bool) -> Vec<T> {
    let mut out = Vec::new();
    for p in n
        .map(|n| n.all("proposal").collect::<Vec<_>>())
        .unwrap_or_default()
    {
        match p.text.parse() {
            Ok(v) => out.push(v),
            Err(_) => *omitted = true,
        }
    }
    out
}

/// One `remote_networks/network`: `addr` plus a dotted `mask`, or IPv6 (skipped).
fn network(n: &Node) -> Result<Option<Ipv4Cidr>, EntryErr> {
    let addr = text(n, &["addr"]).ok_or(("remote_networks", "missing_address"))?;
    let mask = text(n, &["mask"]).unwrap_or("255.255.255.255");
    if addr.contains(':') || mask.contains(':') {
        return Ok(None);
    }
    let addr: std::net::Ipv4Addr = addr
        .parse()
        .map_err(|_| ("remote_networks", "invalid_address"))?;
    let mask: std::net::Ipv4Addr = mask
        .parse()
        .map_err(|_| ("remote_networks", "invalid_mask"))?;
    let bits = u32::from(mask);
    // A mask is ones then zeros.
    if bits.leading_ones() + bits.trailing_zeros() != 32 && bits != 0 {
        return Err(("remote_networks", "invalid_mask"));
    }
    let prefix =
        u8::try_from(bits.leading_ones()).map_err(|_| ("remote_networks", "invalid_mask"))?;
    let net = std::net::Ipv4Addr::from(u32::from(addr) & bits);
    Ipv4Cidr::new(net, prefix)
        .map(Some)
        .ok_or(("remote_networks", "invalid_address"))
}

fn parse_connection(ordinal: usize, c: &Node, disabled: bool) -> Result<PreviewEntry, EntryErr> {
    let name = text(c, &["name"]).ok_or(("name", "missing"))?;
    let name = normalize_name(name).map_err(|e| ("name", e))?;
    let ike = c.child("ike_settings").ok_or(("ike_settings", "missing"))?;
    let ipsec = c
        .child("ipsec_settings")
        .ok_or(("ipsec_settings", "missing"))?;
    let server = text(ike, &["server"]).ok_or(("server", "missing"))?;

    let mut warnings = Vec::new();
    let mut omitted = Vec::new();
    let skipped = disabled.then(|| "ipsec_vpn_disabled".to_owned());
    let mut blocked: Option<String> = None;
    let block = |b: &mut Option<String>, why: &str| {
        b.get_or_insert_with(|| why.to_owned());
    };

    // One gateway, as a host name or IPv4 address; the IKE port is a setting of its own.
    if server.contains(';') {
        block(&mut blocked, "multiple_gateways_unsupported");
    }
    let host_text = server.split(';').next().unwrap_or_default().trim();
    let (host_text, port_in_server) = match host_text.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (host_text, None),
    };
    let host: Host = host_text.parse().map_err(|e| ("server", e))?;
    let port = match port_in_server.or(text(ike, &["udp_port"])) {
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or(("udp_port", "invalid_port"))?,
        None => DEFAULT_IKE_PORT,
    };

    match text(ike, &["version"]) {
        Some("2") => {}
        Some("1") | None => block(&mut blocked, "ikev1_unsupported"),
        Some(_) => return Err(("version", "invalid_version")),
    }
    match text(ike, &["authentication_method"]) {
        Some(m) if m.eq_ignore_ascii_case("Preshared Key") => {}
        Some(_) => block(&mut blocked, "certificate_authentication_unsupported"),
        None => return Err(("authentication_method", "missing")),
    }
    if text(ike, &["auth_data", "preshared_key"]).is_some() {
        omitted.push("preshared key (type it when you first connect)".to_owned());
    }
    let eap = flag(ike, &["xauth", "enabled"]).unwrap_or(false);
    if text(ike, &["xauth", "username"]).is_some() || text(ike, &["xauth", "password"]).is_some() {
        omitted.push("stored account and password (fresh credentials needed)".to_owned());
    }
    // Single sign-on: the user signs in on the gateway's web page, which hands out the EAP
    // credentials.
    let saml = flag(ike, &["sso_enabled"]) == Some(true);
    let saml_port = match (saml, text(ike, &["ike_saml_port"])) {
        (false, _) => None,
        (true, None) => Some(DEFAULT_SAML_PORT),
        (true, Some(p)) => Some(
            p.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or(("ike_saml_port", "invalid_port"))?,
        ),
    };
    let eap = eap || saml;
    if saml && flag(ike, &["use_external_browser"]) == Some(false) {
        warnings.push(
            "set to sign in with FortiClient's built-in browser; Fortino signs in with your \
             default browser"
                .to_owned(),
        );
    }
    // UNVERIFIED: 0 means none; the gateway's identifiers start at 0 but exports write 0 for a
    // connection without one.
    let network_id = match text(ike, &["networkid"]) {
        None | Some("0") => None,
        Some(n) => Some(
            n.parse::<u8>()
                .map_err(|_| ("networkid", "invalid_network_id"))?,
        ),
    };
    if flag(ike, &["mode_config"]) == Some(false)
        || flag(ipsec, &["use_vip"]) == Some(false)
        || text(ipsec, &["virtualip", "type"])
            .is_some_and(|t| !t.eq_ignore_ascii_case("modeconfig"))
    {
        block(&mut blocked, "static_address_unsupported");
    }
    if flag(ike, &["transport_mode"]) == Some(true) {
        block(&mut blocked, "transport_mode_unsupported");
    }
    if text(ipsec, &["ipv4_split_exclude_networks"]).is_some()
        || ipsec
            .child("ipv4_split_exclude_networks")
            .is_some_and(|n| !n.children.is_empty())
    {
        block(&mut blocked, "split_exclusions_unsupported");
    }
    if flag(ike, &["enable_ike_fragmentation"]) == Some(true) {
        warnings
            .push("IKE fragmentation is not supported; large IKE messages may be lost".to_owned());
    }
    if flag(c, &["machine"]) == Some(true) {
        warnings
            .push("the source connects before login; this client connects for you only".to_owned());
    }

    let mut unknown_algo = false;
    let ike_proposals: Vec<IkeProposal> = proposals(ike.child("proposals"), &mut unknown_algo);
    let esp_proposals: Vec<EspProposal> = proposals(ipsec.child("proposals"), &mut unknown_algo);
    let dh = dh_groups(text(ike, &["dhgroup"]), &mut unknown_algo);
    let pfs = flag(ipsec, &["pfs"]).unwrap_or(false);
    let pfs_groups = if pfs {
        dh_groups(text(ipsec, &["dhgroup"]), &mut unknown_algo)
    } else {
        Vec::new()
    };
    if ike_proposals.is_empty()
        || esp_proposals.is_empty()
        || dh.is_empty()
        || (pfs && pfs_groups.is_empty())
    {
        block(&mut blocked, "unsupported_algorithms");
    } else if unknown_algo {
        omitted.push("algorithms this client doesn't implement".to_owned());
    }

    let mut remote_networks = Vec::new();
    let mut ipv6 = false;
    for n in ipsec
        .child("remote_networks")
        .map(|r| r.all("network").collect::<Vec<_>>())
        .unwrap_or_default()
    {
        match network(n)? {
            Some(net) => remote_networks.push(net),
            None => ipv6 = true,
        }
    }
    if ipv6 {
        omitted.push("IPv6 networks (IPv6 is blocked while connected)".to_owned());
    }
    if remote_networks.is_empty() {
        block(&mut blocked, "no_ipv4_networks");
        remote_networks.push(
            Ipv4Cidr::new([0, 0, 0, 0].into(), 0).ok_or(("remote_networks", "invalid_address"))?,
        );
    }

    let dpd_interval = (flag(ike, &["dpd"]) == Some(true))
        .then(|| text(ike, &["dpd_retry_interval"]).and_then(|s| s.parse().ok()))
        .flatten()
        .map(|s: u16| s.max(5));
    let lifetime = |s: Option<&str>, default: u32| {
        s.and_then(|s| s.parse::<u32>().ok())
            .map_or(default, |v| v.clamp(300, 7 * 86400))
    };
    let ike_lifetime = lifetime(text(ike, &["key_life"]), 86400);
    let child_lifetime =
        if text(ipsec, &["key_life_type"]).is_some_and(|t| !t.eq_ignore_ascii_case("seconds")) {
            omitted.push("child SA lifetime in kilobytes (renewed by time)".to_owned());
            lifetime(text(ipsec, &["key_life_seconds"]), 28800)
        } else {
            lifetime(text(ipsec, &["key_life_seconds"]), 28800)
        };

    for hook in ["on_connect", "on_disconnect"] {
        if c.child(hook).is_some() {
            omitted.push(format!("{hook} script (never run)"));
        }
    }
    if c.child("ui").is_some() {
        omitted.push("ui preferences".into());
    }
    if flag(ike, &["enable_local_lan"]) == Some(true) {
        omitted.push("local LAN access preference".into());
    }

    let spec_ipsec = IpsecSpec {
        ike_proposals: if ike_proposals.is_empty() {
            vec![
                "AES256GCM|PRFSHA256"
                    .parse()
                    .map_err(|_| ("proposals", "invalid"))?,
            ]
        } else {
            ike_proposals
        },
        dh_groups: if dh.is_empty() {
            vec![DhGroup::Modp3072]
        } else {
            dh
        },
        esp_proposals: if esp_proposals.is_empty() {
            vec![
                "AES256GCM|NONE"
                    .parse()
                    .map_err(|_| ("proposals", "invalid"))?,
            ]
        } else {
            esp_proposals
        },
        pfs_groups,
        eap,
        saml_port,
        local_id: text(ike, &["localid"]).map(str::to_owned),
        peer_id: text(ike, &["peerid"]).map(str::to_owned),
        network_id,
        remote_networks,
        dpd_interval,
        ike_lifetime,
        child_lifetime,
    };
    let mut spec = ProfileSpec::new(name, host);
    spec.endpoint.port = port;
    if saml {
        spec.credential_mode = CredentialMode::Saml;
    }
    spec.description = text(ike, &["description"])
        .filter(|d| !d.chars().any(char::is_control))
        .map(str::to_owned);
    let full = spec_ipsec.is_full_tunnel();
    spec.ipsec = Some(spec_ipsec);
    if full {
        // macOS can't yet hand every name to the VPN's DNS servers (see the platform code).
        spec.dns_mode = DnsMode::Local;
        warnings.push(
            "all traffic goes through the tunnel, but this Mac's DNS keeps answering names"
                .to_owned(),
        );
    }
    if !eap {
        warnings.push(
            "the gateway is reached with the preshared key alone, without a user sign-in"
                .to_owned(),
        );
    }
    let spec = spec
        .validate()
        .map_err(|_| ("connection", "invalid_profile"))?;
    Ok(PreviewEntry {
        ordinal,
        spec,
        warnings,
        omitted,
        skipped,
        blocked,
    })
}

#[cfg(test)]
mod tests {
    use crate::import::parse;
    use crate::ipsec::{Cipher, DhGroup, Prf};
    use crate::model::{CredentialMode, DnsMode, IpPolicy};

    /// The shape of a current FortiClient export, with synthetic values.
    fn conn(version: &str, extra_ike: &str, networks: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?><forticlient_configuration><vpn>\
             <sslvpn><connections></connections></sslvpn>\
             <ipsecvpn><options><enabled>1</enabled></options><connections><connection>\
             <name>Partners</name><type>manual</type><ui><save_password>0</save_password></ui>\
             <ike_settings><version>{version}</version><server>vpn.example.test</server>\
             <authentication_method>Preshared Key</authentication_method>\
             <auth_data><preshared_key>Enc 00112233</preshared_key></auth_data>\
             <mode>aggressive</mode><dhgroup>15;</dhgroup><key_life>86400</key_life>\
             <localid></localid><peerid></peerid><nat_traversal>1</nat_traversal>\
             <udp_port>500</udp_port><mode_config>1</mode_config><dpd>1</dpd>\
             <dpd_retry_count>3</dpd_retry_count><dpd_retry_interval>5</dpd_retry_interval>\
             <xauth><enabled>1</enabled><prompt_username>1</prompt_username>\
             <username>Enc 0011</username><password></password></xauth>\
             <proposals><proposal>AES256GCM|PRFSHA256</proposal><proposal>AES256|SHA256</proposal></proposals>\
             {extra_ike}</ike_settings>\
             <ipsec_settings><remote_networks>{networks}</remote_networks>\
             <ipv4_split_exclude_networks></ipv4_split_exclude_networks>\
             <dhgroup>15</dhgroup><key_life_type>seconds</key_life_type>\
             <key_life_seconds>28800</key_life_seconds><pfs>1</pfs><use_vip>1</use_vip>\
             <virtualip><type>modeconfig</type></virtualip>\
             <proposals><proposal>AES256GCM|NONE</proposal></proposals></ipsec_settings>\
             <on_connect><script><![CDATA[]]></script></on_connect>\
             </connection></connections></ipsecvpn></vpn></forticlient_configuration>"
        )
    }

    const ALL: &str = "<network><addr>0.0.0.0</addr><mask>0.0.0.0</mask></network>\
                       <network><addr>::/0</addr><mask>::/0</mask></network>";

    #[test]
    fn ikev2_connection_becomes_a_profile() {
        let p = parse(conn("2", "", ALL).as_bytes()).unwrap();
        assert!(p.rejected.is_empty(), "{:?}", p.rejected);
        let e = &p.entries[0];
        assert!(e.is_eligible(), "{e:?}");
        assert_eq!(e.ordinal, 1);
        let s = &e.spec;
        assert_eq!(s.endpoint.port, 500);
        assert_eq!(s.ip_policy, IpPolicy::FullIpv4);
        assert_eq!(s.dns_mode, DnsMode::Local);
        let ip = s.ipsec.as_ref().unwrap();
        assert!(ip.eap);
        assert_eq!(ip.ike_proposals.len(), 1);
        assert_eq!(ip.ike_proposals[0].cipher, Cipher::Aes256Gcm);
        assert_eq!(ip.ike_proposals[0].prf, Prf::HmacSha256);
        assert_eq!(ip.dh_groups, [DhGroup::Modp3072]);
        assert_eq!(ip.pfs_groups, [DhGroup::Modp3072]);
        assert_eq!(ip.dpd_interval, Some(5));
        assert_eq!(ip.child_lifetime, 28800);
        // No secret travels with the profile.
        let json = serde_json::to_string(s).unwrap();
        assert!(!json.contains("Enc"), "{json}");
        assert!(e.omitted.iter().any(|o| o.starts_with("preshared key")));
        assert!(e.omitted.iter().any(|o| o.starts_with("IPv6")));
        assert!(e.omitted.iter().any(|o| o.starts_with("algorithms")));
    }

    #[test]
    fn single_sign_on_connection() {
        let extra = "<networkid>7</networkid>\
                     <sso_enabled>1</sso_enabled><ike_saml_port>10428</ike_saml_port>\
                     <use_external_browser>0</use_external_browser>";
        let p = parse(conn("2", extra, ALL).as_bytes()).unwrap();
        let e = &p.entries[0];
        assert!(e.is_eligible(), "{e:?}");
        assert_eq!(e.spec.credential_mode, CredentialMode::Saml);
        let ip = e.spec.ipsec.as_ref().unwrap();
        assert_eq!((ip.saml_port, ip.network_id), (Some(10428), Some(7)));

        // The user's own networks narrow a full tunnel, and leave it full once removed. They
        // outlive importing the file again.
        let full = e.spec.clone();
        assert_eq!(full.ip_policy, IpPolicy::FullIpv4);
        let mut own = full.clone();
        own.routes = vec!["10.0.0.0/8".parse().unwrap()];
        let own = own.validate().unwrap();
        assert_eq!(own.ip_policy, IpPolicy::SplitIpv4);
        let mut store = crate::store::ProfileStore::in_memory().unwrap();
        let p = store.create(501, own.clone()).unwrap();
        let rev = store.store_revision(501).unwrap();
        store.import(501, rev, vec![full.clone()], &[]).unwrap();
        assert_eq!(store.get(501, &p.id).unwrap().spec, own);
        let mut back = own;
        back.routes.clear();
        assert_eq!(back.validate().unwrap().ip_policy, IpPolicy::FullIpv4);
        assert!(e.warnings.iter().any(|w| w.contains("default browser")));
        let p = parse(conn("2", "<sso_enabled>1</sso_enabled>", ALL).as_bytes()).unwrap();
        let s = &p.entries[0].spec;
        assert_eq!(s.ipsec.as_ref().unwrap().saml_port, Some(1001));
        // Without a port there is no page to sign in on.
        let mut s = s.clone();
        s.ipsec.as_mut().unwrap().saml_port = None;
        assert!(s.validate().is_err());
        let p = parse(conn("2", "<sso_enabled>0</sso_enabled>", ALL).as_bytes()).unwrap();
        assert_eq!(p.entries[0].spec.credential_mode, CredentialMode::Password);
    }

    #[test]
    fn what_this_client_cannot_run_is_blocked() {
        let p = parse(conn("1", "", ALL).as_bytes()).unwrap();
        assert_eq!(p.entries[0].blocked.as_deref(), Some("ikev1_unsupported"));
        let p = parse(
            conn(
                "2",
                "",
                "<network><addr>::/0</addr><mask>::/0</mask></network>",
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(p.entries[0].blocked.as_deref(), Some("no_ipv4_networks"));
        let x = conn("2", "", ALL).replace("AES256GCM|NONE", "AES256|SHA256");
        let p = parse(x.as_bytes()).unwrap();
        assert_eq!(
            p.entries[0].blocked.as_deref(),
            Some("unsupported_algorithms")
        );
        let x = conn("2", "", ALL).replace("Preshared Key", "X509 Certificate");
        let p = parse(x.as_bytes()).unwrap();
        assert_eq!(
            p.entries[0].blocked.as_deref(),
            Some("certificate_authentication_unsupported")
        );
    }

    #[test]
    fn split_networks() {
        let nets = "<network><addr>10.1.0.0</addr><mask>255.255.0.0</mask></network>\
                    <network><addr>192.0.2.7</addr><mask>255.255.255.0</mask></network>";
        let p = parse(conn("2", "", nets).as_bytes()).unwrap();
        let s = &p.entries[0].spec;
        assert_eq!(s.ip_policy, IpPolicy::SplitIpv4);
        let nets: Vec<String> = s
            .ipsec
            .as_ref()
            .unwrap()
            .remote_networks
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(nets, ["10.1.0.0/16", "192.0.2.0/24"]);
        let bad = "<network><addr>10.0.0.0</addr><mask>255.0.255.0</mask></network>";
        let p = parse(conn("2", "", bad).as_bytes()).unwrap();
        assert_eq!(p.rejected[0].code, "invalid_mask");
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in "\\PC{0,400}") {
            let x = conn("2", &s, ALL);
            let _ = parse(x.as_bytes());
        }
    }
}
