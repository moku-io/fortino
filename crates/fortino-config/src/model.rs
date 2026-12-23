//! Profile data types and validation.
//!
//! Everything a client sends is parsed into these types with [`ProfileSpec::validate`] before
//! the daemon stores it. The daemon revalidates every proposed profile; it never trusts a
//! client's validation.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

/// Most networks a profile may name for a split tunnel.
pub const MAX_PROFILE_ROUTES: usize = 64;
/// Default SSL VPN port.
pub const DEFAULT_VPN_PORT: u16 = 443;
/// Default EMS port.
pub const DEFAULT_EMS_PORT: u16 = 8013;
/// Maximum length of a profile name, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Maximum length of a description or username hint, in characters.
pub const MAX_TEXT_CHARS: usize = 256;
/// Maximum length of a realm, in bytes.
pub const MAX_REALM_LEN: usize = 128;
/// Maximum length of a DNS name, in bytes.
pub const MAX_HOST_LEN: usize = 253;

/// A field-level validation error. Carries a stable code and the field name; never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{field}: {code}")]
pub struct FieldError {
    /// Field path, e.g. `endpoint.host`.
    pub field: String,
    /// Stable machine-readable code, e.g. `invalid_port`.
    pub code: String,
}

impl FieldError {
    /// Builds an error for `field` with `code`.
    pub fn new(field: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            code: code.into(),
        }
    }
}

/// Opaque profile identifier (a random UUID).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProfileId(pub String);

impl ProfileId {
    /// A fresh random ID.
    pub fn random() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A gateway or EMS host: a DNS name or an IPv4 literal. The original DNS name is kept for TLS
/// hostname verification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Host {
    /// A DNS name, lowercased.
    Dns(String),
    /// An IPv4 literal.
    Ipv4(Ipv4Addr),
}

impl FromStr for Host {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err("empty");
        }
        if s.len() > MAX_HOST_LEN {
            return Err("too_long");
        }
        if s.starts_with('[') || s.contains(':') {
            return Err("ipv6_unsupported");
        }
        if s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return s
                .parse::<Ipv4Addr>()
                .map(Host::Ipv4)
                .map_err(|_| "invalid_ipv4");
        }
        let name = s.strip_suffix('.').unwrap_or(s);
        for label in name.split('.') {
            let ok = !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-');
            if !ok {
                return Err("invalid_hostname");
            }
        }
        Ok(Host::Dns(name.to_ascii_lowercase()))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Dns(n) => f.write_str(n),
            Host::Ipv4(a) => write!(f, "{a}"),
        }
    }
}

impl TryFrom<String> for Host {
    type Error = String;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse().map_err(|e: &str| e.to_owned())
    }
}

impl From<Host> for String {
    fn from(h: Host) -> Self {
        h.to_string()
    }
}

/// Splits `host[:port]`. Returns the host part and the port, if any.
fn split_host_port(s: &str) -> Result<(&str, Option<u16>), &'static str> {
    match s.rsplit_once(':') {
        None => Ok((s, None)),
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 5 {
                return Err("invalid_port");
            }
            let n: u32 = p.parse().map_err(|_| "invalid_port")?;
            let port = u16::try_from(n)
                .ok()
                .filter(|p| *p != 0)
                .ok_or("invalid_port")?;
            Ok((h, Some(port)))
        }
    }
}

/// An EMS server address. Parsed from `host[:port]`; the port defaults to 8013.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EmsServer {
    /// Host name or IPv4 address.
    pub host: Host,
    /// TCP port.
    pub port: u16,
}

impl FromStr for EmsServer {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.contains("://") || s.contains('/') || s.contains('@') || s.contains('?') {
            return Err("invalid_address");
        }
        if s.chars().any(char::is_control) || s.contains(char::is_whitespace) {
            return Err("invalid_address");
        }
        let (h, port) = split_host_port(s)?;
        Ok(Self {
            host: h.parse()?,
            port: port.unwrap_or(DEFAULT_EMS_PORT),
        })
    }
}

impl fmt::Display for EmsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// One VPN gateway endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    /// Gateway host.
    pub host: Host,
    /// Gateway TCP port.
    pub port: u16,
    /// Realm (case preserved), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// EMS server for this gateway, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ems: Option<EmsServer>,
}

/// Validates a realm: one path segment of printable, non-space ASCII without `/?#%`.
pub fn validate_realm(r: &str) -> Result<(), &'static str> {
    if r.is_empty() {
        return Err("empty");
    }
    if r.len() > MAX_REALM_LEN {
        return Err("too_long");
    }
    // `@` and `;` too: a FortiClient file writes the realm into the server field
    // (`host:port/realm`), where they mean a user and the next gateway, so such a realm could
    // be exported but never imported again.
    let ok = r.bytes().all(|b| {
        b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'%' | b'\\' | b'@' | b';')
    });
    if ok { Ok(()) } else { Err("invalid_realm") }
}

/// How the user authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialMode {
    /// Username and password, plus an OTP if the gateway asks for one.
    #[default]
    Password,
    /// Single sign-on (SAML) in the user's browser: the gateway hands the sign-in to the
    /// organization's identity provider. No username or password is asked here.
    Saml,
}

impl CredentialMode {
    /// Human-readable sign-in method.
    pub fn describe(self) -> &'static str {
        match self {
            CredentialMode::Password => "password",
            CredentialMode::Saml => "single sign-on (SAML) in the browser",
        }
    }
}

/// Which IPv4 traffic the tunnel carries. Both are IPv4-only; tunneling IPv6 is unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpPolicy {
    /// Only the routes the gateway pushes.
    #[default]
    SplitIpv4,
    /// All IPv4 traffic.
    FullIpv4,
}

impl IpPolicy {
    /// Human-readable scope.
    pub fn describe(self) -> &'static str {
        match self {
            IpPolicy::SplitIpv4 => "split IPv4 (some networks only)",
            IpPolicy::FullIpv4 => "full IPv4 (IPv6 not tunneled)",
        }
    }
}

/// Which resolvers answer while connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    /// As the gateway sets it: its DNS servers answer the domains it names (all names in a
    /// full tunnel); everything else keeps the Mac's resolvers.
    #[default]
    Gateway,
    /// The Mac's own resolvers answer every name; the gateway's DNS settings are not applied.
    /// Names only the VPN's DNS knows then do not resolve.
    Local,
}

impl DnsMode {
    /// Human-readable DNS choice.
    pub fn describe(self) -> &'static str {
        match self {
            DnsMode::Gateway => "as the gateway sets it",
            DnsMode::Local => "this Mac's own DNS (gateway DNS not applied)",
        }
    }
}

/// Default trust configuration ID: the shipped CA store.
pub const DEFAULT_TRUST_ID: &str = "system";

fn default_trust() -> String {
    DEFAULT_TRUST_ID.to_owned()
}

// `skip_serializing_if` passes a reference.
fn is_false(b: &bool) -> bool {
    !*b
}

/// User-editable profile fields, as sent by a client. Validate with [`ProfileSpec::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProfileSpec {
    /// Display name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional username to pre-fill.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_hint: Option<String>,
    /// Gateway endpoint. V1 supports exactly one.
    pub endpoint: Endpoint,
    /// Authentication mode.
    #[serde(default)]
    pub credential_mode: CredentialMode,
    /// IPv4 routing policy.
    #[serde(default)]
    pub ip_policy: IpPolicy,
    /// Networks a split tunnel sends to the VPN, in place of the gateway's own. For a gateway
    /// that names none (it expects all traffic) but doesn't let internet traffic out. In an
    /// IPsec profile they replace the configuration's networks. Not for WireGuard, whose
    /// allowed IPs decide. Left out when empty, so an older service still accepts the profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<crate::wireguard::Ipv4Cidr>,
    /// Which resolvers answer while connected.
    #[serde(default)]
    pub dns_mode: DnsMode,
    /// Keep the password in the user's secret store (the login Keychain on macOS) and answer the
    /// password prompt with it. Only the client in the user's session reads or writes the
    /// secret; the profile store holds just this choice. Requires `username_hint`: a password is
    /// saved for one account, and that account lives in the profile, not in the secret store.
    /// Left out when false, so an older service still accepts the profile.
    #[serde(default, skip_serializing_if = "is_false")]
    pub save_password: bool,
    /// Administrator-provisioned trust configuration (CA bundle) ID.
    #[serde(default = "default_trust")]
    pub trust_id: String,
    /// Debug only: SYSINFO key/value overrides the EMS agent injects into what it reports for
    /// this profile. Empty in normal use. Keys are SYSINFO
    /// keys (`[A-Z0-9_]`); this deliberately bypasses the truthful-posture guarantee, so it is a
    /// hand-entered expert escape hatch with no field picker, kept isolated for easy removal.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_keys"
    )]
    pub debug_ems_sysinfo: BTreeMap<String, String>,
    /// Set for a WireGuard profile: `endpoint` is then the peer's UDP address, `username_hint`
    /// this device's public key, and the saved password its private key (see
    /// [`crate::wireguard`]). `None` is a FortiGate SSL VPN profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<crate::wireguard::WireGuardSpec>,
    /// Set for an IPsec (IKEv2) profile: `endpoint` is then the gateway's IKE address and port,
    /// `username_hint` the EAP account (see [`crate::ipsec`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipsec: Option<crate::ipsec::IpsecSpec>,
}

/// Deserializes a map, refusing a key given twice: serde would keep the last one silently,
/// and the protocol rejects duplicate keys.
fn unique_keys<'de, D>(d: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of strings")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut m: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((k, v)) = m.next_entry::<String, String>()? {
                if out.contains_key(&k) {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
                out.insert(k, v);
            }
            Ok(out)
        }
    }
    d.deserialize_map(V)
}

/// Most bytes of debug SYSINFO overrides on one profile, so a list of profiles still fits one
/// control message.
pub const MAX_DEBUG_TOTAL: usize = 16 * 1024;

/// Most debug SYSINFO overrides accepted on one profile.
pub const MAX_DEBUG_OVERRIDES: usize = 64;
/// Longest debug SYSINFO key accepted.
pub const MAX_DEBUG_KEY_LEN: usize = 64;
/// Longest debug SYSINFO value accepted.
pub const MAX_DEBUG_VALUE_LEN: usize = 4096;

/// Validates the debug SYSINFO overrides: bounded count, `[A-Z0-9_]` keys, values with no
/// control characters, and a `UID` (the endpoint UID, not a SYSINFO field) that is a UID: 32
/// hex digits, dashes allowed. Never echoes a value.
fn validate_debug_overrides(m: &BTreeMap<String, String>) -> Result<(), FieldError> {
    if m.len() > MAX_DEBUG_OVERRIDES {
        return Err(FieldError::new("debugEmsSysinfo", "too_many"));
    }
    if m.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > MAX_DEBUG_TOTAL {
        return Err(FieldError::new("debugEmsSysinfo", "too_large"));
    }
    for (k, v) in m {
        let key_ok = !k.is_empty()
            && k.len() <= MAX_DEBUG_KEY_LEN
            && k.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !key_ok {
            return Err(FieldError::new("debugEmsSysinfo", "invalid_key"));
        }
        if v.len() > MAX_DEBUG_VALUE_LEN || v.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
            return Err(FieldError::new("debugEmsSysinfo", "invalid_value"));
        }
        if k == "UID" && !is_uid(v) {
            return Err(FieldError::new("debugEmsSysinfo", "invalid_uid"));
        }
    }
    Ok(())
}

/// Validates the profile's own networks: split tunnels only, bounded, no default route.
/// Returns them without repeats, in order.
fn validate_routes(s: &ProfileSpec) -> Result<Vec<crate::wireguard::Ipv4Cidr>, FieldError> {
    let err = |code| Err(FieldError::new("routes", code));
    if s.routes.is_empty() {
        return Ok(Vec::new());
    }
    if s.wireguard.is_some() {
        return err("not_for_wireguard");
    }
    // An IPsec profile's scope follows its networks; the field only reports it.
    if s.ipsec.is_none() && s.ip_policy != IpPolicy::SplitIpv4 {
        return err("only_for_split_ipv4");
    }
    if s.routes.len() > MAX_PROFILE_ROUTES {
        return err("too_many");
    }
    let mut out = Vec::with_capacity(s.routes.len());
    for r in &s.routes {
        if r.prefix == 0 || r.addr.is_unspecified() || r.addr.is_loopback() || r.addr.is_multicast()
        {
            return err("invalid_prefix");
        }
        if !out.contains(r) {
            out.push(*r);
        }
    }
    Ok(out)
}

/// An endpoint UID: 32 hex digits once surrounding spaces and dashes are removed.
fn is_uid(v: &str) -> bool {
    let hex: Vec<u8> = v.trim().bytes().filter(|b| *b != b'-').collect();
    hex.len() == 32 && hex.iter().all(u8::is_ascii_hexdigit)
}

/// Normalizes a profile name: trim, Unicode NFC, reject control characters and empty names.
pub fn normalize_name(name: &str) -> Result<String, &'static str> {
    let n: String = name.trim().nfc().collect();
    if n.is_empty() {
        return Err("empty");
    }
    if n.chars().any(char::is_control) {
        return Err("control_character");
    }
    if n.chars().count() > MAX_NAME_CHARS {
        return Err("too_long");
    }
    Ok(n)
}

/// Key used for name uniqueness: normalized and case-folded.
pub fn name_key(normalized: &str) -> String {
    normalized.to_lowercase()
}

fn clean_text(field: &str, v: Option<String>) -> Result<Option<String>, FieldError> {
    let Some(v) = v else { return Ok(None) };
    let t: String = v.trim().nfc().collect();
    if t.is_empty() {
        return Ok(None);
    }
    if t.chars().any(char::is_control) {
        return Err(FieldError::new(field, "control_character"));
    }
    if t.chars().count() > MAX_TEXT_CHARS {
        return Err(FieldError::new(field, "too_long"));
    }
    Ok(Some(t))
}

impl ProfileSpec {
    /// Builds a minimal spec for `name` and `host` with defaults.
    pub fn new(name: impl Into<String>, host: Host) -> Self {
        Self {
            name: name.into(),
            description: None,
            username_hint: None,
            endpoint: Endpoint {
                host,
                port: DEFAULT_VPN_PORT,
                realm: None,
                ems: None,
            },
            credential_mode: CredentialMode::Password,
            ip_policy: IpPolicy::SplitIpv4,
            routes: Vec::new(),
            dns_mode: DnsMode::Gateway,
            save_password: false,
            trust_id: default_trust(),
            debug_ems_sysinfo: BTreeMap::new(),
            wireguard: None,
            ipsec: None,
        }
    }

    /// Validates and normalizes every field. Returns the canonical spec.
    pub fn validate(self) -> Result<Self, FieldError> {
        let routes = validate_routes(&self)?;
        let name = normalize_name(&self.name).map_err(|c| FieldError::new("name", c))?;
        let description = clean_text("description", self.description)?;
        let username_hint = clean_text("usernameHint", self.username_hint)?;
        if self.save_password && username_hint.is_none() {
            return Err(FieldError::new(
                "usernameHint",
                "required_for_save_password",
            ));
        }
        if self.endpoint.port == 0 {
            return Err(FieldError::new("endpoint.port", "invalid_port"));
        }
        if let Some(r) = &self.endpoint.realm {
            validate_realm(r).map_err(|c| FieldError::new("endpoint.realm", c))?;
        }
        if let Some(ems) = &self.endpoint.ems
            && ems.port == 0
        {
            return Err(FieldError::new("endpoint.ems", "invalid_port"));
        }
        let trust_ok = !self.trust_id.is_empty()
            && self.trust_id.len() <= 64
            && self
                .trust_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !trust_ok {
            return Err(FieldError::new("trustId", "invalid_trust_id"));
        }
        validate_debug_overrides(&self.debug_ems_sysinfo)?;
        let mut ip_policy = self.ip_policy;
        let mut wireguard = None;
        if let Some(wg) = self.wireguard {
            // Settings only a FortiGate has.
            if self.credential_mode == CredentialMode::Saml {
                return Err(FieldError::new("credentialMode", "not_for_wireguard"));
            }
            if self.endpoint.realm.is_some() {
                return Err(FieldError::new("endpoint.realm", "not_for_wireguard"));
            }
            if self.endpoint.ems.is_some() {
                return Err(FieldError::new("endpoint.ems", "not_for_wireguard"));
            }
            if !self.debug_ems_sysinfo.is_empty() {
                return Err(FieldError::new("debugEmsSysinfo", "not_for_wireguard"));
            }
            let own_key = username_hint
                .as_deref()
                .and_then(|u| u.parse::<crate::wireguard::WgPublicKey>().ok());
            if own_key.is_none() {
                return Err(FieldError::new("usernameHint", "invalid_key"));
            }
            let wg = wg.validate()?;
            // The allowed IPs decide the scope; the field only reports it.
            ip_policy = wg.ip_policy();
            wireguard = Some(wg);
        }
        let mut ipsec = None;
        if let Some(ip) = self.ipsec {
            if wireguard.is_some() {
                return Err(FieldError::new("ipsec", "conflicts_with_wireguard"));
            }
            if self.endpoint.realm.is_some() {
                return Err(FieldError::new("endpoint.realm", "not_for_ipsec"));
            }
            if self.endpoint.ems.is_some() {
                return Err(FieldError::new("endpoint.ems", "not_for_ipsec"));
            }
            if !self.debug_ems_sysinfo.is_empty() {
                return Err(FieldError::new("debugEmsSysinfo", "not_for_ipsec"));
            }
            let ip = ip.validate()?;
            if self.credential_mode == CredentialMode::Saml && (ip.saml_port.is_none() || !ip.eap) {
                return Err(FieldError::new(
                    "ipsec.samlPort",
                    "needed_for_single_sign_on",
                ));
            }
            ip_policy = if routes.is_empty() {
                ip.ip_policy()
            } else {
                IpPolicy::SplitIpv4
            };
            ipsec = Some(ip);
        }
        Ok(Self {
            name,
            description,
            username_hint,
            ip_policy,
            routes,
            wireguard,
            ipsec,
            ..self
        })
    }
}

/// A stored profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    /// Opaque ID. Stable across renames and replacement.
    pub id: ProfileId,
    /// Owning UID. Set by the daemon from peer credentials, never from a message.
    pub owner: u32,
    /// Incremented on each change. Mutations must supply the expected revision.
    pub revision: u64,
    /// The profile fields.
    pub spec: ProfileSpec,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_routes_are_for_split_ssl_vpn_profiles() {
        let mut s = ProfileSpec::new("A", "vpn.example.com".parse().unwrap());
        assert!(serde_json::to_value(&s).unwrap().get("routes").is_none());
        let nets = |v: &[&str]| v.iter().map(|n| n.parse().unwrap()).collect::<Vec<_>>();
        s.routes = nets(&["10.1.2.3/8", "10.0.0.0/8", "192.0.2.7"]);
        let ok = s.clone().validate().unwrap();
        assert_eq!(ok.routes, nets(&["10.0.0.0/8", "192.0.2.7/32"]));
        assert_eq!(
            serde_json::to_value(&ok).unwrap()["routes"][0],
            "10.0.0.0/8"
        );

        let code = |s: ProfileSpec| s.validate().unwrap_err().code;
        let mut full = s.clone();
        full.ip_policy = IpPolicy::FullIpv4;
        assert_eq!(code(full), "only_for_split_ipv4");
        for bad in ["0.0.0.0/0", "127.0.0.0/8", "224.0.0.0/4"] {
            s.routes = nets(&[bad]);
            assert_eq!(code(s.clone()), "invalid_prefix", "{bad}");
        }
        s.routes = (0..=MAX_PROFILE_ROUTES)
            .map(|i| format!("10.0.{i}.0/24").parse().unwrap())
            .collect();
        assert_eq!(code(s), "too_many");
    }

    #[test]
    fn credential_mode_defaults_to_password_and_saml_round_trips() {
        let old = r#"{"name":"A","endpoint":{"host":"vpn.example.com","port":443}}"#;
        let spec: ProfileSpec = serde_json::from_str(old).unwrap();
        assert_eq!(spec.credential_mode, CredentialMode::Password);
        let mut sso = spec.clone();
        sso.credential_mode = CredentialMode::Saml;
        let json = serde_json::to_value(&sso).unwrap();
        assert_eq!(json["credentialMode"], "saml");
        let back: ProfileSpec = serde_json::from_value(json).unwrap();
        assert_eq!(
            back.validate().unwrap().credential_mode,
            CredentialMode::Saml
        );
        let unknown = r#"{"name":"A","endpoint":{"host":"vpn.example.com","port":443},"credentialMode":"certificate"}"#;
        assert!(serde_json::from_str::<ProfileSpec>(unknown).is_err());
    }

    #[test]
    fn dns_mode_defaults_to_the_gateway_and_round_trips() {
        let old = r#"{"name":"A","endpoint":{"host":"vpn.example.com","port":443}}"#;
        let spec: ProfileSpec = serde_json::from_str(old).unwrap();
        assert_eq!(spec.dns_mode, DnsMode::Gateway);
        let mut local = spec.clone();
        local.dns_mode = DnsMode::Local;
        let json = serde_json::to_value(&local).unwrap();
        assert_eq!(json["dnsMode"], "local");
        let back: ProfileSpec = serde_json::from_value(json).unwrap();
        assert_eq!(back.dns_mode, DnsMode::Local);
        let unknown =
            r#"{"name":"A","endpoint":{"host":"vpn.example.com","port":443},"dnsMode":"vpn"}"#;
        assert!(serde_json::from_str::<ProfileSpec>(unknown).is_err());
    }

    #[test]
    fn save_password_defaults_off_and_is_omitted_when_off() {
        let old = r#"{"name":"A","endpoint":{"host":"vpn.example.com","port":443}}"#;
        let spec: ProfileSpec = serde_json::from_str(old).unwrap();
        assert!(!spec.save_password);
        let json = serde_json::to_value(&spec).unwrap();
        assert!(json.get("savePassword").is_none(), "{json}");
        let mut on = spec;
        on.save_password = true;
        on.username_hint = Some("alice".into());
        let json = serde_json::to_value(&on).unwrap();
        assert_eq!(json["savePassword"], true);
        let back: ProfileSpec = serde_json::from_value(json).unwrap();
        assert!(back.save_password);
        assert!(back.clone().validate().is_ok());
    }

    #[test]
    fn debug_overrides_refuse_duplicate_keys_and_bulk() {
        let dup = r#"{"name":"a","endpoint":{"host":"vpn.example.org"},"debugEmsSysinfo":{"OS_VER":"1","OS_VER":"2"}}"#;
        assert!(serde_json::from_str::<ProfileSpec>(dup).is_err());
        let mut s = ProfileSpec::new("a", "vpn.example.org".parse().unwrap());
        for i in 0..8 {
            s.debug_ems_sysinfo
                .insert(format!("K{i}"), "v".repeat(4000));
        }
        assert_eq!(s.validate().unwrap_err().code, "too_large");
    }

    #[test]
    fn save_password_needs_a_username() {
        let mut s = ProfileSpec::new("A", "vpn.example.com".parse().unwrap());
        s.save_password = true;
        let e = s.clone().validate().unwrap_err();
        assert_eq!(
            (e.field.as_str(), e.code.as_str()),
            ("usernameHint", "required_for_save_password")
        );
        // A blank username is no username.
        s.username_hint = Some("  ".into());
        assert!(s.clone().validate().is_err());
        s.username_hint = Some("alice".into());
        assert!(s.validate().is_ok());
    }

    #[test]
    fn hosts() {
        assert_eq!(
            "VPN.Example.ORG".parse(),
            Ok(Host::Dns("vpn.example.org".into()))
        );
        assert_eq!(
            "10.0.0.1".parse(),
            Ok(Host::Ipv4(Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert_eq!("10.0.0.256".parse::<Host>(), Err("invalid_ipv4"));
        assert_eq!("[::1]".parse::<Host>(), Err("ipv6_unsupported"));
        assert_eq!("a_b.example".parse::<Host>(), Err("invalid_hostname"));
        assert_eq!("-a.example".parse::<Host>(), Err("invalid_hostname"));
        assert_eq!("".parse::<Host>(), Err("empty"));
    }

    #[test]
    fn ems_server() {
        let e: EmsServer = "ems.example.org:9016".parse().unwrap();
        assert_eq!(e.port, 9016);
        let e: EmsServer = "ems.example.org".parse().unwrap();
        assert_eq!(e.port, DEFAULT_EMS_PORT);
        assert_eq!(e.to_string(), "ems.example.org:8013");
        for bad in [
            "ems:0",
            "ems:65536",
            "ems:",
            "https://ems",
            "u@ems",
            "ems/x",
            "ems:12a",
            "",
        ] {
            assert!(bad.parse::<EmsServer>().is_err(), "{bad}");
        }
        assert_eq!("ems:65535".parse::<EmsServer>().unwrap().port, 65535);
    }

    #[test]
    fn names() {
        assert_eq!(normalize_name("  Work VPN "), Ok("Work VPN".into()));
        assert_eq!(normalize_name("   "), Err("empty"));
        assert_eq!(normalize_name("a\u{7}b"), Err("control_character"));
        // NFD "é" normalizes to NFC.
        assert_eq!(normalize_name("e\u{301}"), Ok("\u{e9}".into()));
    }

    #[test]
    fn spec_validation() {
        let mut s = ProfileSpec::new(" GATEWAY-2 ", "vpn.example.org".parse().unwrap());
        s.endpoint.realm = Some("Staff".into());
        s.description = Some("  ".into());
        let v = s.clone().validate().unwrap();
        assert_eq!(v.name, "GATEWAY-2");
        assert_eq!(v.description, None);
        assert_eq!(v.endpoint.realm.as_deref(), Some("Staff"));

        s.endpoint.realm = Some("a/b".into());
        assert_eq!(s.clone().validate().unwrap_err().field, "endpoint.realm");
        s.endpoint.realm = None;
        s.endpoint.port = 0;
        assert_eq!(s.validate().unwrap_err().code, "invalid_port");
    }

    #[test]
    fn debug_overrides_validation() {
        let base = ProfileSpec::new("x", "a.example".parse().unwrap());
        let with = |m: BTreeMap<String, String>| {
            let mut s = base.clone();
            s.debug_ems_sysinfo = m;
            s.validate()
        };
        // Accepts valid SYSINFO keys and round-trips them.
        let mut ok = BTreeMap::new();
        ok.insert("OSVER".to_string(), "macOS 26.1.0".to_string());
        ok.insert("AVSIG_VER".to_string(), "9.9.9".to_string());
        assert_eq!(with(ok.clone()).unwrap().debug_ems_sysinfo, ok);
        // Lower-case / spaced keys are rejected.
        let bad_key = BTreeMap::from([("os_ver".to_string(), "x".to_string())]);
        assert_eq!(with(bad_key).unwrap_err().code, "invalid_key");
        // Newlines in a value are rejected (they'd break SYSINFO framing).
        let bad_val = BTreeMap::from([("OSVER".to_string(), "a\nb".to_string())]);
        assert_eq!(with(bad_val).unwrap_err().code, "invalid_value");
        // A UID must be one: 32 hex digits, with or without dashes, in either case.
        for (uid, ok) in [
            ("277963E3DEAC437E9BB2B91DE1C49AFE", true),
            ("277963e3-deac-437e-9bb2-b91de1c49afe", true),
            ("277963E3DEAC437E9BB2B91DE1C49AF", false),
            ("277963E3DEAC437E9BB2B91DE1C49AFG", false),
            ("", false),
        ] {
            let m = BTreeMap::from([("UID".to_string(), uid.to_string())]);
            match with(m) {
                Ok(_) => assert!(ok, "{uid}"),
                Err(e) => assert!(!ok && e.code == "invalid_uid", "{uid}"),
            }
        }
        // Empty map is the default and serializes away.
        let j = serde_json::to_string(&base).unwrap();
        assert!(!j.contains("debugEmsSysinfo"));
        // The field round-trips through camelCase JSON.
        let full = with(ok).unwrap();
        let j = serde_json::to_string(&full).unwrap();
        assert!(j.contains("debugEmsSysinfo"));
        assert_eq!(serde_json::from_str::<ProfileSpec>(&j).unwrap(), full);
    }

    #[test]
    fn spec_json_rejects_unknown_fields() {
        let j = r#"{"name":"x","endpoint":{"host":"a.example","port":443},"bogus":1}"#;
        assert!(serde_json::from_str::<ProfileSpec>(j).is_err());
        let j = r#"{"name":"x","endpoint":{"host":"a.example","port":443}}"#;
        let s: ProfileSpec = serde_json::from_str(j).unwrap();
        assert_eq!(s.trust_id, "system");
        let j = r#"{"name":"x","endpoint":{"host":"bad host","port":443}}"#;
        assert!(serde_json::from_str::<ProfileSpec>(j).is_err());
    }
}
