//! IPsec (IKEv2) profiles: the stored settings, and their reading from a FortiClient file.
//!
//! An IPsec profile is a [`ProfileSpec`] with [`ProfileSpec::ipsec`] set. The endpoint is the
//! gateway's IKE address (UDP, port 500 by default). Nothing secret is stored: the preshared key
//! and the user's password stay in the user's secret store, and the worker asks for them like
//! for any password. The EAP account name is `username_hint`, as for SSL VPN.
//!
//! Only what the client implements is accepted: IKEv2 with a preshared key, EAP-MSCHAPv2 for
//! the user, configuration payloads for the address, and ESP with AES-GCM. A FortiClient
//! connection that needs anything else is blocked at import with the reason.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::model::{FieldError, IpPolicy};
use crate::wireguard::Ipv4Cidr;

/// Default IKE port.
pub const DEFAULT_IKE_PORT: u16 = 500;
/// Default port of a gateway's single sign-on pages for IPsec.
pub const DEFAULT_SAML_PORT: u16 = 1001;
/// Most proposals of each kind on one profile.
pub const MAX_PROPOSALS: usize = 16;
/// Most remote networks on one profile.
pub const MAX_REMOTE_NETWORKS: usize = 512;
/// Longest IKE identity accepted.
pub const MAX_ID_LEN: usize = 255;

/// An encryption transform this client implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Cipher {
    /// AES-GCM with a 16-byte ICV, 128-bit key.
    Aes128Gcm,
    /// AES-GCM with a 16-byte ICV, 256-bit key.
    Aes256Gcm,
}

impl Cipher {
    /// Key length in bytes, without the 4-byte salt.
    pub fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm => 16,
            Cipher::Aes256Gcm => 32,
        }
    }
}

/// A pseudo-random function this client implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Prf {
    /// HMAC-SHA-256.
    HmacSha256,
    /// HMAC-SHA-384.
    HmacSha384,
    /// HMAC-SHA-512.
    HmacSha512,
}

/// A Diffie-Hellman group this client implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DhGroup {
    /// 2048-bit MODP (group 14).
    Modp2048,
    /// 3072-bit MODP (group 15).
    Modp3072,
    /// 4096-bit MODP (group 16).
    Modp4096,
}

impl DhGroup {
    /// The IANA transform ID.
    pub fn id(self) -> u16 {
        match self {
            DhGroup::Modp2048 => 14,
            DhGroup::Modp3072 => 15,
            DhGroup::Modp4096 => 16,
        }
    }

    /// The group with IANA transform ID `id`, if implemented.
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            14 => Some(DhGroup::Modp2048),
            15 => Some(DhGroup::Modp3072),
            16 => Some(DhGroup::Modp4096),
            _ => None,
        }
    }
}

/// One IKE SA proposal: an AEAD cipher and a PRF (AEAD needs no integrity transform).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IkeProposal {
    /// Encryption.
    pub cipher: Cipher,
    /// Pseudo-random function.
    pub prf: Prf,
}

/// One ESP proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EspProposal {
    /// Encryption.
    pub cipher: Cipher,
}

/// A FortiClient proposal (`AES256GCM|PRFSHA256`) that this client can't use, kept only to say
/// so; never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedProposal;

fn parse_cipher(s: &str) -> Option<Cipher> {
    match s {
        "AES128GCM" => Some(Cipher::Aes128Gcm),
        "AES256GCM" => Some(Cipher::Aes256Gcm),
        _ => None,
    }
}

impl FromStr for IkeProposal {
    type Err = UnsupportedProposal;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (c, p) = s.trim().split_once('|').ok_or(UnsupportedProposal)?;
        let prf = match p.trim().to_ascii_uppercase().as_str() {
            "PRFSHA256" => Prf::HmacSha256,
            "PRFSHA384" => Prf::HmacSha384,
            "PRFSHA512" => Prf::HmacSha512,
            _ => return Err(UnsupportedProposal),
        };
        Ok(Self {
            cipher: parse_cipher(&c.trim().to_ascii_uppercase()).ok_or(UnsupportedProposal)?,
            prf,
        })
    }
}

impl FromStr for EspProposal {
    type Err = UnsupportedProposal;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (c, a) = s.trim().split_once('|').ok_or(UnsupportedProposal)?;
        // AEAD: the authentication half must be empty.
        if !a.trim().eq_ignore_ascii_case("NONE") {
            return Err(UnsupportedProposal);
        }
        Ok(Self {
            cipher: parse_cipher(&c.trim().to_ascii_uppercase()).ok_or(UnsupportedProposal)?,
        })
    }
}

impl fmt::Display for IkeProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", cipher_name(self.cipher), prf_name(self.prf))
    }
}

/// Short cipher name for display.
pub fn cipher_name(c: Cipher) -> &'static str {
    match c {
        Cipher::Aes128Gcm => "AES-128-GCM",
        Cipher::Aes256Gcm => "AES-256-GCM",
    }
}

/// Short PRF name for display.
pub fn prf_name(p: Prf) -> &'static str {
    match p {
        Prf::HmacSha256 => "SHA-256",
        Prf::HmacSha384 => "SHA-384",
        Prf::HmacSha512 => "SHA-512",
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// IPsec settings of a profile. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpsecSpec {
    /// IKE SA proposals, in order of preference.
    pub ike_proposals: Vec<IkeProposal>,
    /// Diffie-Hellman groups for the IKE SA, in order of preference.
    pub dh_groups: Vec<DhGroup>,
    /// ESP proposals, in order of preference.
    pub esp_proposals: Vec<EspProposal>,
    /// Groups for perfect forward secrecy when the child SA is rekeyed; empty for none. The
    /// first child SA is keyed from the IKE SA, as IKEv2 requires.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pfs_groups: Vec<DhGroup>,
    /// The user signs in with EAP (username and password) after the preshared key.
    #[serde(default, skip_serializing_if = "is_false")]
    pub eap: bool,
    /// Port of the gateway's single sign-on pages (HTTPS), for profiles that sign in with SAML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml_port: Option<u16>,
    /// Identity this client presents; the user name when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_id: Option<String>,
    /// Identity the gateway must present, if checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// Which of the gateway's tunnels to use, where several share its address. The gateway
    /// ignores a client that names none or another one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<u8>,
    /// Networks routed into the tunnel; `0.0.0.0/0` for all IPv4 traffic. Networks the
    /// gateway assigns are added when it connects.
    pub remote_networks: Vec<Ipv4Cidr>,
    /// Seconds between liveness checks while nothing is received; 30 when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpd_interval: Option<u16>,
    /// IKE SA lifetime in seconds.
    pub ike_lifetime: u32,
    /// Child SA lifetime in seconds.
    pub child_lifetime: u32,
}

impl IpsecSpec {
    /// The remote networks cover every IPv4 address.
    pub fn is_full_tunnel(&self) -> bool {
        self.remote_networks.iter().any(|n| n.prefix == 0)
    }

    /// The routing scope the remote networks amount to.
    pub fn ip_policy(&self) -> IpPolicy {
        if self.is_full_tunnel() {
            IpPolicy::FullIpv4
        } else {
            IpPolicy::SplitIpv4
        }
    }

    /// Validates and normalizes the settings.
    pub fn validate(mut self) -> Result<Self, FieldError> {
        let err = |f: &str, c: &str| FieldError::new(format!("ipsec.{f}"), c);
        fn dedup<T: PartialEq + Copy>(v: &mut Vec<T>) {
            let mut out = Vec::with_capacity(v.len());
            for x in v.iter() {
                if !out.contains(x) {
                    out.push(*x);
                }
            }
            *v = out;
        }
        if self.ike_proposals.is_empty() {
            return Err(err("ikeProposals", "empty"));
        }
        if self.esp_proposals.is_empty() {
            return Err(err("espProposals", "empty"));
        }
        if self.dh_groups.is_empty() {
            return Err(err("dhGroups", "empty"));
        }
        for (f, n) in [
            ("ikeProposals", self.ike_proposals.len()),
            ("espProposals", self.esp_proposals.len()),
            ("dhGroups", self.dh_groups.len()),
            ("pfsGroups", self.pfs_groups.len()),
        ] {
            if n > MAX_PROPOSALS {
                return Err(err(f, "too_many"));
            }
        }
        dedup(&mut self.ike_proposals);
        dedup(&mut self.esp_proposals);
        dedup(&mut self.dh_groups);
        dedup(&mut self.pfs_groups);
        if self.remote_networks.is_empty() {
            return Err(err("remoteNetworks", "empty"));
        }
        if self.remote_networks.len() > MAX_REMOTE_NETWORKS {
            return Err(err("remoteNetworks", "too_many"));
        }
        dedup(&mut self.remote_networks);
        for (f, id) in [
            ("localId", &mut self.local_id),
            ("peerId", &mut self.peer_id),
        ] {
            if let Some(v) = id.as_mut() {
                let t = v.trim();
                if t.is_empty() {
                    *id = None;
                } else if t.len() > MAX_ID_LEN || t.chars().any(char::is_control) {
                    return Err(err(f, "invalid_identity"));
                } else {
                    *v = t.to_owned();
                }
            }
        }
        if self.saml_port == Some(0) {
            return Err(err("samlPort", "invalid_port"));
        }
        if self.dpd_interval == Some(0) {
            self.dpd_interval = None;
        }
        if !(300..=7 * 86400).contains(&self.ike_lifetime) {
            return Err(err("ikeLifetime", "out_of_range"));
        }
        if !(300..=7 * 86400).contains(&self.child_lifetime) {
            return Err(err("childLifetime", "out_of_range"));
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> IpsecSpec {
        IpsecSpec {
            ike_proposals: vec!["AES256GCM|PRFSHA256".parse().unwrap()],
            dh_groups: vec![DhGroup::Modp3072],
            esp_proposals: vec!["AES256GCM|NONE".parse().unwrap()],
            pfs_groups: vec![],
            eap: true,
            saml_port: None,
            local_id: None,
            peer_id: Some(" ".into()),
            network_id: None,
            remote_networks: vec!["0.0.0.0/0".parse().unwrap()],
            dpd_interval: Some(0),
            ike_lifetime: 86400,
            child_lifetime: 28800,
        }
    }

    #[test]
    fn proposals() {
        let p: IkeProposal = "aes256gcm|prfsha384".parse().unwrap();
        assert_eq!(p.prf, Prf::HmacSha384);
        assert!("AES256|SHA256".parse::<IkeProposal>().is_err());
        assert!("AES256GCM|SHA256".parse::<EspProposal>().is_err());
        assert!("3DES|MD5".parse::<EspProposal>().is_err());
        assert!("".parse::<IkeProposal>().is_err());
        assert_eq!(DhGroup::from_id(15), Some(DhGroup::Modp3072));
        assert_eq!(DhGroup::from_id(2), None);
    }

    #[test]
    fn validation() {
        let s = spec().validate().unwrap();
        assert_eq!(s.peer_id, None);
        assert_eq!(s.dpd_interval, None);
        assert_eq!(s.ip_policy(), IpPolicy::FullIpv4);
        let mut s = spec();
        s.esp_proposals.clear();
        assert!(s.validate().is_err());
        let mut s = spec();
        s.ike_lifetime = 10;
        assert!(s.validate().is_err());
        let mut s = spec();
        s.local_id = Some("a\nb".into());
        assert!(s.validate().is_err());
    }
}
