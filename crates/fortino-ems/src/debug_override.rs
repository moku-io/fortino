//! Debug SYSINFO overrides for EMS protocol testing. Exposed in the app's profile editor for
//! maintainers; empty by default, and every non-empty use is logged as a warning.
//!
//! This module lets the maintainer inject arbitrary SYSINFO key/values into what the EMS agent
//! reports for one profile, to probe how an EMS reacts — for example an `OSVER` the deployment
//! does not list, or antivirus / feature-bitmap claims. It deliberately steps around the
//! "posture never lies" rule (AGENTS.md), so it is driven only by a per-profile map an operator
//! fills in by hand;
//! there is no friendly field picker, and it is empty in normal use.
//!
//! An `OSVER` override also applies to host verification ([`host_facts`]), so the rule results
//! describe the same OS the EMS was told about.
//!
//! Two keys set the identity the agent presents rather than a single reported value
//! ([`identity`]): `UID` changes the endpoint UID in every message header, and `COM_SN` the
//! hardware serial, each with its derived fields, so a maintainer can present a staging EMS a
//! fresh or a different device identity.
//!
//! A registration records the debug UID it was made under (`Registration::debug_uid`). One made
//! under another UID than an attempt presents is neither used nor replaced (`other-uid`) until
//! it is deregistered, so changing the UID never leaves a device record behind on the EMS
//! unnoticed. Status ([`uid`] in `EmsWorkers::status_with`) applies the same rule as connect.
//!
//! Everything debug lives here and behind the `debug_ems_sysinfo` profile field, so removing the
//! feature is a clean delete: this module, that field, the two [`apply`] call sites and the
//! [`host_facts`] call site in [`crate::agent`], the [`identity`] call site in `Ctx::agent`
//! (`crate::service`), the [`uid`] call sites in `EmsWorkers::status_with` and
//! `EmsWorkers::spawn`, `EmsWorkers::enroll_with` and `status_with` with the daemon's lookup of
//! a profile's overrides for an explicit registration and for `ems.status`, and the
//! `debug_uid` field with the `other-uid` state it feeds.

use std::borrow::Cow;
use std::collections::BTreeMap;

use fortino_platform::facts::Facts;
use fortino_proto_ems::sysinfo::SysInfo;

/// The facts host verification evaluates: `facts` with an `OSVER` override as the OS version,
/// or `facts` unchanged when there is none. No other key feeds host verification.
pub fn host_facts<'a>(facts: &'a Facts, overrides: &BTreeMap<String, String>) -> Cow<'a, Facts> {
    let Some(os) = overrides.get("OSVER") else {
        return Cow::Borrowed(facts);
    };
    tracing::warn!(
        "DEBUG EMS overrides active: host verification evaluates the overridden OSVER, not this Mac's OS"
    );
    Cow::Owned(Facts {
        os_version: os.clone(),
        ..facts.clone()
    })
}

/// Resolves the identity an EMS attempt presents from debug overrides: the endpoint UID text to
/// use, the facts to report, and the SYSINFO overrides with the identity-only keys removed.
///
/// Two override keys set identity instead of one reported value:
///
/// - `UID` replaces the endpoint UID carried in every EMS message header (and, through the
///   registration it makes, the tunnel's `FCTUID`, so the gateway can still tie the tunnel to the
///   EMS record), and the platform UUID that `USER_SID` and the `FCT_SN` fallback derive from. It
///   is not a SYSINFO field, so it is removed from the returned overrides.
/// - `COM_SN` replaces the hardware serial, so `COM_SN`, `FCT_SN` and anything else derived from
///   the serial describe one device. It is a real SYSINFO field, so it stays in the returned
///   overrides, where [`apply`] sets it too.
///
/// Both are absent in normal use; each one present logs a warning. `uid` is whatever the attempt
/// would otherwise use (`[ems] uid` or the platform UUID); the `UID` override takes precedence.
pub fn identity(
    uid: Option<String>,
    facts: Facts,
    overrides: &BTreeMap<String, String>,
) -> (Option<String>, Facts, BTreeMap<String, String>) {
    let mut uid = uid;
    let mut facts = facts;
    let mut sysinfo = overrides.clone();
    if let Some(u) = sysinfo.remove("UID") {
        tracing::warn!(
            "DEBUG EMS overrides active: presenting a debug endpoint UID to the EMS, not this Mac's"
        );
        facts.platform_uuid = Some(u.clone());
        uid = Some(u);
    }
    if let Some(sn) = overrides.get("COM_SN") {
        tracing::warn!(
            "DEBUG EMS overrides active: presenting a debug hardware serial to the EMS, not this Mac's"
        );
        facts.serial = Some(sn.clone());
    }
    (uid, facts, sysinfo)
}

/// The endpoint UID a `UID` override presents in place of this device's own, if one is set
/// (see [`identity`]). `None` also for a value that isn't a UID; profile validation refuses
/// those.
pub fn uid(overrides: &BTreeMap<String, String>) -> Option<fortino_proto_ems::ids::Uid> {
    overrides
        .get("UID")
        .and_then(|u| fortino_proto_ems::ids::Uid::parse(u).ok())
}

/// Returns `sysinfo` with `overrides` applied: an entry whose key already exists replaces that
/// value (keeping the original wire order); a new key is appended. Entries the SYSINFO framing
/// rejects (bad key or value) are skipped with a warning instead of failing registration. An
/// empty map is a no-op.
pub fn apply(sysinfo: SysInfo, overrides: &BTreeMap<String, String>) -> SysInfo {
    if overrides.is_empty() {
        return sysinfo;
    }
    tracing::warn!(
        keys = ?overrides.keys().collect::<Vec<_>>(),
        "DEBUG EMS overrides active: the SYSINFO sent to the EMS is deliberately not truthful for these keys"
    );
    let mut out = SysInfo::new();
    let mut present: Vec<String> = Vec::new();
    for (k, v) in sysinfo.iter() {
        present.push(k.to_owned());
        let value = overrides.get(k).map_or(v, String::as_str);
        if out.push(k, value).is_err() {
            tracing::warn!(
                key = k,
                "debug override rejected by SYSINFO framing; keeping original value"
            );
            let _ = out.push(k, v);
        }
    }
    for (k, v) in overrides {
        if present.iter().any(|p| p == k) {
            continue;
        }
        if out.push(k, v.as_str()).is_err() {
            tracing::warn!(key = %k, "debug override key/value rejected by SYSINFO framing; skipped");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn si(pairs: &[(&str, &str)]) -> SysInfo {
        let mut s = SysInfo::new();
        for (k, v) in pairs {
            s.push(k, *v).unwrap();
        }
        s
    }

    #[test]
    fn replaces_appends_preserves_order_and_skips_invalid() {
        let base = si(&[("OSVER", "macOS 15.7.7"), ("FCTOS", "OSX00")]);
        let mut ov = BTreeMap::new();
        ov.insert("OSVER".to_string(), "macOS 26.1.0".to_string()); // replace in place
        ov.insert("AVSIG_VER".to_string(), "9.9.9".to_string()); // appended
        ov.insert("bad key".to_string(), "x".to_string()); // invalid key: skipped
        let out = apply(base, &ov);
        assert_eq!(out.get("OSVER"), Some("macOS 26.1.0"));
        assert_eq!(out.get("FCTOS"), Some("OSX00"));
        assert_eq!(out.get("AVSIG_VER"), Some("9.9.9"));
        assert_eq!(out.get("bad key"), None);
        let keys: Vec<&str> = out.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, vec!["OSVER", "FCTOS", "AVSIG_VER"]);
    }

    #[test]
    fn invalid_value_keeps_original() {
        let base = si(&[("OSVER", "macOS 15.7.7")]);
        let mut ov = BTreeMap::new();
        ov.insert("OSVER".to_string(), "line\nbreak".to_string()); // value rejected by framing
        let out = apply(base, &ov);
        assert_eq!(out.get("OSVER"), Some("macOS 15.7.7"));
    }

    #[test]
    fn host_facts_take_only_the_osver_override() {
        let f = Facts {
            os_version: "macOS 26.1.0".into(),
            hostname: "h".into(),
            ..Facts::default()
        };
        assert!(matches!(host_facts(&f, &BTreeMap::new()), Cow::Borrowed(_)));
        let mut ov = BTreeMap::new();
        ov.insert("HOSTNAME".to_string(), "other".to_string());
        assert!(matches!(host_facts(&f, &ov), Cow::Borrowed(_)));
        ov.insert("OSVER".to_string(), "macOS 15.8.3".to_string());
        let h = host_facts(&f, &ov);
        assert_eq!(h.os_version, "macOS 15.8.3");
        assert_eq!(h.hostname, "h");
    }

    #[test]
    fn identity_overrides_uid_and_serial() {
        let base = Facts {
            platform_uuid: Some("REAL-UUID".into()),
            serial: Some("REALSERIAL".into()),
            ..Facts::default()
        };

        // No identity keys: uid, facts and the SYSINFO overrides pass through untouched.
        let mut ov = BTreeMap::new();
        ov.insert("OSVER".to_string(), "macOS 26.1.0".to_string());
        let (uid, facts, sysinfo) = identity(Some("BASE".into()), base.clone(), &ov);
        assert_eq!(uid.as_deref(), Some("BASE"));
        assert_eq!(facts.platform_uuid.as_deref(), Some("REAL-UUID"));
        assert_eq!(facts.serial.as_deref(), Some("REALSERIAL"));
        assert_eq!(sysinfo, ov);

        // UID wins over the base uid, feeds the platform UUID, and leaves the SYSINFO map; COM_SN
        // feeds the serial and stays in the SYSINFO map.
        ov.insert("UID".to_string(), "DEBUGUID".to_string());
        ov.insert("COM_SN".to_string(), "SYNTH00001".to_string());
        let (uid, facts, sysinfo) = identity(Some("BASE".into()), base, &ov);
        assert_eq!(uid.as_deref(), Some("DEBUGUID"));
        assert_eq!(facts.platform_uuid.as_deref(), Some("DEBUGUID"));
        assert_eq!(facts.serial.as_deref(), Some("SYNTH00001"));
        assert_eq!(
            sysinfo.get("UID"),
            None,
            "UID is a header field, not SYSINFO"
        );
        assert_eq!(
            sysinfo.get("COM_SN").map(String::as_str),
            Some("SYNTH00001")
        );
        assert_eq!(
            sysinfo.get("OSVER").map(String::as_str),
            Some("macOS 26.1.0")
        );
    }

    #[test]
    fn empty_is_noop() {
        let out = apply(si(&[("OSVER", "x")]), &BTreeMap::new());
        assert_eq!(out.get("OSVER"), Some("x"));
    }
}
