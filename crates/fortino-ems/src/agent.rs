//! The agent's exchanges with one EMS server: probe, register, keepalive, tag report and
//! deregistration.

use std::net::Ipv4Addr;

use fortino_platform::facts::Facts;
use fortino_proto_ems::blob;
use fortino_proto_ems::ids::{EmsSerial, Mac, Tenant, Uid};
use fortino_proto_ems::message::{self, Header, Kind, TagRequest, User};
use fortino_proto_ems::reply::{
    KeepaliveReply, KeyNotes, ProbeReply, Pushed, RegStatus, RegisterReply, Reply, TagReply,
};
use fortino_proto_ems::sysinfo::SysInfo;
use fortino_proto_ems::tags::Bits;

use crate::report::{self, Compat};
use crate::store::{Received, Registration, Store, server_key};
use crate::transport::Connection;
use crate::{Error, unix_now};

/// What a keepalive changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keepalive {
    /// Still registered.
    Kept {
        /// Tags after this keepalive.
        tags: String,
        /// The server wants a new registration (`RENEW_REG`).
        renew: bool,
    },
    /// The server no longer knows this endpoint (`CONT|0`). The local registration was removed
    /// because its serial must not be presented any more.
    Dropped,
}

/// One machine's agent. Holds no per-server state itself: that lives in the [`Store`].
#[derive(Debug)]
pub struct Agent {
    /// Declared compatibility profile.
    pub compat: Compat,
    /// Facts about this machine.
    pub facts: Facts,
    /// Endpoint UID presented for new registrations: `device_uid`, or a debug `UID` override.
    pub uid: Uid,
    /// This device's own endpoint UID (platform UUID or `[ems] uid`). Tells this device's
    /// registrations from records another device left in the store.
    pub device_uid: Uid,
    /// Registrations.
    pub store: Store,
    /// Debug only: SYSINFO overrides applied to register/keepalive reports. Empty in normal
    /// use; see [`crate::debug_override`].
    pub overrides: std::collections::BTreeMap<String, String>,
}

fn log_notes(what: &str, notes: &KeyNotes) {
    if !notes.refused.is_empty() {
        tracing::warn!(reply = what, keys = ?notes.refused, "EMS sent fields Fortino refuses");
    }
    if !notes.unknown.is_empty() {
        tracing::debug!(reply = what, keys = ?notes.unknown, "EMS sent unknown fields");
    }
}

/// Longest `CERT_REVOKE` value logged.
const CERT_REVOKE_LOGGED: usize = 512;

/// Logs the value of `CERT_REVOKE` at debug level. Fortino holds no certificate issued by the
/// EMS and does not act on the field. A gateway that sent it on every keepalive also withheld
/// host-verification rules from that endpoint, so its value is kept for diagnosis.
// UNVERIFIED: what the value designates.
fn log_cert_revoke(what: &str, reply: &Reply) {
    if let Some(v) = reply.fields.get("CERT_REVOKE") {
        let shown: String = v.chars().take(CERT_REVOKE_LOGGED).collect();
        tracing::debug!(
            reply = what,
            value = ?shown,
            len = v.len(),
            "EMS sent CERT_REVOKE"
        );
    }
}

/// Logs, at debug level, the SYSINFO about to be sent (after any debug overrides), so the log
/// shows what the EMS was told. The connection key is added later, by the REGISTER body, and is
/// never in here.
fn log_sysinfo(request: &str, sysinfo: &SysInfo) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    let text = sysinfo
        .iter()
        .map(|(k, v)| format!("{k}={v:?}"))
        .collect::<Vec<_>>()
        .join(" ");
    // Not `sysinfo=`: the log redactor hides the value of that key, which in EMS messages can
    // carry the connection key. This text never does.
    tracing::debug!(request, values = %text, "EMS SYSINFO sent");
}

/// Longest reply value shown by [`log_reply`]: enough for `REG` (status, serial, host, VDOM,
/// intervals) and URLs.
const REPLY_VALUE_LOGGED: usize = 256;

/// Whether [`log_reply`] may show a reply field's value: short values of fields that are not
/// pushed objects, certificates or credentials. The others show their length only.
fn shown_reply_value(key: &str, value: &str) -> bool {
    const HIDDEN: &[&str] = &["TOKEN", "PASS", "SECRET", "KEY", "CERT", "SIG"];
    value.len() <= REPLY_VALUE_LOGGED
        && !key.starts_with('Z')
        && !matches!(key, "ONNET" | "OFFCONF")
        && !HIDDEN.iter().any(|h| key.contains(h))
}

/// Logs, at debug level, every field of an EMS reply: its value when [`shown_reply_value`]
/// allows, else its length. Shows what the EMS sent back (status, tags, intervals, which
/// profile objects), and what it left out.
fn log_reply(request: &str, reply: &Reply) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    let text = reply
        .fields
        .iter()
        .map(|(k, v)| {
            if shown_reply_value(k, v) {
                format!("{k}={v:?}")
            } else {
                format!("{k}=<{} bytes>", v.len())
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    tracing::debug!(request, reply = %reply.kind, fields = %text, "EMS reply");
}

fn received(name: &str, slot: &mut Received, pushed: Option<&(String, String)>, compressed: bool) {
    let Some((data, sum)) = pushed else { return };
    let content = if compressed {
        match blob::decode(data, blob::DEFAULT_MAX_INFLATED) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => {
                tracing::warn!(object = name, error = %e, "EMS sent an unreadable profile object");
                return;
            }
        }
    } else {
        // UNVERIFIED: whether ONNET/OFFCONF are compressed like the Z fields.
        data.clone()
    };
    tracing::debug!(
        object = name,
        checksum = %sum,
        previous_checksum = %slot.checksum,
        bytes = content.len(),
        "EMS pushed a profile object"
    );
    slot.content = Some(content);
    slot.checksum = sum.clone();
}

fn apply_pushed(reg: &mut Registration, p: &Pushed) {
    received("ZCONF", &mut reg.conf, p.conf.as_ref(), true);
    received("ZHVR", &mut reg.host_rules, p.host_rules.as_ref(), true);
    received("ZFGTIP", &mut reg.server_list, p.server_list.as_ref(), true);
    received("ONNET", &mut reg.on_net, p.on_net.as_ref(), false);
    received("OFFCONF", &mut reg.off_net, p.off_net.as_ref(), false);
}

impl Agent {
    /// `IP` and `MAC`: FortiClient reports the default-route interface. `local` (the address
    /// that reached the EMS) is the fallback when no default route is known.
    fn address(&self, local: Ipv4Addr) -> (Ipv4Addr, Mac) {
        let iface = self
            .facts
            .interfaces
            .iter()
            .find(|i| i.gateway.is_some() && !i.is_vpn)
            .or_else(|| self.facts.interfaces.iter().find(|i| i.ip == local));
        match iface {
            Some(i) => (i.ip, Mac(i.mac)),
            None => (local, Mac::default()),
        }
    }

    /// The header of one `request`, logged at debug level with the address it reports.
    fn header(
        &self,
        request: &str,
        uid: &Uid,
        local: Ipv4Addr,
        reg: Option<&Registration>,
    ) -> Header {
        let (ip, mac) = self.address(local);
        self.log_request(request, uid, reg, local, ip, mac);
        Header {
            uid: uid.clone(),
            version: self.compat.version.clone(),
            serial: reg.and_then(|r| EmsSerial::parse(&r.serial).ok()),
            ip,
            mac,
            on_net: false,
            caps: self.compat.caps,
            vdom: reg.map_or_else(|| "default".to_owned(), |r| r.vdom.clone()),
            quarantined: reg.is_some_and(|r| r.quarantined),
        }
    }

    fn uid_for(&self, reg: &Registration) -> Result<Uid, Error> {
        Uid::parse(&reg.uid).map_err(|_| Error::Store("stored endpoint UID is invalid".into()))
    }

    /// Where `uid` comes from, for the debug log: this device's own UID, a debug override, or
    /// one the EMS assigned at registration (`NEW_GUID`).
    pub fn uid_source(&self, uid: &Uid, reg: Option<&Registration>) -> &'static str {
        if reg.is_some_and(|r| r.uid != r.presented_uid(self.device_uid.as_str())) {
            "ems-assigned"
        } else if *uid == self.device_uid {
            "device"
        } else {
            "debug"
        }
    }

    /// Logs, at debug level, the identity a request presents in its header: the endpoint UID
    /// (`FCTUID`) and where it comes from, the EMS serial and VDOM it names, and the `IP` and
    /// `MAC` it reports, with the local address that reached the EMS (`local_ip`): they differ
    /// when the default route is a tunnel, and then the reported interface may have no MAC.
    fn log_request(
        &self,
        request: &str,
        uid: &Uid,
        reg: Option<&Registration>,
        local: Ipv4Addr,
        ip: Ipv4Addr,
        mac: Mac,
    ) {
        tracing::debug!(
            request,
            uid = %uid,
            uid_source = self.uid_source(uid, reg),
            device_uid = %self.device_uid,
            ems_serial = reg.map_or("none", |r| r.serial.as_str()),
            vdom = reg.map_or("default", |r| r.vdom.as_str()),
            quarantined = reg.is_some_and(|r| r.quarantined),
            ip = %ip,
            mac = %mac,
            local_ip = %local,
            version = %self.compat.version,
            caps = self.compat.caps,
            "EMS request"
        );
    }

    /// This device's registration with the connection's server, whatever UID it presented.
    pub fn own_registration(&self, conn: &Connection) -> Result<Option<Registration>, Error> {
        let r = self.store.load(&server_key(conn.server()))?;
        if r.as_ref()
            .is_some_and(|r| !r.made_by(self.device_uid.as_str()))
        {
            tracing::warn!(ems = %conn.server(), "the stored EMS registration was made by another device; not using it");
            return Ok(None);
        }
        Ok(r)
    }

    /// The registration for the connection's server, if this device made it under the UID
    /// this agent presents.
    pub fn registration(&self, conn: &Connection) -> Result<Option<Registration>, Error> {
        Ok(self
            .own_registration(conn)?
            .filter(|r| r.presented_uid(self.device_uid.as_str()) == self.uid.as_str()))
    }

    /// This device's registration with the connection's server made under another UID than
    /// this agent presents (a debug `UID` override was set, changed or removed since). It is
    /// neither used nor replaced: registering again would leave its record behind on the EMS.
    pub fn other_uid_registration(&self, conn: &Connection) -> Result<Option<Registration>, Error> {
        Ok(self
            .own_registration(conn)?
            .filter(|r| r.presented_uid(self.device_uid.as_str()) != self.uid.as_str()))
    }

    /// PROBE: checks that the server is an EMS and reads its serial. Registers nothing.
    pub async fn probe(&self, conn: &Connection) -> Result<ProbeReply, Error> {
        let reply = conn
            .exchange(|ip| {
                message::encode(
                    &self.header("probe", &self.uid, ip, None),
                    Kind::Probe,
                    &message::probe(),
                )
            })
            .await?;
        log_reply("probe", &reply);
        let p = ProbeReply::from_reply(&reply)?;
        log_notes("probe", &p.notes);
        Ok(p)
    }

    /// PROBE then REGISTER. Creates a device record on the server: call only when the user or
    /// the profile asked for it.
    pub async fn register(
        &self,
        conn: &Connection,
        key: Option<&str>,
    ) -> Result<Registration, Error> {
        if self.other_uid_registration(conn)?.is_some() {
            return Err(Error::OtherUid);
        }
        let probe = self.probe(conn).await?;
        let sysinfo = report::full(&self.facts, &self.compat, None)?;
        let sysinfo = crate::debug_override::apply(sysinfo, &self.overrides);
        log_sysinfo("register", &sysinfo);
        let body = message::register(&sysinfo, key)?;
        let reply = conn
            .exchange(|ip| {
                message::encode(
                    &self.header("register", &self.uid, ip, None),
                    Kind::Register,
                    &body,
                )
            })
            .await?;
        log_reply("register", &reply);
        let rr = RegisterReply::from_reply(&reply)?;
        tracing::debug!(
            rules_field_present = reply.fields.get("ZHVR").is_some(),
            rules_field_populated = rr.pushed.host_rules.is_some(),
            "EMS registration policy fields"
        );
        log_notes("register", &rr.notes);
        log_cert_revoke("register", &reply);
        let r = match rr.outcome {
            Ok(r) => r,
            Err(status) => {
                let detail = rr.message.map(|m| format!(" ({m})")).unwrap_or_default();
                let reason = format!("{status}{detail}");
                return Err(if status == RegStatus::KeyMismatch {
                    Error::KeyRefused(reason)
                } else {
                    Error::Refused(reason)
                });
            }
        };
        if r.serial != probe.serial {
            return Err(Error::Protocol(
                "server serial changed between probe and register".into(),
            ));
        }
        let uid = match rr.new_uid.as_deref().map(Uid::parse) {
            Some(Ok(u)) => {
                tracing::info!("EMS assigned a new endpoint UID for this server");
                tracing::debug!(uid = %u, presented = %self.uid, "EMS-assigned endpoint UID");
                u
            }
            Some(Err(_)) => return Err(Error::Protocol("NEW_GUID is not a UID".into())),
            None => self.uid.clone(),
        };
        let mut reg = Registration {
            server: server_key(conn.server()),
            uid: uid.to_string(),
            device_uid: Some(self.device_uid.to_string()),
            debug_uid: (self.uid != self.device_uid).then(|| self.uid.to_string()),
            serial: r.serial.to_string(),
            host: r.host,
            tenant: None,
            vdom: if r.vdom.is_empty() {
                "default".into()
            } else {
                r.vdom
            },
            ka_interval: r.mini_ka.filter(|s| *s > 0).unwrap_or(60),
            full_ka_interval: r.full_ka.filter(|s| *s > 0).unwrap_or(43_230),
            tags: String::new(),
            rules_sent: String::new(),
            quarantined: false,
            conf: Received::default(),
            host_rules: Received::default(),
            server_list: Received::default(),
            on_net: Received::default(),
            off_net: Received::default(),
            install_uid: self.compat.install_uid.clone(),
            registered_at: unix_now(),
            last_keepalive: None,
        };
        apply_pushed(&mut reg, &rr.pushed);
        self.store.save(&reg)?;
        Ok(reg)
    }

    /// The existing registration for this server, or a new one.
    pub async fn ensure(
        &self,
        conn: &Connection,
        key: Option<&str>,
    ) -> Result<Registration, Error> {
        match self.registration(conn)? {
            Some(r) => Ok(r),
            None => self.register(conn, key).await,
        }
    }

    /// One keepalive. `full` sends the full SYSINFO.
    pub async fn keepalive(&self, conn: &Connection, full: bool) -> Result<Keepalive, Error> {
        let mut reg = self.registration(conn)?.ok_or(Error::NotRegistered)?;
        let uid = self.uid_for(&reg)?;
        let sysinfo = if full {
            report::full(&self.facts, &self.compat, Some(&reg))?
        } else {
            report::mini(&self.facts, Some(&reg))?
        };
        let sysinfo = crate::debug_override::apply(sysinfo, &self.overrides);
        log_sysinfo(
            if full {
                "keepalive (full)"
            } else {
                "keepalive"
            },
            &sysinfo,
        );
        let body = message::keepalive(&sysinfo, &User::default())?;
        let reply = conn
            .exchange(|ip| {
                message::encode(
                    &self.header(
                        if full {
                            "keepalive (full)"
                        } else {
                            "keepalive"
                        },
                        &uid,
                        ip,
                        Some(&reg),
                    ),
                    Kind::Keepalive,
                    &body,
                )
            })
            .await?;
        log_reply("keepalive", &reply);
        let ka = KeepaliveReply::from_reply(&reply)?;
        log_notes("keepalive", &ka.notes);
        log_cert_revoke("keepalive", &reply);
        if !ka.keep {
            self.store.remove(&reg.server)?;
            return Ok(Keepalive::Dropped);
        }
        if let Some(sn) = &ka.serial {
            if sn.as_str() != reg.serial {
                return Err(Error::Protocol(
                    "keepalive reply names another server".into(),
                ));
            }
        }
        if let Some(t) = &ka.tags {
            reg.tags = t.to_string();
        }
        if let Some(t) = ka.tenant {
            reg.tenant = Some(t.as_str().to_owned());
        }
        if let Some(i) = ka.interval.filter(|i| *i > 0) {
            reg.ka_interval = i;
        }
        if ka.quarantine.is_some() {
            reg.quarantined = true;
        } else if ka.unquarantined {
            reg.quarantined = false;
        }
        apply_pushed(&mut reg, &ka.pushed);
        reg.last_keepalive = Some(unix_now());
        self.store.save(&reg)?;
        tracing::debug!(
            full,
            tags = %reg.tags,
            rules_stored = reg.host_rules.content.is_some(),
            rules_checksum = %reg.host_rules.checksum,
            rules_sent = %reg.rules_sent,
            ka_interval = reg.ka_interval,
            quarantined = reg.quarantined,
            renew = ka.renew,
            "EMS registration after keepalive"
        );
        Ok(Keepalive::Kept {
            tags: reg.tags,
            renew: ka.renew,
        })
    }

    /// Reports host-verification results (`RULES`) in an `X-FCCK-TAG` and stores the tags the
    /// server returns.
    pub async fn report_rules(&self, conn: &Connection, rules: &Bits) -> Result<String, Error> {
        let mut reg = self.registration(conn)?.ok_or(Error::NotRegistered)?;
        let uid = self.uid_for(&reg)?;
        let serial = EmsSerial::parse(&reg.serial)
            .map_err(|_| Error::Store("stored serial is invalid".into()))?;
        let nwifs = fortino_proto_ems::sysinfo::nwifs(&report::interfaces(&self.facts));
        tracing::debug!(rules = %rules, nwifs = %nwifs, "EMS host-verification report");
        let reply = conn
            .exchange(|local| {
                let (ip, mac) = self.address(local);
                self.log_request("tag", &uid, Some(&reg), local, ip, mac);
                message::encode_tag(&TagRequest {
                    uid: uid.clone(),
                    version: self.compat.version.clone(),
                    serial: serial.clone(),
                    vdom: reg.vdom.clone(),
                    ip,
                    mac,
                    nwifs: nwifs.clone(),
                    rules: rules.to_string(),
                    caps: self.compat.caps,
                })
            })
            .await?;
        log_reply("tag", &reply);
        let t = TagReply::from_reply(&reply)?;
        log_notes("tag", &t.notes);
        log_cert_revoke("tag", &reply);
        if let Some(e) = t.error {
            return Err(Error::Refused(e));
        }
        if let Some(tags) = t.tags {
            reg.tags = tags.to_string();
        }
        reg.rules_sent = rules.to_string();
        self.store.save(&reg)?;
        Ok(reg.tags)
    }

    /// Evaluates the stored host-verification rules and reports them if the result changed.
    /// Returns the tags after the report, or `None` when nothing needed sending.
    pub async fn check_host(&self, conn: &Connection) -> Result<Option<String>, Error> {
        let reg = self.registration(conn)?.ok_or(Error::NotRegistered)?;
        let Some(xml) = reg.host_rules.content.as_deref() else {
            tracing::debug!(
                "no host-verification rules (ZHVR) from this EMS yet: nothing to report, so no compliance tag can be earned"
            );
            return Ok(None);
        };
        let rules =
            fortino_proto_ems::hv::parse(xml).map_err(|e| Error::Protocol(e.to_string()))?;
        let facts = crate::debug_override::host_facts(&self.facts, &self.overrides);
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                rules = rules.rules.len(),
                tags = ?rules.tags,
                os_version = %facts.os_version,
                "EMS host-verification rules"
            );
            for r in &rules.rules {
                let features: Vec<&str> = r.criteria.iter().map(|c| c.feature.as_str()).collect();
                tracing::debug!(
                    rule = %r.name,
                    flag = r.flag,
                    os = %r.os,
                    features = ?features,
                    tag = ?r.tag,
                    matched = crate::hostcheck::rule_matches(r, &facts),
                    "EMS host-verification rule"
                );
            }
        }
        let bits = crate::hostcheck::evaluate(&rules, &facts);
        if bits.to_string() == reg.rules_sent {
            tracing::debug!(rules = %bits, tags = %reg.tags, "host-verification result unchanged; not reported again");
            return Ok(None);
        }
        self.report_rules(conn, &bits).await.map(Some)
    }

    /// Deregisters and removes the local registration. Refused while quarantined.
    pub async fn deregister(&self, conn: &Connection) -> Result<(), Error> {
        let reg = self.registration(conn)?.ok_or(Error::NotRegistered)?;
        self.deregister_record(conn, &reg).await
    }

    /// Deregisters `reg` under the UID the EMS knows it by, whatever UID this agent presents,
    /// and removes it locally once the EMS has let it go. Refused while quarantined.
    pub async fn deregister_record(
        &self,
        conn: &Connection,
        reg: &Registration,
    ) -> Result<(), Error> {
        if reg.quarantined {
            return Err(Error::Refused("the EMS has quarantined this device".into()));
        }
        let uid = self.uid_for(reg)?;
        let body = message::deregister(&self.facts.hostname, &uid)?;
        let reply = conn
            .exchange(|ip| {
                message::encode(
                    &self.header("deregister", &uid, ip, Some(reg)),
                    Kind::Keepalive,
                    &body,
                )
            })
            .await?;
        log_reply("deregister", &reply);
        let ka = KeepaliveReply::from_reply(&reply)?;
        if ka.keep {
            return Err(Error::Refused("the EMS kept the registration".into()));
        }
        self.store.remove(&reg.server)?;
        Ok(())
    }

    /// The identity a gateway owned by this EMS gets on SSL VPN requests (`FSV_EMS_SN` and the
    /// tenant header). `None` unless registered to this server.
    pub fn gateway_identity(
        &self,
        conn: &Connection,
    ) -> Result<Option<(EmsSerial, Tenant)>, Error> {
        let Some(reg) = self.registration(conn)? else {
            return Ok(None);
        };
        let serial = EmsSerial::parse(&reg.serial)
            .map_err(|_| Error::Store("stored serial is invalid".into()))?;
        let tenant = reg
            .tenant
            .as_deref()
            .and_then(|t| Tenant::parse(t).ok())
            .unwrap_or_else(Tenant::on_premises);
        Ok(Some((serial, tenant)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const THIS: &str = "0A1B2C3D4E5F60718293A4B5C6D7E8F9";
    const OTHER: &str = "277963E3DEAC437E9BB2B91DE1C49AFE";

    const DEBUG: &str = "5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A";

    fn record(device: Option<&str>, debug: Option<&str>) -> Registration {
        Registration {
            server: "ems.test:8013".into(),
            install_uid: None,
            uid: debug.unwrap_or(THIS).into(),
            device_uid: device.map(str::to_owned),
            debug_uid: debug.map(str::to_owned),
            serial: "FCTEMS0000000001".into(),
            host: "ems.test".into(),
            tenant: None,
            vdom: "default".into(),
            ka_interval: 60,
            full_ka_interval: 600,
            tags: String::new(),
            rules_sent: String::new(),
            quarantined: false,
            conf: Received::default(),
            host_rules: Received::default(),
            server_list: Received::default(),
            on_net: Received::default(),
            off_net: Received::default(),
            registered_at: 1,
            last_keepalive: None,
        }
    }

    /// An agent of device `THIS` presenting `uid`.
    fn agent(dir: &std::path::Path, uid: &str) -> Agent {
        Agent {
            compat: Compat::default(),
            facts: Facts::default(),
            uid: Uid::parse(uid).unwrap(),
            device_uid: Uid::parse(THIS).unwrap(),
            store: Store::open(dir).unwrap(),
            overrides: Default::default(),
        }
    }

    fn conn() -> Connection {
        Connection::new(
            "ems.test:8013".parse().unwrap(),
            &fortino_tls::Trust::Pinned(vec![[0; 32]]),
        )
        .unwrap()
    }

    /// A registration this device didn't make (a state directory copied from another Mac, or
    /// one made under another `[ems] uid`) is not used: its serial would claim a registration
    /// this device doesn't have, and its keepalives would keep another Mac's record alive.
    #[test]
    fn a_registration_from_another_device_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let agent = agent(dir.path(), THIS);
        for (device, used) in [(Some(OTHER), false), (Some(THIS), true), (None, true)] {
            agent.store.save(&record(device, None)).unwrap();
            assert_eq!(
                agent.registration(&conn()).unwrap().is_some(),
                used,
                "{device:?}"
            );
            assert!(agent.other_uid_registration(&conn()).unwrap().is_none());
        }
    }

    /// A registration this device made under another UID than it presents now (a debug UID
    /// set, changed or removed since) is neither used nor replaced.
    #[test]
    fn a_registration_under_another_uid_is_held_apart() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            // (made under, presented now, usable)
            (None, THIS, true),
            (Some(DEBUG), DEBUG, true),
            (None, DEBUG, false),
            (Some(DEBUG), THIS, false),
            (Some(DEBUG), OTHER, false),
        ];
        for (debug, now, usable) in cases {
            let agent = agent(dir.path(), now);
            agent.store.save(&record(Some(THIS), debug)).unwrap();
            assert_eq!(
                agent.registration(&conn()).unwrap().is_some(),
                usable,
                "{debug:?} -> {now}"
            );
            assert_eq!(
                agent.other_uid_registration(&conn()).unwrap().is_some(),
                !usable,
                "{debug:?} -> {now}"
            );
        }
    }

    /// The debug reply log shows short status values, never pushed objects or credentials.
    #[test]
    fn reply_values_shown_in_the_debug_log() {
        assert!(shown_reply_value("REG", "0"));
        assert!(shown_reply_value("TAG", "0101"));
        assert!(shown_reply_value("TENANT", &"0".repeat(32)));
        assert!(!shown_reply_value("ZHVR", "x"));
        assert!(!shown_reply_value("ONNET", "x"));
        assert!(!shown_reply_value("CERT_REVOKE", "1"));
        assert!(!shown_reply_value("SOME_TOKEN", "x"));
        assert!(shown_reply_value("REG", &"r".repeat(76)));
        assert!(shown_reply_value("WF_PAGE_URL", &"u".repeat(84)));
        assert!(!shown_reply_value("WF_PAGE_URL", &"u".repeat(257)));
    }

    /// The debug log names where the presented UID comes from.
    #[test]
    fn uid_sources() {
        let dir = tempfile::tempdir().unwrap();
        let mac = agent(dir.path(), THIS);
        let this = Uid::parse(THIS).unwrap();
        let debug = Uid::parse(DEBUG).unwrap();
        assert_eq!(mac.uid_source(&this, None), "device");
        assert_eq!(mac.uid_source(&debug, None), "debug");
        assert_eq!(
            mac.uid_source(&this, Some(&record(Some(THIS), None))),
            "device"
        );
        let mut assigned = record(Some(THIS), None);
        assigned.uid = OTHER.into();
        let other = Uid::parse(OTHER).unwrap();
        assert_eq!(mac.uid_source(&other, Some(&assigned)), "ems-assigned");
    }

    /// Registering while a registration under another UID exists fails before anything is
    /// sent, and leaves that record in place.
    #[tokio::test]
    async fn registering_over_another_uid_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let agent = agent(dir.path(), DEBUG);
        agent.store.save(&record(Some(THIS), None)).unwrap();
        assert!(matches!(
            agent.register(&conn(), None).await,
            Err(Error::OtherUid)
        ));
        assert!(agent.own_registration(&conn()).unwrap().is_some());
    }
}
