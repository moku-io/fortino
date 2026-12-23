//! Human-readable output.

use std::time::{SystemTime, UNIX_EPOCH};

use fortino_config::import::Preview;
use fortino_config::{
    CredentialMode, DEFAULT_EMS_PORT, IpsecSpec, Profile, ProfileSpec, WireGuardSpec,
};
use fortino_core::proto::{State, Status};

pub fn profile_table(ps: &[Profile]) {
    println!(
        "{:<24} {:<32} {:<8} {:<9} EMS",
        "NAME", "GATEWAY", "SCOPE", "SIGN-IN"
    );
    for p in ps {
        let e = &p.spec.endpoint;
        let gw = match &e.realm {
            Some(r) => format!("{}:{}/{r}", e.host, e.port),
            None => format!("{}:{}", e.host, e.port),
        };
        let scope = match p.spec.ip_policy {
            fortino_config::IpPolicy::SplitIpv4 => "split",
            fortino_config::IpPolicy::FullIpv4 => "full",
        };
        let auth = match p.spec.credential_mode {
            CredentialMode::Password => "password",
            CredentialMode::Saml => "sso",
        };
        let ems = e
            .ems
            .as_ref()
            .map_or_else(|| "-".into(), ToString::to_string);
        let ems = if p.spec.wireguard.is_some() {
            "(WireGuard)".into()
        } else if p.spec.ipsec.is_some() {
            "(IPsec)".into()
        } else {
            ems
        };
        println!(
            "{:<24} {:<32} {:<8} {auth:<9} {ems}",
            p.spec.name, gw, scope
        );
    }
}

pub fn profile_details(p: &Profile) {
    let s = &p.spec;
    let e = &s.endpoint;
    println!("Name:        {}", s.name);
    println!("ID:          {}", p.id);
    println!("Revision:    {}", p.revision);
    if let Some(d) = &s.description {
        println!("Description: {d}");
    }
    if let Some(wg) = &s.wireguard {
        wireguard_details(s, wg);
        return;
    }
    if let Some(x) = &s.ipsec {
        ipsec_details(s, x);
        return;
    }
    println!("Gateway:     {}:{}", e.host, e.port);
    println!("Realm:       {}", e.realm.as_deref().unwrap_or("-"));
    match &e.ems {
        Some(x) => println!("EMS server:  {x}"),
        None => println!(
            "EMS server:  not set (set with: fortino profile edit {:?} --ems-server HOST[:PORT], default port {DEFAULT_EMS_PORT})",
            s.name
        ),
    }
    println!("Sign-in:     {}", s.credential_mode.describe());
    if s.credential_mode == CredentialMode::Password {
        println!(
            "Username:    {}",
            s.username_hint.as_deref().unwrap_or("(ask)")
        );
    }
    println!("Scope:       {}", scope(s));
    println!("DNS:         {}", s.dns_mode.describe());
    println!("Trust:       {} (strict certificate checks)", s.trust_id);
}

fn wireguard_details(s: &ProfileSpec, wg: &WireGuardSpec) {
    let list = |v: Vec<String>| {
        if v.is_empty() {
            "-".to_owned()
        } else {
            v.join(", ")
        }
    };
    println!("Type:        WireGuard");
    println!("Peer:        {}:{}", s.endpoint.host, s.endpoint.port);
    println!("Peer key:    {}", wg.peer_public_key);
    println!(
        "Public key:  {} (this device)",
        s.username_hint.as_deref().unwrap_or("-")
    );
    println!("Address:     {}", wg.address);
    println!(
        "Allowed IPs: {}",
        list(wg.allowed_ips.iter().map(ToString::to_string).collect())
    );
    println!(
        "DNS servers: {}",
        list(wg.dns_servers.iter().map(ToString::to_string).collect())
    );
    println!("DNS domains: {}", list(wg.dns_domains.clone()));
    if let Some(k) = wg.persistent_keepalive {
        println!("Keepalive:   every {k}s");
    }
    if let Some(m) = wg.mtu {
        println!("MTU:         {m}");
    }
    println!(
        "Scope:       {}",
        match s.ip_policy {
            fortino_config::IpPolicy::SplitIpv4 => "split IPv4 (allowed IPs only)",
            fortino_config::IpPolicy::FullIpv4 => "full IPv4 (IPv6 blocked while connected)",
        }
    );
    println!("DNS:         {}", s.dns_mode.describe());
}

/// What a profile sends to the VPN, naming its own networks when it has any.
pub fn scope(s: &ProfileSpec) -> String {
    if s.routes.is_empty() {
        return match s.ip_policy {
            fortino_config::IpPolicy::SplitIpv4 => "split IPv4 (gateway routes only)".to_owned(),
            p => p.describe().to_owned(),
        };
    }
    let nets: Vec<String> = s.routes.iter().map(ToString::to_string).collect();
    format!("split IPv4 ({})", nets.join(", "))
}

fn ipsec_details(s: &ProfileSpec, x: &IpsecSpec) {
    use fortino_config::ipsec::{cipher_name, prf_name};
    let list = |v: Vec<String>| {
        if v.is_empty() {
            "-".to_owned()
        } else {
            v.join(", ")
        }
    };
    println!("Type:        IPsec (IKEv2, preshared key)");
    println!("Gateway:     {}:{}", s.endpoint.host, s.endpoint.port);
    println!(
        "Username:    {}",
        s.username_hint
            .as_deref()
            .unwrap_or(if x.eap { "(ask)" } else { "-" })
    );
    println!(
        "User auth:   {}",
        if x.eap {
            "EAP (MS-CHAPv2)"
        } else {
            "preshared key only"
        }
    );
    if let Some(id) = &x.local_id {
        println!("Local ID:    {id}");
    }
    if let Some(id) = &x.peer_id {
        println!("Peer ID:     {id}");
    }
    println!(
        "IKE:         {}; DH {}",
        list(
            x.ike_proposals
                .iter()
                .map(|p| format!("{}/{}", cipher_name(p.cipher), prf_name(p.prf)))
                .collect()
        ),
        list(x.dh_groups.iter().map(|g| g.id().to_string()).collect())
    );
    println!(
        "ESP:         {}{}",
        list(
            x.esp_proposals
                .iter()
                .map(|p| cipher_name(p.cipher).to_owned())
                .collect()
        ),
        if x.pfs_groups.is_empty() {
            String::new()
        } else {
            format!(
                "; PFS DH {}",
                list(x.pfs_groups.iter().map(|g| g.id().to_string()).collect())
            )
        }
    );
    println!(
        "Networks:    {}",
        list(x.remote_networks.iter().map(ToString::to_string).collect())
    );
    if let Some(d) = x.dpd_interval {
        println!("Liveness:    every {d}s");
    }
    println!(
        "Lifetimes:   IKE {}s, ESP {}s",
        x.ike_lifetime, x.child_lifetime
    );
    println!(
        "Scope:       {}",
        match s.ip_policy {
            _ if !s.routes.is_empty() => scope(s),
            fortino_config::IpPolicy::SplitIpv4 => "split IPv4 (the networks above)".into(),
            fortino_config::IpPolicy::FullIpv4 => "full IPv4 (IPv6 blocked while connected)".into(),
        }
    );
    println!("DNS:         {}", s.dns_mode.describe());
    println!("Preshared key: see fortino psk status {:?}", s.name);
}

fn duration(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

pub fn status(s: &Status) {
    let label = match s.state {
        State::InUse => "VPN in use",
        other => other.as_str(),
    };
    println!("State:      {label}");
    if let Some(n) = &s.profile_name {
        match &s.gateway {
            Some(g) => println!("Profile:    {n} ({g})"),
            None => println!("Profile:    {n}"),
        }
    }
    if let Some(p) = s.ip_policy {
        println!("Scope:      {}", p.describe());
    }
    if let Some(i) = &s.interface {
        println!("Interface:  {i}");
    }
    if let Some(a) = &s.assigned_ip {
        println!("Address:    {a}");
    }
    if let Some(t) = s.connected_since {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(t, |d| d.as_secs());
        println!("Connected:  {}", duration(now.saturating_sub(t)));
    }
    if let Some(c) = &s.challenge {
        println!("Waiting for: {} ({}s left)", c.prompt, c.expires_in_secs);
        if let Some(sso) = &c.saml {
            println!("Sign in at:  {}", sso.url);
        }
    }
    if let Some(r) = &s.last_result
        && s.state == State::Idle
    {
        match r.code {
            Some(code) => println!("Last error: {} ({code})", r.message),
            None => println!("Last:       {}", r.message),
        }
    }
}

pub fn import_preview(p: &Preview) {
    for e in &p.entries {
        let status = if e.blocked.is_some() {
            "blocked"
        } else if e.skipped.is_some() {
            "skipped"
        } else {
            "eligible"
        };
        let ep = &e.spec.endpoint;
        println!(
            "{status:<9} #{:<3} {:<24} {}:{}{}",
            e.ordinal,
            e.spec.name,
            ep.host,
            ep.port,
            ep.realm
                .as_ref()
                .map(|r| format!("/{r}"))
                .unwrap_or_default()
        );
        if let Some(r) = e.blocked.as_ref().or(e.skipped.as_ref()) {
            println!("          reason: {r}");
        }
        for w in &e.warnings {
            println!("          warning: {w}");
        }
        for o in &e.omitted {
            println!("          omitted: {o}");
        }
    }
    for r in &p.rejected {
        println!("rejected  #{:<3} {r}", r.ordinal);
    }
    if p.excluded_ipsec > 0 {
        println!("{} IPsec connection(s) excluded", p.excluded_ipsec);
    }
    for n in &p.notes {
        println!("note: {n}");
    }
}
