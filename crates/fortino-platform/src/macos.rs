//! macOS [`NetPlatform`] built on the system tools `route`, `netstat` and `scutil`.
//!
//! **Status: unverified on a live tunnel.** The command lines below have been checked only by
//! unit tests and, for the read-only route lookup, against this Mac's output. Applying them
//! needs root and must be validated on a disposable host (milestone 3) before any release.
//!
//! - Routes: `route -n add -net CIDR -interface IF`, gateway pins as `-host IP GW`. Revert
//!   compares the installed route with ours before deleting it, so a route that the user or a
//!   network change replaced in the meantime is left alone.
//! - DNS: one SystemConfiguration dynamic-store key per change under
//!   `State:/Network/Service/org.fortino.*/DNS` (`ServerAddresses`,
//!   `SupplementalMatchDomains`). Revert removes only that key.
//! - IPv6 block: reject routes for `::/1` and `8000::/1`, which win over any default route
//!   without replacing it, so programs get "unreachable" at once and use IPv4. pf isn't used:
//!   other security software replaces its main ruleset, which silently drops the block.
//!   More specific routes still apply: the local network (on-link and site prefixes,
//!   link-local, multicast) keeps IPv6.
//!   UNVERIFIED: a program that binds its sockets to one interface may still reach that
//!   interface's own default route. The same holds for the IPv4 full tunnel.
//!
//! PPP creates its own interface and address, so [`NetPlatform::create_tun`] is unsupported.

use std::io;
use std::net::IpAddr;
use std::process::{Command, Stdio};

use crate::{
    IpNet, NetChange, NetPlatform, PlatformError, Result, Route, RouteVia, TunDevice, Undo,
};

/// The two halves of the IPv6 address space, rejected while IPv6 is blocked.
const IPV6_HALVES: [&str; 2] = ["::/1", "8000::/1"];
/// pf anchor earlier versions kept the IPv6 block in; only their journals still name it.
pub const PF_ANCHOR: &str = "com.apple/250.Fortino";
/// Why full-tunnel DNS is refused, and what the user can do about it.
const FULL_TUNNEL_DNS: &str = "Full IPv4 with the gateway's DNS servers isn't supported on macOS yet; set this profile's DNS to this Mac's DNS";
/// Dynamic-store key prefix for resolver entries.
pub const DNS_KEY_PREFIX: &str = "State:/Network/Service/org.fortino";

/// Result of one command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    /// Exit status was zero.
    pub ok: bool,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// Runs system tools. Replaced in tests.
pub trait Runner: Send {
    /// Runs `program` with `args`, feeding `stdin` if given.
    fn run(&mut self, program: &str, args: &[String], stdin: Option<&str>)
    -> io::Result<CmdOutput>;
}

/// Runs real commands with a minimal environment.
#[derive(Debug, Default)]
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        stdin: Option<&str>,
    ) -> io::Result<CmdOutput> {
        use std::io::Write;
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        if let (Some(input), Some(mut w)) = (stdin, child.stdin.take()) {
            w.write_all(input.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        Ok(CmdOutput {
            ok: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

const ROUTE: &str = "/sbin/route";
const SCUTIL: &str = "/usr/sbin/scutil";
const PFCTL: &str = "/sbin/pfctl";
const NETSTAT: &str = "/usr/sbin/netstat";

/// The macOS platform.
#[derive(Debug)]
pub struct MacNet<R: Runner = SystemRunner> {
    runner: R,
}

impl MacNet<SystemRunner> {
    /// Uses the real system tools.
    pub fn system() -> Self {
        Self {
            runner: SystemRunner,
        }
    }
}

impl<R: Runner> MacNet<R> {
    /// Uses `runner` for every command.
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }

    /// The runner (for tests).
    pub fn runner(&mut self) -> &mut R {
        &mut self.runner
    }

    fn run(&mut self, program: &str, args: &[String], stdin: Option<&str>) -> Result<CmdOutput> {
        let out = self
            .runner
            .run(program, args, stdin)
            .map_err(|e| PlatformError::io(program.to_owned(), e))?;
        Ok(out)
    }

    fn must(&mut self, program: &str, args: &[String], stdin: Option<&str>) -> Result<()> {
        let out = self.run(program, args, stdin)?;
        if out.ok {
            Ok(())
        } else {
            Err(PlatformError::Other(format!(
                "{program} {} failed: {}",
                args.first().map(String::as_str).unwrap_or(""),
                out.stderr.trim()
            )))
        }
    }

    fn ipv6_table(&mut self) -> Result<String> {
        let out = self.run(NETSTAT, &[s("-rn"), s("-f"), s("inet6")], None)?;
        if out.ok {
            Ok(out.stdout)
        } else {
            Err(PlatformError::Other(format!(
                "{NETSTAT} failed: {}",
                out.stderr.trim()
            )))
        }
    }

    /// Adds the reject routes. A route to the same half that isn't ours belongs to another VPN
    /// carrying IPv6: it is left alone and the block refused.
    fn block_ipv6(&mut self) -> Result<()> {
        let before = self.ipv6_table()?;
        if IPV6_HALVES
            .iter()
            .any(|h| half_route(&before, h) == Some(false))
        {
            return Err(PlatformError::Other(
                "another VPN is routing IPv6, so it can't be blocked; disconnect that VPN first"
                    .into(),
            ));
        }
        for half in IPV6_HALVES {
            if half_route(&before, half).is_none() {
                self.must(ROUTE, &reject_args("add", half), None)?;
            }
        }
        // Read the table back: never report a block that isn't there.
        let after = self.ipv6_table()?;
        if IPV6_HALVES
            .iter()
            .all(|h| half_route(&after, h) == Some(true))
        {
            Ok(())
        } else {
            Err(PlatformError::Other("IPv6 could not be blocked".into()))
        }
    }

    /// Removes the reject routes that are still ours.
    fn unblock_ipv6(&mut self) -> Result<()> {
        let table = self.ipv6_table()?;
        for half in IPV6_HALVES {
            if half_route(&table, half) != Some(true) {
                continue;
            }
            let out = self.run(ROUTE, &reject_args("delete", half), None)?;
            if !out.ok && !out.stderr.contains("not in table") {
                return Err(PlatformError::Other(format!(
                    "{ROUTE} delete failed: {}",
                    out.stderr.trim()
                )));
            }
        }
        Ok(())
    }

    fn pf_enabled(&mut self) -> Result<bool> {
        let out = self.run(PFCTL, &["-s".into(), "info".into()], None)?;
        Ok(out
            .stdout
            .lines()
            .chain(out.stderr.lines())
            .any(|l| l.trim_start().starts_with("Status: Enabled")))
    }
}

fn s(x: impl ToString) -> String {
    x.to_string()
}

fn dest_args(dest: &IpNet) -> Vec<String> {
    if dest.prefix == if dest.is_ipv4() { 32 } else { 128 } {
        vec![s("-host"), s(dest.addr)]
    } else {
        vec![s("-net"), s(dest)]
    }
}

/// `route add` arguments for a route.
pub fn route_add_args(r: &Route) -> Vec<String> {
    let mut a = vec![s("-n"), s("add")];
    a.extend(dest_args(&r.dest));
    match &r.via {
        RouteVia::Interface(i) => {
            a.push(s("-interface"));
            a.push(i.clone());
        }
        RouteVia::Gateway { gateway, .. } => a.push(s(gateway)),
    }
    a
}

/// `route delete` arguments for a route.
pub fn route_delete_args(r: &Route) -> Vec<String> {
    let mut a = vec![s("-n"), s("delete")];
    a.extend(dest_args(&r.dest));
    if let RouteVia::Interface(i) = &r.via {
        a.push(s("-interface"));
        a.push(i.clone());
    }
    a
}

/// Parses `route -n get` output into the destination it matched and the next hop.
pub fn parse_route_get(out: &str) -> Option<(String, RouteVia)> {
    let mut dest = None;
    let mut gateway = None;
    let mut ifname = None;
    for line in out.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim().to_owned();
        match k.trim() {
            "destination" => dest = Some(v),
            "gateway" => gateway = Some(v),
            "interface" => ifname = Some(v),
            _ => {}
        }
    }
    let via = match (gateway.and_then(|g| g.parse::<IpAddr>().ok()), ifname) {
        (Some(gateway), ifname) => RouteVia::Gateway { gateway, ifname },
        (None, Some(i)) => RouteVia::Interface(i),
        (None, None) => return None,
    };
    Some((dest?, via))
}

/// Whether `netstat -rn` output lists a host route to `addr` via `gateway`.
fn pinned(table: &str, addr: IpAddr, gateway: IpAddr) -> bool {
    let (a, g) = (addr.to_string(), gateway.to_string());
    table.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 3 && f[0] == a && f[1] == g && f[2].contains('H') && f[2].contains('G')
    })
}

/// `route` arguments that add or delete the reject route for one half of IPv6.
fn reject_args(verb: &str, half: &str) -> Vec<String> {
    ["-n", verb, "-inet6", half, "::1", "-reject"]
        .map(s)
        .to_vec()
}

/// The route to exactly `half` in `netstat -rn -f inet6` output: `None` without one, else
/// whether it is our reject route (next hop loopback, flag `R`).
fn half_route(table: &str, half: &str) -> Option<bool> {
    table.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let (dest, gateway, flags) = (f.next()?, f.next()?, f.next()?);
        (dest == half).then(|| gateway == "::1" && flags.contains('R'))
    })
}

/// The address to look a route up by: one inside it. route(8) reads a bare network address
/// whose host part is zero as a classful network, so `route get 172.16.0.0` doesn't find
/// 172.16.0.0/12, nor `0.0.0.0` the 0.0.0.0/1 half of a full tunnel.
fn probe_addr(dest: &IpNet) -> IpAddr {
    match dest.addr {
        IpAddr::V4(a) if dest.prefix < 31 => {
            IpAddr::V4(std::net::Ipv4Addr::from(u32::from(a).wrapping_add(1)))
        }
        a => a,
    }
}

fn dns_key(suffix: &str) -> String {
    format!("{DNS_KEY_PREFIX}.{suffix}/DNS")
}

/// `scutil` script that publishes a resolver entry.
pub fn scutil_set(
    key: &str,
    servers: &[IpAddr],
    match_domains: &[String],
    search: &[String],
) -> String {
    let mut out = String::from("d.init\n");
    let list = |v: Vec<String>| v.join(" ");
    out.push_str(&format!(
        "d.add ServerAddresses * {}\n",
        list(servers.iter().map(ToString::to_string).collect())
    ));
    if !match_domains.is_empty() {
        out.push_str(&format!(
            "d.add SupplementalMatchDomains * {}\n",
            list(match_domains.to_vec())
        ));
        // Without this, macOS also appends match domains to the default search list, so a
        // bare name such as `wiki` would be tried as `wiki.<vpn domain>` (seen in the VM).
        out.push_str("d.add SupplementalMatchDomainsNoSearch # 1\n");
    }
    if !search.is_empty() {
        out.push_str(&format!(
            "d.add SearchDomains * {}\n",
            list(search.to_vec())
        ));
    }
    out.push_str(&format!("set {key}\nquit\n"));
    out
}

fn safe_token(t: &str) -> bool {
    !t.is_empty()
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl<R: Runner> NetPlatform for MacNet<R> {
    fn create_tun(&mut self) -> Result<TunDevice> {
        Err(PlatformError::Unsupported(
            "PPP creates its own interface".into(),
        ))
    }

    fn prepare(&mut self, change: &NetChange) -> Result<Undo> {
        Ok(match change {
            NetChange::AddRoute(r) => Undo::DelRoute(r.clone()),
            // A dynamic-store DNS entry without match domains is ignored by macOS (verified in
            // the VM), and scutil cannot express the empty match domain. Full-tunnel DNS needs
            // the primary service's resolvers overridden and restored; until that exists it is
            // refused here, before anything is journaled or changed.
            NetChange::SetDns { .. } => {
                return Err(PlatformError::Unsupported(FULL_TUNNEL_DNS.into()));
            }
            NetChange::AddSplitDns { domain, .. } => Undo::DelSplitDns {
                domain: domain.clone(),
                previous: None,
            },
            NetChange::BlockIpv6 => Undo::DelIpv6Reject,
            NetChange::AddAddress { .. } | NetChange::SetMtu { .. } | NetChange::LinkUp { .. } => {
                return Err(PlatformError::Unsupported(
                    "PPP configures the interface itself".into(),
                ));
            }
        })
    }

    fn apply(&mut self, change: &NetChange) -> Result<()> {
        match change {
            NetChange::AddRoute(r) => self.must(ROUTE, &route_add_args(r), None),
            NetChange::SetDns { .. } => Err(PlatformError::Unsupported(FULL_TUNNEL_DNS.into())),
            NetChange::AddSplitDns { domain, servers } => {
                if !safe_token(domain) {
                    return Err(PlatformError::Other("invalid DNS domain".into()));
                }
                let key = dns_key(&format!("split.{domain}"));
                let script = scutil_set(&key, servers, std::slice::from_ref(domain), &[]);
                self.must(SCUTIL, &[], Some(&script))?;
                // scutil exits 0 even when a command fails: read the key back.
                let out = self.run(SCUTIL, &[], Some(&format!("show {key}\nquit\n")))?;
                if out.stdout.contains("ServerAddresses") {
                    Ok(())
                } else {
                    Err(PlatformError::Other(format!(
                        "the resolver for {domain} was not set"
                    )))
                }
            }
            NetChange::BlockIpv6 => self.block_ipv6(),
            NetChange::AddAddress { .. } | NetChange::SetMtu { .. } | NetChange::LinkUp { .. } => {
                Err(PlatformError::Unsupported(
                    "PPP configures the interface itself".into(),
                ))
            }
        }
    }

    fn revert(&mut self, undo: &Undo) -> Result<()> {
        match undo {
            Undo::Nothing => Ok(()),
            Undo::DelRoute(
                r @ Route {
                    via: RouteVia::Gateway { gateway, .. },
                    ..
                },
            ) if r.dest.is_host() => {
                // A gateway pin is ours while the table holds exactly that host route. A lookup
                // (`route get`) can answer with another route to the same address: the default
                // route once the pin is gone, or the local route when the address is this
                // Mac's own.
                let family = if r.dest.addr.is_ipv4() {
                    "inet"
                } else {
                    "inet6"
                };
                let table = self.run(NETSTAT, &[s("-rn"), s("-f"), s(family)], None)?;
                if !pinned(&table.stdout, r.dest.addr, *gateway) {
                    tracing::info!(route = %r.dest, "gateway pin already gone or replaced; leaving it");
                    return Ok(());
                }
                let out = self.run(ROUTE, &route_delete_args(r), None)?;
                if out.ok || out.stderr.contains("not in table") {
                    return Ok(());
                }
                Err(PlatformError::Other(format!(
                    "{ROUTE} delete failed: {}",
                    out.stderr.trim()
                )))
            }
            Undo::DelRoute(r) => {
                // Compare before undo: only delete the route if it is still ours.
                let probe = probe_addr(&r.dest);
                let out = self.run(ROUTE, &[s("-n"), s("get"), s(probe)], None)?;
                let installed = parse_route_get(&out.stdout);
                let ours = match (&installed, &r.via) {
                    (Some((d, RouteVia::Interface(i))), RouteVia::Interface(want)) => {
                        i == want && d != "default"
                    }
                    // A gateway pin is ours only if it is still the route to that address: once
                    // it is gone (after a reboot) the lookup falls through to the default route,
                    // which usually has the very same next hop.
                    (
                        Some((d, RouteVia::Gateway { gateway, .. })),
                        RouteVia::Gateway { gateway: want, .. },
                    ) => gateway == want && *d == r.dest.addr.to_string(),
                    _ => false,
                };
                if !ours {
                    tracing::info!(route = %r.dest, found = ?installed, "route already gone or replaced; leaving it");
                    return Ok(());
                }
                let out = self.run(ROUTE, &route_delete_args(r), None)?;
                if out.ok || out.stderr.contains("not in table") {
                    return Ok(());
                }
                Err(PlatformError::Other(format!(
                    "{ROUTE} delete failed: {}",
                    out.stderr.trim()
                )))
            }
            Undo::RestoreDns { previous, .. } => {
                if !previous.starts_with(DNS_KEY_PREFIX) {
                    return Err(PlatformError::Other("unexpected resolver key".into()));
                }
                self.must(SCUTIL, &[], Some(&format!("remove {previous}\nquit\n")))
            }
            Undo::DelSplitDns { domain, .. } => {
                if !safe_token(domain) {
                    return Err(PlatformError::Other("invalid DNS domain".into()));
                }
                let key = dns_key(&format!("split.{domain}"));
                self.must(SCUTIL, &[], Some(&format!("remove {key}\nquit\n")))
            }
            Undo::DelIpv6Reject => self.unblock_ipv6(),
            Undo::UnblockIpv6 | Undo::UnblockIpv6Pf { .. } => {
                self.must(PFCTL, &[s("-a"), s(PF_ANCHOR), s("-F"), s("rules")], None)?;
                // pf may be off already (it is after a reboot), and stopping it again fails
                // with "pf not enabled": then there is nothing left to undo.
                if matches!(undo, Undo::UnblockIpv6Pf { disable_pf: true }) && self.pf_enabled()? {
                    let out = self.run(PFCTL, &[s("-d")], None)?;
                    if !out.ok && !out.stderr.contains("not enabled") {
                        return Err(PlatformError::Other(format!(
                            "{PFCTL} -d failed: {}",
                            out.stderr.trim()
                        )));
                    }
                }
                Ok(())
            }
            Undo::ReleasePf { token } => {
                self.must(PFCTL, &[s("-a"), s(PF_ANCHOR), s("-F"), s("rules")], None)?;
                if let Some(t) = token {
                    // An unknown token (pf restarted, after a reboot) has nothing left to
                    // release; failing here would only block recovery.
                    let out = self.run(PFCTL, &[s("-X"), s(t)], None)?;
                    if !out.ok {
                        tracing::info!(stderr = %out.stderr.trim(), "pf reference already gone");
                    }
                }
                Ok(())
            }
            Undo::DelAddress { .. } | Undo::RestoreMtu { .. } => Ok(()),
        }
    }

    fn route_to(&mut self, dst: IpAddr) -> Result<Option<RouteVia>> {
        let out = self.run(ROUTE, &[s("-n"), s("get"), s(dst)], None)?;
        if !out.ok {
            return Ok(None);
        }
        Ok(parse_route_get(&out.stdout).map(|(_, via)| via))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// Records commands and replays canned outputs (default: success, empty output).
    #[derive(Debug, Default)]
    struct Rec {
        calls: Vec<String>,
        replies: VecDeque<CmdOutput>,
    }

    impl Runner for Rec {
        fn run(&mut self, p: &str, a: &[String], stdin: Option<&str>) -> io::Result<CmdOutput> {
            let mut line = std::iter::once(p.to_owned())
                .chain(a.iter().cloned())
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(i) = stdin {
                line.push_str(&format!(" <<< {}", i.replace('\n', "; ")));
            }
            self.calls.push(line.trim().to_owned());
            Ok(self.replies.pop_front().unwrap_or(CmdOutput {
                ok: true,
                ..Default::default()
            }))
        }
    }

    fn ok(stdout: &str) -> CmdOutput {
        CmdOutput {
            ok: true,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    const GET_EN0: &str = "   route to: 1.1.1.1\ndestination: 1.1.1.1\n    gateway: 192.168.0.1\n  interface: en0\n      flags: <UP,GATEWAY,HOST,DONE>\n";

    #[test]
    fn parses_route_get() {
        let (d, via) = parse_route_get(GET_EN0).unwrap();
        assert_eq!(d, "1.1.1.1");
        assert_eq!(
            via,
            RouteVia::Gateway {
                gateway: "192.168.0.1".parse().unwrap(),
                ifname: Some("en0".into())
            }
        );
        let ppp = "   route to: 10.1.2.3\ndestination: 10.0.0.0\n       mask: 255.0.0.0\n  interface: ppp0\n";
        assert_eq!(
            parse_route_get(ppp).unwrap().1,
            RouteVia::Interface("ppp0".into())
        );
    }

    #[test]
    fn route_commands() {
        let r = Route {
            dest: "10.0.0.0/8".parse().unwrap(),
            via: RouteVia::Interface("ppp0".into()),
        };
        assert_eq!(
            route_add_args(&r).join(" "),
            "-n add -net 10.0.0.0/8 -interface ppp0"
        );
        let pin = Route {
            dest: IpNet::host("203.0.113.10".parse().unwrap()),
            via: RouteVia::Gateway {
                gateway: "192.168.0.1".parse().unwrap(),
                ifname: Some("en0".into()),
            },
        };
        assert_eq!(
            route_add_args(&pin).join(" "),
            "-n add -host 203.0.113.10 192.168.0.1"
        );
        assert_eq!(
            route_delete_args(&pin).join(" "),
            "-n delete -host 203.0.113.10"
        );
    }

    #[test]
    fn revert_leaves_replaced_route_alone() {
        let r = Route {
            dest: "10.0.0.0/8".parse().unwrap(),
            via: RouteVia::Interface("ppp0".into()),
        };
        let mut m = MacNet::with_runner(Rec::default());
        // Now served by en0's default route: ours is gone.
        m.runner().replies.push_back(ok(
            "destination: default\n    gateway: 192.168.0.1\n  interface: en0\n",
        ));
        m.revert(&Undo::DelRoute(r.clone())).unwrap();
        assert_eq!(m.runner().calls.len(), 1);

        // Still ours: deleted.
        m.runner()
            .replies
            .push_back(ok("destination: 10.0.0.0\n  interface: ppp0\n"));
        m.revert(&Undo::DelRoute(r)).unwrap();
        assert_eq!(
            m.runner().calls.last().unwrap(),
            "/sbin/route -n delete -net 10.0.0.0/8 -interface ppp0"
        );
    }

    /// After a reboot while connected, the journal still holds the session's changes but pf is
    /// off and the gateway pin is gone. Recovery must treat both as already undone; failing
    /// would leave the service in recovery-required and refuse every connect.
    #[test]
    fn recovery_after_a_reboot_finds_nothing_left_to_undo() {
        let mut m = MacNet::with_runner(Rec::default());
        m.runner().replies.push_back(ok("")); // flush the anchor
        m.runner()
            .replies
            .push_back(ok("Status: Disabled for 0 days\n"));
        m.revert(&Undo::UnblockIpv6Pf { disable_pf: true }).unwrap();
        assert!(!m.runner().calls.iter().any(|c| c.ends_with("pfctl -d")));

        // pf is still on but something else stopped it in between: "not enabled" is fine too.
        let mut m = MacNet::with_runner(Rec::default());
        m.runner().replies.push_back(ok(""));
        m.runner()
            .replies
            .push_back(ok("Status: Enabled for 0 days\n"));
        m.runner().replies.push_back(CmdOutput {
            ok: false,
            stdout: String::new(),
            stderr: "pfctl: pf not enabled\n".into(),
        });
        m.revert(&Undo::UnblockIpv6Pf { disable_pf: true }).unwrap();

        let pin = Route {
            dest: IpNet::host("203.0.113.10".parse().unwrap()),
            via: RouteVia::Gateway {
                gateway: "192.168.0.1".parse().unwrap(),
                ifname: Some("en0".into()),
            },
        };
        let mut m = MacNet::with_runner(Rec::default());
        // The pin is gone; the default route has the same next hop.
        m.runner().replies.push_back(ok(
            "Destination        Gateway            Flags  Netif\ndefault            192.168.0.1        UGScg  en0\n",
        ));
        m.revert(&Undo::DelRoute(pin.clone())).unwrap();
        assert_eq!(m.runner().calls, ["/usr/sbin/netstat -rn -f inet"]);

        // Still installed, but removed by someone else just before the delete.
        m.runner().replies.push_back(ok(
            "default            192.168.0.1        UGScg  en0\n203.0.113.10       192.168.0.1        UGHS   en0\n",
        ));
        m.runner().replies.push_back(CmdOutput {
            ok: false,
            stdout: String::new(),
            stderr: "route: writing to routing socket: not in table\n".into(),
        });
        m.revert(&Undo::DelRoute(pin)).unwrap();
    }

    /// Full IPv4 with the gateway's resolvers needs a global DNS change macOS can't make yet:
    /// the whole plan is refused before the routes go in, so nothing is left half-applied.
    #[test]
    fn unsupported_dns_is_refused_before_any_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = crate::journal::Journaled::open(
            MacNet::with_runner(Rec::default()),
            dir.path().join("j.json"),
        )
        .unwrap();
        let route = NetChange::AddRoute(Route {
            dest: "0.0.0.0/1".parse().unwrap(),
            via: RouteVia::Interface("utun4".into()),
        });
        let dns = NetChange::SetDns {
            ifname: "utun4".into(),
            dns: crate::DnsConfig {
                servers: vec!["10.0.0.53".parse().unwrap()],
                search_domains: vec![],
            },
        };
        let e = j.apply_all(&[route, dns]).unwrap_err();
        assert!(matches!(e, PlatformError::Unsupported(_)), "{e}");
        assert!(j.platform().runner().calls.is_empty());
        assert_eq!(j.pending(), 0);
    }

    #[test]
    fn split_dns() {
        let mut m = MacNet::with_runner(Rec::default());
        let c = NetChange::AddSplitDns {
            domain: "corp.example".into(),
            servers: vec!["10.0.0.53".parse().unwrap()],
        };
        let undo = m.prepare(&c).unwrap();
        m.runner().replies.push_back(ok(""));
        m.runner()
            .replies
            .push_back(ok("<dictionary> {\n  ServerAddresses : <array> {\n"));
        m.apply(&c).unwrap();
        m.revert(&undo).unwrap();
        assert_eq!(
            m.runner().calls,
            vec![
                "/usr/sbin/scutil <<< d.init; d.add ServerAddresses * 10.0.0.53; d.add SupplementalMatchDomains * corp.example; d.add SupplementalMatchDomainsNoSearch # 1; set State:/Network/Service/org.fortino.split.corp.example/DNS; quit;",
                "/usr/sbin/scutil <<< show State:/Network/Service/org.fortino.split.corp.example/DNS; quit;",
                "/usr/sbin/scutil <<< remove State:/Network/Service/org.fortino.split.corp.example/DNS; quit;",
            ]
        );
        // configd didn't take it (scutil still exits 0): the apply fails and is rolled back.
        m.runner().replies.push_back(ok(""));
        m.runner().replies.push_back(ok("  No such key\n"));
        assert!(m.apply(&c).is_err());
    }

    const V6_PLAIN: &str = "Destination  Gateway  Flags  Netif Expire\ndefault  fe80::1%en0  UGcg  en0\n2001:db8:1::/64  link#15  UC  en0\n";
    const V6_BLOCKED: &str =
        "default  fe80::1%en0  UGcg  en0\n::/1  ::1  UGRSc  lo0\n8000::/1  ::1  UGRSc  lo0\n";
    const V6_OTHER_VPN: &str = "::/1  utun5  USc  utun5\n8000::/1  utun5  USc  utun5\n";

    /// Reject routes are added and read back, and after a crash the next process removes
    /// exactly those. pf is never touched.
    #[test]
    fn ipv6_block_is_two_reject_routes() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            crate::journal::Journaled::open(
                MacNet::with_runner(Rec::default()),
                dir.path().join("j.json"),
            )
            .unwrap()
        };
        let mut j = open();
        let replies = [ok(V6_PLAIN), ok(""), ok(""), ok(V6_BLOCKED)];
        j.platform().runner().replies.extend(replies);
        j.apply(&NetChange::BlockIpv6).unwrap();
        assert_eq!(
            j.platform().runner().calls,
            [
                "/usr/sbin/netstat -rn -f inet6",
                "/sbin/route -n add -inet6 ::/1 ::1 -reject",
                "/sbin/route -n add -inet6 8000::/1 ::1 -reject",
                "/usr/sbin/netstat -rn -f inet6",
            ]
        );

        let mut j = open();
        j.platform().runner().replies.push_back(ok(V6_BLOCKED));
        assert_eq!(j.recover().unwrap(), 1);
        assert_eq!(
            j.platform().runner().calls,
            [
                "/usr/sbin/netstat -rn -f inet6",
                "/sbin/route -n delete -inet6 ::/1 ::1 -reject",
                "/sbin/route -n delete -inet6 8000::/1 ::1 -reject",
            ]
        );
    }

    /// Another VPN's IPv6 routes are neither replaced nor removed, and routes that are gone
    /// (after a reboot) leave nothing to undo.
    #[test]
    fn ipv6_block_leaves_other_routes_alone() {
        let mut m = MacNet::with_runner(Rec::default());
        m.runner().replies.push_back(ok(V6_OTHER_VPN));
        let e = m.apply(&NetChange::BlockIpv6).unwrap_err();
        assert!(e.to_string().contains("another VPN"), "{e}");
        for table in [V6_OTHER_VPN, V6_PLAIN] {
            m.runner().replies.push_back(ok(table));
            m.revert(&Undo::DelIpv6Reject).unwrap();
        }
        assert!(!m.runner().calls.iter().any(|c| c.contains("/sbin/route")));
    }

    /// A block the routing table doesn't show is an error, and a half-made one is undone.
    #[test]
    fn ipv6_block_is_never_claimed_without_its_routes() {
        let mut m = MacNet::with_runner(Rec::default());
        let replies = [ok(V6_PLAIN), ok(""), ok(""), ok(V6_PLAIN)];
        m.runner().replies.extend(replies);
        assert!(m.apply(&NetChange::BlockIpv6).is_err());

        m.runner().calls.clear();
        m.runner().replies.push_back(ok("::/1  ::1  UGRSc  lo0\n"));
        m.revert(&Undo::DelIpv6Reject).unwrap();
        assert_eq!(m.runner().calls.len(), 2);
    }

    /// A journal an earlier version left behind still releases its pf anchor and reference;
    /// a token pf no longer knows (after a reboot) is nothing left to release.
    #[test]
    fn an_earlier_versions_pf_block_is_released() {
        let mut m = MacNet::with_runner(Rec::default());
        m.runner().replies.push_back(ok(""));
        m.runner().replies.push_back(CmdOutput {
            ok: false,
            stdout: String::new(),
            stderr: "pfctl: DIOCSTOPREF: Invalid argument\n".into(),
        });
        m.revert(&Undo::ReleasePf {
            token: Some("42".into()),
        })
        .unwrap();
        assert_eq!(
            m.runner().calls,
            [
                "/sbin/pfctl -a com.apple/250.Fortino -F rules",
                "/sbin/pfctl -X 42",
            ]
        );
    }

    /// A pin to an address the lookup answers locally (the gateway is this Mac's own address,
    /// as in the VM tests) is still found in the table and removed.
    #[test]
    fn a_pin_is_found_in_the_table_whatever_a_lookup_says() {
        let pin = Route {
            dest: IpNet::host("192.168.64.42".parse().unwrap()),
            via: RouteVia::Gateway {
                gateway: "192.168.64.1".parse().unwrap(),
                ifname: Some("en0".into()),
            },
        };
        let mut m = MacNet::with_runner(Rec::default());
        m.runner().replies.push_back(ok(
            "192.168.64.42      192.168.64.1       UGHS                  en0\n192.168.64.42/32   link#6             UCS                   en0      !\n",
        ));
        m.revert(&Undo::DelRoute(pin)).unwrap();
        assert_eq!(
            m.runner().calls.last().unwrap(),
            "/sbin/route -n delete -host 192.168.64.42"
        );
    }

    #[test]
    fn routes_are_looked_up_by_an_address_inside_them() {
        for (net, probe) in [
            ("172.16.0.0/12", "172.16.0.1"),
            ("0.0.0.0/1", "0.0.0.1"),
            ("128.0.0.0/1", "128.0.0.1"),
            ("203.0.113.10/32", "203.0.113.10"),
        ] {
            assert_eq!(
                probe_addr(&net.parse().unwrap()),
                probe.parse::<IpAddr>().unwrap()
            );
        }
    }

    #[test]
    fn rejects_interface_changes_and_bad_domains() {
        let mut m = MacNet::with_runner(Rec::default());
        assert!(
            m.prepare(&NetChange::LinkUp {
                ifname: "ppp0".into()
            })
            .is_err()
        );
        let bad = NetChange::AddSplitDns {
            domain: "x\nset Evil".into(),
            servers: vec![],
        };
        assert!(m.apply(&bad).is_err());
    }

    /// Read-only check against the real routing table.
    #[cfg(target_os = "macos")]
    #[test]
    fn live_route_lookup() {
        let mut m = MacNet::system();
        // Loopback always resolves to lo0.
        let via = m.route_to("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(via, Some(RouteVia::Interface("lo0".into())));
    }
}
