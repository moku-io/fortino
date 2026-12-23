# Development

How to run the daemon, CLI and desktop app on one Mac without root and without creating a real tunnel, how to test, and how to build the installer.

## Layout

| Path | Contents |
| --- | --- |
| `crates/fortino-proto-sslvpn` | Sans-IO FortiGate SSL VPN codecs: HTTP framing, login forms, tunnel settings, `0x5050` frames, PPP. |
| `crates/fortino-proto-ems` | Sans-IO FortiClient EMS codecs: requests, replies, `SYSINFO`, host-verification rules, tags. |
| `crates/fortino-sslvpn` | The native tunnel worker and `fortino-sslvpn-probe`. |
| `crates/fortino-ems` | The EMS agent, its per-server registration store and `fortino-ems-probe`. |
| `crates/fortino-config` | Profile model and validation, the SQLite profile store, the FortiClient XML importer and exporter and the WireGuard importer. |
| `crates/fortino-proto-ikev2` | Sans-IO IKEv2 and ESP: messages, payloads, key derivation, AES-GCM, MODP Diffie-Hellman, EAP-MSCHAPv2, the client's IKE SA and a mock responder for tests. |
| `crates/fortino-ipsec` | Native IPsec worker: IKEv2 over UDP 500/4500, ESP in UDP and tun device. Runs in the same worker process as the SSL VPN one. |
| `crates/fortino-wireguard` | Native WireGuard worker: handshake, UDP carrier and tun device. Runs in the same worker process as the SSL VPN one. |
| `crates/fortino-core` | Control protocol types, framing, error and exit codes, the worker interface and the fake worker, and the local listener a single sign-on ends at. |
| `crates/fortino-platform` | Network changes behind `NetPlatform`, with a write-ahead journal; the macOS controller. |
| `crates/fortinod` | Daemon: socket server, peer authorization, session state machine, network controller. |
| `crates/fortino-cli` | `fortino`. |
| `crates/fortino-mock` | Synthetic FortiGate and EMS servers for tests. |
| `apps/macos` | SwiftUI/AppKit menu-bar app (`Fortino`) and its protocol kit (`FortinoKit`). Updates through Sparkle, a Swift package dependency. |
| `fixtures/` | Synthetic configurations and scenarios. |

## Development daemon

The `[fake]` section of the development configuration selects the fake worker and an in-memory fake network. Nothing on the host changes.

```sh
mkdir -p target/dev
sed "s/allowed_uids = \[501\]/allowed_uids = [$(id -u)]/" fixtures/dev/fortinod-fake.toml > target/dev/fortinod.toml
cargo run -p fortinod -- --config target/dev/fortinod.toml
```

The fake gateway accepts the password `hunter2` and the code `123456`. Other `[fake]` keys script failures (`fail = "trust" | "transport" | "unsupported-policy" | "drop-after-up"`), the assigned address, routes and DNS; see `FakeWorkerConfig` in `crates/fortino-core/src/worker.rs`.

To exercise the process boundary, replace `[fake]` with a `[worker]` section that points at the stub, and add `fake_network = true`:

```toml
fake_network = true
[worker]
path = "target/debug/fortino-stub-worker"
ca_dir = "target/dev"
allow_unowned = true   # development only; production requires a root-owned executable
```

To run the real worker without root against a gateway (the mock or a real one), point `[worker]` at `target/debug/fortino-sslvpn-worker` and add `memory_device = true`: the tunnel then comes up on an in-memory device, and with `fake_network = true` nothing on the host changes. The daemon refuses `memory_device` without `fake_network`. Put `sha256:<hex>` pin lines or a CA bundle for the gateway in `<ca_dir>/system.pem` for profiles with the default trust.

Unix socket paths are limited to about 100 bytes, so keep `socket_path` short.

### Single sign-on

A profile created with `--auth saml` (or **Sign in with: Single sign-on** in the app) signs in through the default browser. The worker asks the daemon for a single sign-on with the port the gateway redirects to (`sso_port` from `/remote/info`, 8020 when absent). The client that started the connection listens on `127.0.0.1` at that port and opens the gateway's sign-in page. After the sign-in, the gateway redirects the browser to `http://127.0.0.1:<port>/?id=…`. The client answers with that query string, and the worker exchanges the id for the session. Neither the daemon nor the worker ever listens on a network port. The sign-in has 300 seconds (`saml_timeout_secs`).

An IPsec gateway has its sign-in pages on a port of their own (`samlPort`, `ike_saml_port` in FortiClient files, 1001 by default). After the preshared key prompt and before IKE, the worker posts an identifier it made up and the callback port to `/saml_login`; the answer names the page to open, `/saml?<ticket>`. The browser ends on `http://127.0.0.1:8020/?tokenid=…&username=…`. The identifier is then the EAP identity (and the IKE identity when the profile sets none) and the token the EAP password. The daemon builds the page's address from the profile; only the ticket comes from the worker. A complete sign-in and connection has been seen on one real gateway.

The fake worker signs in this way for single sign-on profiles and accepts any well-formed id (`[fake] saml_port`, `saml_id`). For a person at a browser, the mock gateway plays the identity provider too:

```sh
cargo run -p fortino-mock -- fortigate fixtures/mock/saml.yaml --bind 127.0.0.1:10443
fortino profile add mock-sso --host localhost --port 10443 --auth saml
fortino connect mock-sso
```

The browser warns about the mock's self-signed certificate. The mock's sign-in page has one button.

## CLI

```sh
export FORTINO_SOCKET=$PWD/target/dev/fortinod.sock
fortino profile add demo-vpn --host vpn.example.org --port 10443 --realm staff --ems-server ems.example.org:9016
fortino profile list
fortino profile edit demo-vpn --dns local                 # keep this Mac's DNS while connected (default: gateway)
fortino profile edit demo-vpn --route 10.0.0.0/8 --route 172.16.0.0/12   # only these networks, in place of the gateway's list (--no-routes undoes it)
fortino connect demo-vpn                                  # prompts on the terminal
fortino connect demo-vpn --password-fd 3 --otp-fd 4 3<pw 4<otp   # headless
fortino profile edit demo-vpn --save-password             # save the password after the next connection
fortino password save demo-vpn                            # or save it now (prompts; --stdin reads a line)
fortino password status demo-vpn                          # saved or not, for which account; never the password
fortino password forget demo-vpn                          # remove it; --no-save-password also stops saving
fortino profile add sso-vpn --host vpn.example.org --auth saml    # single sign-on in the browser
fortino connect sso-vpn --no-browser                      # print the sign-in page instead of opening it
fortino status --watch --json
fortino disconnect
fortino profile import export.xml --dry-run
fortino profile import office.conf --name office         # a WireGuard (wg-quick) file; --replace office updates it
fortino profile export -o profiles.xml                    # FortiClient XML (SSL VPN only); all profiles, or name some
fortino psk status office-ipsec                           # an IPsec profile's preshared key: saved or not; never the key
fortino psk save office-ipsec                             # save it now (prompts; --stdin reads a line)
fortino psk forget office-ipsec
fortino log-level debug                               # or error, warn, info, trace; no argument shows it
fortino ems-status ems.example.org:8013                  # registration state and the next step
fortino ems-register ems.example.org:8013                # register now (server must be approved)
fortino ems-key set ems.example.org:8013                 # connection key the EMS asks for (prompts; --stdin reads a line)
fortino ems-key forget ems.example.org:8013
fortino ems-leave ems.example.org:8013                   # no profile uses it: deregister, forget approval and key
fortino ems-deregister ems.example.org:8013              # remove this Mac's registration only; approval and key stay
```

`fortinod` starts at `RUST_LOG` (default `info`); `fortino log-level` and the app's **Log level** setting change it at runtime and save it in the state directory (`log-level`), so it is restored when the daemon starts; `RUST_LOG`, when set, takes precedence. Choosing `info` removes the saved level. At every level, logs go through a redacting writer and never carry passwords, codes or cookie values. The installed service logs to `/var/log/fortinod.log`.

Saved passwords live in the user's login Keychain, written and read only by `fortino` (the app runs its bundled copy), never by the daemon: one item per profile, service `org.fortino.vpn.<profile ID>`, account the username, kind (description) naming the gateway it was saved for (`host:port`, and `/realm`). A password saved for another gateway or username is never sent: a profile moved elsewhere asks again, and the typed password replaces the item once connected. A password typed during a connection is saved once the tunnel is up; a saved password the gateway rejects is marked in the item's comment and not sent again until a new one is saved. Save password needs the profile's username (the service refuses the profile otherwise); `fortino password save` on a profile without one sets it from `--username` or a prompt, and only while disconnected. `--password-fd` bypasses the store. `FORTINO_CREDENTIAL_STORE=none` turns saved passwords off for one run.

A WireGuard profile is a profile with a `wireguard` section (`crates/fortino-config/src/wireguard.rs`): the peer's key, the tunnel address, the allowed IPs and the DNS settings, nothing secret. Its saved password is the private key in base64, followed by a space and the preshared key if there is one; its username is this device's public key, and the item names the peer's key instead of a gateway address, so the peer can move without losing the key. The worker asks for the key with an ordinary password prompt, checks that it belongs to the profile, and reports `Up` only after a completed handshake. A peer stays silent to a key it doesn't know, so that is a transport failure, not a rejected password. The allowed IPs decide the routes and which packets are accepted; `0.0.0.0/0` is a full tunnel. The protocol engine is `boringtun`, without its device and socket code. Not supported: several peers, IPv6, DNS servers for every name, and changing network settings while connected.

An IPsec profile is a profile with an `ipsec` section (`crates/fortino-config/src/ipsec.rs`): proposals, groups, identities, networks, liveness interval and lifetimes, nothing secret. The FortiClient importer (`ipsec_import.rs`) takes IKEv2 connections with a preshared key and mode-config; others are listed with a reason. FortiClient encrypts the stored key and account, so neither is imported. The worker asks for the user name (when EAP needs it and the profile has none), then the key (`preshared-key` prompt), runs IKE_SA_INIT on port 500 and moves to 4500 with NAT-T framing (a non-standard port carries everything framed). The gateway's AUTH payload proves the key before the password prompt appears, so a wrong key never sends the password; with EAP both sides then prove the EAP master session key. `fortino` saves a typed key once the gateway proved it, under `org.fortino.vpn.<profile ID>.psk`, account `preshared-key`, for `ipsec:host:port`, independent of Save password; a saved key refused before anything else was asked is marked and not sent again. ESP is always carried in UDP (the worker sends a NAT detection hash that matches no address, so the gateway encapsulates): a tun device cannot receive bare ESP. A profile's `networkId` (`networkid` in FortiClient files) goes in a private notify of the first message: a gateway where several tunnels share an address doesn't answer without it. The child SA is rekeyed at nine tenths of its lifetime, with PFS when the profile has groups; a gateway-initiated child rekey is answered; a rekey of the IKE SA itself is refused, so a gateway ends the session at the end of its phase-1 lifetime. Not supported: IKEv1, certificates, IKE fragmentation, IPv6 inside the tunnel, MOBIKE.

Some EMS servers accept a registration only with a connection key from the administrator. When an EMS refuses one, `ems.status` reports why (`refusal`, with `key: true` when the key is missing or wrong) until a registration succeeds or the key changes, and EMS Setup offers **Enter Connection Key…**. `ems.setKey` saves the key for a server that is configured or approved on this Mac, in the daemon's registration store (`<state_dir>/ems/keys`, root-only, mode 0600). The daemon sends it in REGISTER and never returns or logs it; `ems.status` only says whether one is saved (`key`). A `key_file` in the daemon configuration takes precedence. A saved key lasts while a profile names its server: when a profile change leaves no profile (of any user) using it, the daemon removes it.

Deleting the last profile that uses an EMS asks whether to leave it too (**Delete and Leave EMS** or **Delete Profile Only**). `ems.leave` refuses while any profile still names the server. It asks the EMS to remove the device record (never one FortiClient's agent uses), then forgets the registration, the key and the approval marker even when the EMS can't be reached; a server listed in the daemon configuration stays configured. `ems.deregister` removes only the registration, while profiles still use the server: it asks the EMS to delete the device record under the UID the EMS knows it by, and forgets the local record only once the EMS has. It refuses (`busy`) while a connection using that EMS is up, whose check-ins would register again. EMS Setup offers it as **Remove Registration…** whenever Fortino holds its own registration (disabled while quarantined or connected), and as the first way out of `other-uid` (a registration made under another endpoint UID than the profile now presents, after its debug `UID` parameter changed).

For a single sign-on, `fortino connect` listens on `127.0.0.1` for the browser's final redirect and opens the sign-in page. When the browser runs on another machine or the port is taken, paste the address the browser ends on (`http://127.0.0.1:8020/?id=…`) at the prompt instead. Without the port and without a terminal it cancels with interaction-required.

Exit codes: 0 success, 2 invalid input or profile, 3 busy or stale revision, 4 authentication or required input, 5 trust failure, 6 network/backend failure, 7 service unavailable or permission denied, 8 unsupported policy, 9 cancellation. With `--json`, errors are printed as `{"v":1,"error":{"code":…}}`.

## Desktop app

The app needs Swift 5.9+ and macOS 13+. The Command Line Tools are enough; Xcode is optional.

```sh
FORTINO_SOCKET=$PWD/target/dev/fortinod.sock FORTINO_CLI=$PWD/target/debug/fortino \
  swift run --package-path apps/macos Fortino
apps/macos/scripts/bundle.sh            # unsigned Fortino.app, fortino CLI in Contents/Helpers
swift run --package-path apps/macos FortinoKitSelfTest
```

The app parses XML imports by running `fortino --json profile import … --dry-run` in the user's own process, so there is a single importer. `FORTINO_DEBUG_OPEN=profiles,menu-preview,import,ems-setup` opens those windows at launch. `FORTINO_DEBUG_SERVICE_UPDATE=after-disconnect` shows the service-update notice without a second build, for layout checks. With it set, the distributed notification `org.fortino.debug.front` takes a window title to bring forward, `menu` to open the menu-bar panel, `close` to close the windows, or `connect` to connect the selected profile.

## Tests

`cargo test --workspace` runs everything unprivileged: the daemon over its socket, a real worker process (`fortino-stub-worker`), the CLI against an in-process daemon, property tests for every protocol parser, and the native workers against the mock FortiGate and EMS, a WireGuard peer or a mock IKEv2 gateway on loopback, with an in-memory tun device. IPsec has connected to one real FortiGate and carried traffic (rekeying not seen there yet); the mock shares the client's assumptions (marked `UNVERIFIED`).

Tests never touch your keychain: the CLI tests set `FORTINO_CREDENTIAL_STORE=file:<path>`, a plain JSON store that only debug builds accept. The Keychain backend has one round-trip test that writes a throwaway item to your login keychain and removes it; run it on request with `cargo test -p fortino-secret --features platform-store -- --ignored keychain`.

Before sending a change: `cargo fmt --all`, `cargo clippy --workspace --all-targets` with no warnings, `cargo test --workspace`, and `swift build --package-path apps/macos` for app changes.

### Root tests in a disposable macOS VM

The macOS network controller changes routes and resolvers, so its live tests (`crates/fortino-platform/tests/macos_root.rs`) run only as root inside a VM with `FORTINO_VM_ROOT_TESTS=1`; anywhere else they do nothing. `scripts/macos-vm-test.sh` clones a [Tart](https://tart.run) VM (base `ghcr.io/cirruslabs/macos-sequoia-xcode:26.6`, override with `FORTINO_VM_BASE`; `TART_HOME` sets where VMs live), runs them as root and deletes the clone. Never run these tests, or anything else that changes network state as root, on your own Mac.

`scripts/macos-vm-e2e.sh` runs the whole stack in a fresh clone: the mock gateway on the VM's address, `fortinod` as root with the macOS controller, a real `utun`, and `fortino connect`. It checks split routes and DNS, the IPv6 block and a ping through the tunnel, disconnects, and compares routes, resolver keys and pf with the state before.

The IPv6 block is a pair of reject routes (`::/1` and `8000::/1` to `::1`), not pf rules: FortiClient's ZTNA agent and other security software replace pf's main ruleset, and a block kept in an anchor then stops working without notice. The local network keeps IPv6, and the block is refused while another VPN routes those prefixes. Journals from versions that used pf are still undone.

### Against a real gateway

`fortino-sslvpn-probe` runs the native worker in-process with an in-memory tun device, so it needs no root and changes nothing on the host. It reads a credentials file kept outside the repository (`gateway`, `username`, `password`, optional `otp`, `pin` and a test URL inside the VPN) and never prints secrets. `fortino-sslvpn-probe CREDS --info` sends only the unauthenticated `/remote/info` request and shows the single sign-on redirect port. With `--saml` (or `auth: saml` in the file) the probe signs in through the browser instead: no username or password is needed, and it listens on `127.0.0.1` for the redirect. Only use gateways and EMS servers you are authorised to test; registering with an EMS creates a device record.

## Installer

```sh
scripts/package-macos.sh        # target/package/Fortino-<version>.dmg, unsigned, universal
SIGN_APP="Developer ID Application: …" \
  scripts/package-macos.sh      # signed: needed for the service to register
NOTARY_PROFILE=fortino …        # add to also notarize and staple the app and the DMG
FORTINO_UNIVERSAL=0 …           # this Mac's architecture only
scripts/macos-vm-dmg-test.sh    # install from the DMG in a disposable VM and test
scripts/release-macos.sh        # publish a release on GitHub; see docs/releasing.md
```

Universal builds need rustup with the `aarch64-apple-darwin` and `x86_64-apple-darwin` targets.

The release version is `CFBundleShortVersionString` in `apps/macos/Resources/Info.plist` (which names the DMG) and `version` under `[workspace.package]` in `Cargo.toml` (which `fortino -V` reports); bump both together, and `cargo test` fails if they differ.

`Fortino.app` carries everything (built by `apps/macos/scripts/bundle.sh`):

| Path in the bundle | Role |
| --- | --- |
| `Contents/MacOS/Fortino` | Menu-bar app, runs as the user |
| `Contents/MacOS/fortinod` | Root VPN service, and the tunnel worker as `fortinod --worker` |
| `Contents/Helpers/fortino` | CLI |
| `Contents/Frameworks/Sparkle.framework` | App updates (without its XPC services, which only sandboxed apps need) |
| `Contents/Library/LaunchDaemons/org.fortino.fortinod.plist` | launchd job, log `/var/log/fortinod.log` |

**Install.** Drag the app to Applications and open it. It registers the service with `SMAppService`; the user approves it once in System Settings → General → Login Items. Settings → Command Line links `/usr/local/bin/fortino` to the bundle. macOS registers the service only from a Developer ID-signed bundle.

**Update.** The app checks the feed in `SUFeedURL` (the `appcast.xml` of the latest GitHub release) at launch, once a day and on **Check for Updates…**. Sparkle accepts the feed and the DMG only when they are signed with the EdDSA key whose public half is `SUPublicEDKey`, shows the release notes with **Install Update**, **Remind Me Later** and **Skip This Version**, replaces the app and relaunches it. A check at launch or the daily check that finds an update brings Fortino forward with that window. Dragging a new app over the old one works too. Either way, the new app compares its build ID with the running service's and asks an older service to restart, right away when disconnected or after the next disconnect, so a connected VPN stays up during the update. Settings → General turns automatic checks off. `FORTINO_UPDATE_FEED` points a copy at another (still signed) feed for testing.

**Uninstall.** Move Fortino to the Trash; macOS removes the service with it. Profiles and settings stay in `/Library/Application Support/Fortino`.

**Configuration.** The daemon needs no file: by default every local user (group `staff`) may connect, the daemon is its own worker, and gateways are checked against `/etc/ssl/cert.pem` unless an administrator provisions `/Library/Application Support/Fortino/ca/<trust-id>.pem` (a PEM CA bundle or `sha256:<hex>` pin lines). If a gateway sends its certificate without the intermediate CA certificates, the client downloads them over plain HTTP (port 80 only) from the certificate's CA Issuers URL, as macOS does. The download can be a DER, PEM or PKCS#7 `.p7c` file. Downloaded certificates only fill gaps in the chain and never act as roots, and nothing is fetched for pinned gateways. When a gateway's certificate still fails (typically a gateway reached by an IP address its certificate doesn't name), the app offers **Review Certificate…**. After a warning showing the subject and SHA-256, and the administrator's password, it writes `sha256:<hex>` to a root-owned marker in `/private/var/db/fortino-gateway-pins/`, named by the SHA-256 of `host:port`. For profiles using the default `system` trust, the service then trusts exactly that leaf certificate for that gateway; a changed certificate fails again and is reviewed again. Delete the marker to undo. To change that, create `/Library/Application Support/Fortino/fortinod.toml` (same keys as the development configs) and restart the service with `sudo launchctl kickstart -k system/org.fortino.fortinod`. To restrict access, set `allowed_groups = ["fortino"]` for a group you create with `dseditgroup`.

**Why the worker is `fortinod` itself.** A dragged-in app is owned by the user, so a binary inside the bundle could be replaced while the service runs. The daemon copies its own executable at startup into `/Library/Application Support/Fortino/libexec` (root-owned) and, in signed builds, requires the copy to pass `codesign --verify` for the team baked into the build. Workers run only from that copy.

## When the Mac loses connectivity during a test

Run `scripts/net-diag.sh` on the affected Mac while the connection is stuck, before disconnecting or rebooting. It writes a private, timestamped report to your home directory with interface, routing, resolver and firewall state and connectivity probes. Review it before sharing: it contains local and VPN addresses, MAC addresses, routes and resolver domains.
