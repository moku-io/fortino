# Changelog

What changed in each release of Fortino. Each section is also the release's notes on GitHub and in the app's update window.

## Unreleased

- **WireGuard (experimental).** Import a WireGuard (`wg-quick`) configuration from **File → Import Profiles…** or with `fortino profile import office.conf`, and connect as with any profile. The private key is saved in your login keychain and never stored by the VPN service. One peer per profile and IPv4 only; scripts in the file are never run. DNS servers are used for the domains the file names; without any, this Mac's DNS keeps answering. A tunnel for all traffic also blocks IPv6; one for some networks leaves it alone.
- **Single sign-on (SAML) in your default browser**, for SSL VPN and IPsec profiles: **Sign in with: Single sign-on** in the app, `--auth saml` in the CLI. FortiClient connections that use it now import.
- **IPsec IKEv2 (experimental).** FortiClient IPsec VPN connections now import along with the SSL VPN ones (**File → Import Profiles…** or `fortino profile import`). Supported: IKEv2 with a preshared key, with or without a username and password (EAP-MSCHAPv2) or a single sign-on (SAML) in the browser, an address and DNS from the gateway, AES-GCM with MODP groups 14 to 16, NAT traversal, liveness checks and rekeying. FortiClient keeps the preshared key encrypted, so it isn't imported: you type it at the first connection and it is saved in your login keychain once the gateway proves it knows the same key, before your password is sent (`fortino psk status`, `psk save`, `psk forget`). Not supported yet: IKEv1, certificates, IKE fragmentation and the gateway rekeying the IKE SA itself; such connections are listed as not importable.
- **Choose the networks that use the VPN**, for SSL VPN and IPsec profiles. Some gateways name no routes, which failed with "split tunnel without routes", and block internet traffic when everything goes through them. A profile can now name its own networks (**Networks** under Routing, or `--route 10.0.0.0/8`): only those use the VPN.
- **The IPv6 block no longer depends on the macOS firewall.** Connecting failed with "pf's main ruleset doesn't evaluate Apple's anchors" when other software, such as FortiClient's ZTNA agent, had replaced the firewall rules. Fortino now rejects IPv6 with routes instead. IPv6 on your local network keeps working while connected.

## 0.8.8

- **Update checks.** Fortino checks for updates at launch as well as once a day, and shows the update window with the release notes when a new version is available. Settings → General turns automatic checks off.

## 0.8.7

- **EMS troubleshooting.** At the debug log level, each EMS request shows the address and hardware address actually reported, and the address that reached the EMS; the EMS's registration status is shown in full.

## 0.8.6

- **Remove an EMS registration.** EMS Setup has a **Remove Registration…** button: the EMS deletes this Mac's device record, while the permission, the connection key and the profile stay. Register again with **Register Now** or by connecting. It is unavailable while the Mac is quarantined or connected through that EMS.

## 0.8.5

- **EMS troubleshooting.** At the debug log level, the service log shows the endpoint ID sent to the EMS and to the gateway, every EMS reply, the compliance rules received with each rule's result, and the registration's tags after each check-in.

## 0.8.4

- **EMS testing.** A `UID` debug EMS parameter on a profile now sets the endpoint ID that profile presents. If the EMS registration was made under a different ID, Fortino neither uses it nor registers over it: EMS Setup offers **Remove Registration…** or setting the ID back, and `fortino ems-deregister` removes a registration while profiles still use the server.

## 0.8.3

- **EMS testing.** Debug EMS parameters set on a profile now also apply when registering with **Register Now**, `fortino ems-register` or a deployment package, not only when connecting.

## 0.8.2

- **EMS troubleshooting.** At the debug log level, the service log also shows a certificate revocation sent by the EMS, if any.

## 0.8.1

- **EMS troubleshooting.** At the debug log level (`fortino log-level debug`, or Settings → Troubleshooting), the service log shows the system information sent to the EMS at each registration and check-in, such as the OS version and the reported client version. The connection key is never logged.
- **The log level is kept** across restarts of the VPN service and updates of Fortino, instead of going back to Info. Choose Info again to stop debug logging.

## 0.8.0

- **Saved passwords are tied to their gateway.** After a profile moves to another gateway, Fortino asks for the password again instead of sending the saved one there, and replaces it once connected.
- **Connecting after a restart.** A Mac restarted while connected no longer blocks new connections with "network settings could not be restored".
- **Stopping the service while connected** (uninstalling Fortino, or `launchctl bootout`) now disconnects and restores DNS and IPv6 first.
- **IPv6 is always blocked while connected**, also when the gateway assigns an IPv6 address: Fortino doesn't tunnel IPv6, so it no longer leaks.
- **Full IPv4 with the gateway's DNS** is refused before anything changes, with a message to choose this Mac's DNS, instead of failing after sign-in.
- **Push notifications.** When the gateway offers FortiToken Mobile push, the sign-in panel has **Send Push**: approve the sign-in on your phone instead of typing the code. In the terminal, press Return on an empty code.
- **Sign In…** in the menu-bar panel and the Profiles window brings back a sign-in panel closed with its close button.
- **Terminal and app together.** `fortino connect` notices a prompt answered in the app and carries on, instead of waiting at a dead prompt. An unusable `--password-fd` or `--otp-fd` frees the VPN at once.
- **Re-importing from FortiClient** keeps your username, routing and DNS choices and the saved password; the password is removed only when the gateway changes.
- **Fixes:** split-DNS domains listed twice by the gateway, EMS certificates trusted by macOS but not by Fortino's CA bundle, error details from export and saved passwords, connections left open by `fortino status --watch`, an EMS check-in that failed once after connecting.

## 0.7.1

- **EMS connection key.** Some EMS servers register a Mac only with a connection key (also called the telemetry password) from your IT administrator. When the EMS refuses the registration, EMS Setup and the profile now say so, show the EMS's reason and offer **Enter Connection Key…**, which saves the key for that EMS and registers right away. Before, the app kept offering **Register Now**, which failed the same way. From the terminal: `fortino ems-key set <server>`; `fortino ems-status` shows the refusal.
- **Leaving an EMS.** Deleting the last profile that uses an EMS now offers **Delete and Leave EMS**: the EMS removes this Mac's device record, and Fortino forgets the server's approval and registration on this Mac. **Delete Profile Only** keeps them. A saved connection key is removed as soon as no profile uses its EMS. From the terminal: `fortino ems-leave <server>`.

- **Save password.** Turn on **Save password in Keychain** for a profile and Fortino saves the password in your login keychain once it connects, then fills it in next time. One-time codes are always asked for. If the gateway rejects a saved password, Fortino asks you again instead of retrying it, and offers to replace it. Turning the option off or deleting the profile removes the saved password. A password is saved for the profile's username, so the option needs one. From the terminal: `fortino profile edit <name> --save-password`, and `fortino password save | status | forget <name>`.

## 0.7.0

- **EMS Setup.** A guided checklist for each profile's EMS server: the server, permission on this Mac, registration, compliance and the VPN gateway, each with a tick or a cross. The first step that needs you comes first, with the buttons that fix it. Open it from the profile's EMS row, from **File → EMS Setup…**, or from a failed connection. **Copy Details for IT** gives your administrator what they need.
- **Register now.** Register this Mac with the EMS before connecting, so problems show up before you type your VPN password. Also `fortino ems-register <server>`.
- **FortiClient on the same Mac.** An EMS keeps one registration per Mac. When FortiClient is registered with the same EMS, Fortino no longer registers alongside it (the two would push each other out). EMS Setup offers the ways out: disconnect FortiClient from the EMS, uninstall it, or keep it for that VPN, and updates by itself once FortiClient lets go.
- **Clearer failures.** A gateway that refuses the login because this Mac isn't registered with its EMS now says so, before asking for your password, and suggests why. When the EMS refuses a registration, its own reason is shown.
- **Deployment packages checked.** Enrolling with a FortiClient package for a different EMS than the profile's is blocked, and FortiClient's standard installers, which carry no EMS settings, are explained instead of failing.
- **Registration kept during a session.** If the EMS drops this Mac while the VPN is connected, Fortino registers again and carries on.
- **Profiles window after an update.** The profile list no longer disappears while the "Fortino was updated" notice is shown.

## 0.6.0

The first public release.

- **Notarized download.** The DMG and the app are signed and notarized, so they open without a Gatekeeper warning.
- **Updates.** Fortino checks for new versions once a day and offers them with the release notes: install now, remind later or skip that version. Check any time with **Fortino → Check for Updates…**, or turn automatic checks off in Settings → General. A connected VPN stays up while the app updates.
- **Intel Macs.** The download now runs on Intel as well as Apple silicon. Intel builds have not been tested on Intel hardware yet; please report what you find.
- **Export to FortiClient.** File → Export to FortiClient… writes your profiles as a FortiClient XML configuration.
- **EMS approval.** Connecting with a profile whose EMS server is not approved yet shows the server and asks you to approve it first.
- **Connect saves your edits.** Connecting from the profile window saves unsaved changes first.
- **Menu-bar icon on a fresh install.** The icon starts near the clock, so a crowded menu bar no longer hides it.
- **Login compatibility.** A gateway whose login page answers with an unexpected status is logged, and the login goes ahead.
