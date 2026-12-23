// Control protocol v1 types. Mirrors crates/fortino-core/src/proto.rs and crates/fortino-config.

import Foundation

public let protocolVersion = 1

public struct EmsServer: Codable, Equatable, Hashable {
    public var host: String
    public var port: Int
    public init(host: String, port: Int) {
        self.host = host
        self.port = port
    }
    public var display: String { "\(host):\(port)" }
}

public struct Endpoint: Codable, Equatable, Hashable {
    public var host: String
    public var port: Int
    public var realm: String?
    public var ems: EmsServer?
    public init(host: String, port: Int = 443, realm: String? = nil, ems: EmsServer? = nil) {
        self.host = host
        self.port = port
        self.realm = realm
        self.ems = ems
    }
}

public enum IpPolicy: String, Codable, CaseIterable, Identifiable {
    case splitIpv4 = "split-ipv4"
    case fullIpv4 = "full-ipv4"
    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .splitIpv4: return "Split IPv4 (some networks only)"
        case .fullIpv4: return "Full IPv4 (IPv6 not tunneled)"
        }
    }
}

/// Which resolvers answer while connected.
public enum DnsMode: String, Codable, CaseIterable, Identifiable {
    /// The gateway's DNS for the domains it names; everything else on this Mac's DNS.
    case gateway
    /// This Mac's own DNS for every name; the gateway's DNS is not applied.
    case local
    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .gateway: return "As the gateway sets it"
        case .local: return "This Mac's DNS"
        }
    }
}

/// How the user signs in (`credentialMode`).
public enum CredentialMode: String, CaseIterable, Identifiable {
    /// Username and password, plus a one-time code if the gateway asks for one.
    case password
    /// Single sign-on (SAML) in the default browser.
    case saml
    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .password: return "Password"
        case .saml: return "Single sign-on"
        }
    }
}

/// WireGuard settings of a profile, from its imported configuration. The private key is not
/// here: it is in the login keychain, as the profile's saved password.
public struct WireGuardSpec: Codable, Equatable {
    public var peerPublicKey: String
    public var address: String
    public var allowedIps: [String]
    public var dnsServers: [String]?
    public var dnsDomains: [String]?
    public var persistentKeepalive: Int?
    public var mtu: Int?
    public var presharedKey: Bool?
}

/// IPsec settings of a profile, from its imported FortiClient configuration. Nothing here is
/// secret: the preshared key is in the login keychain. Algorithm names are kept as the service
/// writes them.
public struct IpsecSpec: Codable, Equatable {
    public struct IkeProposal: Codable, Equatable {
        public var cipher: String
        public var prf: String
    }
    public struct EspProposal: Codable, Equatable {
        public var cipher: String
    }
    public var ikeProposals: [IkeProposal]
    public var dhGroups: [String]
    public var espProposals: [EspProposal]
    public var pfsGroups: [String]?
    public var eap: Bool?
    /// Port of the gateway's single sign-on pages; nil when it has none.
    public var samlPort: Int?
    public var localId: String?
    public var peerId: String?
    /// Which of the gateway's tunnels to use, where several share its address.
    public var networkId: Int?
    public var remoteNetworks: [String]
    public var dpdInterval: Int?
    public var ikeLifetime: Int
    public var childLifetime: Int
}

public struct ProfileSpec: Codable, Equatable {
    public var name: String
    public var description: String?
    public var usernameHint: String?
    public var endpoint: Endpoint
    public var credentialMode: String
    public var ipPolicy: IpPolicy
    /// Networks an SSL VPN or IPsec tunnel sends to the VPN in place of the gateway's; `nil` for
    /// the gateway's own. Left out when empty, so an older service still accepts the profile.
    public var routes: [String]?
    /// `nil` means `.gateway`. Left out when it is the default, so an older service that doesn't
    /// know the field still accepts the profile.
    public var dnsMode: DnsMode?
    /// Save the password in the login keychain (through the `fortino` command). `nil` means off;
    /// left out when off, so an older service still accepts the profile.
    public var savePassword: Bool?
    public var trustId: String
    /// Debug only: SYSINFO key/value overrides injected into what the EMS agent reports for this
    /// profile. `nil`/absent in normal use. Kept optional so
    /// the whole feature deletes cleanly. (Synthesized Codable omits a `nil` optional, matching
    /// the daemon's `skip_serializing_if`.)
    public var debugEmsSysinfo: [String: String]?
    /// Set for a WireGuard profile; `usernameHint` is then this Mac's public key. Must survive
    /// an edit: without it the profile would become an SSL VPN one.
    public var wireguard: WireGuardSpec?
    /// Set for an IPsec profile. Must survive an edit, like `wireguard`.
    public var ipsec: IpsecSpec?

    public init(name: String, endpoint: Endpoint) {
        self.name = name
        self.description = nil
        self.usernameHint = nil
        self.endpoint = endpoint
        self.credentialMode = "password"
        self.ipPolicy = .splitIpv4
        self.routes = nil
        self.dnsMode = nil
        self.savePassword = nil
        self.trustId = "system"
        self.debugEmsSysinfo = nil
        self.wireguard = nil
        self.ipsec = nil
    }

    /// `credentialMode` as a known method; an unknown one reads as password.
    public var signIn: CredentialMode {
        get { CredentialMode(rawValue: credentialMode) ?? .password }
        set { credentialMode = newValue.rawValue }
    }
}

public struct Profile: Codable, Identifiable, Equatable {
    public var id: String
    public var owner: Int
    public var revision: Int
    public var spec: ProfileSpec
}

public enum SessionState: String, Codable {
    case idle
    case starting
    case authenticating
    case awaitingInput = "awaiting-input"
    case configuring
    case connected
    case stopping
    case recoveryRequired = "recovery-required"
    case inUse = "in-use"

    public var isActive: Bool {
        switch self {
        case .starting, .authenticating, .awaitingInput, .configuring, .connected, .stopping:
            return true
        default:
            return false
        }
    }

    public var label: String {
        switch self {
        case .idle: return "Disconnected"
        case .starting: return "Connecting…"
        case .authenticating: return "Signing in…"
        case .awaitingInput: return "Waiting for sign-in"
        case .configuring: return "Configuring network…"
        case .connected: return "Connected"
        case .stopping: return "Disconnecting…"
        case .recoveryRequired: return "Network recovery required"
        case .inUse: return "VPN in use"
        }
    }
}

public enum ChallengeKind: String, Codable {
    case username
    case password
    case otp
    case presharedKey = "preshared-key"
    /// Single sign-on in the browser; see `SamlLogin`.
    case saml
    public var isSecret: Bool { self != .username }
}

/// A single sign-on in the default browser. The app listens on 127.0.0.1:`callbackPort`, opens
/// `url`, and answers the challenge with the query string of the request the gateway finally
/// redirects the browser with (`/?id=…`).
public struct SamlLogin: Codable, Equatable {
    public var url: String
    public var callbackPort: Int
}

public struct Challenge: Codable, Equatable {
    public var id: String
    public var kind: ChallengeKind
    public var prompt: String
    /// A code prompt where an empty answer asks for a push notification (FortiToken Mobile).
    /// Absent from services that don't say.
    public var push: Bool?
    public var expiresInSecs: Int
    /// Where to sign in, for a `.saml` challenge.
    public var saml: SamlLogin?
}

public struct LastResult: Codable, Equatable {
    public var attemptId: String
    public var code: String?
    public var message: String
}

public struct Status: Codable, Equatable {
    public var daemonInstance: String
    public var seq: Int
    public var state: SessionState
    public var attemptId: String?
    public var profileId: String?
    public var profileName: String?
    public var gateway: String?
    public var ipPolicy: IpPolicy?
    public var assignedIp: String?
    public var interface: String?
    public var connectedSince: Int?
    public var challenge: Challenge?
    public var lastResult: LastResult?
}

public struct ProtoError: Codable, Error, Equatable, LocalizedError {
    public var code: String
    public var message: String
    public var field: String?
    public var currentRevision: Int?

    public init(code: String, message: String, field: String? = nil) {
        self.code = code
        self.message = message
        self.field = field
        self.currentRevision = nil
    }

    public var errorDescription: String? { message }
}

public struct HelloParams: Codable {
    public var versions: [Int]
    public var client: String
}

public struct HelloResult: Codable {
    public var version: Int
    public var daemonInstance: String
    public var uid: Int
    /// The daemon's build ID; nil for development daemons and daemons that predate it.
    public var build: String?
}

/// When a daemon asked to restart (`daemon.restart`) will exit.
public enum RestartWhen: String, Codable {
    /// Idle: it exits right after answering and launchd starts the installed build.
    case now
    /// Connected: it exits once the VPN is disconnected; the tunnel is never cut.
    case afterDisconnect
}

public struct DaemonRestartResult: Codable {
    public var when: RestartWhen
}

/// How the running daemon relates to this app's build.
public enum DaemonBuildCheck: Equatable {
    /// Same build, or nothing to compare (a development app or daemon).
    case current
    /// The daemon runs another build, typically one left running from before an update; it
    /// can be asked to restart.
    case different(daemon: String)
    /// The daemon predates build IDs, so it cannot be asked; it needs an administrator restart.
    case predatesBuildIds
}

/// Compares the app's build (`FortinoBuildID` in Info.plist) with the daemon's from `hello`.
public func checkDaemonBuild(app: String?, daemon: String?) -> DaemonBuildCheck {
    guard let app, !app.isEmpty else { return .current }
    guard let daemon else { return .predatesBuildIds }
    return daemon == app ? .current : .different(daemon: daemon)
}

public struct Empty: Codable {
    public init() {}
}

public struct ProfileListResult: Codable {
    public var storeRevision: Int
    public var profiles: [Profile]
}

public struct ConnectParams: Codable {
    public var profileId: String
    public var revision: Int
    public var requestKey: String
    public var username: String?

    public init(profileId: String, revision: Int, requestKey: String, username: String?) {
        self.profileId = profileId
        self.revision = revision
        self.requestKey = requestKey
        self.username = username
    }
}

public struct ConnectResult: Codable {
    public var attemptId: String
    public var state: SessionState
    public var seq: Int
}

public enum Event {
    case status(Status)
    case resyncRequired
}
